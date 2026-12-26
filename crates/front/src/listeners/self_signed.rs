//! The certificate that the server makes, as a source of the listeners (`tls_self_signed`).
//!
//! - The check half of the preflight names the names that the revision asks for, and touches no
//!   file, so a dry run leaves `pki/self-signed/` as it was.
//! - The bind half opens the store at the first revision that names the source. It keeps the
//!   generation that serves where its names are those of the revision. Otherwise it writes a new
//!   one, with the flock taken first, within its bound, under no lock of the listeners.
//! - The commit, under the publishing mutex and the slots, only tries the flock. Where the try
//!   fails, or the commit of the store fails, the generation waits in the slots as `Deferred`, and
//!   the renewal task commits it, with the flock taken before the slots.
//! - Every path ends in [`settle`]: the slots serve the generation that the durable
//!   `current` names, so no path serves an older one than the store. A run of the renewal task
//!   that commits nothing settles too, so a commit whose settling an unwind cut off serves at the
//!   next run.
//!
//! The lock order is that of the store: the flock, the publishing mutex, the slots, the mutex of
//! the store. No wait for the flock happens under the publishing mutex or the slots.

use std::path::PathBuf;
use std::sync::{Arc, Mutex, OnceLock, PoisonError};
use std::time::{Duration, Instant, SystemTime};

use server::tls::ClientOffer;

use super::{Certificate, Configurations, Current, Listeners, Served, Slots, SourceKey, watch};
use crate::self_signed::make::{self, Dates, Due, Leaf, Verdict};
use crate::self_signed::names::Names;
use crate::self_signed::{
    CommitError, Generation, LOCK_BOUND, Locked, Pending, Serial, Store, StoreError,
};

/// The target of the log events of this module: its path in the crate `tadoru`.
const TARGET: &str = "tadoru::listeners::self_signed";

/// The file the health report names for a certificate that the server made, under the state root.
pub(super) const SELF_SIGNED_CURRENT: &str = tadoru_core::SELF_SIGNED_FILE;

/// The reason of the log line where a run of the renewal task serves the generation in force,
/// which the slots did not serve.
const IN_FORCE: &str = "the store holds it in force, and the commit before did not settle";

/// How often the renewal task looks while a generation waits or the clock is not trusted, and
/// otherwise. Each look is an attempt: a backup that holds the store at each one delays it again.
const SOON: Duration = Duration::from_secs(60);
const HOURLY: Duration = Duration::from_secs(60 * 60);

/// What the source of the listeners needs, which the start gives once.
pub(crate) struct Maker {
    setup: OnceLock<Setup>,
    /// The store, opened at the first revision that names the source. Held across that first
    /// open, which only the bind half runs, and otherwise only to clone the store.
    store: Mutex<Option<Store>>,
    /// How long a change waits for the flock, which a test shortens.
    bound: Mutex<Duration>,
    /// Wakes the renewal task, where a commit left a generation waiting.
    wake: tokio::sync::Notify,
    /// What a test runs in a renewal of the task between its write and the slots.
    #[cfg(test)]
    pub(super) after_write: Mutex<Option<Box<dyn FnOnce() + Send>>>,
    /// What a test runs in a run of the task once it holds the flock, before the publishing mutex.
    #[cfg(test)]
    pub(super) after_lock: Mutex<Option<Box<dyn FnOnce() + Send>>>,
    /// What a test runs in the bind half between the open of the store and the hold of its write.
    #[cfg(test)]
    pub(super) after_open: Mutex<Option<Box<dyn FnOnce() + Send>>>,
    /// The faults of the store that the next open makes, for a test.
    #[cfg(test)]
    pub(super) open_faults: Mutex<Option<crate::self_signed::tests::Faults>>,
}

struct Setup {
    state_root: PathBuf,
    gate: Arc<tadoru_core::ClockGate>,
}

impl Default for Maker {
    fn default() -> Self {
        Self {
            setup: OnceLock::new(),
            store: Mutex::new(None),
            bound: Mutex::new(LOCK_BOUND),
            wake: tokio::sync::Notify::new(),
            #[cfg(test)]
            after_write: Mutex::new(None),
            #[cfg(test)]
            after_lock: Mutex::new(None),
            #[cfg(test)]
            after_open: Mutex::new(None),
            #[cfg(test)]
            open_faults: Mutex::new(None),
        }
    }
}

impl Maker {
    fn store(&self) -> Option<Store> {
        self.store
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    #[cfg(test)]
    fn run_hook(&self, hook: &Mutex<Option<Box<dyn FnOnce() + Send>>>) {
        let hook = hook.lock().unwrap_or_else(PoisonError::into_inner).take();
        if let Some(hook) = hook {
            hook();
        }
    }

    fn bound(&self) -> Duration {
        *self.bound.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The store, opened now where no revision opened it yet. A store that does not read refuses
    /// the revision, and a start with it stops (`docs/server/troubleshooting.md`).
    fn open(&self, deadline: Instant) -> Result<Store, String> {
        let setup = self
            .setup
            .get()
            .ok_or_else(|| String::from("this process keeps no store of the certificate"))?;
        let mut held = self.store.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(store) = held.as_ref() {
            return Ok(store.clone());
        }
        let within = deadline.saturating_duration_since(Instant::now());
        #[cfg(test)]
        let faults = self
            .open_faults
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        #[cfg(test)]
        let opened = match faults {
            Some(faults) => Store::open_with_faults(&setup.state_root, within, faults),
            None => Store::open_within(&setup.state_root, within),
        };
        #[cfg(not(test))]
        let opened = Store::open_within(&setup.state_root, within);
        let (store, opened) = opened.map_err(|error| match error {
            // Something else holds the store for now, or a call failed that can work the next
            // time: nothing to remove.
            StoreError::Busy { .. } => format!(
                "the store of the certificate is busy: {error}. Apply the revision again once the \
                 backup or the change that holds it ends"
            ),
            StoreError::Failed { .. } => format!(
                "the store of the certificate could not be read: {error}. Apply the revision again, \
                 and see docs/server/troubleshooting.md where it keeps failing"
            ),
            error => format!(
                "the store of the certificate does not read: {error}. \
                 docs/server/troubleshooting.md says how to start again"
            ),
        })?;
        if let Some(serving) = &opened.serving
            && let Ok(leaf) = Leaf::read(&serving.loaded.leaf())
        {
            log_fingerprints(
                "serves the self-signed certificate of the store",
                &serving.serial,
                &leaf,
            );
        }
        *held = Some(store.clone());
        Ok(store)
    }
}

/// What the commit of a revision does with the source.
pub(super) enum Plan {
    /// The check half: the names of the revision, before the bind half chooses.
    Wanted(Names),
    /// The generation that serves keeps serving: its names are those of the revision.
    Keep(Box<Prepared>),
    /// A new generation, written by the bind half, for `due`, with what the preflight read before
    /// it where one served.
    New {
        pending: Pending,
        prepared: Box<Prepared>,
        before: Option<Box<Prepared>>,
        due: Due,
    },
}

/// A generation with its TLS configurations built, ready to install.
pub(super) struct Prepared {
    serial: Serial,
    leaf: Leaf,
    der: rustls::pki_types::CertificateDer<'static>,
    validity: tadoru_core::Validity,
    content: [u8; 32],
    configurations: Configurations,
}

impl Prepared {
    fn of_generation(generation: &Generation, offer: ClientOffer) -> Result<Self, String> {
        let der = generation.loaded.leaf();
        Ok(Self {
            serial: generation.serial.clone(),
            leaf: Leaf::read(&der)?,
            der,
            validity: generation.loaded.validity,
            content: generation.loaded.content,
            configurations: Configurations::of(generation.loaded.key.clone(), offer)?,
        })
    }

    fn of_made(pending: &Pending, made: make::Made, offer: ClientOffer) -> Result<Self, String> {
        let der = made.loaded.leaf();
        Ok(Self {
            serial: pending.serial().clone(),
            leaf: made.leaf,
            der,
            validity: made.loaded.validity,
            content: made.loaded.content,
            configurations: Configurations::of(made.loaded.key, offer)?,
        })
    }
}

/// What the slots know of the source: the generation that they serve, and why the last attempt
/// failed or waits.
#[derive(Default)]
pub(super) struct Signed {
    serving: Option<(Serial, Leaf)>,
    problem: Option<String>,
}

/// A generation that a commit wrote and could not make the one that serves, for the renewal task.
/// It lives in the slots, under the source generation of the commit.
pub(super) struct Deferred {
    pending: Pending,
    prepared: Box<Prepared>,
    generation: u64,
    due: Due,
}

impl Listeners {
    /// Keep the state root and the clock gate for the store of the certificate that the server
    /// makes. The start calls it once, before its first revision. The state root also tells which
    /// key file of `node.toml` is in it ([`Listeners::state_root`]).
    pub fn serve_self_signed(
        &self,
        state_root: &std::path::Path,
        gate: Arc<tadoru_core::ClockGate>,
    ) {
        let _ = self.self_signed.setup.set(Setup {
            state_root: state_root.to_path_buf(),
            gate,
        });
    }

    /// The state root of the start, for the look at a key file of `node.toml` in it.
    pub(super) fn state_root(&self) -> Option<&std::path::Path> {
        let setup = self.self_signed.setup.get()?;
        Some(&setup.state_root)
    }

    /// The bind half: keep the generation that serves where its names are `names`, or write a new
    /// one. The flock is taken here, under no lock of the listeners, and given back before the
    /// commit, so a revision that never commits holds no backup off.
    /// The configurations take `offer`, the offer of a client certificate of the revision.
    pub(super) fn prepare_self_signed(
        &self,
        names: Names,
        revision: u64,
        offer: ClientOffer,
    ) -> Result<Plan, String> {
        // Every refusal names the setting first, as the troubleshooting page lists them.
        self.prepared_self_signed(names, revision, offer)
            .map_err(|refusal| format!("tls_self_signed: {refusal}"))
    }

    fn prepared_self_signed(
        &self,
        names: Names,
        revision: u64,
        offer: ClientOffer,
    ) -> Result<Plan, String> {
        let words = |error: &dyn std::fmt::Display| {
            format!("the new certificate cannot be stored: {error}")
        };
        // One deadline for the open of the store and the hold of its write, so the preflight
        // waits for a backup at most once the bound.
        let deadline = Instant::now() + self.self_signed.bound();
        let store = self.self_signed.open(deadline)?;
        #[cfg(test)]
        self.self_signed.run_hook(&self.self_signed.after_open);
        let serving = store.serving();
        let leaf = serving
            .as_ref()
            .map(|generation| Leaf::read(&generation.loaded.leaf()))
            .transpose()?;
        if let (Some(generation), Some(leaf)) = (&serving, &leaf)
            && leaf.names.as_ref() == Some(&names)
        {
            return Ok(Plan::Keep(Box::new(Prepared::of_generation(
                generation, offer,
            )?)));
        }
        let due = match serving {
            None => Due::First,
            Some(_) => Due::Names,
        };
        let gate = &self.self_signed_setup()?.gate;
        let dates = Dates::at(gate, SystemTime::now(), Instant::now());
        let key = serving.as_ref().map(|generation| generation.key.as_slice());
        let made = make::make(&names, key, &dates)?;
        let locked = store
            .lock(true, deadline.saturating_duration_since(Instant::now()))
            .map_err(|error| words(&error))?
            .ok_or_else(|| words(&"the store went while it was made"))?;
        let stamp = store.stamp(revision).map_err(|error| words(&error))?;
        let pending = locked
            .write(stamp, &made.key, &made.chain)
            .map_err(|error| words(&error))?;
        drop(locked);
        let prepared = Box::new(Prepared::of_made(&pending, made, offer)?);
        let before = serving
            .as_deref()
            .map(|generation| Prepared::of_generation(generation, offer))
            .transpose()?
            .map(Box::new);
        Ok(Plan::New {
            pending,
            prepared,
            before,
            due,
        })
    }

    fn self_signed_setup(&self) -> Result<&Setup, String> {
        self.self_signed
            .setup
            .get()
            .ok_or_else(|| String::from("this process keeps no store of the certificate"))
    }

    /// The commit of a revision whose source is the certificate that the server makes, under the
    /// publishing mutex and the slots: try the flock, commit, and settle on what the store names.
    pub(super) fn publish_self_signed(&self, slots: &mut Slots, certificate: Certificate) {
        let store = self.self_signed.store();
        let Slots {
            served,
            generation,
            deferred,
            offer,
            ..
        } = slots;
        let offer = *offer;
        let served = served.get_or_insert_with(|| Served::empty(None));
        served.acme = None;
        served.acme_problem = None;
        served.awaiting = None;
        let Some(store) = store else {
            // No revision opened the store, so nothing of it can serve.
            served.clear();
            served.self_signed = Some(Signed {
                serving: None,
                problem: Some(String::from("the store of the certificate is not open")),
            });
            return;
        };
        let mut candidates = Vec::new();
        match certificate {
            Certificate::SelfSigned(Plan::Keep(prepared)) => {
                // The revision keeps what serves, so a generation that waits for other names
                // goes, and so does the problem that it left.
                if deferred.take().is_some() {
                    problem_of(served, None);
                }
                candidates.push(*prepared);
            }
            Certificate::SelfSigned(Plan::New {
                pending,
                prepared,
                before,
                due,
            }) => {
                candidates.extend(before.map(|before| *before));
                // A newer revision takes the place of what waits.
                *deferred = None;
                let attempt = match store.try_lock() {
                    Ok(Some(locked)) => self.commit_self_signed(&locked, &pending),
                    Ok(None) => Err(String::from(
                        "the store of the certificate is busy, such as with a backup. The new \
                         certificate serves once the renewal task can take the store",
                    )),
                    Err(error) => Err(error.to_string()),
                };
                match attempt {
                    Ok(true) => {
                        log_fingerprints(due.words(), &prepared.serial, &prepared.leaf);
                        candidates.push(*prepared);
                        problem_of(served, None);
                    }
                    Ok(false) => {}
                    Err(problem) => {
                        tracing::warn!(target: TARGET, %problem, "the new self-signed certificate waits");
                        problem_of(served, Some(problem));
                        *deferred = Some(Deferred {
                            pending,
                            prepared,
                            generation: *generation,
                            due,
                        });
                        self.self_signed.wake.notify_one();
                    }
                }
            }
            _ => {}
        }
        settle(served, &store, candidates, offer);
    }

    /// Commit `pending` with the flock held. `Ok(true)` where it serves now, `Ok(false)` where a
    /// newer one renamed `current` first, and the words of a failure.
    fn commit_self_signed(&self, locked: &Locked, pending: &Pending) -> Result<bool, String> {
        match locked.commit(pending) {
            Ok(_) => Ok(true),
            Err(CommitError::Stale) => Ok(false),
            Err(CommitError::Failed(error)) => Err(format!(
                "the new certificate did not become current: {error}"
            )),
            Err(CommitError::Unresolved(error)) => Err(format!(
                "the new certificate did not become current, and the store cannot put the old \
                 current back: {error}"
            )),
        }
    }

    /// One run of the renewal task, at `wall` by the system clock and `now` by the monotonic one.
    ///
    /// The flock comes first, then the slots alone, never the publishing mutex of `live`. The
    /// rename of `current`, its sync and the prune run under the slots, so a disk that stalls in
    /// that write delays the commit of a revision, which waits for the slots, until the write ends;
    /// nothing serves a certificate that the store does not name meanwhile. The run decides by the
    /// slots, which the commit of a revision moves before it wakes the task and before its snapshot
    /// is in place: a run that reads the snapshot of the revision before never drops what that
    /// commit left waiting. It commits what waits under the slots where its source generation is
    /// still that of the slots. Otherwise it makes a new generation where one is due, with the
    /// flock alone, and commits it under the slots where the source and its generation are still
    /// those that it was made under. `live` gives only the revision of the stamp.
    pub(crate) fn renew_self_signed(&self, live: &settings::Live, wall: SystemTime, now: Instant) {
        let (Some(store), Ok(setup)) = (self.self_signed.store(), self.self_signed_setup()) else {
            return;
        };
        let locked = match store.lock(false, self.self_signed.bound()) {
            Ok(Some(locked)) => locked,
            Ok(None) => return,
            Err(error) => return self.note_self_signed(None, None, Some(error.to_string())),
        };
        #[cfg(test)]
        self.self_signed.run_hook(&self.self_signed.after_lock);
        if let Err(error) = locked.sweep() {
            tracing::warn!(target: TARGET, %error, "the generations that nothing names stay until the next run");
        }
        let look = {
            let mut guard = self.slots();
            let slots = &mut *guard;
            // The revision of the stamp: that of `live`, or that of the last commit where it is
            // newer, as after a commit that unwound before `live` moved. A stamp older than the
            // mark of that commit is stale, so every later renewal loses to it.
            let revision = live.revision().max(slots.revision);
            // The offer in force now, which the build below takes. A revision can change it before
            // the store, which then serves the templates of the new generation with the offer of
            // then.
            let offer = slots.offer;
            let Some(SourceKey::SelfSigned(names)) = slots.source.clone() else {
                slots.deferred = None;
                return;
            };
            if let Some(waiting) = slots.deferred.take() {
                if slots.generation == waiting.generation {
                    self.settle_deferred(slots, &locked, &store, waiting);
                    return;
                }
                // It waits for a source generation that is over: it goes, and its problem with
                // it, and the run looks at the generation that serves.
                if let Some(served) = slots.served.as_mut() {
                    problem_of(served, None);
                }
                self.report_on(slots.served.as_ref());
            }
            (names, slots.generation, offer, revision)
        };
        let (names, generation, offer, revision) = look;
        // A run that commits nothing first serves what the store holds in force, with the flock
        // held, so a commit whose settling an unwind cut off serves at the next run.
        let note = |problem| self.note_self_signed(Some(generation), Some(&store), problem);
        let serving = store.serving();
        let leaf = serving
            .as_ref()
            .and_then(|generation| Leaf::read(&generation.loaded.leaf()).ok());
        let dates = Dates::at(&setup.gate, wall, now);
        let floored = make::seconds(wall).max(make::seconds(setup.gate.report(wall, now).floor));
        let due = match make::verdict(leaf.as_ref(), &names, &dates, floored) {
            Verdict::Fine => return note(None),
            Verdict::Blocked { ends } => {
                return note(Some(format!(
                    "the certificate ends at {ends} seconds since 1970, and the server cannot make \
                     one that ends later until the clock is trusted"
                )));
            }
            Verdict::Make(due) => due,
        };
        let made = store
            .stamp(revision.value())
            .map_err(|error| error.to_string())
            .and_then(|stamp| {
                let key = serving.as_ref().map(|generation| generation.key.as_slice());
                let made = make::make(&names, key, &dates)?;
                let pending = locked
                    .write(stamp, &made.key, &made.chain)
                    .map_err(|error| error.to_string())?;
                let prepared = Prepared::of_made(&pending, made, offer)?;
                Ok((pending, prepared))
            });
        let (pending, prepared) = match made {
            Ok(made) => made,
            Err(problem) => {
                tracing::warn!(target: TARGET, %problem, "the server could not make a new self-signed certificate, and the old one keeps serving");
                return note(Some(problem));
            }
        };
        #[cfg(test)]
        self.self_signed.run_hook(&self.self_signed.after_write);
        let mut guard = self.slots();
        let slots = &mut *guard;
        if slots.generation != generation
            || !matches!(&slots.source, Some(SourceKey::SelfSigned(now)) if *now == names)
        {
            // A newer source or set of names published first, so this one is stale.
            return;
        }
        let waiting = Deferred {
            pending,
            prepared: Box::new(prepared),
            generation,
            due,
        };
        self.settle_deferred(slots, &locked, &store, waiting);
    }

    /// Commit `waiting` under the slots, and settle on what the store names. A failure keeps it
    /// waiting for the next run.
    fn settle_deferred(
        &self,
        slots: &mut Slots,
        locked: &Locked,
        store: &Store,
        waiting: Deferred,
    ) {
        let attempt = self.commit_self_signed(locked, &waiting.pending);
        let Slots {
            served,
            deferred,
            offer,
            ..
        } = slots;
        let offer = *offer;
        let Some(served) = served.as_mut() else {
            return;
        };
        let mut candidates = Vec::new();
        match attempt {
            Ok(true) => {
                log_fingerprints(
                    waiting.due.words(),
                    &waiting.prepared.serial,
                    &waiting.prepared.leaf,
                );
                problem_of(served, None);
                candidates.push(*waiting.prepared);
            }
            Ok(false) => {}
            Err(problem) => {
                tracing::warn!(target: TARGET, %problem, "the new self-signed certificate waits");
                problem_of(served, Some(problem));
                *deferred = Some(waiting);
            }
        }
        settle(served, store, candidates, offer);
        let served = slots.served.as_ref();
        self.report_on(served);
        super::offer::announce(slots);
    }

    /// Note `problem` where the source in force is the certificate that the server makes, and,
    /// where `generation` is given, where it is still that source generation. A run whose source
    /// went to another one notes nothing, so it never puts a report of this source over that of
    /// the files or of ACME.
    ///
    /// Where `in_force` is given, the slots first [`settle`] on the generation that it holds in
    /// force: a commit that an unwind stopped before its settling, such as a panic under the
    /// slots, left the old certificate installed, and this serves the new one. The caller holds
    /// the flock, so `current` does not move meanwhile. Where the slots serve that generation
    /// already, nothing is installed.
    fn note_self_signed(
        &self,
        generation: Option<u64>,
        in_force: Option<&Store>,
        problem: Option<String>,
    ) {
        let mut guard = self.slots();
        let slots = &mut *guard;
        if !matches!(slots.source, Some(SourceKey::SelfSigned(_)))
            || generation.is_some_and(|generation| generation != slots.generation)
        {
            return;
        }
        let offer = slots.offer;
        if let Some(served) = slots.served.as_mut() {
            let settled = in_force.map(|store| settle(served, store, Vec::new(), offer));
            // A generation in force that does not build keeps its problem, which says why the old
            // certificate still serves, whatever the run found. A generation that waits keeps its
            // problem until it serves.
            let unbuilt = matches!(settled, Some(Settled::Unbuilt));
            let waits = unbuilt || (problem.is_none() && slots.deferred.is_some());
            if !waits {
                problem_of(served, problem);
            }
            if matches!(settled, Some(Settled::Moved))
                && let Some((serial, leaf)) = served
                    .self_signed
                    .as_ref()
                    .and_then(|signed| signed.serving.as_ref())
            {
                log_fingerprints(IN_FORCE, serial, leaf);
            }
            match settled {
                Some(Settled::Moved) => super::offer::announce(slots),
                Some(Settled::Unbuilt) => {}
                Some(Settled::Kept) | None if waits => return,
                Some(Settled::Kept) | None => {}
            }
        }
        let served = slots.served.as_ref();
        self.report_on(served);
    }

    /// How long the renewal task waits before its next run.
    pub(crate) fn self_signed_period(&self, wall: SystemTime, now: Instant) -> Duration {
        let slots = self.slots();
        let floor_leaf = slots
            .served
            .as_ref()
            .and_then(|served| served.self_signed.as_ref())
            .and_then(|signed| signed.serving.as_ref())
            .is_some_and(|(_, leaf)| leaf.from_floor);
        let untrusted = self
            .self_signed
            .setup
            .get()
            .is_some_and(|setup| setup.gate.clock(wall, now).grace());
        match slots.deferred.is_some() || (floor_leaf && untrusted) {
            true => SOON,
            false => HOURLY,
        }
    }

    /// The report entry of the source, where the slots serve it.
    pub(super) fn self_signed_report(served: &Served) -> Option<tadoru_core::CertificateReport> {
        let signed = served.self_signed.as_ref()?;
        Some(tadoru_core::CertificateReport {
            origin: tadoru_core::CertificateOrigin::SelfSigned,
            file: PathBuf::from(SELF_SIGNED_CURRENT),
            validity: served.current.as_ref().map(|current| current.validity),
            problem: signed.problem.clone(),
            fingerprints: signed
                .serving
                .as_ref()
                .filter(|_| served.current.is_some())
                .map(|(_, leaf)| leaf.fingerprints),
        })
    }
}

/// Run the renewal task: at once, then after each period or a wake from a commit.
pub fn watch(
    runtime: &tokio::runtime::Handle,
    listeners: Arc<Listeners>,
    live: Arc<settings::Live>,
) {
    runtime.spawn(async move {
        loop {
            let run = {
                let listeners = Arc::clone(&listeners);
                let live = Arc::clone(&live);
                tokio::task::spawn_blocking(move || {
                    let (wall, now) = (SystemTime::now(), Instant::now());
                    listeners.renew_self_signed(&live, wall, now);
                    listeners.self_signed_period(SystemTime::now(), Instant::now())
                })
            };
            let period = run.await.unwrap_or(SOON);
            tokio::select! {
                () = tokio::time::sleep(period) => {}
                () = listeners.self_signed.wake.notified() => {}
            }
        }
    });
}

fn problem_of(served: &mut Served, problem: Option<String>) {
    served
        .self_signed
        .get_or_insert_with(Signed::default)
        .problem = problem;
}

/// Serve the generation that the durable `current` names: nothing where the slots serve it
/// already, the candidate of its serial where one is given, and one built from the store where
/// none is. Nothing where the store names none.
///
/// Every install serves `offer`, the offer in force. The serial goes in last, so an install that
/// an unwind cut off is made again.
fn settle(
    served: &mut Served,
    store: &Store,
    candidates: Vec<Prepared>,
    offer: ClientOffer,
) -> Settled {
    let signed = served.self_signed.get_or_insert_with(Signed::default);
    let Some(generation) = store.serving() else {
        // Slots that hold nothing stay as they are. The serial goes last, so a clear that an
        // unwind cut off is made again.
        if signed.serving.is_none() && served.current.is_none() {
            return Settled::Kept;
        }
        served.clear();
        served
            .self_signed
            .get_or_insert_with(Signed::default)
            .serving = None;
        return Settled::Moved;
    };
    let served_now = signed
        .serving
        .as_ref()
        .is_some_and(|(serial, _)| *serial == generation.serial);
    if served_now && served.current.is_some() {
        return Settled::Kept;
    }
    let prepared = match candidates
        .into_iter()
        .find(|prepared| prepared.serial == generation.serial)
    {
        Some(prepared) => prepared,
        None => match Prepared::of_generation(&generation, offer) {
            Ok(prepared) => prepared,
            Err(problem) => {
                tracing::error!(target: TARGET, %problem, "the self-signed certificate that the store names cannot serve");
                signed.problem = Some(problem);
                return Settled::Unbuilt;
            }
        },
    };
    let Prepared {
        serial,
        leaf,
        der,
        validity,
        content,
        configurations,
    } = prepared;
    served.store(configurations, offer);
    served.current = Some(Current {
        content,
        file: PathBuf::from(SELF_SIGNED_CURRENT),
        validity,
        leaf: der,
        problem: None,
        watch: watch::Watch::default(),
    });
    served
        .self_signed
        .get_or_insert_with(Signed::default)
        .serving = Some((serial, leaf));
    Settled::Moved
}

/// What [`settle`] did with the slots.
enum Settled {
    /// They served the generation in force already, or the store names none and they held none.
    Kept,
    /// They serve the generation in force now, or nothing, where the store names none.
    Moved,
    /// The generation in force does not build, so what served before keeps serving, with the
    /// problem in the slots.
    Unbuilt,
}

/// The log line of a certificate that serves, with both fingerprints.
fn log_fingerprints(reason: &str, serial: &Serial, leaf: &Leaf) {
    let fingerprints = api::routes::CertificateFingerprints::from(&leaf.fingerprints);
    tracing::info!(
        target: TARGET,
        reason,
        %serial,
        certificate_sha256 = %fingerprints.certificate_sha256,
        key_sha256 = %fingerprints.public_key_sha256,
        "the self-signed certificate serves. A browser that accepted another one warns again: compare the fingerprint"
    );
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests;
