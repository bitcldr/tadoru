//! The client identity of zone transfers: the one handle of the process, its make in the bind half
//! where a secondary names `primary_client_certificate`, the key that the clients of TLS and QUIC
//! of the refresh task show, and the job that settles the store by itself.
//!
//! The rule of a failure follows the revision in force, which the pointer of the generations names
//! under the lock of the applier:
//!
//! - Where the revision in force names the key too, the need is kept. Nothing is opened or written
//!   under the lock: the settle job opens the store, and makes a missing identity, beside the
//!   revision, on a blocking thread. So a revision such as a checkpoint or the start never waits
//!   for the store or its disk.
//! - Where it does not, the need is new, and the make runs in the bind half, as a new certificate
//!   that the node makes for itself does. The open of the store, a wait for another open and the
//!   make share one deadline, which bounds each wait for the lock of the store. A store that a
//!   backup holds, that does not open, such as one of a wrong mode, or that cannot be written,
//!   refuses the revision.
//!
//! An identity that does not read warns in both cases: only a replace makes a new one, with a new
//! pin, and the revision goes on.
//!
//! The clients show a key only where the state of the handle stands for the disk, so no link shows
//! a key that a change may have replaced. A replace through the door withdraws the key before it
//! starts, and no show brings it back until the replace ends. While a zone that is on in the
//! revision in force shows the identity, the settle job tries until the state stands, with a
//! backoff of up to 60 seconds. Only a publication says whether a zone needs it, so no read of an
//! older snapshot lowers the demand, and no revision that is refused after its preflight raises
//! it. The stop closes the gate of the writes and waits for each one that it admitted, before the
//! runtime and the owner lock go.

#[cfg(all(test, debug_assertions))]
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, OnceLock, PoisonError};
use std::time::{Duration, Instant};

use api::transfer_identity::{
    IdentityAsk, IdentityDoor, TransferIdentityLook, TransferIdentityMade, TransferIdentityRefusal,
};
use front::transfer_identity::{IdentityState, MakeError, TransferIdentity, TransferIdentityDoor};

/// The first pause of the settle job after a round that failed. It doubles up to [`LAST_PAUSE`].
const FIRST_PAUSE: Duration = Duration::from_secs(1);

/// The longest pause of the settle job.
const LAST_PAUSE: Duration = Duration::from_secs(60);

/// Why the door refuses once the stop closed the gate of the writes.
const STOPPING: &str = "the server is stopping, so the client identity of transfers did not change";

/// The client identity of the process, and what its make in a revision reads. Cheap to share: the
/// door, the settle job and the binary hold one [`Inner`].
pub(crate) struct ClientIdentity {
    inner: Arc<Inner>,
}

struct Inner {
    /// The one handle of the identity of the process. Its making opens no store: the first need
    /// opens it, within the one bound of that need, so the start opens no store before its first
    /// revision.
    identity: TransferIdentity,
    /// The generations of the state root, whose pointer names the revision in force.
    generations: config::Generations,
    runtime: tokio::runtime::Handle,
    /// Where the snapshot in force is published, which tells a kept need from a new one with no
    /// read of the files once the start published its revision, and names the node.
    live: OnceLock<Arc<settings::Live>>,
    writes: Arc<Writes>,
    settle: Mutex<Settle>,
    showing: Showing,
    #[cfg(all(test, debug_assertions))]
    tests: Hooks,
}

/// The writes of the identity beside a revision or for the API: admitted while the server runs,
/// refused once the stop closes the gate, and drained before the runtime and the owner lock go.
/// The mutex of the gate is never held across a call of the handle, and no writer waits for the
/// gate while it holds a lock of the handle, so the drain and a writer form no cycle.
#[derive(Default)]
struct Writes {
    state: Mutex<Gate>,
    changed: Condvar,
}

#[derive(Default)]
struct Gate {
    closed: bool,
    admitted: usize,
}

/// The gate of the writes, closed and drained at the drop of this guard.
pub(crate) struct Closing(Arc<Writes>);

impl Drop for Closing {
    fn drop(&mut self) {
        self.0.close_and_drain_warned(super::WRITERS_STOPPING);
    }
}

/// One write that the gate admitted. Its drop lowers the count and wakes the drain.
struct Admitted {
    writes: Arc<Writes>,
}

impl Writes {
    fn gate(&self) -> MutexGuard<'_, Gate> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// One more write, or `None` once the stop closed the gate.
    fn admit(self: &Arc<Self>) -> Option<Admitted> {
        let mut gate = self.gate();
        if gate.closed {
            return None;
        }
        gate.admitted += 1;
        drop(gate);
        crate::marked_for_tests("TADORU_TEST_MARK_IDENTITY_ADMITTED");
        Some(Admitted {
            writes: Arc::clone(self),
        })
    }

    /// Close the gate, and wait until no write that it admitted runs.
    fn close_and_drain(&self) {
        let mut gate = self.gate();
        gate.closed = true;
        self.changed.notify_all();
        while gate.admitted > 0 {
            gate = self
                .changed
                .wait(gate)
                .unwrap_or_else(PoisonError::into_inner);
        }
    }

    /// [`Writes::close_and_drain`] with no runtime: it says once where the drain takes longer than
    /// `warn_after`, and waits on, as the stop of a writer does.
    fn close_and_drain_warned(&self, warn_after: Duration) {
        let until = Instant::now() + warn_after;
        let mut gate = self.gate();
        gate.closed = true;
        self.changed.notify_all();
        let mut warned = false;
        while gate.admitted > 0 {
            let left = until.saturating_duration_since(Instant::now());
            if left.is_zero() && !warned {
                warned = true;
                tracing::warn!(
                    "the stop waits for a change of the client identity of transfers to finish"
                );
            }
            gate = match warned {
                true => self
                    .changed
                    .wait(gate)
                    .unwrap_or_else(PoisonError::into_inner),
                false => {
                    self.changed
                        .wait_timeout(gate, left)
                        .unwrap_or_else(PoisonError::into_inner)
                        .0
                }
            };
        }
    }

    /// Wait until `deadline`, which another wake of the condvar does not move. `false` once the
    /// gate is closed, at once.
    fn pause_until(&self, deadline: Instant) -> bool {
        let mut gate = self.gate();
        loop {
            if gate.closed {
                return false;
            }
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return true;
            }
            gate = self
                .changed
                .wait_timeout(gate, left)
                .unwrap_or_else(PoisonError::into_inner)
                .0;
        }
    }
}

impl Drop for Admitted {
    fn drop(&mut self) {
        self.writes.gate().admitted -= 1;
        self.writes.changed.notify_all();
    }
}

/// Whether the settle job runs, whether a zone of the revision in force needs the identity, and
/// whether a request came while the job ran: one state under one mutex, so a start and an end of
/// the job never miss each other.
#[derive(Default)]
struct Settle {
    running: bool,
    wanted: bool,
    again: bool,
    /// A zone that needs the identity, which the warning of an identity that does not read names,
    /// and the revision of the publication that named it.
    zone: Option<(zone::ZoneId, tadoru_core::Revision)>,
    /// The newest revision that warned that the identity does not read. A warning is claimed
    /// under this mutex for its revision, and only for a revision newer than this one: so each
    /// revision warns once, and a job of an older revision does not warn after a newer one did.
    unreadable_said: Option<tadoru_core::Revision>,
}

/// The clients of TLS and QUIC of the refresh task, what they were last shown, the replaces that
/// run, and the wake of the zones that wait for a key.
struct Showing {
    clients: resolver::xot::XotClients,
    last: Mutex<Shown>,
    wake: tokio::sync::watch::Sender<u64>,
}

#[derive(Default)]
struct Shown {
    /// `None` before the first show, `Some(None)` for no key.
    fingerprints: Option<Option<tadoru_core::Fingerprints>>,
    /// The replaces through the door that run now. While one runs, no key is shown.
    replacing: usize,
}

/// The hooks of the tests of this module.
#[cfg(all(test, debug_assertions))]
#[derive(Default)]
pub(crate) struct Hooks {
    /// The settle jobs that started.
    pub(crate) started: AtomicUsize,
    /// The ends of a settle job after a round that settled, counted after its show.
    pub(crate) settled: AtomicUsize,
    /// The rounds of the settle jobs, counted before their ensure.
    pub(crate) rounds: AtomicUsize,
    /// The first pause of the job in place of [`FIRST_PAUSE`].
    pub(crate) first_pause: Mutex<Option<Duration>>,
    /// What the next round runs before its ensure, such as a hold of the test.
    pub(crate) hold: Mutex<Option<Box<dyn FnOnce() + Send>>>,
    /// What the job runs once between a round that settled and its end.
    pub(crate) at_end: Mutex<Option<Box<dyn FnOnce() + Send>>>,
    /// The warnings of an identity that does not read, by the revision or the job.
    pub(crate) unreadable_warnings: AtomicUsize,
}

impl ClientIdentity {
    /// The identity under `state_root`, which its first need opens, with `runtime` for the settle
    /// job and `clients` for the key that the refresh task shows. It opens no store here.
    pub(crate) fn open(
        state_root: &std::path::Path,
        gate: &tadoru_core::ClockGate,
        runtime: tokio::runtime::Handle,
        clients: resolver::xot::XotClients,
    ) -> Self {
        Self::of(
            TransferIdentity::unopened(state_root, gate),
            state_root,
            runtime,
            clients,
        )
    }

    /// The same identity, reading the snapshot in force from `live`.
    #[must_use]
    pub(crate) fn with_live(self, live: Arc<settings::Live>) -> Self {
        let _ = self.inner.live.set(live);
        self
    }

    /// The identity `identity` under `state_root`.
    fn of(
        identity: TransferIdentity,
        state_root: &std::path::Path,
        runtime: tokio::runtime::Handle,
        clients: resolver::xot::XotClients,
    ) -> Self {
        let (wake, _) = tokio::sync::watch::channel(0);
        Self {
            inner: Arc::new(Inner {
                identity,
                generations: config::Generations::new(state_root),
                runtime,
                live: OnceLock::new(),
                writes: Arc::default(),
                settle: Mutex::default(),
                showing: Showing {
                    clients,
                    last: Mutex::default(),
                    wake,
                },
                #[cfg(all(test, debug_assertions))]
                tests: Hooks::default(),
            }),
        }
    }

    /// The door of the API over the one handle of this identity, which names the node by the
    /// snapshot in force. So a read of the API, a make of a revision and a make beside one share
    /// the turn and the flock of one store, and each change through the door shows its key.
    pub(crate) fn door(&self) -> Arc<dyn IdentityDoor> {
        Arc::new(IdentityDoorOf {
            front: TransferIdentityDoor::new(
                self.inner.identity.clone(),
                self.inner.live.get().cloned(),
            ),
            inner: Arc::clone(&self.inner),
        })
    }

    /// The one set of clients of TLS and QUIC of the process, which show the key in force.
    pub(crate) fn clients(&self) -> resolver::xot::XotClients {
        self.inner.showing.clients.clone()
    }

    /// The wake of the refresh task: its value moves at each show of a key.
    pub(crate) fn identity_wake(&self) -> tokio::sync::watch::Receiver<u64> {
        self.inner.showing.wake.subscribe()
    }

    /// The step of `Reload::commit` for `snapshot`, the revision that goes in force, under the
    /// publishing mutex and before the snapshot is published: it says whether a zone needs the
    /// identity, and starts the settle job where one does. It waits for nothing and does no I/O.
    pub(crate) fn published(&self, snapshot: &settings::Snapshot) {
        self.inner.demand(
            needing_identity(snapshot)
                .cloned()
                .map(|zone| (zone, snapshot.revision)),
        );
    }

    /// Close the gate of the writes and wait for each write that it admitted: an open, a make or a
    /// round of the settle job. It warns once after the wait of the stop of a writer, and waits on.
    pub(crate) fn stop_writes(&self, runtime: &tokio::runtime::Runtime) {
        let writes = Arc::clone(&self.inner.writes);
        let _ = runtime.block_on(super::wait_for(
            async move { tokio::task::spawn_blocking(move || writes.close_and_drain()).await },
            "the stop waits for a change of the client identity of transfers to finish",
            super::WRITERS_STOPPING,
        ));
    }

    /// A guard whose drop closes the gate of the writes and waits for each write that it admitted.
    /// The start holds it from before its first revision, so each way out of the start, an error
    /// or a panic included, ends the settle job before the runtime and the owner lock go.
    pub(crate) fn closing(&self) -> Closing {
        Closing(Arc::clone(&self.inner.writes))
    }

    /// `identity`, a handle that the caller made, under `state_root`, for a test.
    #[cfg(all(test, debug_assertions))]
    pub(crate) fn with_handle(
        identity: TransferIdentity,
        state_root: &std::path::Path,
        runtime: tokio::runtime::Handle,
    ) -> Self {
        let roots = Arc::new(rustls::RootCertStore::empty());
        Self::of(
            identity,
            state_root,
            runtime,
            resolver::xot::XotClients::new(roots),
        )
    }

    /// The handle of the identity, for a test.
    #[cfg(all(test, debug_assertions))]
    pub(crate) fn handle(&self) -> &TransferIdentity {
        &self.inner.identity
    }

    /// The hooks of the settle job, for a test.
    #[cfg(all(test, debug_assertions))]
    pub(crate) fn hooks(&self) -> &Hooks {
        &self.inner.tests
    }

    /// Whether a zone of the revision in force needs the identity, as the settle job reads it,
    /// for a test.
    #[cfg(all(test, debug_assertions))]
    pub(crate) fn wanted(&self) -> bool {
        self.inner.settle().wanted
    }

    /// Whether the settle job runs, for a test.
    #[cfg(all(test, debug_assertions))]
    pub(crate) fn running(&self) -> bool {
        self.inner.settle().running
    }

    /// The writes that the gate admitted and that run now, for a test.
    #[cfg(all(test, debug_assertions))]
    pub(crate) fn admitted(&self) -> usize {
        self.inner.writes.gate().admitted
    }

    /// The step of the bind half of `snapshot`, after every bind worked: the identity where a zone
    /// of the snapshot shows it, a zone that is off included. `give_back` gives the sockets of this
    /// preflight back before a refusal.
    pub(crate) fn prepare(
        &self,
        snapshot: &settings::Snapshot,
        give_back: impl FnOnce(),
    ) -> Result<(), config::MachineRefusal> {
        let Some(zone) = snapshot.encrypted_secondaries.showing_client_certificate() else {
            return Ok(());
        };
        let name = snapshot.node.name().map(str::to_owned);
        let published = self.inner.live.get().map(|live| live.snapshot());
        if config::zone_root::in_force_shows_client_identity(
            &self.inner.generations,
            published.as_deref(),
        ) {
            self.kept(zone, snapshot);
            return Ok(());
        }
        let ensured = self.inner.identity.ensure(name.as_deref());
        self.inner.show();
        match ensured {
            Ok(_) => Ok(()),
            Err(MakeError::Unreadable(_)) => {
                self.inner.unreadable(zone, snapshot.revision);
                Ok(())
            }
            // A store that a backup holds, that did not open or that cannot be written: no
            // identity of it serves, so the revision is refused.
            Err(error) => {
                give_back();
                Err(config::MachineRefusal::Node(format!(
                    "zones/{zone}/zone.toml: primary_client_certificate is true, and {}",
                    words(&error)
                )))
            }
        }
    }

    /// A need that the revision in force has too: warn where the identity cannot serve, and start
    /// the settle job where the state does not stand for the disk, or where no identity is made
    /// yet, if the publication of the revision in force asked for it. Only an identity that does
    /// not read in a store that opened stays as it is. A zone that is off alone shows what stands,
    /// and starts no job.
    fn kept(&self, zone: &zone::ZoneId, snapshot: &settings::Snapshot) {
        let need = needing_identity(snapshot).is_some();
        match self.inner.identity.standing() {
            Some(IdentityState::Ready(_)) => {}
            Some(IdentityState::Unreadable(_)) => self.inner.unreadable(zone, snapshot.revision),
            Some(state) if need => {
                not_made(zone, &state);
                self.inner.poke();
            }
            None if need => {
                // A store that no need opened yet, or whose open failed: the job opens it.
                match self.inner.identity.state() {
                    IdentityState::Ready(_) => {}
                    state => not_made(zone, &state),
                }
                self.inner.poke();
            }
            Some(_) | None => {}
        }
        self.inner.show();
    }
}

impl Inner {
    fn settle(&self) -> MutexGuard<'_, Settle> {
        self.settle.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Warn that the identity that `zone` shows does not read, for `revision`, where no warning of
    /// it or of a newer revision came yet: the claim and its note are one hold of the mutex.
    fn unreadable(&self, zone: &zone::ZoneId, revision: tadoru_core::Revision) {
        {
            let mut settle = self.settle();
            if settle.unreadable_said.is_some_and(|said| said >= revision) {
                return;
            }
            settle.unreadable_said = Some(revision);
        }
        #[cfg(all(test, debug_assertions))]
        self.tests
            .unreadable_warnings
            .fetch_add(1, Ordering::SeqCst);
        unreadable(zone);
    }

    /// Say which zone of the revision that goes in force needs the identity, where one does, and
    /// start the settle job then. Only a publication calls this, with the snapshot that it puts in
    /// force: so no reader of an older snapshot lowers the demand, and no revision that is refused
    /// after its preflight raises it.
    fn demand(self: &Arc<Self>, zone: Option<(zone::ZoneId, tadoru_core::Revision)>) {
        let mut settle = self.settle();
        settle.wanted = zone.is_some();
        if let Some(zone) = zone {
            settle.zone = Some(zone);
            self.start(&mut settle);
        }
    }

    /// Start the settle job where a zone needs the identity, or ask the job that runs for one more
    /// round. It never says whether a zone needs it.
    fn poke(self: &Arc<Self>) {
        let mut settle = self.settle();
        if settle.wanted {
            self.start(&mut settle);
        }
    }

    fn start(self: &Arc<Self>, settle: &mut Settle) {
        if settle.running {
            settle.again = true;
            return;
        }
        settle.running = true;
        #[cfg(all(test, debug_assertions))]
        self.tests.started.fetch_add(1, Ordering::SeqCst);
        let inner = Arc::clone(self);
        self.runtime.spawn_blocking(move || inner.settle_job());
    }

    /// The settle job: rounds of an ensure under an admission of the gate, each followed by a
    /// show, until the state stands for the disk. A round that fails warns once for each new
    /// error and pauses until a deadline, which doubles up to [`LAST_PAUSE`]. The job ends where no
    /// zone needs the identity any more, and at once where the stop closes the gate.
    fn settle_job(self: Arc<Self>) {
        let mut pause = self.first_pause();
        let mut warned: Option<String> = None;
        loop {
            #[cfg(all(test, debug_assertions))]
            self.held();
            let Some(admitted) = self.writes.admit() else {
                return self.end();
            };
            #[cfg(all(test, debug_assertions))]
            self.tests.rounds.fetch_add(1, Ordering::SeqCst);
            let name = self
                .live
                .get()
                .and_then(|live| live.snapshot().node.name().map(str::to_owned));
            let ensured = self.identity.ensure(name.as_deref());
            drop(admitted);
            self.show();
            let error = match ensured {
                Ok(_) => None,
                // Only a replace makes a new identity over one that does not read in a store that
                // opened.
                Err(MakeError::Unreadable(_)) if self.identity.store_opened() => {
                    // Where the revision warned already, the round does not warn again.
                    let zone = self.settle().zone.clone();
                    if let Some((zone, revision)) = zone {
                        self.unreadable(&zone, revision);
                    }
                    None
                }
                Err(error) => Some(error),
            };
            let Some(error) = error else {
                #[cfg(all(test, debug_assertions))]
                self.at_end();
                let mut settle = self.settle();
                if settle.again && settle.wanted {
                    settle.again = false;
                    continue;
                }
                settle.running = false;
                settle.again = false;
                drop(settle);
                #[cfg(all(test, debug_assertions))]
                self.tests.settled.fetch_add(1, Ordering::SeqCst);
                return;
            };
            let error = words(&error).into_owned();
            if warned.as_ref() != Some(&error) {
                tracing::warn!(%error, "the client identity of transfers is not settled, and the server tries again");
                warned = Some(error);
            }
            if !self.writes.pause_until(Instant::now() + pause) {
                return self.end();
            }
            pause = (pause * 2).min(LAST_PAUSE);
            let mut settle = self.settle();
            if !settle.wanted {
                settle.running = false;
                settle.again = false;
                return;
            }
            settle.again = false;
        }
    }

    /// The end of a job that the stop or a demand that went ended.
    fn end(&self) {
        let mut settle = self.settle();
        settle.running = false;
        settle.again = false;
    }

    fn first_pause(&self) -> Duration {
        #[cfg(all(test, debug_assertions))]
        if let Some(pause) = *self
            .tests
            .first_pause
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
        {
            return pause;
        }
        FIRST_PAUSE
    }

    #[cfg(all(test, debug_assertions))]
    fn held(&self) {
        let hold = self
            .tests
            .hold
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        if let Some(hold) = hold {
            hold();
        }
    }

    #[cfg(all(test, debug_assertions))]
    fn at_end(&self) {
        let run = self
            .tests
            .at_end
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        if let Some(run) = run {
            run();
        }
    }

    fn last(&self) -> MutexGuard<'_, Shown> {
        self.showing
            .last
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// Show the clients the key of the state where it stands for the disk, and no key where it
    /// does not, or while a replace runs. The turn moves only where the fingerprints of what shows
    /// change, and a show of a key moves the wake. Where the state does not stand, it starts the
    /// settle job, where a zone needs the identity.
    ///
    /// Only a change under the flock moves `current`, and such a change makes the state not stand
    /// until it ends, so one read of the state is enough. A replace through the door withdraws the
    /// key under the mutex of the show before it calls the handle, and a show that held the mutex
    /// first ends before the withdrawal.
    fn show(self: &Arc<Self>) {
        let mut last = self.last();
        let (key, fingerprints, stands) = match last.replacing {
            0 => match self.identity.standing() {
                Some(IdentityState::Ready(identity)) => (
                    Some(Arc::clone(&identity.key)),
                    Some(identity.fingerprints),
                    true,
                ),
                Some(_) => (None, None, true),
                None => (None, None, false),
            },
            _ => (None, None, true),
        };
        if last.fingerprints != Some(fingerprints) {
            self.showing.clients.show(key);
            last.fingerprints = Some(fingerprints);
            if fingerprints.is_some() {
                self.showing.wake.send_modify(|value| *value += 1);
            }
        }
        drop(last);
        if !stands {
            self.poke();
        }
    }

    /// Withdraw the key for a replace through the door, until the guard drops.
    fn withdrawn(self: &Arc<Self>) -> Withdrawn {
        let mut last = self.last();
        last.replacing += 1;
        if last.fingerprints != Some(None) {
            self.showing.clients.show(None);
            last.fingerprints = Some(None);
        }
        Withdrawn {
            inner: Arc::clone(self),
        }
    }
}

/// A replace through the door that runs, which shows no key until it drops, also where the call
/// unwinds.
struct Withdrawn {
    inner: Arc<Inner>,
}

impl Drop for Withdrawn {
    fn drop(&mut self) {
        self.inner.last().replacing -= 1;
    }
}

/// The door of the API over the door of the handle: each open and each make is a write that the
/// gate admits, and shows its key after it.
struct IdentityDoorOf {
    front: TransferIdentityDoor,
    inner: Arc<Inner>,
}

impl IdentityDoor for IdentityDoorOf {
    /// The look of the door of the handle, where a store that did not open is named only while a
    /// zone of the revision in force needs the identity: there the settle job opens it again.
    fn known(&self) -> TransferIdentityLook {
        match self.front.known() {
            TransferIdentityLook::Unopened(_) if !self.inner.settle().wanted => {
                TransferIdentityLook::Unasked
            }
            look => look,
        }
    }

    fn opened(&self, deadline: Instant) -> Result<TransferIdentityLook, TransferIdentityRefusal> {
        let Some(admitted) = self.inner.writes.admit() else {
            return Err(TransferIdentityRefusal::Busy(String::from(STOPPING)));
        };
        let opened = self.front.opened(deadline);
        drop(admitted);
        self.inner.show();
        opened
    }

    fn make(
        &self,
        ask: IdentityAsk,
        deadline: Instant,
    ) -> Result<TransferIdentityMade, TransferIdentityRefusal> {
        let Some(admitted) = self.inner.writes.admit() else {
            return Err(TransferIdentityRefusal::Busy(String::from(STOPPING)));
        };
        let made = match ask {
            IdentityAsk::Replace | IdentityAsk::ReplaceSeen(_) => {
                let _withdrawn = self.inner.withdrawn();
                self.front.make(ask, deadline)
            }
            IdentityAsk::Make => self.front.make(ask, deadline),
        };
        drop(admitted);
        self.inner.show();
        made
    }
}

/// The first zone of `snapshot`, by id, that is on and shows the client identity, then the first
/// secondary catalog zone that is on with a table that shows it, where one does. A zone that the
/// set of the snapshot does not hold counts as on.
fn needing_identity(snapshot: &settings::Snapshot) -> Option<&zone::ZoneId> {
    // A zone that shows the identity, and a secondary catalog zone with a table that shows it, used
    // by a member or not, so a restart or a restore makes the identity before the first member.
    snapshot.encrypted_secondaries.showing().find(|id| {
        snapshot
            .zones
            .iter()
            .find(|zone| zone.id() == *id)
            .is_none_or(zone::Zone::enabled)
    })
}

/// The warning of a zone that shows the client identity, which is not made yet: the word of the
/// state, with no reason.
fn not_made(zone: &zone::ZoneId, state: &IdentityState) {
    let state = state.word();
    tracing::warn!(%zone, state, "the client identity of transfers is not made yet, and the server makes it beside this revision");
}

/// The warning of a zone that shows the client identity, which does not read, with no reason.
fn unreadable(zone: &zone::ZoneId) {
    tracing::warn!(%zone, "zone {zone} shows the client identity of transfers, which does not read");
}

/// The words of `error` for the log and for the refusal of a revision. The reason of an identity
/// that does not read, or of a store that did not open, names paths under the state root, and an
/// operator reads the recent lines of the log and the last failure of the health, so they leave it
/// out: the API shows it to an admin, or to the socket of the server's own user, alone.
fn words(error: &MakeError) -> std::borrow::Cow<'static, str> {
    match error {
        MakeError::Unreadable(_) => "the client identity of transfers does not read".into(),
        MakeError::Unopened(_) => {
            "the store of the client identity of transfers did not open".into()
        }
        error => error.to_string().into(),
    }
}
