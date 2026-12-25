//! The following of the local root by the refresh task: the sync of the state of the local root
//! that `Live` publishes, the one writer of the slot of the walk, and the index job that puts the
//! copy of the book in force.
//!
//! The local root is one more zone that the task follows ([`Kind::Root`]), at its id, while the
//! revision in force makes it usable. Its timers, its asks and its report go as for a secondary,
//! and its try is [`super::attempt`]. No expiry job runs for it: the slot reads the deadline of the
//! copy at each use.
//!
//! Only the loop of the task writes the slot. A try gives its index and its load, and the index job
//! gives the index of the copy of the book with what it captured. At each join the loop reads the
//! state of the local root, syncs, and then installs, with no await between. So a revision that
//! takes the local root out of use before the end of a try withdraws first, and the install meets
//! the gate of the state, or the slot refuses it as older.
//!
//! The sync acts at each new generation of the state:
//!
//! - No local root where the task had one, or another id or token: the slot withdraws it as
//!   deleted, the task stops following it, and its files go.
//! - A use of `off`, `forwarding` or `not-validating`: the slot withdraws it for that reason, and
//!   the task stops following it, so no try runs. The copy stays in the book.
//! - Usable where it was not: the task follows it with a new incarnation and a try at once. Where
//!   the book holds a copy that the task did not put in force, the index job builds its index, and
//!   its join installs it from the book. Where the book holds none, or its copy does not build,
//!   the slot is withdrawn as deleted, so it reports `unloaded` and no reason of a revision before
//!   it.
//! - Usable before and after: a change of the sources starts a try at once, and installs nothing.

use std::net::IpAddr;
use std::sync::{Arc, PoisonError};
use std::time::SystemTime;
use tadoru_core::Revision;

use config::RootLoaded;
use dns_proto::{Name, Serial};
use resolver::local_root::{Origin, Revised, Stale, Unused};
use resolver::{Anchors, CopyExpiry, CopyGeneration, LocalRoot, RootIndex, RootShapeError};
use settings::local_root_state::{HeldRoot, LocalRootState, RootGeneration, RootUse};
use settings::zones::{LocalRootZone, ZonemdPolicy};
use tadoru_core::ClockGate;
use zone::copy::CopyDeadline;
use zone::{ContentDigest, ZoneId};

use super::super::attempt::Way;
use super::super::{Definition, Flight, Followed, Job, Kind, Shared, Task, on_manager};
use super::{RootAsk, RootDefinition, RootTried, Trust, random, seen_of};

mod observed;

/// The target of the log events of this module: the path that it would have in the crate
/// `tadoru`, as the other tasks name theirs.
const TARGET: &str = "tadoru::secondary::root::follow";

/// What the task keeps of the local root: the slot of the walk and what a try proves the apex
/// with, and what it last read and wrote.
pub(in crate::secondary) struct RootFollow {
    slot: Arc<LocalRoot>,
    anchors: Arc<Anchors>,
    clock: Arc<ClockGate>,
    /// The algorithms of the validator of the revision in force, once the task read one.
    support: Option<resolver::Support>,
    /// The outbound addresses of the revision in force, which choose the family of the sources.
    outbound: Vec<IpAddr>,
    /// The last state that the task read, which the start of a try reads.
    state: Option<Arc<LocalRootState>>,
    /// The id and the token of the local root that the task knows.
    at: Option<(ZoneId, tadoru_core::Revision)>,
    /// The generation of the last state that the sync acted on.
    acted: Option<RootGeneration>,
    /// Whether that state made the local root usable.
    usable: bool,
    /// The serial and the digest of the copy that the task put in force since it was usable.
    installed: Option<(Serial, ContentDigest)>,
    /// What the task last saw of the slot, or `None` before its first look.
    look: Option<observed::Look>,
    /// The serial of the copy in force and its age in days, as the last line of an old serial
    /// named them, so the line comes once for each new pair: once a day while the copy stays old.
    aged: Option<(Serial, u32)>,
}

impl RootFollow {
    pub(in crate::secondary) fn new(
        slot: Arc<LocalRoot>,
        anchors: Arc<Anchors>,
        clock: Arc<ClockGate>,
    ) -> Self {
        Self {
            slot,
            anchors,
            clock,
            support: None,
            outbound: Vec::new(),
            state: None,
            at: None,
            acted: None,
            usable: false,
            installed: None,
            look: None,
            aged: None,
        }
    }

    /// The revision of the last state of the local root that the task read.
    pub(in crate::secondary) fn revision_read(&self) -> Option<u64> {
        self.state
            .as_ref()
            .map(|state| state.revision())
            .map(Revision::value)
    }

    /// The id and the token of the local root that the task knows, also while it is off or idle.
    /// The report names it only where the task follows it.
    pub(in crate::secondary) fn followed(&self) -> Option<(&ZoneId, Revision)> {
        self.at.as_ref().map(|(id, since)| (id, *since))
    }

    /// Take what a try reads of the revision of `snapshot`: the algorithms of the validator and
    /// the outbound addresses.
    pub(in crate::secondary) fn revision(&mut self, snapshot: &settings::Snapshot) {
        self.support = Some(crate::anchors::support(&snapshot.server));
        self.outbound = snapshot.node.outbound_addresses().to_vec();
    }

    /// The try of the local root `id` for `incarnation` and the token `since`, with `way`, over
    /// the last state that the task read, or `None` where that state holds no local root at `id`.
    pub(in crate::secondary) fn ask(
        &self,
        id: &ZoneId,
        (incarnation, since): (u64, u64),
        way: Way,
    ) -> Option<RootAsk> {
        let state = self.state.as_ref()?;
        let zone = state.zone().filter(|zone| zone.id() == id)?;
        Some(RootAsk {
            id: id.clone(),
            incarnation,
            since,
            definition: RootDefinition::of(zone, &self.outbound, &mut random),
            way,
            held: state.copy().cloned(),
            trust: Trust {
                anchors: Arc::clone(&self.anchors),
                clock: Arc::clone(&self.clock),
                support: self.support?,
            },
        })
    }
}

/// Where a write of the slot comes from: the sync of a turn, or the join of a try or of an index
/// job.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::secondary) enum Path {
    Turn,
    Try,
    Index,
}

/// A write of the slot, as a test build records it.
#[cfg(test)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub(in crate::secondary) enum SlotWrite {
    Install {
        path: Path,
        generation: u64,
        origin: Origin,
        refused: Option<Stale>,
    },
    Withdraw {
        path: Path,
        generation: u64,
        reason: Revised,
    },
}

/// The deadline of a copy of the book, which the slot reads at each use.
struct Expiry(CopyDeadline);

impl CopyExpiry for Expiry {
    fn expired(&self, now: SystemTime) -> bool {
        self.0.expired(now)
    }
}

/// A try of the local root that ended, with what it started with.
pub(in crate::secondary) struct RootTry {
    pub(in crate::secondary) id: ZoneId,
    pub(in crate::secondary) incarnation: u64,
    pub(in crate::secondary) since: u64,
    pub(in crate::secondary) way: Way,
    pub(in crate::secondary) tried: RootTried,
}

/// What an index job gave: the copy of the book that it built, the id, the token and the
/// generation of the state that started it, and its index, or why it did not build, or `None`
/// where the build stopped without an answer.
pub(in crate::secondary) struct Indexed {
    id: ZoneId,
    since: u64,
    generation: RootGeneration,
    held: HeldRoot,
    built: Option<Result<RootIndex, RootShapeError>>,
    /// The copy of the start that does not build stays in the book, because a change of signed
    /// zones is not at its end.
    kept: bool,
}

/// What the task follows of the local root `zone`: its sources, the bounds of `[zones]`, and the
/// ZONEMD that each copy needs.
fn definition_of(zone: &LocalRootZone) -> Definition {
    Definition {
        apex: Name::root(),
        primaries: zone.sources().iter().copied().collect(),
        bounds: zone.bounds(),
        zonemd: ZonemdPolicy::Require,
        catalog: false,
        key: None,
        // A local root asks its sources over plain DNS.
        channel: settings::zones::PrimaryChannel::Plain,
    }
}

/// Why the slot withdraws the copy for `usage`, or `None` where the walk can use it.
fn revised(usage: RootUse) -> Option<Revised> {
    match usage {
        RootUse::Off => Some(Revised::Off),
        RootUse::Forwarding => Some(Revised::Forwarding),
        RootUse::NotValidating => Some(Revised::NotValidating),
        RootUse::Usable => None,
    }
}

/// Whether `slot` holds no copy and reports no other reason: as it starts, or after a delete.
fn unloaded(slot: &LocalRoot) -> bool {
    slot.report(SystemTime::UNIX_EPOCH, None).unused == Some(Unused::Unloaded)
}

/// Whether `state` makes the local root at `id` with the token `since` usable.
fn usable_at(state: &LocalRootState, id: &ZoneId, since: u64) -> bool {
    state.usage() == RootUse::Usable
        && state.since() == since
        && state.zone().is_some_and(|zone| zone.id() == id)
}

/// Install `index`, whose deadline is `deadline`, at `generation` from `origin`, on `path`.
fn install(
    shared: &Shared,
    slot: &LocalRoot,
    path: Path,
    (index, deadline): (RootIndex, &CopyDeadline),
    generation: RootGeneration,
    origin: Origin,
) -> Result<(), Stale> {
    let serial = index.serial();
    let done = slot.install(
        Arc::new(index),
        Arc::new(Expiry(deadline.clone())),
        CopyGeneration::new(generation.value()),
        origin,
    );
    #[cfg(test)]
    shared
        .hooks
        .slot_writes
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .push(SlotWrite::Install {
            path,
            generation: generation.value(),
            origin,
            refused: done.clone().err(),
        });
    #[cfg(not(test))]
    let _ = shared;
    match &done {
        Ok(()) => tracing::debug!(
            target: TARGET,
            %serial,
            generation = generation.value(),
            ?origin,
            ?path,
            "the copy of the local root is in force"
        ),
        Err(stale) => tracing::debug!(
            target: TARGET,
            %serial,
            %stale,
            ?path,
            "the slot of the walk refused the copy of the local root"
        ),
    }
    done
}

/// Take the copy out of force for a revision of `generation`, on `path`.
fn withdraw(
    shared: &Shared,
    slot: &LocalRoot,
    path: Path,
    generation: RootGeneration,
    reason: Revised,
) {
    slot.withdraw_for(CopyGeneration::new(generation.value()), reason);
    #[cfg(test)]
    shared
        .hooks
        .slot_writes
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .push(SlotWrite::Withdraw {
            path,
            generation: generation.value(),
            reason,
        });
    #[cfg(not(test))]
    let _ = shared;
    tracing::debug!(
        target: TARGET,
        generation = generation.value(),
        ?reason,
        ?path,
        "the copy of the local root is out of force"
    );
}

impl Task {
    /// Act on `state`, which the loop read on `path`. Each state gives the local root that the
    /// task follows its sources, its bounds and the copy of the book.
    pub(in crate::secondary) fn sync_root(
        &mut self,
        shared: &Arc<Shared>,
        state: &Arc<LocalRootState>,
        path: Path,
    ) {
        let Some(mut root) = self.root.take() else {
            return;
        };
        root.state = Some(Arc::clone(state));
        let generation = state.generation();
        let here = state.zone().map(|zone| (zone.id().clone(), state.since()));
        if root.acted != Some(generation) {
            root.acted = Some(generation);
            self.acted_root(shared, &mut root, state, path);
        }
        if let (Some(zone), Some((id, _))) = (state.zone(), &here)
            && let Some(followed) = self
                .followed
                .get_mut(id)
                .filter(|followed| followed.kind == Kind::Root)
        {
            let definition = definition_of(zone);
            if followed.definition.primaries != definition.primaries {
                followed.again = true;
            }
            followed.definition = definition;
            followed.seen = state.copy().map(seen_of);
        }
        self.root = Some(root);
    }

    /// The sync of a new generation of `state`, by the table of the module documentation.
    fn acted_root(
        &mut self,
        shared: &Arc<Shared>,
        root: &mut RootFollow,
        state: &LocalRootState,
        path: Path,
    ) {
        let generation = state.generation();
        let here = state.zone().map(|zone| (zone.id().clone(), state.since()));
        if let Some((old, _)) = root.at.clone().filter(|old| here.as_ref() != Some(old)) {
            withdraw(shared, &root.slot, path, generation, Revised::Deleted);
            self.unfollow_root(shared, &old);
            // A secondary that the task follows at the old id holds its files now.
            if self
                .followed
                .get(&old)
                .is_none_or(|followed| followed.kind != Kind::Secondary)
            {
                self.removals.insert(old);
            }
            root.at = None;
            root.usable = false;
            root.installed = None;
        }
        let (Some(zone), Some((id, since))) = (state.zone(), here) else {
            return;
        };
        if root.at.is_none() {
            // Met for the first time at this id and token: any file at the id is left from
            // before, where the book holds no copy. The deletion spares a copy that it holds.
            if state.copy().is_none() {
                self.removals.insert(id.clone());
            }
            root.at = Some((id.clone(), since));
        }
        match revised(state.usage()) {
            Some(reason) => {
                withdraw(shared, &root.slot, path, generation, reason);
                if root.usable {
                    self.unfollow_root(shared, &id);
                }
                root.usable = false;
                root.installed = None;
            }
            None if root.usable => {}
            None => {
                root.usable = true;
                match state.copy() {
                    Some(held) if root.installed != Some((held.serial(), held.digest())) => {
                        self.start_root_index(shared, (&id, since.value()), generation, held);
                    }
                    Some(_) => {}
                    // No copy to put in force: the slot says so, not the reason of a revision
                    // before, such as `forwarding` or `off`.
                    None if unloaded(&root.slot) => {}
                    None => withdraw(shared, &root.slot, path, generation, Revised::Deleted),
                }
                self.follow_root(shared, (&id, since.value()), zone, state.copy());
            }
        }
    }

    /// Follow the local root `id` at the token `since` with a new incarnation, and a try at once.
    /// The incarnation goes to the lock at once, before any try of this turn starts.
    fn follow_root(
        &mut self,
        shared: &Shared,
        (id, since): (&ZoneId, u64),
        zone: &LocalRootZone,
        copy: Option<&HeldRoot>,
    ) {
        self.incarnations += 1;
        let mut followed = Followed::first(
            self.incarnations,
            definition_of(zone),
            copy.map(seen_of),
            None,
            (shared.wall.now(), false),
        );
        followed.kind = Kind::Root;
        followed.generation = since;
        // Each copy of the book passed `require`, so no try is full by its mark.
        followed.marked = copy.map(|_| ZonemdPolicy::Require);
        self.followed.insert(id.clone(), followed);
        shared
            .incarnations
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(id.clone(), self.incarnations);
    }

    /// Stop following the local root `id`. A try that runs ends for nothing.
    fn unfollow_root(&mut self, shared: &Shared, id: &ZoneId) {
        if self
            .followed
            .get(id)
            .is_some_and(|followed| followed.kind == Kind::Root)
        {
            self.followed.remove(id);
            shared
                .incarnations
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .remove(id);
        }
    }

    /// Start the build of the index of `held`, the copy of the book of the local root `id` at the
    /// token `since`, for the state of `generation`. A copy that the start took, and that does not
    /// build, is set aside on the manager by the job, so the book drops it.
    fn start_root_index(
        &mut self,
        shared: &Arc<Shared>,
        (id, since): (&ZoneId, u64),
        generation: RootGeneration,
        held: &HeldRoot,
    ) {
        let (shared, id, held) = (Arc::clone(shared), id.clone(), held.clone());
        let handle = self.jobs.spawn(async move {
            let records = Arc::clone(held.records());
            #[cfg(test)]
            let hooked = Arc::clone(&shared);
            let built = tokio::task::spawn_blocking(move || {
                #[cfg(test)]
                if hooked.hooks.before_index() {
                    return RootIndex::build(std::iter::empty());
                }
                #[cfg(test)]
                if hooked
                    .hooks
                    .panic_index_build
                    .load(std::sync::atomic::Ordering::SeqCst)
                {
                    panic!("the build of an index of the local root panics, as a test asks");
                }
                RootIndex::build(records.received())
            })
            .await
            .ok();
            #[cfg(test)]
            if shared.hooks.lose_index.load(std::sync::atomic::Ordering::SeqCst) {
                panic!("an index job of the local root panics, as a test asks");
            }
            let mut kept = false;
            if matches!(built, Some(Err(_))) && held.start().is_some() {
                let (aside, serial, taken) = (id.clone(), held.serial(), held.generation());
                let moved = on_manager(&shared, move |manager, _| {
                    manager.zones().set_aside_root(&aside, serial, taken)
                })
                .await;
                kept = matches!(moved, Ok(Ok(config::RootAside::NotSettled)));
                if kept {
                    tracing::warn!(
                        target: TARGET,
                        zone = %id,
                        serial = serial.value(),
                        "the copy of the local root that the start read does not build. Nothing moved, because a change of signed zones has not settled, so the next try asks for the whole zone"
                    );
                } else {
                    tracing::warn!(
                        target: TARGET,
                        zone = %id,
                        %serial,
                        ?moved,
                        "the copy of the local root that the start read does not build, so it is set aside"
                    );
                }
            }
            Job::RootIndexed(Box::new(Indexed {
                id,
                since,
                generation,
                held,
                built,
                kept,
            }))
        });
        self.flights.insert(handle.id(), Flight::RootIndex);
    }

    /// Take the end of the index job `indexed`, where the loop read `state` of the local root: the
    /// sync, then the install from the book, where the state still makes the local root usable at
    /// the id and the token of the job and the book still holds its copy. A copy that does not
    /// build starts a try at once.
    pub(in crate::secondary) fn root_indexed(
        &mut self,
        shared: &Arc<Shared>,
        indexed: Indexed,
        state: Option<&Arc<LocalRootState>>,
    ) {
        if let Some(state) = state {
            self.sync_root(shared, state, Path::Index);
        }
        let Indexed {
            id,
            since,
            generation,
            held,
            built,
            kept,
        } = indexed;
        let index = match built {
            Some(Ok(index)) => index,
            Some(Err(_)) | None => {
                if built.is_none() {
                    tracing::warn!(target: TARGET, zone = %id, "the index of the copy of the local root stopped without an answer");
                }
                if let Some(followed) = self
                    .followed
                    .get_mut(&id)
                    .filter(|followed| followed.kind == Kind::Root)
                {
                    followed.again = true;
                    // A build that stopped, and a set aside that a change of signed zones
                    // deferred, leave the copy of the book standing, out of force. So the next try
                    // is full, and its join puts the copy in force. A check at the same serial
                    // would keep the copy and install nothing.
                    if built.is_none() || kept {
                        followed.marked = None;
                    }
                }
                // No copy goes in force, so the slot says so where the state still makes this
                // root usable, not the reason of a revision before, such as `forwarding`. A mark
                // of a copy that the walk withdrew stays, because a delete would drop it, and the
                // full try after this would put that copy back from the book.
                if let (Some(state), Some(root)) = (state, self.root.as_ref())
                    && usable_at(state, &id, since)
                    && !unloaded(&root.slot)
                    && root
                        .slot
                        .report(SystemTime::UNIX_EPOCH, None)
                        .withdrawn
                        .is_none()
                {
                    withdraw(
                        shared,
                        &root.slot,
                        Path::Index,
                        state.generation(),
                        Revised::Deleted,
                    );
                }
                return;
            }
        };
        let current = state.is_some_and(|state| {
            usable_at(state, &id, since)
                && state.copy().is_some_and(|book| {
                    book.serial() == held.serial() && book.digest() == held.digest()
                })
        });
        let Some(root) = self.root.as_mut().filter(|_| current) else {
            return;
        };
        let done = install(
            shared,
            &root.slot,
            Path::Index,
            (index, held.deadline()),
            generation,
            Origin::Book,
        );
        if done.is_ok() {
            root.installed = Some((held.serial(), held.digest()));
        }
    }

    /// Take the end of the try `ended` of the local root at `now`, where the loop read `state` of
    /// the local root: the sync, then the install of the copy that the try loaded, where the state
    /// still makes the local root usable at the id and the token of the try, then the end of the
    /// try as a secondary takes it. A new copy installs as a load, and so does the copy of the
    /// book that an operator asked for whole. The copy of the book that any other try found
    /// current installs from the book, so the slot refuses the copy that the walk withdrew.
    pub(in crate::secondary) fn root_tried(
        &mut self,
        shared: &Arc<Shared>,
        ended: RootTry,
        state: Option<&Arc<LocalRootState>>,
        now: SystemTime,
    ) {
        if let Some(state) = state {
            self.sync_root(shared, state, Path::Try);
        }
        let RootTry {
            id,
            incarnation,
            since,
            way,
            tried,
        } = ended;
        let usable = state.is_some_and(|state| usable_at(state, &id, since));
        if let (Some(loaded), Some(root)) = (tried.loaded, self.root.as_mut())
            && usable
        {
            let origin = match loaded.loaded {
                RootLoaded::Served { .. } => Origin::Load,
                RootLoaded::Current { .. } if way == Way::Whole => Origin::Load,
                RootLoaded::Current { .. } => Origin::Book,
            };
            let (serial, digest) = (loaded.held.serial(), loaded.held.digest());
            let done = install(
                shared,
                &root.slot,
                Path::Try,
                (loaded.index, loaded.held.deadline()),
                loaded.held.generation(),
                origin,
            );
            if done.is_ok() {
                root.installed = Some((serial, digest));
            }
        }
        self.ended(&id, incarnation, tried.tried, now);
    }
}
