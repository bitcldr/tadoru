//! The local copy of the root in the binary: which walk reads it, and what a failure of a copy
//! flushes.
//!
//! One slot lives in `Walking` for the run. The walk of each revision whose local root is on and
//! not idle gets it ([`handed`]), and the refresh task installs each copy in it. Where a set that
//! the root signed failed from a copy, the slot counts the failure: a withdraw of the copy in
//! force, or the first failure of a copy that left force by an install or a revision. At each
//! count the binary flushes every store of the service, as a change of the anchors does. Then the
//! snapshot task deletes the cache snapshot on the disk, as the flush of the cache route does
//! ([`watch_withdraws`]). What the loop could not delete before the runtime stopped, the stop
//! deletes ([`Withdraws::settle`]). A write of an answer that tested the flush before it and takes
//! the lock of its store after it can still land, as for every flush of the cache.

use std::future::Future;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use pipeline::DnsService;
use resolver::{Iteration, LocalRoot};
use tadoru_core::cached::Flush;
use tasks::snapshots::{Deleter, Fence, Snapshots};
use tokio::sync::watch;

use crate::Reload;

/// `walk`, reading `slot` where the local root of `snapshot` is on and not idle. The use is read
/// from the snapshot itself, never from the state of `Live`, which can still name the revision
/// before. A walk of any other revision holds no slot, so it never reads a copy that the task has
/// not withdrawn yet.
pub(crate) fn handed(
    walk: Iteration,
    snapshot: &settings::Snapshot,
    slot: &Arc<LocalRoot>,
) -> Iteration {
    let usage = snapshot
        .local_root
        .as_ref()
        .map(|zone| settings::local_root_state::RootUse::of(zone, &snapshot.server));
    match usage {
        Some(settings::local_root_state::RootUse::Usable) => walk.with_local_root(Arc::clone(slot)),
        _ => walk,
    }
}

/// The count of the failures of a copy that the slot counted, the count of the last one whose flush
/// and delete both went through, which the stop compares, and the fence of the writers of the
/// snapshot.
#[derive(Debug, Clone)]
pub(crate) struct Withdraws {
    /// The count of the slot, read again at the stop.
    seen: watch::Receiver<u64>,
    /// The count of the last failure of a copy after which the flush ran and the file is gone.
    deleted: Arc<AtomicU64>,
    /// What the last delete closes, so a writer of the snapshot that outlives the stop renames no
    /// file after it.
    fence: Fence,
}

impl Withdraws {
    /// The failures of a copy that `seen` counts, with no delete yet, for the writers behind
    /// `fence`.
    pub(crate) fn new(seen: watch::Receiver<u64>, fence: Fence) -> Self {
        Self {
            seen,
            deleted: Arc::default(),
            fence,
        }
    }

    /// The count of the last failure of a copy whose flush and delete went through, which the loop
    /// sets.
    pub(crate) fn deleted(&self) -> Arc<AtomicU64> {
        Arc::clone(&self.deleted)
    }

    /// After the runtime stopped, so no walk meets a failure of a copy: close the fence of the
    /// writers and delete the cache snapshot on the disk, where a failure came after the last
    /// delete that went through. That covers a failure whose loop had not run when the snapshot
    /// task wrote its last file and ended, and one whose delete the ended task could not take. A
    /// writer that the stop of the runtime left running, past its deadline, renames no file after
    /// the delete, because it renames only through the open fence.
    pub(crate) fn settle(&self, state_root: &Path) {
        let withdrawn = *self.seen.borrow();
        if withdrawn != self.deleted.load(Ordering::SeqCst) {
            // The delete logs its own failure.
            let gone = self.fence.close_and_delete(state_root);
            tracing::debug!(
                withdrawn,
                gone,
                "the stop deleted the cache snapshot, because a copy of the local root failed"
            );
        }
    }
}

/// After each failure of a copy that the slot of `reload` counts: flush every store of its
/// service, then have the snapshot task of `snapshots` delete the file. The receiver is made here,
/// before the caller starts the refresh task, which alone installs a copy that can fail, so no
/// failure goes unseen.
pub(crate) fn watch_withdraws(
    runtime: &tokio::runtime::Handle,
    reload: &Reload,
    snapshots: &Snapshots,
) -> Withdraws {
    let (withdraws, service) = {
        let walking = reload
            .walking
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        (walking.local_root.withdraws(), reload.service.clone())
    };
    let made = Withdraws::new(withdraws.clone(), snapshots.fence());
    let (deleted, deleter) = (made.deleted(), snapshots.deleter());
    runtime.spawn(each_withdraw(withdraws, move |count| {
        withdrawn(
            count,
            service.clone(),
            deleter.clone(),
            Arc::clone(&deleted),
        )
    }));
    made
}

/// Run `act` with the count of the slot once after each move of `withdraws`, until the slot drops.
///
/// The receiver comes from the caller, so a move between the spawn of the loop and its first poll
/// still wakes it. The value is marked seen before `act` runs, so a move during `act` wakes the
/// loop again. Many moves between two wakes make one `act`, which covers all of them.
pub(crate) async fn each_withdraw<F: Future<Output = ()>>(
    mut withdraws: watch::Receiver<u64>,
    mut act: impl FnMut(u64) -> F,
) {
    while withdraws.changed().await.is_ok() {
        let count = *withdraws.borrow_and_update();
        act(count).await;
    }
}

/// What one failure of a copy does: flush every store of `service` on the blocking pool, then
/// delete the file whatever the flush did, as the cache route does, because a flush that failed
/// part way removed some answers and the file must not bring them back. `deleted` takes `count`
/// only once both went through.
pub(crate) async fn withdrawn(
    count: u64,
    service: DnsService,
    deleter: Deleter,
    deleted: Arc<AtomicU64>,
) {
    let flushed = tokio::task::spawn_blocking(move || service.flush(&Flush::All)).await;
    let gone = deleter.delete().await;
    match &flushed {
        Ok(flushed) => tracing::debug!(
            answers = flushed.answers,
            delegations = flushed.delegations,
            links = flushed.links,
            gone,
            "a copy of the local root failed validation, so the cache was flushed"
        ),
        Err(error) => tracing::error!(
            error = %crate::ended(error),
            "the flush after a failure of a copy of the local root failed"
        ),
    }
    if flushed.is_ok() && gone {
        deleted.store(count, Ordering::SeqCst);
    }
}

/// The look of the slot for the read of the zone: the slot, with the trust anchors and the clock
/// gate that the walk and the refresh task read, so the read says what the walk does at its time.
pub(crate) struct SlotLook {
    slot: Arc<LocalRoot>,
    anchors: Arc<resolver::Anchors>,
    gate: Arc<tadoru_core::ClockGate>,
}

impl SlotLook {
    pub(crate) fn new(
        slot: Arc<LocalRoot>,
        anchors: Arc<resolver::Anchors>,
        gate: Arc<tadoru_core::ClockGate>,
    ) -> Self {
        Self {
            slot,
            anchors,
            gate,
        }
    }
}

impl api::LocalRootLook for SlotLook {
    /// A timed look of the slot at `at`, which also counts how long the copy has been out of use,
    /// under `usable`, the token of the use where the revision in force makes the root usable.
    fn look(&self, at: std::time::SystemTime, usable: Option<u64>) -> api::LocalRootSeen {
        let now = std::time::Instant::now();
        let anchors = self.anchors.load();
        let validating = resolver::local_root::Validating {
            anchors: &anchors,
            wall: resolver::Wall::of(self.gate.clock(at, now), at, false),
        };
        let report = self.slot.observe(at, now, Some(validating), usable);
        api::LocalRootSeen {
            unused: report.unused.map(reason_of),
            serial: report.serial,
            withdrawn: report.withdrawn.map(|withdrawn| api::SlotWithdrawn {
                at: withdrawn.at(),
                detail: withdrawn.detail().to_owned(),
            }),
            out_of_use: report.out_since.map(|since| api::OutOfUse {
                since: since.at,
                lasted: now.saturating_duration_since(since.instant),
            }),
        }
    }
}

/// The reason of the read for `unused`, the reason of the slot: the same word.
pub(crate) fn reason_of(unused: resolver::local_root::Unused) -> api::LocalRootReason {
    use resolver::local_root::Unused;
    match unused {
        Unused::Off => api::LocalRootReason::Off,
        Unused::Forwarding => api::LocalRootReason::Forwarding,
        Unused::NotValidating => api::LocalRootReason::NotValidating,
        Unused::Unloaded => api::LocalRootReason::Unloaded,
        Unused::Expired => api::LocalRootReason::Expired,
        Unused::Withdrawn => api::LocalRootReason::Withdrawn,
        Unused::NoAnchor => api::LocalRootReason::NoAnchor,
        Unused::Clock => api::LocalRootReason::Clock,
    }
}
