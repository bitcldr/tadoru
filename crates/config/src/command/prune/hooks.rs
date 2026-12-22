//! The test hooks of the prunes of a tick: the arms of a test in place of the batches of the
//! rounds, a step of a test at each point of a batch of the ledger and around the delete of the
//! audit, the count of the bases that the audit builds, and the hooks of the prune of a journal: a
//! ledger that does not read, a zone due with any frame to drop, a stream of updates that outruns
//! the copy, a step after the copy, a record of the new base that fails, the zones that the plans
//! read, and the reads of a journal whole while the lock of the applier is held. The module is
//! behind `cfg(test)` or debug assertions with `test-support`, so no release binary holds one.
//! `prune.rs` holds the fallbacks of a build without it, which give what the prunes do alone. A
//! hook of the tests of this crate alone has its fallback here too, for a debug build with the
//! feature, and so does the mark of the rewrite of `zone-store` that a prune holds the lock for.

#[cfg(test)]
use std::cell::{Cell, RefCell};

use super::ledger_prune::LedgerPoint;
use super::prune_rounds::{BatchFn, PruneKind};
use crate::command::ConfigManager;

/// What a test runs at a point of a batch of the ledger.
#[cfg(test)]
pub(in crate::command) type LedgerHook = fn(&ConfigManager, LedgerPoint);

/// What a test runs after the copy of a prune.
#[cfg(test)]
pub(crate) type AfterCopy = Box<dyn FnOnce(&ConfigManager)>;

/// The arms of a test: for each kind, the batch that it runs, or none for an arm that is off.
#[cfg(test)]
pub(in crate::command) type FakeArms = fn(PruneKind) -> Option<BatchFn>;

#[cfg(test)]
thread_local! {
    /// The builds of the bases by the audit, which a test counts.
    pub(in crate::command) static BASES_BUILT: Cell<usize> = const { Cell::new(0) };
    /// Run by a test right before the delete and right after its commit, with the lock held, on
    /// the thread of the batch.
    pub(in crate::command) static AROUND_DELETE: Cell<Option<fn(&ConfigManager)>> =
        const { Cell::new(None) };
    /// Run by a test at each point of a batch of the ledger, on the thread of the batch.
    pub(in crate::command) static LEDGER_HOOK: Cell<Option<LedgerHook>> =
        const { Cell::new(None) };
    /// Set by a test to run the rounds with arms of its own.
    pub(in crate::command) static FAKE_ARMS: Cell<Option<FakeArms>> = const { Cell::new(None) };
    /// Set by a test to read the ledger of every zone as one that does not read.
    pub(crate) static LEDGER_FAILS: Cell<bool> = const { Cell::new(false) };
    /// Set by a test to make a zone due with any frame to drop.
    pub(crate) static DUE_AT_ONE: Cell<bool> = const { Cell::new(false) };
    /// Set by a test to read every delta of a prune as past its bound, as a stream of updates
    /// that outruns the copy does, so the prune gives up its tick.
    pub(crate) static OUTRUN: Cell<bool> = const { Cell::new(false) };
    /// What a test runs after the copy, outside the lock of the applier, once.
    pub(crate) static AFTER_COPY: RefCell<Option<AfterCopy>> = const { RefCell::new(None) };
    /// Set by a test to make the record of the new base in the ledger fail.
    pub(crate) static RECORD_FAILS: Cell<bool> = const { Cell::new(false) };
    /// How many journals this thread read to a base, and copies of a prune it read again whole,
    /// while it held the lock of the applier.
    pub(crate) static WHOLE_UNDER_LOCK: Cell<usize> = const { Cell::new(0) };
    /// The zones whose journal the plans of this thread read, in order.
    pub(crate) static PLANNED: RefCell<Vec<zone::ZoneId>> = const { RefCell::new(Vec::new()) };
    /// Whether this thread holds the lock of the applier for a prune now.
    static LOCKED: Cell<bool> = const { Cell::new(false) };
}

/// Run what a test asked to run around the delete of the audit, with the lock held.
#[cfg(test)]
pub(super) fn around_delete(manager: &ConfigManager) {
    if let Some(hook) = AROUND_DELETE.with(Cell::get) {
        hook(manager);
    }
}

#[cfg(not(test))]
#[inline(always)]
pub(super) fn around_delete(_: &ConfigManager) {}

/// Count a build of the bases by the audit.
#[cfg(test)]
pub(super) fn bases_built() {
    BASES_BUILT.with(|built| built.set(built.get() + 1));
}

#[cfg(not(test))]
#[inline(always)]
pub(super) fn bases_built() {}

/// Run what a test asked to run at `point` of a batch of the ledger of `manager`.
#[cfg(test)]
pub(super) fn at_point(manager: &ConfigManager, point: LedgerPoint) {
    if let Some(hook) = LEDGER_HOOK.with(Cell::get) {
        hook(manager, point);
    }
}

#[cfg(not(test))]
#[inline(always)]
pub(super) fn at_point(_: &ConfigManager, _: LedgerPoint) {}

/// The batch of the arm of `kind` that a test runs in place of the batch of the rounds, where it
/// set arms of its own, or none for an arm that it turned off.
#[cfg(test)]
pub(super) fn fake_arm(kind: PruneKind) -> Option<Option<BatchFn>> {
    FAKE_ARMS.with(Cell::get).map(|fake| fake(kind))
}

#[cfg(not(test))]
#[inline(always)]
pub(super) fn fake_arm(_: PruneKind) -> Option<Option<BatchFn>> {
    None
}

/// Mark whether this thread holds the lock of the applier for a prune.
#[cfg(test)]
pub(super) fn prune_locked(on: bool) {
    LOCKED.with(|locked| locked.set(on));
}

#[cfg(not(test))]
#[inline(always)]
pub(super) fn prune_locked(_: bool) {}

/// Mark whether this thread holds the lock of the applier for a prune, for the check of a rewrite
/// of `zone-store` that a debug build runs.
#[cfg(all(debug_assertions, any(test, feature = "test-support")))]
pub(super) fn rewrite_locked(on: bool) {
    zone_store::journal::rewrite::LOCKED.with(|locked| locked.set(on));
}

#[cfg(not(all(debug_assertions, any(test, feature = "test-support"))))]
#[inline(always)]
pub(super) fn rewrite_locked(_: bool) {}

/// Count a read of a journal or of a copy whole while the lock of the applier is held for a prune,
/// which must never happen.
#[cfg(test)]
pub(super) fn scanned_whole() {
    if LOCKED.with(Cell::get) {
        WHOLE_UNDER_LOCK.with(|count| count.set(count.get() + 1));
    }
}

#[cfg(not(test))]
#[inline(always)]
pub(super) fn scanned_whole() {}

/// Whether a test reads every ledger as one that does not read.
#[cfg(test)]
pub(super) fn ledger_fails() -> bool {
    LEDGER_FAILS.with(Cell::get)
}

#[cfg(not(test))]
#[inline(always)]
pub(super) fn ledger_fails() -> bool {
    false
}

/// Whether a test makes a zone due with any frame to drop.
#[cfg(test)]
pub(super) fn due_at_one() -> bool {
    DUE_AT_ONE.with(Cell::get)
}

#[cfg(not(test))]
#[inline(always)]
pub(super) fn due_at_one() -> bool {
    false
}

/// Whether a test makes no delta fit, as a stream of updates that outruns the copy does.
#[cfg(test)]
pub(super) fn outrun() -> bool {
    OUTRUN.with(Cell::get)
}

#[cfg(not(test))]
#[inline(always)]
pub(super) fn outrun() -> bool {
    false
}

/// Record that a plan read the journal of zone `id`.
#[cfg(test)]
pub(super) fn planned(id: &zone::ZoneId) {
    PLANNED.with(|planned| planned.borrow_mut().push(id.clone()));
}

#[cfg(not(test))]
#[inline(always)]
pub(super) fn planned(_: &zone::ZoneId) {}

/// Run what a test asked to run after the copy of a prune of `manager`, once.
#[cfg(test)]
pub(super) fn after_copy(manager: &ConfigManager) {
    if let Some(after) = AFTER_COPY.with(|hook| hook.borrow_mut().take()) {
        after(manager);
    }
}

#[cfg(not(test))]
#[inline(always)]
pub(super) fn after_copy(_: &ConfigManager) {}

/// The failure of the record of the new base in the ledger that a test asked for, which it spends.
#[cfg(test)]
pub(super) fn record_fails() -> Option<state::StoreError> {
    RECORD_FAILS
        .with(|fails| fails.replace(false))
        .then(|| state::StoreError::Refused {
            problem: String::from("a record that fails for a test"),
        })
}

#[cfg(not(test))]
#[inline(always)]
pub(super) fn record_fails() -> Option<state::StoreError> {
    None
}
