//! The prunes of a tick: the rounds, and the arms for the record changes, the audit, the ledger and the journals.
//! The clean-up of the audit has a task of its own.

pub(super) mod audit_clean;
pub(super) mod audit_prune;
#[cfg(any(test, all(debug_assertions, feature = "test-support")))]
mod hooks;
pub(super) mod journal_prune;
pub(super) mod ledger_prune;
pub(super) mod prune_rounds;
pub(super) mod record_prune;

/// A build without the hooks of the prunes has their fallbacks, which give what the prunes do
/// alone: the batches of the rounds, no step of a test at a point of a batch, no count, a ledger
/// that reads, a zone due by its own size, deltas held to their bound, and a record of the base
/// that goes on.
#[cfg(not(any(test, all(debug_assertions, feature = "test-support"))))]
mod hooks {
    use super::ledger_prune::LedgerPoint;
    use super::prune_rounds::{BatchFn, PruneKind};
    use crate::command::ConfigManager;

    #[inline(always)]
    pub(super) fn around_delete(_: &ConfigManager) {}

    #[inline(always)]
    pub(super) fn bases_built() {}

    #[inline(always)]
    pub(super) fn at_point(_: &ConfigManager, _: LedgerPoint) {}

    #[inline(always)]
    pub(super) fn fake_arm(_: PruneKind) -> Option<Option<BatchFn>> {
        None
    }

    #[inline(always)]
    pub(super) fn prune_locked(_: bool) {}

    #[inline(always)]
    pub(super) fn rewrite_locked(_: bool) {}

    #[inline(always)]
    pub(super) fn scanned_whole() {}

    #[inline(always)]
    pub(super) fn ledger_fails() -> bool {
        false
    }

    #[inline(always)]
    pub(super) fn due_at_one() -> bool {
        false
    }

    #[inline(always)]
    pub(super) fn outrun() -> bool {
        false
    }

    #[inline(always)]
    pub(super) fn planned(_: &zone::ZoneId) {}

    #[inline(always)]
    pub(super) fn after_copy(_: &ConfigManager) {}

    #[inline(always)]
    pub(super) fn record_fails() -> Option<state::StoreError> {
        None
    }
}
