//! The writes of the files of a zone with its journal in one turn: checkpoint, freeze and thaw.

pub(super) mod checkpoint;
pub(super) mod freeze;
#[cfg(any(test, all(debug_assertions, feature = "test-support")))]
pub(super) mod hooks;
mod in_root;
pub(super) mod room;
pub(super) mod thaw;

/// A build without the hooks of the files of a zone has their fallbacks, which give what the
/// writes do alone: no step of a test before a lock or a staging, no count, and no fault of the
/// append of a thaw or of the read of the running thaws.
#[cfg(not(any(test, all(debug_assertions, feature = "test-support"))))]
mod hooks {
    use crate::command::ConfigManager;

    #[inline(always)]
    pub(super) fn before_stopped_lock() {}

    #[inline(always)]
    pub(super) fn before_staging() {}

    #[inline(always)]
    pub(super) fn checkpoint_built() {}

    #[inline(always)]
    pub(super) fn checkpoint_replayed() {}

    #[inline(always)]
    pub(super) fn records_counted() {}

    #[inline(always)]
    pub(super) fn trigger_read() {}

    #[inline(always)]
    pub(super) fn gauge_read() {}

    #[inline(always)]
    pub(super) fn between_locks(_: &ConfigManager) {}

    #[inline(always)]
    pub(super) fn journal_read() {}

    #[inline(always)]
    pub(super) fn text_counted() {}

    #[inline(always)]
    pub(super) fn room_warned() {}

    #[inline(always)]
    pub(super) fn running_thaws_fail() -> bool {
        false
    }

    #[inline(always)]
    pub(super) fn thaw_append_fails() -> Option<String> {
        None
    }

    #[inline(always)]
    pub(super) fn before_thaw_append(_: &ConfigManager, _: &zone::ZoneId) {}
}
