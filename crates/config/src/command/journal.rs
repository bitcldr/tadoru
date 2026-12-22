//! The transactions of a journal that the applier writes.

pub mod acme;
pub(super) mod book;
pub(super) mod expiry_sweep;
#[cfg(test)]
pub(in crate::command) mod hooks;
pub mod record_answer;
pub mod record_change;
pub(super) mod record_recovery;
pub mod record_submit;
pub(super) mod updates;

/// A build without the hooks of the writers of the journal has their fallbacks, which give what
/// the writes do alone: no step of a test, no crash, no fault, and no id or zone of a test.
#[cfg(not(test))]
mod hooks {
    /// The fallbacks of the hooks of an expiry sweep.
    pub(super) mod sweep {
        use tadoru_core::CommandId;

        use super::super::expiry_sweep::SweepCrash;
        use super::super::updates::Append;

        #[inline(always)]
        pub(in crate::command::journal) fn next_id() -> Option<CommandId> {
            None
        }

        #[inline(always)]
        pub(in crate::command::journal) fn before_row() {}

        #[inline(always)]
        pub(in crate::command::journal) fn after_publish() {}

        #[inline(always)]
        pub(in crate::command::journal) fn crash_after(_: SweepCrash) -> Option<String> {
            None
        }

        #[inline(always)]
        pub(in crate::command::journal) fn record_fails() -> Result<(), state::StoreError> {
            Ok(())
        }

        #[inline(always)]
        pub(in crate::command::journal) fn settle_fails() -> Result<(), state::StoreError> {
            Ok(())
        }

        #[inline(always)]
        pub(in crate::command::journal) fn append_refused() -> Result<(), Append> {
            Ok(())
        }

        #[derive(Debug, Clone, Copy)]
        pub(in crate::command::journal) struct FinishFails;

        #[inline(always)]
        pub(in crate::command::journal) fn finish_fails() -> FinishFails {
            FinishFails
        }

        #[inline(always)]
        pub(in crate::command::journal) fn finish_refused(
            _: FinishFails,
        ) -> Result<(), state::StoreError> {
            Ok(())
        }

        #[inline(always)]
        pub(in crate::command::journal) fn place_refused(
            _: FinishFails,
        ) -> Result<(), state::StoreError> {
            Ok(())
        }
    }

    /// The fallbacks of the hooks of the recovery of the changes of records at a start.
    pub(super) mod recovery {
        use tadoru_core::CommandId;

        use crate::command::applying::Locked;
        use crate::command::journal::updates::UpdateFailed;
        use crate::command::{CommandError, ConfigManager};

        #[inline(always)]
        pub(in crate::command::journal) fn after_heads(_: &Locked<'_>) {}

        #[inline(always)]
        pub(in crate::command::journal) fn journals_of_fails() -> Result<(), state::StoreError> {
            Ok(())
        }

        #[inline(always)]
        pub(in crate::command::journal) fn before_settle(_: &ConfigManager) {}

        #[inline(always)]
        pub(in crate::command::journal) fn settle_fails(_: &CommandId) -> bool {
            false
        }

        #[inline(always)]
        pub(in crate::command::journal) fn finish_fails() -> Result<(), UpdateFailed> {
            Ok(())
        }

        #[inline(always)]
        pub(in crate::command::journal) fn record_read_fails() -> Result<(), CommandError> {
            Ok(())
        }
    }

    /// The fallbacks of the hooks of the replay of the journals.
    pub(super) mod updates {
        use std::path::Path;

        use settings::live::Snapshot;

        use crate::command::CommandError;
        use crate::command::journal::updates::Stop;

        #[inline(always)]
        pub(in crate::command::journal) fn files_alone(
            _: &Path,
            _: &settings::Unserved,
        ) -> Option<Result<Snapshot, CommandError>> {
            None
        }

        #[inline(always)]
        pub(in crate::command::journal) fn start_cut_fails() -> Result<(), Stop> {
            Ok(())
        }
    }
}
