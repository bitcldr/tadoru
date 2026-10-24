//! The settlement of a pending change of records by the start (plan 3 of tasks 8a and 8b, section
//! 9): one call of the ledger, and what the ledger answered.

use tadoru_core::CommandId;

use super::super::ConfigManager;

/// What a settlement of the start came to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(in crate::command) enum StartSettled {
    /// The ledger holds the settlement: now, or before.
    Done,
    /// The ledger did not take it, so the row is pending, and the zone owes it.
    Owed,
}

impl ConfigManager {
    /// Settle the pending row of `key` and `command` as `settlement` gives it from the row, at
    /// `now`, by `settle_record_change`. Anything but a settlement that the ledger holds leaves the
    /// row pending.
    pub(in crate::command) fn settle_at_start(
        &self,
        key: &state::RecordKey,
        command: &CommandId,
        settlement: &dyn Fn(&state::RecordChange) -> state::RecordSettlement,
        now: i64,
    ) -> StartSettled {
        match self
            .control
            .settle_record_change(key, command, now, settlement)
        {
            Ok(state::SettledRecordChange::Now(_) | state::SettledRecordChange::Already(_)) => {
                StartSettled::Done
            }
            Ok(_) => {
                tracing::error!(%command, "the ledger holds the change of records otherwise, so it stays pending");
                StartSettled::Owed
            }
            Err(error) => {
                tracing::error!(%command, %error, "the ledger did not take a settlement of the start");
                StartSettled::Owed
            }
        }
    }
}
