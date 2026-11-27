//! The settlement of a pending change of records by the start: one call of the ledger, once more
//! after an error, and what the ledger answered.

use tadoru_core::CommandId;
use tadoru_core::UnixSeconds;

use crate::command::ConfigManager;

/// What a settlement of the start came to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(in crate::command) enum StartSettled {
    /// The ledger holds the settlement: now, before, or by a commit that answered with an error.
    Done,
    /// The ledger answered with an error twice, so the row is pending, and the zone owes it.
    Owed,
    /// The ledger and the start disagree, as this says: the row settled otherwise, the key holds no
    /// row of the command, or another command holds the place. The zone stops.
    Disagrees(String),
}

/// What a test runs at a step of the recovery, as another writer of the ledger would.
#[cfg(test)]
pub(in crate::command) type Hook = Box<dyn FnOnce(&ConfigManager)>;

#[cfg(test)]
thread_local! {
    /// What a test runs once before the next settlement of a start.
    pub(in crate::command) static BEFORE_SETTLE: std::cell::RefCell<Option<Hook>> =
        const { std::cell::RefCell::new(None) };
    /// How many of the next calls of the ledger by a settlement of a start fail.
    pub(in crate::command) static SETTLE_FAILS: std::cell::Cell<usize> =
        const { std::cell::Cell::new(0) };
}

impl ConfigManager {
    /// Settle the pending row of `key` and `command` as `settlement` gives it from the row, at
    /// `now`, by `settle_record_change`. An error calls the ledger once more, which compares a
    /// commit that answered with an error. A second error leaves the row pending.
    pub(in crate::command) fn settle_at_start(
        &self,
        key: &state::RecordKey,
        command: &CommandId,
        settlement: &dyn Fn(&state::RecordChange) -> state::RecordSettlement,
        now: i64,
    ) -> StartSettled {
        #[cfg(test)]
        if let Some(before) = BEFORE_SETTLE.with(|hook| hook.borrow_mut().take()) {
            before(self);
        }
        for _ in 0..2 {
            #[cfg(test)]
            if SETTLE_FAILS.with(|fails| {
                let left = fails.get();
                fails.set(left.saturating_sub(1));
                left > 0
            }) {
                tracing::error!(%command, "a settlement of the start fails, for a test");
                continue;
            }
            match self
                .control
                .settle_record_change(key, command, UnixSeconds::new(now), settlement)
            {
                Ok(state::SettledRecordChange::Now(_) | state::SettledRecordChange::Already(_)) => {
                    return StartSettled::Done;
                }
                Ok(state::SettledRecordChange::Otherwise(row)) => {
                    return StartSettled::Disagrees(format!(
                        "the ledger holds it {}",
                        super::super::record_submit::settled_words(&row)
                    ));
                }
                Ok(state::SettledRecordChange::Gone) => {
                    return StartSettled::Disagrees(String::from(
                        "the ledger holds no row of it under its key",
                    ));
                }
                Err(error @ state::StoreError::PlaceHeld { .. }) => {
                    return StartSettled::Disagrees(error.to_string());
                }
                Err(error) => {
                    tracing::error!(%command, %error, "the ledger did not take a settlement of the start");
                }
            }
        }
        StartSettled::Owed
    }
}
