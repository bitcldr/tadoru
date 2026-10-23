//! The prune of the ledger (ADR-157): the finished commands of dynamic updates, of ACME and of
//! aging that made no revision go, at least 7 days after they finished.
//!
//! A new command of these origins draws a fresh id of 128 random bits, so no other command takes
//! it. A retry of the same command repeats its id, as the ACME task does, and the 7 days cover
//! those repeats. The row goes with its zones and its places, and its row of
//! `acme_records` goes first. `journal_highest`, `journals` and `journal_links` stay, so the lost
//! rule of ADR-079 reads them as before, and no writer takes a place that a pruned command freed.
//! Task L1a of `docs/09-authoritative-zones/10-dynamic-updates-later.md`.

use rusqlite::params;

use super::ControlStore;
use crate::error::StoreError;

/// The time a finished command of the prune stays at least, in seconds (ADR-157 point 2).
pub const LEDGER_KEEP_SECONDS: i64 = 7 * 24 * 60 * 60;

/// The most commands that one batch deletes (ADR-157 point 6).
pub const LEDGER_BATCH: usize = 1_000;

/// Migration 13: the partial index of the prune. Its condition is the condition of
/// [`LEDGER_PRUNE_IDS`], so the prune reads the old rows in its order and no other row. The task
/// line of ADR-157 says migration 12; migration 12 went to the audit of record changes, which
/// landed first.
pub(super) const MIGRATION_13: &str = "
    CREATE INDEX commands_ledger_prune ON commands (finished_at, id)
      WHERE revision IS NULL
        AND origin IN ('dynamic-update', 'acme', 'aging')
        AND state IN ('activated', 'failed');
";

/// Migration 14: the stamp of the prune (ADR-166). `kept_from` is the frame time of the batch that
/// stamped the row after the commit of its terminal state. Only the ledger batch writes a stamp
/// that is not null, and every write of a state clears it, which two triggers hold: a write of
/// `state` that keeps a stamp, and a new row with a stamp, are refused (review L2R-001). One
/// partial index holds the rows of the prune that have a stamp, by the stamp, and one those that
/// have none. Both start small on a ledger at 13: the first empty, the second as large as the
/// index of 13. Migration 15 drops the index of 13 once nothing reads it.
pub(super) const MIGRATION_14: &str = "
    ALTER TABLE commands ADD COLUMN kept_from INTEGER;
    CREATE INDEX commands_ledger_kept ON commands (kept_from, id)
      WHERE kept_from IS NOT NULL
        AND revision IS NULL
        AND origin IN ('dynamic-update', 'acme', 'aging')
        AND state IN ('activated', 'failed');
    CREATE INDEX commands_ledger_unstamped ON commands (id)
      WHERE kept_from IS NULL
        AND revision IS NULL
        AND origin IN ('dynamic-update', 'acme', 'aging')
        AND state IN ('activated', 'failed');
    CREATE TRIGGER ledger_stamp_goes_with_a_state
      BEFORE UPDATE OF state ON commands
      WHEN NEW.kept_from IS NOT NULL
    BEGIN
      SELECT RAISE(ABORT, 'a write of the state of a command clears its stamp of the prune');
    END;
    CREATE TRIGGER ledger_stamp_starts_null
      BEFORE INSERT ON commands
      WHEN NEW.kept_from IS NOT NULL
    BEGIN
      SELECT RAISE(ABORT, 'a command starts with no stamp of the prune');
    END;
";

/// The ids of one batch, the oldest first and then by id: `?1` is the cutoff, `?2` the limit.
/// `INDEXED BY` makes a plan without the index an error rather than a scan of the ledger. A held
/// ACME add is passed over and does not count against the limit.
pub(super) const LEDGER_PRUNE_IDS: &str = "
    SELECT c.id FROM commands AS c INDEXED BY commands_ledger_prune
     WHERE c.revision IS NULL
       AND c.origin IN ('dynamic-update', 'acme', 'aging')
       AND c.state IN ('activated', 'failed')
       AND c.finished_at < ?1
       AND NOT EXISTS (SELECT 1 FROM acme_records AS a WHERE a.command = c.id AND a.held = 1)
     ORDER BY c.finished_at, c.id
     LIMIT ?2";

impl ControlStore {
    /// Delete at most `limit` commands, and never more than [`LEDGER_BATCH`], that the ledger
    /// forgets at `now` (ADR-157 point 2): of origin `dynamic-update`, `acme` or `aging`, with no
    /// revision, `activated` or `failed`, finished before `now` less [`LEDGER_KEEP_SECONDS`], and
    /// no held ACME add. A row at the cutoff exactly stays, and a finished row with no time stays.
    ///
    /// One transaction: the ids are read once, then each row of `acme_records` and its command
    /// go, and the cascades take the zones and the places. A failure rolls the whole batch back.
    /// A cutoff that does not fit deletes nothing. The count comes back, so a caller calls again
    /// while a batch is full.
    pub fn prune_journal_commands(&self, now: i64, limit: usize) -> Result<usize, StoreError> {
        let failed = |error: rusqlite::Error| StoreError::failed("pruning the ledger", &error);
        let Some(cutoff) = now.checked_sub(LEDGER_KEEP_SECONDS) else {
            return Ok(0);
        };
        let limit = i64::try_from(limit.min(LEDGER_BATCH)).unwrap_or(0);
        let mut connection = self.lock();
        let transaction = connection
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(failed)?;
        let ids: Vec<String> = {
            let mut statement = transaction.prepare(LEDGER_PRUNE_IDS).map_err(failed)?;
            statement
                .query_map(params![cutoff, limit], |row| row.get(0))
                .map_err(failed)?
                .collect::<Result<_, _>>()
                .map_err(failed)?
        };
        for id in &ids {
            transaction
                .execute("DELETE FROM acme_records WHERE command = ?1", [id])
                .map_err(failed)?;
            transaction
                .execute("DELETE FROM commands WHERE id = ?1", [id])
                .map_err(failed)?;
        }
        transaction.commit().map_err(failed)?;
        Ok(ids.len())
    }
}

#[cfg(test)]
mod acme;
#[cfg(test)]
mod failures;
#[cfg(test)]
mod tests;
