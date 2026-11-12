//! The prune of the ledger (ADR-157, ADR-166): the finished commands of dynamic updates, of ACME,
//! of aging, of the moves of the serial witness and of the expiry sweeps that made no revision go,
//! at least 7 days after they finished.
//!
//! A new command of these origins draws a fresh id of 128 random bits, so no other command takes
//! it. A retry of the same command repeats its id, as the ACME task does, and the 7 days cover
//! those repeats. The row goes with its zones and its places, and its row of
//! `acme_records` goes first. `journal_highest`, `journals` and `journal_links` stay, so the lost
//! rule of ADR-079 reads them as before, and no writer takes a place that a pruned command freed.
//! Tasks L1a and L2d of `docs/09-authoritative-zones/10-dynamic-updates-later.md`.

use rusqlite::params;

use super::ControlStore;
use crate::error::StoreError;

/// The time a finished command of the prune stays at least, in seconds (ADR-157 point 2).
pub const LEDGER_KEEP_SECONDS: i64 = 7 * 24 * 60 * 60;

/// The most command rows that one ledger batch caps, stamps and deletes, together (ADR-166 point
/// 3, which replaced the batch of ADR-157 point 6).
pub const LEDGER_BATCH: usize = 1_000;

/// Migration 13: the partial index of the first prune, by the time of finish, which ADR-166
/// replaced with the stamp. Migration 15 drops it. The task line of ADR-157 says migration
/// 12; migration 12 went to the audit of record changes, which landed first.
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

/// Migration 15: the index of migration 13 goes, since no query reads it (task L2d4f). Each delete
/// of a command no longer updates it.
pub(super) const MIGRATION_15: &str = "
    DROP INDEX commands_ledger_prune;
";

/// Migration 18: the two partial indexes of migration 14 again, with the origin `witness` of a move
/// of the serial witness beside the three of the prune, so a finished move goes as an update goes
/// (ADR-157, ADR-194, R-W8-006). Migration 24 makes them again with a fifth origin.
pub(super) const MIGRATION_18: &str = "
    DROP INDEX commands_ledger_kept;
    DROP INDEX commands_ledger_unstamped;
    CREATE INDEX commands_ledger_kept ON commands (kept_from, id)
      WHERE kept_from IS NOT NULL
        AND revision IS NULL
        AND origin IN ('dynamic-update', 'acme', 'aging', 'witness')
        AND state IN ('activated', 'failed');
    CREATE INDEX commands_ledger_unstamped ON commands (id)
      WHERE kept_from IS NULL
        AND revision IS NULL
        AND origin IN ('dynamic-update', 'acme', 'aging', 'witness')
        AND state IN ('activated', 'failed');
";

/// Migration 24: the two partial indexes of migration 18 again, with the origin `expiry` of an
/// expiry sweep beside the four of the prune, so a finished sweep goes as an update goes (ADR-157,
/// ADR-334 point 7). Each query of the prune names the same five origins, so SQLite still reads
/// these indexes for it.
pub(super) const MIGRATION_24: &str = "
    DROP INDEX commands_ledger_kept;
    DROP INDEX commands_ledger_unstamped;
    CREATE INDEX commands_ledger_kept ON commands (kept_from, id)
      WHERE kept_from IS NOT NULL
        AND revision IS NULL
        AND origin IN ('dynamic-update', 'acme', 'aging', 'witness', 'expiry')
        AND state IN ('activated', 'failed');
    CREATE INDEX commands_ledger_unstamped ON commands (id)
      WHERE kept_from IS NULL
        AND revision IS NULL
        AND origin IN ('dynamic-update', 'acme', 'aging', 'witness', 'expiry')
        AND state IN ('activated', 'failed');
";

/// The margin of frame time that the cutoff and the start hold add to the 7 days, in seconds
/// (ADR-166 point 5): it covers a monotonic clock up to 500 ppm faster than real time.
pub const LEDGER_MARGIN_SECONDS: i64 = 3_600;

/// The start hold of a process (ADR-166 point 4): no row goes before this much of the monotonic
/// clock passed since its frame began, 7 days and the margin.
pub const LEDGER_HOLD: std::time::Duration = std::time::Duration::from_secs(
    LEDGER_KEEP_SECONDS.unsigned_abs() + LEDGER_MARGIN_SECONDS.unsigned_abs(),
);

/// The most rows that the delete of one ledger batch takes, inside the allowance of
/// [`LEDGER_BATCH`] (ADR-166 point 3). A delete updates eight indexes of `commands` and those of its
/// zones and places, so 1,000 of them held the lock of the applier for about a second on a ledger of
/// 1,000,000 commands; the cap and the stamp keep the whole allowance.
pub const LEDGER_DELETES: usize = 100;

/// The clock of one process of the server for its ledger batches (ADR-166 point 2): the wall time
/// and the monotonic instant of its first batch. The frame time at an instant is `wall` plus the
/// whole seconds since `at`. Config keeps it; the store reads the instant inside each batch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LedgerFrame {
    pub wall: i64,
    pub at: std::time::Instant,
}

impl LedgerFrame {
    /// The frame time at `now`, with saturating arithmetic: a time past `i64::MAX` reads as
    /// `i64::MAX`, which keeps rows.
    pub fn time_at(&self, now: std::time::Instant) -> i64 {
        let seconds = now.saturating_duration_since(self.at).as_secs();
        self.wall
            .saturating_add(i64::try_from(seconds).unwrap_or(i64::MAX))
    }

    /// Whether the start hold is in force at `now`: less than [`LEDGER_HOLD`] of the monotonic
    /// clock passed since the frame began (ADR-166 point 4). It reads no store, so config says it
    /// for a batch that failed or panicked too.
    pub fn holds_at(&self, now: std::time::Instant) -> bool {
        now.saturating_duration_since(self.at) < LEDGER_HOLD
    }
}

/// What one ledger batch did (ADR-166 point 3): the rows whose stamp it capped, the rows it
/// stamped, and the rows it deleted, out of one allowance of [`LEDGER_BATCH`]. `full` says that
/// the allowance is spent, or that the delete reached [`LEDGER_DELETES`], so more rows may wait.
/// `held` says that the start hold of the frame was in force at the instant of the batch
/// ([`LedgerFrame::holds_at`]), so it deleted nothing (ADR-166 point 4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct LedgerCounts {
    pub capped: usize,
    pub stamped: usize,
    pub deleted: usize,
    pub full: bool,
    pub held: bool,
}

/// The ids whose stamp is past the frame time `?1`, at most `?2`: stamps of an earlier process.
/// Rows at `?1` are not taken. The cap trusts that one process runs batches at a time, the server
/// under the owner lock of the state root: a second process with a frame behind would lower the
/// stamps of the first, which could then delete rows young in real time (review L2SN-007).
pub(super) const LEDGER_CAP_IDS: &str = "
    SELECT c.id FROM commands AS c INDEXED BY commands_ledger_kept
     WHERE c.kept_from IS NOT NULL
       AND c.revision IS NULL
       AND c.origin IN ('dynamic-update', 'acme', 'aging', 'witness', 'expiry')
       AND c.state IN ('activated', 'failed')
       AND c.kept_from > ?1
     ORDER BY c.kept_from, c.id
     LIMIT ?2";

/// The ids of terminal rows of the prune with no stamp, at most `?1`, by id.
pub(super) const LEDGER_UNSTAMPED_IDS: &str = "
    SELECT c.id FROM commands AS c INDEXED BY commands_ledger_unstamped
     WHERE c.kept_from IS NULL
       AND c.revision IS NULL
       AND c.origin IN ('dynamic-update', 'acme', 'aging', 'witness', 'expiry')
       AND c.state IN ('activated', 'failed')
     ORDER BY c.id
     LIMIT ?1";

/// The ids that the prune deletes: a stamp before the cutoff `?1`, no held ACME add, at most `?2`,
/// the oldest stamp first, then by id.
pub(super) const LEDGER_KEPT_IDS: &str = "
    SELECT c.id FROM commands AS c INDEXED BY commands_ledger_kept
     WHERE c.kept_from IS NOT NULL
       AND c.revision IS NULL
       AND c.origin IN ('dynamic-update', 'acme', 'aging', 'witness', 'expiry')
       AND c.state IN ('activated', 'failed')
       AND c.kept_from < ?1
       AND NOT EXISTS (SELECT 1 FROM acme_records AS a WHERE a.command = c.id AND a.held = 1)
     ORDER BY c.kept_from, c.id
     LIMIT ?2";

impl ControlStore {
    /// One ledger batch of ADR-166 point 3, in one IMMEDIATE transaction. `now` is read once the
    /// writer lock of SQLite is held, so a row that another connection committed before the lock
    /// was granted is stamped with a frame time after its commit. At the frame time F:
    /// 1. a stamp past F becomes F;
    /// 2. a terminal row of the prune with no stamp gets F;
    /// 3. past the start hold ([`LEDGER_HOLD`] of the monotonic clock since `frame.at`), a row
    ///    whose stamp is earlier than F less 7 days and the margin goes, with its row of
    ///    `acme_records` first and its zones and places by the cascades, and no held ACME add.
    ///
    /// The three share one allowance of [`LEDGER_BATCH`] command rows, in that order, and the
    /// delete takes at most [`LEDGER_DELETES`] of them. A cutoff that does not fit deletes nothing.
    /// A failure anywhere rolls the whole batch back.
    pub fn ledger_batch(
        &self,
        frame: LedgerFrame,
        now: &dyn Fn() -> std::time::Instant,
    ) -> Result<LedgerCounts, StoreError> {
        let failed = |error: rusqlite::Error| StoreError::failed("a batch of the ledger", &error);
        let mut connection = self.lock();
        let transaction = connection
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(failed)?;
        let at = now();
        let time = frame.time_at(at);
        let held = frame.holds_at(at);
        let ids =
            |sql: &str, parameters: &[&dyn rusqlite::ToSql]| -> rusqlite::Result<Vec<String>> {
                let mut statement = transaction.prepare(sql)?;
                let rows = statement.query_map(parameters, |row| row.get(0))?;
                rows.collect()
            };
        let room = |used: usize| i64::try_from(LEDGER_BATCH - used).unwrap_or(0);
        let capped = ids(LEDGER_CAP_IDS, &[&time, &room(0)]).map_err(failed)?;
        for id in &capped {
            transaction
                .execute(
                    "UPDATE commands SET kept_from = ?2 WHERE id = ?1",
                    params![id, time],
                )
                .map_err(failed)?;
        }
        let stamped = ids(LEDGER_UNSTAMPED_IDS, &[&room(capped.len())]).map_err(failed)?;
        for id in &stamped {
            transaction
                .execute(
                    "UPDATE commands SET kept_from = ?2 WHERE id = ?1",
                    params![id, time],
                )
                .map_err(failed)?;
        }
        // None comes only inside the hold: past it, F is at least i64::MIN plus the hold.
        let cutoff = time.checked_sub(LEDGER_KEEP_SECONDS + LEDGER_MARGIN_SECONDS);
        let deleted = match (held, cutoff) {
            (false, Some(cutoff)) => ids(
                LEDGER_KEPT_IDS,
                &[
                    &cutoff,
                    &room(capped.len() + stamped.len())
                        .min(i64::try_from(LEDGER_DELETES).unwrap_or(0)),
                ],
            )
            .map_err(failed)?,
            _ => Vec::new(),
        };
        for id in &deleted {
            transaction
                .execute("DELETE FROM acme_records WHERE command = ?1", [id])
                .map_err(failed)?;
            transaction
                .execute("DELETE FROM commands WHERE id = ?1", [id])
                .map_err(failed)?;
        }
        transaction.commit().map_err(failed)?;
        let (capped, stamped, deleted) = (capped.len(), stamped.len(), deleted.len());
        Ok(LedgerCounts {
            capped,
            stamped,
            deleted,
            full: capped + stamped + deleted == LEDGER_BATCH || deleted == LEDGER_DELETES,
            held,
        })
    }
}

#[cfg(test)]
mod acme;
#[cfg(test)]
mod batch;
#[cfg(test)]
mod bounds;
#[cfg(test)]
mod failures;
#[cfg(test)]
mod rewrites;
#[cfg(test)]
mod rows;
#[cfg(test)]
mod tests;
