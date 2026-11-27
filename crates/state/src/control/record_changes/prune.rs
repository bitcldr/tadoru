//! The prune of the window of record changes.

use tadoru_core::UnixSeconds;

use super::super::ControlStore;
use super::kinds::RECORD_CHANGE_WINDOW;
use crate::error::StoreError;

/// The most rows that one prune deletes, whatever limit it is given, so it holds the write lock
/// for a bounded time. The caller calls again while a batch is full.
pub const MAX_PRUNE_ROWS: usize = 1_000;

/// The most rows that each walk of one prune reads, those that it keeps included, so the rows
/// that it keeps never make a batch long. A row that waits for the repair of the next start, or
/// a pending row of an earlier era, is kept until that start, so more than this many of them
/// ahead of a row that can go hold that row back until the start.
pub(super) const MAX_PRUNE_READ: i64 = 1_000;

/// The rows that a walk reads, with what the prune needs of each: its rowid, its command where
/// it is `unchanged`, read only within its bound, and whether it can go. A pending row, a result
/// past its bound, and a row of `applied`, `failed` or `unknown` whose command stayed at
/// `received` cannot. Each walk holds the era to an integer, because a real of the same value is
/// no era that the ledger has had.
macro_rules! walk {
    ($range:literal, $order:literal) => {
        concat!(
            "SELECT r.rowid,
                    CASE WHEN octet_length(r.command) <= 73 AND r.result = 'unchanged'
                         THEN r.command END,
                    coalesce(octet_length(r.result) <= 9 AND r.result <> 'pending'
                      AND NOT EXISTS (
                        SELECT 1 FROM commands c
                         WHERE c.state = 'received'
                           AND c.id = CASE WHEN octet_length(r.command) <= 73
                                            AND r.result IN ('applied', 'failed', 'unknown')
                                           THEN r.command END), 0)
             FROM record_changes r INDEXED BY record_changes_window
             WHERE r.settled_at IS NOT NULL AND typeof(r.era) = 'integer' AND ",
            $range,
            "
             ORDER BY ",
            $order
        )
    };
}

/// The settled rows of an era before the current one (`?1`), which a restore closed, by era, time
/// and key, `?2` of them at most. An era below 1 is none that the ledger has had, so it stays.
pub(super) const EARLIER: &str = concat!(
    walk!("r.era >= 1 AND r.era < ?1", "r.era, r.settled_at, r.key_id"),
    " LIMIT ?2"
);

/// The settled rows of the current era (`?1`) past the window by the rule of `answers_at`
/// (`?2` is the first time of settlement that still answers), by time and key, `?3` of them at
/// most.
pub(super) const PAST: &str = concat!(
    walk!("r.era = ?1 AND r.settled_at < ?2", "r.settled_at, r.key_id"),
    " LIMIT ?3"
);

impl ControlStore {
    /// Delete at most `limit` settled rows of `record_changes` that no longer answer at `now`, and
    /// never more than [`MAX_PRUNE_ROWS`], in one IMMEDIATE transaction: first the rows of an era
    /// before the current one, which a restore closed, by era, time and key, then the rows of the
    /// current era past the window ([`super::RECORD_CHANGE_WINDOW`]), by time and key. The two
    /// walks share the one budget. Each seeks its rows in the index of the window, so a batch
    /// reads no row of the current era in the window, and each reads a bounded number of rows,
    /// those that it keeps included. An `unchanged` row takes its row of `commands` with it, which
    /// takes its zone. Every other command stays as audit, with its zone and its places, and the
    /// highest sequence of each journal stays.
    ///
    /// A pending row of any era never goes, and nor does a row of `applied`, `failed` or `unknown`
    /// whose command stayed at `received`, because the repair of the next start finds it by its
    /// key. The window is a rule of time, so the read and the quotas never wait for the prune. The
    /// count comes back, so a caller calls again while a batch is full.
    ///
    /// The time is a [`UnixSeconds`], so a bare number is refused:
    ///
    /// ```compile_fail,E0308
    /// fn takes(store: &state::ControlStore) {
    ///     let _ = store.prune_record_changes(1_000_i64, 10);
    /// }
    /// ```
    ///
    /// The same call with a time builds:
    ///
    /// ```
    /// fn takes(store: &state::ControlStore) {
    ///     let now = tadoru_core::UnixSeconds::new(1_000);
    ///     let _ = store.prune_record_changes(now, 10);
    /// }
    /// ```
    pub fn prune_record_changes(
        &self,
        now: UnixSeconds,
        limit: usize,
    ) -> Result<usize, StoreError> {
        let now = now.value();
        self.prune_record_changes_between(now, limit, &mut || {})
    }

    /// [`ControlStore::prune_record_changes`], with `between` run after the walks and before the
    /// deletes, so a test holds the prune there while another store waits.
    fn prune_record_changes_between(
        &self,
        now: i64,
        limit: usize,
        between: &mut dyn FnMut(),
    ) -> Result<usize, StoreError> {
        let failed = |error: rusqlite::Error| StoreError::failed("pruning record changes", &error);
        let mut room = limit.min(MAX_PRUNE_ROWS);
        // The first time of settlement that still answers at `now`, by `answers_at`.
        let first = now
            .checked_sub(RECORD_CHANGE_WINDOW - 1)
            .unwrap_or(i64::MIN);
        let mut connection = self.lock();
        let transaction = connection
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(failed)?;
        let era: i64 = transaction
            .query_row(
                "SELECT era FROM record_change_era WHERE id = 1",
                [],
                |row| row.get(0),
            )
            .map_err(failed)?;
        let mut prunable: Vec<(i64, Option<String>)> = Vec::new();
        let walks: [(&str, &[&dyn rusqlite::ToSql]); 2] = [
            (EARLIER, &[&era, &MAX_PRUNE_READ]),
            (PAST, &[&era, &first, &MAX_PRUNE_READ]),
        ];
        for (walk, parameters) in walks {
            if room == 0 {
                break;
            }
            let mut statement = transaction.prepare(walk).map_err(failed)?;
            let mut rows = statement.query(parameters).map_err(failed)?;
            while room > 0 {
                let Some(row) = rows.next().map_err(failed)? else {
                    break;
                };
                if row.get::<_, bool>(2).map_err(failed)? {
                    prunable.push((row.get(0).map_err(failed)?, row.get(1).map_err(failed)?));
                    room -= 1;
                }
            }
        }
        between();
        for (rowid, command) in &prunable {
            transaction
                .execute("DELETE FROM record_changes WHERE rowid = ?1", [rowid])
                .map_err(failed)?;
            if let Some(command) = command {
                transaction
                    .execute("DELETE FROM commands WHERE id = ?1", [command])
                    .map_err(failed)?;
            }
        }
        transaction.commit().map_err(failed)?;
        Ok(prunable.len())
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests;
