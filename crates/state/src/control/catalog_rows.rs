//! The rows of the syncs of the secondary catalog zones, which the refresh task counts against the
//! bounds of a day of its catalogs.
//!
//! Two reads. [`ControlStore::catalog_rows`] takes each row of origin `catalog` whose sync can run
//! since a moment: one that is activated, or that the recovery wrote off as overtaken, at or after
//! the moment, each staged one, and each one that the recovery of a start finished before the
//! refresh task trusted the wall clock, whatever its time. [`ControlStore::catalog_rows_after`]
//! takes each row of origin `catalog` above a revision, in any state and at any time. Both read the
//! index of `revision`, in pages.
//!
//! One write. [`ControlStore::settle_catalog_rows`] stamps each row that the recovery finished
//! with a moment of a clock that the task trusts, so such a row leaves the day of a later start.

use rusqlite::params;
use tadoru_core::{Revision, UnixSeconds};

use super::{ControlStore, Length, Recorded, collect, row_to_recorded};
use crate::error::StoreError;

/// The problems that mark the rows of the syncs that the recovery of a start finished: one
/// activated, and one written off as overtaken, by a clock that nothing trusted yet, and one written
/// off as overtaken whose time the refresh task stamped since, by a clock that it trusted.
#[derive(Debug, Clone, Copy)]
pub struct CatalogMarks<'a> {
    pub recovered: &'a str,
    pub overtaken: &'a str,
    pub settled: &'a str,
}

/// The query of [`ControlStore::catalog_rows`]. A staged row is kept whatever its time: its sync
/// can run, and its time says nothing of when. So is a row of a recovery that is not settled: its
/// time is of a clock that nothing trusted.
const SINCE: &str = "SELECT id, revision, origin, actor, summary, state, problem, generation,
        received_at, finished_at
     FROM commands
     WHERE revision IS NOT NULL AND revision < ?2 AND origin = 'catalog'
       AND (state = 'staged'
            OR (state = 'activated' AND problem = ?3)
            OR (state = 'failed' AND problem = ?4)
            OR (finished_at >= ?1 AND (state = 'activated' OR (state = 'failed' AND problem = ?5))))
     ORDER BY revision DESC LIMIT ?6";

/// The write of [`ControlStore::settle_catalog_rows`].
const SETTLE: &str = "UPDATE commands
     SET finished_at = ?1, kept_from = NULL,
         problem = CASE state WHEN 'activated' THEN NULL ELSE ?4 END
     WHERE revision IS NOT NULL AND origin = 'catalog'
       AND ((state = 'activated' AND problem = ?2) OR (state = 'failed' AND problem = ?3))";

/// The query of [`ControlStore::catalog_rows_after`].
const AFTER: &str = "SELECT id, revision, origin, actor, summary, state, problem, generation,
        received_at, finished_at
     FROM commands
     WHERE revision IS NOT NULL AND revision > ?1 AND origin = 'catalog'
     ORDER BY revision ASC LIMIT ?2";

/// The query of [`ControlStore::newest_revision`].
const NEWEST: &str = "SELECT MAX(revision) FROM commands";

impl ControlStore {
    /// The rows of origin `catalog` below `before`, newest first, at most `limit`: each staged
    /// row, each row that the recovery of a start finished by a clock that nothing trusted
    /// (`marks.recovered` and `marks.overtaken`), and each row finished at or after `since` that is
    /// activated or failed with the problem `marks.settled`. A row of the recovery can have run,
    /// and its time says nothing of when.
    ///
    /// # Errors
    ///
    /// A read of the ledger that fails.
    pub fn catalog_rows(
        &self,
        since: UnixSeconds,
        marks: CatalogMarks<'_>,
        before: Option<Revision>,
        limit: usize,
    ) -> Result<Vec<Recorded>, StoreError> {
        let connection = self.lock();
        let before = before.map_or(i64::MAX, |before| {
            i64::try_from(before.value()).unwrap_or(i64::MAX)
        });
        let mut statement = connection
            .prepare(SINCE)
            .map_err(|error| StoreError::failed("preparing the catalog rows query", &error))?;
        let rows = statement
            .query_map(
                params![
                    since.value(),
                    before,
                    marks.recovered,
                    marks.overtaken,
                    marks.settled,
                    limit as i64
                ],
                row_to_recorded,
            )
            .map_err(|error| StoreError::failed("reading the catalog rows", &error))?;
        collect(rows)
    }

    /// Stamp each row of origin `catalog` that the recovery of a start finished by a clock that
    /// nothing trusted with `at`, a moment of a clock that the refresh task trusts, at or after
    /// the moment that it began to count the row a full day. An activated row loses its mark, and
    /// a row written off as overtaken takes `marks.settled`. Gives the rows stamped.
    ///
    /// # Errors
    ///
    /// A write of the ledger that fails.
    pub fn settle_catalog_rows(
        &self,
        at: UnixSeconds,
        marks: CatalogMarks<'_>,
    ) -> Result<usize, StoreError> {
        self.queued(Length::Short, |transaction| {
            transaction
                .execute(
                    SETTLE,
                    params![at.value(), marks.recovered, marks.overtaken, marks.settled],
                )
                .map_err(|error| StoreError::failed("stamping the catalog rows", &error))
        })
    }

    /// The rows of origin `catalog` above `after`, oldest first, at most `limit`, in any state.
    ///
    /// # Errors
    ///
    /// A read of the ledger that fails.
    pub fn catalog_rows_after(
        &self,
        after: Revision,
        limit: usize,
    ) -> Result<Vec<Recorded>, StoreError> {
        let connection = self.lock();
        let after = i64::try_from(after.value()).unwrap_or(i64::MAX);
        let mut statement = connection
            .prepare(AFTER)
            .map_err(|error| StoreError::failed("preparing the catalog rows query", &error))?;
        let rows = statement
            .query_map(params![after, limit as i64], row_to_recorded)
            .map_err(|error| StoreError::failed("reading the catalog rows", &error))?;
        collect(rows)
    }

    /// The highest revision of the ledger, of any row, or `None` in an empty ledger.
    ///
    /// # Errors
    ///
    /// A read of the ledger that fails.
    pub fn newest_revision(&self) -> Result<Option<Revision>, StoreError> {
        let connection = self.lock();
        let newest: Option<i64> = connection
            .query_row(NEWEST, [], |row| row.get(0))
            .map_err(|error| StoreError::failed("reading the newest revision", &error))?;
        Ok(newest
            .and_then(|newest| u64::try_from(newest).ok())
            .map(Revision::new))
    }
}

#[cfg(test)]
#[path = "catalog_rows_tests.rs"]
mod tests;
