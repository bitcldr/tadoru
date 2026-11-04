//! The share of the lists of the hours: their measure, and the cut of the oldest hours where they
//! take more than [`Retention::share`] (ADR-320, `10-web-console/07-hourly-stats.md`).
//!
//! The three lists of an hour can hold about 200 KiB, so a year of them is larger than the default
//! size, and a prune of the rows alone gave every row away to them.

use std::path::Path;

use rusqlite::{Connection, params};

use super::pages::{self, Count, ListPages};
use super::{PRUNE_ROWS, Retention, StoreError, checkpoint_without_waiting, room};

/// The three lists of an hour, which ADR-320 holds to [`Retention::share`] together. The record
/// types and the response codes of an hour are small and are counts, so they go with the bucket.
pub(super) const LISTS: [&str; 3] = ["stats_domains", "stats_clients", "stats_blocked"];

/// What the step of the lists found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Lists {
    /// Within their share, by the measure of this step.
    Within,
    /// Over it, and the step cut the lists of the oldest hours. A cut stops at [`PRUNE_ROWS`], and
    /// the next pass reads the count to say whether they are within it now.
    Cut,
}

/// Hold the three lists to [`Retention::share`]: where they take more, the lists of the oldest
/// hours go, from the three tables in one transaction. The buckets of those hours, their types,
/// codes and kept counts, stay.
///
/// The measure is the pages of the lists, from the count that each write of them keeps
/// (`pages.rs`, ADR-323), so it reads none of their pages. Where the count is not known, as after
/// the migration that adds it or a `VACUUM`, `dbstat` measures them first. The cut takes the
/// oldest hour, then the next, and counts the pages each gives back, until the lists are within
/// their share or [`PRUNE_ROWS`] rows went, at least one hour; the last hour can pass that budget
/// by its own rows. A cut answers [`Lists::Cut`], and the next pass reads the count again before
/// a row gives way by size (review R-RET-002).
pub(super) fn hold_lists(
    connection: &Connection,
    retention: Retention,
    path: &Path,
) -> Result<Lists, StoreError> {
    let page_size = pages::Layout::read(connection)?.page_size().max(1);
    let count = Count::read(connection)?;
    let pages = match count.pages() {
        Some(pages) => {
            // Every test that reaches here checks the count against `dbstat`, so a write of the
            // lists that skips the count fails the tests of its own feature.
            #[cfg(test)]
            assert_eq!(
                pages,
                lists_bytes(connection)? / page_size,
                "the count of the pages of the lists is not what dbstat reads"
            );
            pages
        }
        None => measure_now(connection, count, page_size)?,
    };
    let share = retention.share() / page_size;
    if pages <= share {
        return Ok(Lists::Within);
    }
    if !cut(connection, pages, share)? {
        // Empty trees over a share of a few pages. Nothing is left to cut.
        return Ok(Lists::Within);
    }
    // Pages back to the filesystem, and the write-ahead log of the delete folded in, as the prune
    // of the rows does: the log counts against the size, and a large cut left in it reads as data.
    // Without waiting for a reader that pins the log, as there (review R-RET3-001).
    if let Err(error) = room::incremental_vacuum(connection, 1024) {
        tracing::debug!(%error, "could not give back the pages a cut of the lists freed");
    }
    checkpoint_without_waiting(connection, path);
    Ok(Lists::Cut)
}

/// Measure the lists by `dbstat` on the writer, and set the count from it. Nothing else writes
/// between the read of `count` and the measure.
fn measure_now(connection: &Connection, count: Count, page_size: u64) -> Result<u64, StoreError> {
    #[cfg(test)]
    measures::add();
    let measured = lists_bytes(connection)? / page_size;
    pages::settle(connection, count, measured)?;
    Ok(measured)
}

/// Cut the lists of the oldest hours, `pages` of them over `share` pages, in one transaction.
/// Answers whether any hour was there to cut.
fn cut(connection: &Connection, pages: u64, share: u64) -> Result<bool, StoreError> {
    connection
        .execute_batch("BEGIN IMMEDIATE")
        .map_err(|error| StoreError::failed("starting the cut of the lists", &error))?;
    match cut_oldest(connection, pages, share) {
        Ok(cut) => {
            connection.execute_batch("COMMIT").map_err(|error| {
                let _ = connection.execute_batch("ROLLBACK");
                StoreError::failed("finishing the cut of the lists", &error)
            })?;
            Ok(cut)
        }
        Err(error) => {
            let _ = connection.execute_batch("ROLLBACK");
            Err(error)
        }
    }
}

/// The deletes of [`cut`], in its transaction.
fn cut_oldest(connection: &Connection, pages: u64, share: u64) -> Result<bool, StoreError> {
    let budget = usize::try_from(PRUNE_ROWS).unwrap_or(usize::MAX);
    let share = i64::try_from(share).unwrap_or(i64::MAX);
    let pages = i64::try_from(pages).unwrap_or(i64::MAX);
    let mut changes = ListPages::begin(connection)?;
    let mut rows = 0usize;
    let mut cut = false;
    while let Some(hour) = oldest(connection)? {
        rows = rows.saturating_add(changes.measure(connection, || drop_hour(connection, hour))?);
        cut = true;
        if pages.saturating_add(changes.change()) <= share || rows >= budget {
            break;
        }
    }
    changes.record(connection)?;
    Ok(cut)
}

/// Delete the three lists of one hour, and answer how many rows went from the three together.
fn drop_hour(connection: &Connection, hour: i64) -> Result<usize, StoreError> {
    let mut rows = 0;
    for table in LISTS {
        rows += connection
            .execute(
                &format!("DELETE FROM {table} WHERE hour = ?1"),
                params![hour],
            )
            .map_err(|error| StoreError::failed("cutting the lists of the hours", &error))?;
    }
    Ok(rows)
}

/// The bytes of the pages of the three lists and of their indexes.
///
/// One `name =` query a tree, so `dbstat` reads the pages of that tree alone. A query by a list
/// of names read every page of the file.
pub(super) fn lists_bytes(connection: &Connection) -> Result<u64, StoreError> {
    let failed =
        |error: rusqlite::Error| StoreError::failed("measuring the lists of the hours", &error);
    let trees: Vec<String> = connection
        .prepare(
            "SELECT name FROM sqlite_schema
              WHERE type IN ('table', 'index') AND tbl_name IN (?1, ?2, ?3)",
        )
        .and_then(|mut statement| {
            statement
                .query_map(params![LISTS[0], LISTS[1], LISTS[2]], |row| row.get(0))?
                .collect()
        })
        .map_err(failed)?;
    let mut total = 0u64;
    for tree in trees {
        let bytes: i64 = connection
            .query_row(
                "SELECT COALESCE(SUM(pgsize), 0) FROM dbstat WHERE name = ?1 AND aggregate = 1",
                [tree],
                |row| row.get(0),
            )
            .map_err(failed)?;
        total = total.saturating_add(u64::try_from(bytes).unwrap_or(0));
    }
    Ok(total)
}

/// The oldest hour that any of the three lists holds, by the first column of each key.
fn oldest(connection: &Connection) -> Result<Option<i64>, StoreError> {
    let mut oldest: Option<i64> = None;
    for table in LISTS {
        let found: Option<i64> = connection
            .query_row(&format!("SELECT MIN(hour) FROM {table}"), [], |row| {
                row.get(0)
            })
            .map_err(|error| StoreError::failed("finding the oldest list", &error))?;
        oldest = match (oldest, found) {
            (Some(one), Some(other)) => Some(one.min(other)),
            (one, other) => one.or(other),
        };
    }
    Ok(oldest)
}

/// How many times the lists were measured by `dbstat` to set their count, on this thread.
#[cfg(test)]
pub(super) mod measures {
    use std::cell::Cell;

    thread_local! {
        static MEASURES: Cell<u64> = const { Cell::new(0) };
    }

    pub(super) fn add() {
        MEASURES.with(|count| count.set(count.get() + 1));
    }

    pub(crate) fn taken() -> u64 {
        MEASURES.with(Cell::get)
    }
}
