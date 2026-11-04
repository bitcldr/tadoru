//! The share of the lists of the hours: their measure, and the cut of the oldest hours where they
//! take more than [`Retention::share`] (ADR-320, `10-web-console/07-hourly-stats.md`).
//!
//! The three lists of an hour can hold about 200 KiB, so a year of them is larger than the default
//! size, and a prune of the rows alone gave every row away to them.

use std::path::Path;

use rusqlite::{Connection, params};

use super::pages::ListPages;
use super::{PRUNE_ROWS, Retention, StoreError, checkpoint_without_waiting, room};

/// The three lists of an hour, which ADR-320 holds to [`Retention::share`] together. The record
/// types and the response codes of an hour are small and are counts, so they go with the bucket.
pub(super) const LISTS: [&str; 3] = ["stats_domains", "stats_clients", "stats_blocked"];

/// What the step of the lists found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Lists {
    /// Within their share, by the measure of this step.
    Within,
    /// Over it, and the step cut the lists of the oldest hours. A cut is sized by an estimate and
    /// stops at [`PRUNE_ROWS`], so only a new measure says whether they are within it now.
    Cut,
}

/// Hold the three lists to [`Retention::share`]: where they take more, the lists of the oldest
/// hours go, from the three tables in one transaction. The buckets of those hours, their types,
/// codes and kept counts, stay.
///
/// The measure is the pages of the lists, by `dbstat`. The rows to cut are the part of the rows
/// that the excess is of the bytes, at least one hour, and at most [`PRUNE_ROWS`] a pass. A cut
/// counts rows and not bytes, so it can free less than the excess: the oldest hours can hold
/// shorter names than the newest, and a page that keeps one row stays. So a cut answers
/// [`Lists::Cut`], and only the next measure says whether the lists are within their share
/// (review R-RET-002).
pub(super) fn hold_lists(
    connection: &Connection,
    retention: Retention,
    path: &Path,
) -> Result<Lists, StoreError> {
    let bytes = lists_bytes(connection)?;
    let share = retention.share();
    if bytes <= share {
        return Ok(Lists::Within);
    }
    let rows = list_rows(connection)?;
    if rows == 0 {
        // Empty trees over a share of a few pages. Nothing is left to cut.
        return Ok(Lists::Within);
    }
    let excess = u128::from(bytes - share);
    let to_cut = (u128::from(rows) * excess).div_ceil(u128::from(bytes));
    let to_cut = u64::try_from(to_cut).unwrap_or(u64::MAX).max(1);
    let budget = to_cut.min(u64::try_from(PRUNE_ROWS).unwrap_or(u64::MAX));

    let mut cut = 0u64;
    let mut last = None;
    let mut hour = oldest_after(connection, None)?;
    while let Some(at) = hour {
        cut += rows_of(connection, at)?;
        last = Some(at);
        if cut >= budget {
            break;
        }
        hour = oldest_after(connection, Some(at))?;
    }
    let Some(last) = last else {
        return Ok(Lists::Within);
    };
    drop_lists_through(connection, last)?;
    // Pages back to the filesystem, and the write-ahead log of the delete folded in, as the prune
    // of the rows does: the log counts against the size, and a large cut left in it reads as data.
    // Without waiting for a reader that pins the log, as there (review R-RET3-001).
    if let Err(error) = room::incremental_vacuum(connection, 1024) {
        tracing::debug!(%error, "could not give back the pages a cut of the lists freed");
    }
    checkpoint_without_waiting(connection, path);
    Ok(Lists::Cut)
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

/// The rows of the three lists.
fn list_rows(connection: &Connection) -> Result<u64, StoreError> {
    let mut total = 0u64;
    for table in LISTS {
        let rows: i64 = connection
            .query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |row| {
                row.get(0)
            })
            .map_err(|error| StoreError::failed("counting the lists of the hours", &error))?;
        total = total.saturating_add(u64::try_from(rows).unwrap_or(0));
    }
    Ok(total)
}

/// The oldest hour after `after` that any of the three lists holds, by the first column of each
/// key.
fn oldest_after(connection: &Connection, after: Option<i64>) -> Result<Option<i64>, StoreError> {
    let mut oldest: Option<i64> = None;
    for table in LISTS {
        let found: Option<i64> = connection
            .query_row(
                &format!("SELECT MIN(hour) FROM {table} WHERE hour > ?1"),
                [after.unwrap_or(i64::MIN)],
                |row| row.get(0),
            )
            .map_err(|error| StoreError::failed("finding the oldest list", &error))?;
        oldest = match (oldest, found) {
            (Some(one), Some(other)) => Some(one.min(other)),
            (one, other) => one.or(other),
        };
    }
    Ok(oldest)
}

/// The rows of the three lists of one hour.
fn rows_of(connection: &Connection, hour: i64) -> Result<u64, StoreError> {
    let mut total = 0u64;
    for table in LISTS {
        let rows: i64 = connection
            .query_row(
                &format!("SELECT COUNT(*) FROM {table} WHERE hour = ?1"),
                [hour],
                |row| row.get(0),
            )
            .map_err(|error| StoreError::failed("counting the lists of an hour", &error))?;
        total = total.saturating_add(u64::try_from(rows).unwrap_or(0));
    }
    Ok(total)
}

/// Delete the three lists of every hour up to `last`, in one transaction, so a crash or an error
/// never leaves an hour with one list of the three. The count of their pages follows, in the same
/// transaction.
fn drop_lists_through(connection: &Connection, last: i64) -> Result<(), StoreError> {
    connection
        .execute_batch("BEGIN IMMEDIATE")
        .map_err(|error| StoreError::failed("starting the cut of the lists", &error))?;
    if let Err(error) = delete_lists_through(connection, last) {
        let _ = connection.execute_batch("ROLLBACK");
        return Err(error);
    }
    connection.execute_batch("COMMIT").map_err(|error| {
        let _ = connection.execute_batch("ROLLBACK");
        StoreError::failed("finishing the cut of the lists", &error)
    })
}

/// The deletes of [`drop_lists_through`], in its transaction.
fn delete_lists_through(connection: &Connection, last: i64) -> Result<(), StoreError> {
    let mut pages = ListPages::begin(connection)?;
    for table in LISTS {
        pages.measure(connection, || {
            connection
                .execute(
                    &format!("DELETE FROM {table} WHERE hour <= ?1"),
                    params![last],
                )
                .map(drop)
                .map_err(|error| StoreError::failed("cutting the lists of the hours", &error))
        })?;
    }
    pages.record(connection)
}
