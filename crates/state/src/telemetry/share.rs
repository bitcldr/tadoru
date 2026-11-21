//! The share of the lists of the hours: their measure, and the cut of the oldest hours where they
//! take more than [`Retention::share`] (ADR-320, `10-web-console/07-hourly-stats.md`).
//!
//! The three lists of an hour can hold about 200 KiB, so a year of them is larger than the default
//! size, and a prune of the rows alone gave every row away to them.

use std::path::Path;

use rusqlite::{Connection, params};

use super::pages::{self, ListPages};
use super::recount::Recount;
use super::{PRUNE_ROWS, Retention, StoreError, checkpoint_without_waiting, room};

/// The target of the events here. It is fixed, so that a move of the module keeps the target that
/// `manual/observability.md` names.
const TARGET: &str = "state::telemetry::share";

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
    /// Not known: their count is being measured on a snapshot of its own, off the writer
    /// (`recount.rs`). Nothing was cut.
    Counting,
    /// Over it, in memory, and not one row of the oldest hour has room for its delete now
    /// (review SR-K-002). The rows give way by size meanwhile, so the store gets room back and
    /// does not wait for a cut that cannot come.
    Refused,
}

/// What a cut of the oldest hours did.
enum Cutting {
    /// No hour was there to cut.
    Nothing,
    /// It cut the lists of one hour or more.
    Hours,
    /// In memory the delete of the oldest hour does not fit the room in one step: this hour.
    Refused(i64),
}

/// Hold the three lists to [`Retention::share`]: where they take more, the lists of the oldest
/// hours go, from the three tables in one transaction. The buckets of those hours, their types,
/// codes and kept counts, stay.
///
/// The measure is the pages of the lists, from the count that each write of them keeps
/// (`pages.rs`, ADR-323), so it reads none of their pages. Where the count is not known, as after
/// the migration that adds it or a `VACUUM`, `recount` measures them first: on the writer in a
/// small file, and on a thread of its own in a larger one, which answers [`Lists::Counting`] until
/// it ends. The cut takes the
/// oldest hour, then the next, and counts the pages each gives back, until the lists are within
/// their share or [`PRUNE_ROWS`] rows went, at least one hour; the last hour can pass that budget
/// by its own rows. A cut answers [`Lists::Cut`], and the next pass reads the count again before
/// a row gives way by size (review R-RET-002).
pub(super) fn hold_lists(
    connection: &Connection,
    retention: Retention,
    path: &Path,
    recount: &mut Recount,
) -> Result<Lists, StoreError> {
    let page_size = pages::Layout::read(connection)?.page_size().max(1);
    let Some(pages) = recount.pages(connection, path, page_size)? else {
        return Ok(Lists::Counting);
    };
    // Every test that reaches here checks the count against `dbstat`, so a write of the lists that
    // skips the count fails the tests of its own feature. The measure of the time of a pass skips
    // it.
    #[cfg(test)]
    if measures::checked() {
        assert_eq!(
            pages,
            lists_bytes(connection)? / page_size,
            "the count of the pages of the lists is not what dbstat reads"
        );
    }
    let share = retention.share() / page_size;
    if pages <= share {
        return Ok(Lists::Within);
    }
    match cut(connection, pages, share, path)? {
        // Empty trees over a share of a few pages. Nothing is left to cut.
        Cutting::Nothing => return Ok(Lists::Within),
        Cutting::Hours => {}
        // In memory the hour goes in chunks of its rows, each a step of its own that fits the
        // room (review SR-K-002).
        Cutting::Refused(hour) => {
            if !cut_in_chunks(connection, hour, path)? {
                return Ok(Lists::Refused);
            }
        }
    }
    // Pages back to the filesystem, and the write-ahead log of the delete folded in, as the prune
    // of the rows does: the log counts against the size, and a large cut left in it reads as data.
    // Without waiting for a reader that pins the log, as there (review R-RET3-001). And as there, no
    // page moves while a reader holds the log, a fold on its snapshot too: a moved page is a frame
    // that the reader keeps (ADR-324, review R-FS-002).
    if super::admit::steps::may_move_pages(connection, path) {
        if let Err(error) =
            room::incremental_vacuum(connection, super::admit::writer::budget().pages)
        {
            tracing::debug!(target: TARGET, %error, "could not give back the pages a cut of the lists freed");
        }
        checkpoint_without_waiting(connection, path);
    }
    Ok(Lists::Cut)
}

/// Cut the lists of the oldest hours, `pages` of them over `share` pages, in one transaction.
/// Answers whether any hour was there to cut, and the hour that has no room for its cut.
fn cut(
    connection: &Connection,
    pages: u64,
    share: u64,
    path: &Path,
) -> Result<Cutting, StoreError> {
    connection
        .execute_batch("BEGIN IMMEDIATE")
        .map_err(|error| StoreError::failed("starting the cut of the lists", &error))?;
    match cut_oldest(connection, pages, share, path) {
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
fn cut_oldest(
    connection: &Connection,
    pages: u64,
    share: u64,
    path: &Path,
) -> Result<Cutting, StoreError> {
    let budget =
        usize::try_from(super::admit::writer::budget().rows.min(PRUNE_ROWS)).unwrap_or(usize::MAX);
    let share = i64::try_from(share).unwrap_or(i64::MAX);
    let pages = i64::try_from(pages).unwrap_or(i64::MAX);
    let mut changes = ListPages::begin(connection)?;
    let mut rows = 0usize;
    let mut cut = Cutting::Nothing;
    // In memory, the bound of the cut is that of the rows that it deletes, hour by hour, and an
    // hour goes only where the room takes the cut with it (review SR-X-003). The first hour that
    // has no room ends the cut, and where it is the oldest, it goes in chunks (review SR-K-002).
    let mut cells = super::admit::Cells::default();
    while let Some(hour) = oldest(connection)? {
        if super::admit::steps::in_memory() {
            super::list_cells_of_hour(connection, hour, &mut cells)?;
            let bound = super::admit::publication_bound(super::admit::Cells::default(), cells);
            if !super::admit::steps::may_run_with(connection, path, Some(bound)) {
                if matches!(cut, Cutting::Nothing) {
                    cut = Cutting::Refused(hour);
                }
                break;
            }
        }
        rows = rows.saturating_add(changes.measure(connection, || drop_hour(connection, hour))?);
        cut = Cutting::Hours;
        if pages.saturating_add(changes.change()) <= share || rows >= budget {
            break;
        }
    }
    changes.record(connection)?;
    Ok(cut)
}

/// Cut the lists of `hour` in chunks of its rows, each in a transaction of its own whose bound
/// the room takes, with the log given back after it, up to [`PRUNE_ROWS`] rows (review SR-K-002).
/// A chunk that has no room halves, down to one row. Answers whether any row went.
fn cut_in_chunks(connection: &Connection, hour: i64, path: &Path) -> Result<bool, StoreError> {
    let failed =
        |error: rusqlite::Error| StoreError::failed("cutting the lists of an hour", &error);
    let mut chunk = super::admit::writer::budget().rows.max(1);
    let mut went: i64 = 0;
    while went < PRUNE_ROWS {
        let mut rows: Vec<(&str, i64)> = Vec::new();
        let mut cells = super::admit::Cells::default();
        for (table, key) in [
            ("stats_domains", "name"),
            ("stats_clients", "client"),
            ("stats_blocked", "name"),
        ] {
            let left = chunk - i64::try_from(rows.len()).unwrap_or(i64::MAX);
            if left <= 0 {
                break;
            }
            let mut statement = connection
                .prepare_cached(&format!(
                    "SELECT rowid, length(CAST({key} AS BLOB)) FROM {table} WHERE hour = ?1 \
                     LIMIT ?2"
                ))
                .map_err(failed)?;
            let mut found = statement.query(params![hour, left]).map_err(failed)?;
            while let Some(row) = found.next().map_err(failed)? {
                rows.push((table, row.get(0).map_err(failed)?));
                cells.list_row(row.get::<_, i64>(1).map_err(failed)?.unsigned_abs());
            }
        }
        if rows.is_empty() {
            break;
        }
        let bound = super::admit::publication_bound(super::admit::Cells::default(), cells);
        if !super::admit::steps::may_run_with(connection, path, Some(bound)) {
            if chunk == 1 {
                break;
            }
            chunk = (chunk / 2).max(1);
            continue;
        }
        connection
            .execute_batch("BEGIN IMMEDIATE")
            .map_err(|error| StoreError::failed("starting the cut of the lists", &error))?;
        let deleted = ListPages::begin(connection).and_then(|mut changes| {
            changes.measure(connection, || {
                for (table, rowid) in &rows {
                    connection
                        .execute(&format!("DELETE FROM {table} WHERE rowid = ?1"), [rowid])
                        .map_err(failed)?;
                }
                Ok(())
            })?;
            changes.record(connection)
        });
        if let Err(error) = deleted.and_then(|()| {
            connection
                .execute_batch("COMMIT")
                .map_err(|error| StoreError::failed("finishing the cut of the lists", &error))
        }) {
            let _ = connection.execute_batch("ROLLBACK");
            return Err(error);
        }
        went = went.saturating_add(i64::try_from(rows.len()).unwrap_or(i64::MAX));
        super::step_back(connection, path);
    }
    Ok(went > 0)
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
    lists_bytes_until(connection, &|| false)
}

/// [`lists_bytes`], which asks `stopped` before each tree and each 1024 pages, and ends with an
/// error where it answers true. It reads a row a page: the sum of `aggregate = 1` walks a whole
/// tree in one step, so neither the question nor an interrupt reached it (review R-LM-003).
pub(super) fn lists_bytes_until(
    connection: &Connection,
    stopped: &dyn Fn() -> bool,
) -> Result<u64, StoreError> {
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
        let mut statement = connection
            .prepare("SELECT pgsize FROM dbstat WHERE name = ?1")
            .map_err(failed)?;
        let mut rows = statement.query([tree]).map_err(failed)?;
        let mut pages = 0u64;
        loop {
            if pages.is_multiple_of(1024) && stopped() {
                return Err(StoreError::failed(
                    "measuring the lists of the hours",
                    &"the measure was cancelled",
                ));
            }
            let Some(row) = rows.next().map_err(failed)? else {
                break;
            };
            let bytes: i64 = row.get(0).map_err(failed)?;
            total = total.saturating_add(u64::try_from(bytes).unwrap_or(0));
            pages += 1;
        }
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
        static UNCHECKED: Cell<bool> = const { Cell::new(false) };
    }

    /// Leave out the check of the count against `dbstat` in the step, on this thread, so a
    /// measure of the time of a pass does not time a `dbstat` with it.
    pub(crate) fn uncheck() {
        UNCHECKED.with(|unchecked| unchecked.set(true));
    }

    pub(super) fn checked() -> bool {
        !UNCHECKED.with(Cell::get)
    }

    pub(in crate::telemetry) fn add() {
        MEASURES.with(|count| count.set(count.get() + 1));
    }

    pub(crate) fn taken() -> u64 {
        MEASURES.with(Cell::get)
    }
}
