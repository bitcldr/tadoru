//! The room of a redaction of the query log, measured before its first write (ADR-333,
//! `10-web-console/06-query-log.md`, "The room of a redaction").
//!
//! A redaction rewrites about the whole table: each page of `queries` and of the index of the
//! column goes to the write-ahead log once, and with `secure_delete = ON` each page that it frees
//! is zeroed there too. A redaction of `client` also folds the waiting rows first, which rebuilds
//! the lists of their hours. If the disk fills on the way, SQLite rolls the transaction back and
//! nothing is lost, but the other state stores share that disk. So the redaction measures what it
//! can write first.
//!
//! The figure is a sum of upper bounds, each of what one part of the redaction can write. A quick
//! figure reads the header and a few seeks of the indexes. Where it does not fit, an exact measure
//! of the trees and of the waiting hours runs, for [`BUDGET`] at most; past it the quick figure
//! decides. The free space is read again just before the decision.

use std::path::{Path, PathBuf};
use std::time::Instant;

use rusqlite::{Connection, params};

use super::{FRAME_HEADER, ROOM_MARGIN, free_bytes};
use crate::error::StoreError;
use crate::telemetry::{
    Column, HOUR_MS, MAX_NAME_TEXT, Privacy, Reading, TOP_PER_HOUR, hour_end, hour_of, pages, scrub,
};

/// How long the exact measure may hold the writer (decision 186).
pub(in crate::telemetry) const BUDGET: std::time::Duration = std::time::Duration::from_secs(5);

/// The bytes of the counts of one hour, its bucket and its types and codes, at most (ADR-320).
const COUNTS_HOUR_BYTES: u64 = 2560;

/// The most bytes of the key of a list of clients: an address, written as text.
const CLIENT_KEY_BYTES: u64 = 64;

/// The bytes of one row of `stats_kept`, past what it takes in a page.
const KEPT_ROW_BYTES: u64 = 64;

/// The temporary bytes of one row that a statement of a redaction can hold: the set of the rows
/// that its `UPDATE` reads before it writes, about 30 bytes a row where measured; or, past the key,
/// a record of the sort that a fold of an hour groups its rows by.
pub(in crate::telemetry) const TEMP_ROW_BYTES: u64 = 64;

/// The bytes of the `-shm` for each 4096 frames of the write-ahead log.
const SHM_PER_4096_FRAMES: u64 = 32 * 1024;

/// How the figure was found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::telemetry) enum Found {
    /// From the header and a few seeks of the indexes.
    Quick,
    /// From the pages of the trees that the redaction writes, and from the waiting hours.
    Exact,
    /// No row carries the column, so the `UPDATE` writes nothing.
    NothingToClear,
    /// The exact measure ran past [`BUDGET`], and the quick figure decides.
    OutOfTime,
}

/// What a redaction can write, by part, in bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(in crate::telemetry) struct Figure {
    /// The frames of the table, the index and their new pages in the write-ahead log.
    pub(in crate::telemetry) wal: u64,
    /// The frames of the pages of the lists that a purge frees and zeroes.
    pub(in crate::telemetry) purge: u64,
    /// The frames of the rows of `stats_kept` (`client`).
    pub(in crate::telemetry) kept: u64,
    /// The frames of the fold of the waiting hours (`client`): the lists that it writes, and the
    /// pages of the old lists that it frees and zeroes.
    pub(in crate::telemetry) fold: u64,
    /// The pointer-map pages and the `-shm` that the frames above take.
    pub(in crate::telemetry) meta: u64,
    /// The pages that the checkpoint adds to the file, past its free pages.
    pub(in crate::telemetry) growth: u64,
    /// One chunk of the scrub after it.
    pub(in crate::telemetry) scrub: u64,
    /// The record, the count of the pages of the lists, and rounding.
    pub(in crate::telemetry) margin: u64,
    /// The temporary files of its statements, the largest of them, on the file system of
    /// SQLite's temporary directory.
    pub(in crate::telemetry) temp: u64,
}

impl Figure {
    /// The frames that the redaction writes to the write-ahead log before its commit.
    pub(in crate::telemetry) fn frames(&self) -> u64 {
        [self.wal, self.purge, self.kept, self.fold, self.meta]
            .iter()
            .fold(0u64, |sum, part| sum.saturating_add(*part))
    }

    /// What the redaction needs on the file system of the query log, without the temporary files.
    pub(in crate::telemetry) fn needed(&self) -> u64 {
        [self.frames(), self.growth, self.scrub, self.margin]
            .iter()
            .fold(0u64, |sum, part| sum.saturating_add(*part))
    }
}

/// What the redaction needs on the file system of the query log: the temporary files count there
/// where SQLite's temporary directory is on it.
pub(in crate::telemetry) fn needed(figure: &Figure, temp_here: bool) -> u64 {
    figure.needed().saturating_add(match temp_here {
        true => figure.temp,
        false => 0,
    })
}

/// The pages of the file, as its header says, and the bounds of its rows, from seeks.
#[derive(Debug, Clone, Copy)]
pub(in crate::telemetry) struct Shape {
    page_size: u64,
    count: u64,
    live: u64,
    free: u64,
    /// The pages of the three lists, where their count is known (ADR-323).
    lists: Option<u64>,
    /// A bound of the rows: the span of their identifiers.
    rows: u64,
    /// The hours between the first row and the last.
    hours: u64,
    /// A bound of the rows past the watermark of the fold.
    waiting: u64,
    /// The time of the first row past the watermark, and of the last row.
    waiting_from: Option<i64>,
    last_at: Option<i64>,
}

/// What the fold of the waiting hours of a redaction of `client` can write.
#[derive(Debug, Clone, Copy, Default)]
struct Fold {
    /// The pages of the lists and counts that it writes.
    new_pages: u64,
    /// The pages of the old lists that it frees, which `ON` zeroes.
    freed_pages: u64,
    /// The largest temporary file of its sorts.
    temp: u64,
}

/// The size of a measure in a redaction.
#[derive(Debug, Clone, Copy)]
pub(in crate::telemetry) struct Measured {
    pub(in crate::telemetry) figure: Figure,
    pub(in crate::telemetry) found: Found,
}

/// Measure what a redaction of `column` can write, inside its transaction and before its first
/// write. `fits` says whether a figure fits; where it does not, the exact measure runs, and its
/// figure, or the quick one past its time, is the answer.
pub(in crate::telemetry) fn measure(
    connection: &Connection,
    column: Column,
    purge: bool,
    privacy: &Privacy,
    fits: &dyn Fn(&Figure) -> Narrow,
) -> Result<Measured, StoreError> {
    let shape = shape(connection)?;
    let reading = privacy.known().then(|| privacy.reading());
    let folds = column == Column::Client && reading.is_some();
    let hour_rows = match folds {
        true => hour_rows(connection, &shape)?,
        false => 0,
    };
    let quick = quick(
        &shape,
        hour_rows,
        column,
        purge,
        folds.then_some(reading).flatten(),
    );
    match fits(&quick) {
        Narrow::No => {
            return Ok(Measured {
                figure: quick,
                found: Found::Quick,
            });
        }
        Narrow::Yes => {}
    }
    Ok(
        match exact(
            connection,
            &shape,
            column,
            purge,
            folds.then_some(reading).flatten(),
        )? {
            Some((figure, found)) => Measured { figure, found },
            None => Measured {
                figure: quick,
                found: Found::OutOfTime,
            },
        },
    )
}

/// Whether the exact measure is worth its time.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::telemetry) enum Narrow {
    /// The quick figure decides: it fits, or the exact one could not make it fit.
    No,
    /// The quick figure does not fit, and the exact one can be smaller.
    Yes,
}

/// The pages of the file and the bounds of its rows, from the header and six seeks: each
/// `MIN` and `MAX` is a query of its own, which SQLite answers from one end of an index. One
/// statement with four aggregates walks the whole table instead (review RC-001).
pub(in crate::telemetry) fn shape(connection: &Connection) -> Result<Shape, StoreError> {
    let failed = |error: rusqlite::Error| StoreError::failed("measuring a redaction", &error);
    let number =
        |name: &str| -> Result<u64, StoreError> { pages::number(connection, name).map_err(failed) };
    let page_size = number("page_size")?.max(1);
    let count = number("page_count")?;
    let free = number("freelist_count")?;
    let lists = pages::Count::read(connection)?.pages();
    let (first_id, last_id, first_at, last_at, watermark, waiting_from) = connection
        .query_row(SHAPE, [], |row| {
            Ok((
                row.get::<_, Option<i64>>(0)?,
                row.get::<_, Option<i64>>(1)?,
                row.get::<_, Option<i64>>(2)?,
                row.get::<_, Option<i64>>(3)?,
                row.get::<_, Option<i64>>(4)?,
                row.get::<_, Option<i64>>(5)?,
            ))
        })
        .map_err(failed)?;
    let span = |first: Option<i64>, last: Option<i64>, unit: i64| match (first, last) {
        (Some(first), Some(last)) => (last.div_euclid(unit) - first.div_euclid(unit) + 1)
            .max(0)
            .unsigned_abs(),
        _ => 0,
    };
    let waiting = last_id.map_or(0, |last| {
        (last - watermark.unwrap_or(0).max(first_id.unwrap_or(1) - 1))
            .max(0)
            .unsigned_abs()
    });
    Ok(Shape {
        page_size,
        count,
        live: count.saturating_sub(free),
        free,
        lists,
        rows: span(first_id, last_id, 1),
        hours: span(first_at, last_at, HOUR_MS),
        waiting,
        waiting_from,
        last_at,
    })
}

/// The statement of [`shape`]: six seeks, each a query of its own.
pub(in crate::telemetry) const SHAPE: &str =
    "SELECT (SELECT MIN(id) FROM queries), (SELECT MAX(id) FROM queries),
            (SELECT MIN(at) FROM queries), (SELECT MAX(at) FROM queries),
            (SELECT folded_rowid FROM stats_watermark WHERE id = 1),
            (SELECT at FROM queries
              WHERE id > COALESCE((SELECT folded_rowid FROM stats_watermark WHERE id = 1), 0)
              ORDER BY id LIMIT 1)";

/// The hours that the fold can rebuild: from the hour before the first waiting row, which a row
/// written late can be in, to the hour of the last row, and never more than the waiting rows or the
/// hours of the log. A row is written within an hour of its time: a query waits for its answer
/// for seconds, not hours.
fn waiting_hours(shape: &Shape) -> u64 {
    match (shape.waiting_from, shape.last_at) {
        (Some(from), Some(last)) => (last.div_euclid(HOUR_MS) - from.div_euclid(HOUR_MS) + 2)
            .max(0)
            .unsigned_abs()
            .min(shape.hours)
            .min(shape.waiting),
        _ => 0,
    }
}

/// The most rows that the quick figure counts in one hour before it takes every row of the log.
const PROBE_ROWS: u64 = 200_000;

/// The most hours that the quick figure probes for the rows of the waiting hours.
const PROBE_HOURS: u64 = 24;

/// The statement that counts the rows of one hour, at most [`PROBE_ROWS`].
pub(in crate::telemetry) const HOUR_ROWS: &str =
    "SELECT COUNT(*) FROM (SELECT 1 FROM queries WHERE at >= ?1 AND at < ?2 LIMIT ?3)";

/// A bound of the rows of the largest hour that the fold rebuilds, with bounded work: the hours
/// from the hour before the first waiting row, which a row written late can be in, to the last,
/// each counted up to [`PROBE_ROWS`] through the index of the time. Past [`PROBE_HOURS`] hours, or
/// an hour of [`PROBE_ROWS`], every row of the log (review RC-R2-005).
pub(in crate::telemetry) fn hour_rows(
    connection: &Connection,
    shape: &Shape,
) -> Result<u64, StoreError> {
    let (Some(from), Some(last)) = (shape.waiting_from, shape.last_at) else {
        return Ok(0);
    };
    let first = (from.div_euclid(HOUR_MS) - 1).saturating_mul(HOUR_MS);
    let last = last.div_euclid(HOUR_MS).saturating_mul(HOUR_MS);
    // In `i128`, so the span of times at the two ends of `i64` does not overflow (RG-P-008).
    if (i128::from(last) - i128::from(first)) / i128::from(HOUR_MS) + 1 > i128::from(PROBE_HOURS) {
        return Ok(shape.rows);
    }
    let failed = |error: rusqlite::Error| StoreError::failed("measuring a redaction", &error);
    let mut statement = connection.prepare(HOUR_ROWS).map_err(failed)?;
    let mut most = 0u64;
    let mut hour = first;
    while hour <= last {
        let rows: i64 = statement
            .query_row(params![hour, hour_end(hour), PROBE_ROWS as i64], |row| {
                row.get(0)
            })
            .map_err(failed)?;
        let rows = rows.unsigned_abs();
        if rows >= PROBE_ROWS {
            return Ok(shape.rows);
        }
        most = most.max(rows);
        // The last hour of `i64` has no next one.
        hour = match hour.checked_add(HOUR_MS) {
            Some(next) => next,
            None => break,
        };
    }
    Ok(most)
}

/// The pages that `bytes` take.
fn pages_of(bytes: u64, page_size: u64) -> u64 {
    bytes.div_ceil(page_size.max(1))
}

/// The pages that a list of `entries` keys of `key` bytes at most can take, with the index of its
/// primary key: each entry once in the table and once in the index. A cell larger than the most a
/// page keeps of it spills to overflow pages, and a leaf is taken as half full (SQLite's balance
/// keeps it fuller), so each cell counts twice its bytes in its leaf.
fn list_pages(entries: u64, key: u64, page_size: u64) -> u64 {
    let usable = page_size.max(512);
    let leaf_bytes = |local: u64| local.saturating_add(4).saturating_mul(2);
    // A row of the table: the hour, the key, two counts, the rowid and the headers.
    let row = key.saturating_add(48);
    let row_max_local = usable.saturating_sub(35);
    let (row_local, row_overflow) = match row <= row_max_local {
        true => (row, 0),
        false => {
            let min_local = (usable - 12) * 32 / 255 - 23;
            (min_local, (row - min_local).div_ceil(usable - 4))
        }
    };
    // An entry of the index: the hour, the key and the rowid, with its headers.
    let entry = key.saturating_add(32);
    let max_local = (usable - 12) * 64 / 255 - 23;
    let min_local = (usable - 12) * 32 / 255 - 23;
    let (entry_local, entry_overflow) = match entry <= max_local {
        true => (entry, 0),
        false => (min_local, (entry - min_local).div_ceil(usable - 4)),
    };
    let leaves = entries
        .saturating_mul(leaf_bytes(row_local).saturating_add(leaf_bytes(entry_local)))
        .div_ceil(usable);
    // The pages above the leaves, and the root of each tree.
    let interior = leaves.div_ceil(8).saturating_add(4);
    entries
        .saturating_mul(row_overflow.saturating_add(entry_overflow))
        .saturating_add(leaves)
        .saturating_add(interior)
}

/// The pages that the lists and counts of one hour can take, at most `names` names of `name_key`
/// bytes and `clients` clients of `client_key` bytes, by what `reading` lets the fold write.
fn hour_pages(
    reading: Reading,
    names: u64,
    name_key: u64,
    clients: u64,
    client_key: u64,
    page_size: u64,
) -> u64 {
    let names = match reading.names {
        // The busiest names and the most blocked names.
        true => list_pages(names, name_key, page_size).saturating_mul(2),
        false => 0,
    };
    let clients = match reading.clients {
        true => list_pages(clients, client_key, page_size),
        false => 0,
    };
    names
        .saturating_add(clients)
        .saturating_add(pages_of(COUNTS_HOUR_BYTES, page_size))
}

/// The temporary bytes of the sorts of one list of an hour: a statement groups its `rows` by their
/// key and orders the `groups` that it finds, both sorts at once, and a sort that passes its memory
/// writes its records once and can merge them into a second file. Measured at 3.5 times the rows
/// of an hour of long names at a cache of 16 pages (the peak test).
fn sort_bytes(rows: u64, groups: u64, key: u64) -> u64 {
    rows.saturating_add(groups)
        .saturating_mul(key.saturating_add(TEMP_ROW_BYTES))
        .saturating_mul(2)
}

/// The temporary bytes of one waiting row in the sort that finds the waiting hours, which counts
/// every waiting row, an update too: its hour and the record of the sort.
const PENDING_ROW_BYTES: u64 = TEMP_ROW_BYTES + 8;

/// The keys of one list of an hour at most: its top and the row of the rest.
const LIST_ENTRIES: u64 = TOP_PER_HOUR as u64 + 1;

/// The figure from the trees `table` and `index`, in pages, and the other parts.
#[allow(clippy::too_many_arguments)]
fn figure(
    shape: &Shape,
    column: Column,
    purge: bool,
    table: u64,
    index: u64,
    lists: u64,
    fold: Option<Fold>,
) -> Figure {
    let frame = shape.page_size.saturating_add(FRAME_HEADER);
    // Nothing to clear: the `UPDATE` reads every row and writes none, and `stats_kept` gets no row.
    let clears = table > 0 || index > 0;
    let kept_pages = match column {
        Column::Client if clears => {
            pages_of(shape.hours.saturating_mul(KEPT_ROW_BYTES), shape.page_size)
        }
        _ => 0,
    };
    let fold = fold.unwrap_or_default();
    let purge_pages = match purge {
        true => lists,
        false => 0,
    };
    let new_pages = index
        .saturating_add(kept_pages)
        .saturating_add(fold.new_pages);
    // Each page of the table and the index once, and up to `index` new pages: the cells of the
    // index with no value are smaller than the old ones, and the leaves that empty go to the free
    // list.
    let wal_pages = table.saturating_add(index.saturating_mul(2));
    let fold_pages = fold.new_pages.saturating_add(fold.freed_pages);
    let frames = wal_pages
        .saturating_add(purge_pages)
        .saturating_add(kept_pages)
        .saturating_add(fold_pages);
    // A pointer-map page holds 5 bytes for each page: every one of them can change, and the new
    // pages can need new ones. The `-shm` takes 32 KiB for each 4096 frames.
    let new_pointer_maps = match new_pages {
        0 => 0,
        _ => new_pages
            .saturating_mul(5)
            .div_ceil(shape.page_size)
            .saturating_add(1),
    };
    let pointer_maps = shape
        .count
        .saturating_mul(5)
        .div_ceil(shape.page_size)
        .saturating_add(1)
        .saturating_add(new_pointer_maps);
    let shm = frames
        .saturating_add(pointer_maps)
        .div_ceil(4096)
        .saturating_add(1)
        .saturating_mul(SHM_PER_4096_FRAMES);
    let update_temp = match clears {
        true => shape.rows.saturating_mul(TEMP_ROW_BYTES),
        false => 0,
    };
    Figure {
        wal: wal_pages.saturating_mul(frame),
        purge: purge_pages.saturating_mul(frame),
        kept: kept_pages.saturating_mul(frame),
        fold: fold_pages.saturating_mul(frame),
        meta: pointer_maps.saturating_mul(frame).saturating_add(shm),
        growth: new_pages
            .saturating_add(new_pointer_maps)
            .saturating_sub(shape.free)
            .saturating_mul(shape.page_size),
        // A moved page, its parent and its pointer-map page, for each page of one chunk.
        scrub: scrub::SCRUB_PAGES.saturating_mul(3).saturating_mul(frame),
        margin: ROOM_MARGIN,
        // The `UPDATE` and the fold run one after the other, so the larger of the two.
        temp: update_temp.max(fold.temp),
    }
}

/// The bound from the header and the seeks: the table and the index are at most the live pages
/// less those of the lists, and the lists are at most the live pages where their count is not
/// known. The fold rebuilds at most every hour with a waiting row, each with full lists of the
/// longest keys, and sorts at most every row in one hour.
fn quick(
    shape: &Shape,
    hour_rows: u64,
    column: Column,
    purge: bool,
    folds: Option<Reading>,
) -> Figure {
    let others = shape.live.saturating_sub(shape.lists.unwrap_or(0));
    let fold = folds.map(|reading| {
        let hours = waiting_hours(shape);
        let pages = hours.saturating_mul(hour_pages(
            reading,
            LIST_ENTRIES,
            MAX_NAME_TEXT as u64,
            LIST_ENTRIES,
            CLIENT_KEY_BYTES,
            shape.page_size,
        ));
        Fold {
            new_pages: pages,
            freed_pages: pages,
            temp: match hours {
                0 => 0,
                _ => sort_bytes(hour_rows, hour_rows, MAX_NAME_TEXT as u64)
                    .max(shape.waiting.saturating_mul(PENDING_ROW_BYTES)),
            },
        }
    });
    // The table and the index together are at most `others`, and the index alone too, so the
    // table is counted in the index's place: `others` once for both, and once for the new pages.
    figure(
        shape,
        column,
        purge,
        0,
        others,
        shape.lists.unwrap_or(shape.live),
        fold,
    )
}

/// The time of the exact measure: [`BUDGET`], or what a test sets on its thread.
fn budget() -> std::time::Duration {
    #[cfg(test)]
    if let Some(budget) = tests::BUDGET.with(std::cell::Cell::get) {
        return budget;
    }
    BUDGET
}

/// The figure from the trees themselves and the waiting hours, or `None` where the measure ran past
/// its time.
fn exact(
    connection: &Connection,
    shape: &Shape,
    column: Column,
    purge: bool,
    folds: Option<Reading>,
) -> Result<Option<(Figure, Found)>, StoreError> {
    let deadline = Instant::now() + budget();
    let out_of_time = || Instant::now() >= deadline;
    connection.progress_handler(1000, Some(move || Instant::now() >= deadline));
    let measured = measured(connection, shape, column, purge, folds, &out_of_time);
    connection.progress_handler(1000, None::<fn() -> bool>);
    match measured {
        Ok(found) => Ok(Some(found)),
        Err(_) if out_of_time() => Ok(None),
        Err(error) => Err(error),
    }
}

/// The exact measure, which ends with an error where `stopped` answers true or SQLite interrupts.
fn measured(
    connection: &Connection,
    shape: &Shape,
    column: Column,
    purge: bool,
    folds: Option<Reading>,
    stopped: &dyn Fn() -> bool,
) -> Result<(Figure, Found), StoreError> {
    let failed = |error: rusqlite::Error| StoreError::failed("measuring a redaction", &error);
    let carried: bool = connection
        .query_row(
            &format!(
                "SELECT EXISTS (SELECT 1 FROM queries WHERE {})",
                column.carried()
            ),
            [],
            |row| row.get(0),
        )
        .map_err(failed)?;
    let fold = match folds {
        Some(reading) => Some(waiting_fold(connection, shape, reading, stopped)?),
        None => None,
    };
    let lists = match purge {
        true => {
            let tables: &[&str] = match column {
                Column::Name => &["stats_domains", "stats_blocked"],
                Column::Client => &["stats_clients"],
            };
            pages_of(trees_bytes(connection, tables, stopped)?, shape.page_size)
        }
        false => 0,
    };
    if !carried {
        return Ok((
            figure(shape, column, purge, 0, 0, lists, fold),
            Found::NothingToClear,
        ));
    }
    // `dbstat` names the overflow pages of a row with the tree of its table.
    let table = pages_of(tree_bytes(connection, "queries", stopped)?, shape.page_size);
    let index = pages_of(
        tree_bytes(connection, column.index(), stopped)?,
        shape.page_size,
    );
    Ok((
        figure(shape, column, purge, table, index, lists, fold),
        Found::Exact,
    ))
}

/// The statement that reads the time of each waiting row, in the order of the key: a walk of the
/// rows past the watermark with no sort, so the measure writes no temporary file (RC-R2-003).
pub(in crate::telemetry) const WAITING_AT: &str = "SELECT at FROM queries
  WHERE id > COALESCE((SELECT folded_rowid FROM stats_watermark WHERE id = 1), 0)";

/// The statement that reads the rows of one hour that the fold counts, and their longest keys,
/// with no sort.
pub(in crate::telemetry) const HOUR_KEYS: &str =
    "SELECT COUNT(*), COALESCE(MAX(length(CAST(name AS BLOB))), 0),
            COALESCE(MAX(length(CAST(client AS BLOB))), 0)
       FROM queries WHERE at >= ?1 AND at < ?2 AND kind = 'query'";

/// The lists of an hour and the column of their key.
const LISTS: [(&str, &str, bool); 3] = [
    ("stats_domains", "name", true),
    ("stats_blocked", "name", true),
    ("stats_clients", "client", false),
];

/// What the fold of the waiting hours writes. It rebuilds an hour from all of its rows: its lists
/// from the keys of its questions, which bound the new pages, and in place of the lists that the
/// hour holds now, which it frees, whatever their size (RC-R2-001). The sorts: the one that finds
/// the waiting hours, over every waiting row, an update too, and those of the lists of one hour at a
/// time (RC-R2-002). No statement here sorts, so the measure itself writes no temporary file.
fn waiting_fold(
    connection: &Connection,
    shape: &Shape,
    reading: Reading,
    stopped: &dyn Fn() -> bool,
) -> Result<Fold, StoreError> {
    let failed = |error: rusqlite::Error| StoreError::failed("measuring a redaction", &error);
    let mut hours = std::collections::BTreeSet::new();
    let mut waiting = 0u64;
    {
        let mut statement = connection.prepare(WAITING_AT).map_err(failed)?;
        let mut rows = statement.query([]).map_err(failed)?;
        loop {
            if waiting.is_multiple_of(1024) && stopped() {
                return Err(StoreError::failed(
                    "measuring a redaction",
                    &"the measure ran out of its time",
                ));
            }
            let Some(row) = rows.next().map_err(failed)? else {
                break;
            };
            let at: i64 = row.get(0).map_err(failed)?;
            hours.insert(hour_of(at));
            waiting += 1;
        }
    }
    let mut fold = Fold {
        temp: waiting.saturating_mul(PENDING_ROW_BYTES),
        ..Fold::default()
    };
    let mut keys = connection.prepare(HOUR_KEYS).map_err(failed)?;
    for hour in hours {
        let (rows, name_key, client_key) = keys
            .query_row(params![hour, hour_end(hour)], |row| {
                Ok((
                    row.get::<_, i64>(0)?.unsigned_abs(),
                    row.get::<_, i64>(1)?.unsigned_abs(),
                    row.get::<_, i64>(2)?.unsigned_abs(),
                ))
            })
            .map_err(failed)?;
        // An hour of updates alone loses its lists, and gets none.
        for (table, column, of_names) in LISTS {
            let rewritten = rows == 0
                || match of_names {
                    true => reading.names,
                    false => reading.clients,
                };
            if !rewritten {
                continue;
            }
            let (held, longest): (i64, i64) = connection
                .query_row(
                    &format!(
                        "SELECT COUNT(*), COALESCE(MAX(length(CAST({column} AS BLOB))), 0)
                           FROM {table} WHERE hour = ?1"
                    ),
                    params![hour],
                    |row| Ok((row.get(0)?, row.get(1)?)),
                )
                .map_err(failed)?;
            fold.freed_pages = fold.freed_pages.saturating_add(list_pages(
                held.unsigned_abs(),
                longest.unsigned_abs(),
                shape.page_size,
            ));
        }
        if rows == 0 {
            continue;
        }
        let entries = rows.saturating_add(1).min(LIST_ENTRIES);
        fold.new_pages = fold.new_pages.saturating_add(hour_pages(
            reading,
            entries,
            name_key,
            entries,
            client_key,
            shape.page_size,
        ));
        let key = name_key.max(client_key);
        fold.temp = fold.temp.max(sort_bytes(rows, rows, key));
    }
    Ok(fold)
}

/// The bytes of the pages of the tables `tables` and of every index on them, read a page a row so
/// that `stopped` is asked each 1024 pages (a sum of `aggregate = 1` walks a whole tree in one
/// step, review R-LM-003).
fn trees_bytes(
    connection: &Connection,
    tables: &[&str],
    stopped: &dyn Fn() -> bool,
) -> Result<u64, StoreError> {
    let failed = |error: rusqlite::Error| StoreError::failed("measuring a redaction", &error);
    let mut total = 0u64;
    for table in tables {
        let trees: Vec<String> = connection
            .prepare(
                "SELECT name FROM sqlite_schema WHERE tbl_name = ?1 AND type IN ('table', 'index')",
            )
            .and_then(|mut statement| statement.query_map([table], |row| row.get(0))?.collect())
            .map_err(failed)?;
        for tree in trees {
            total = total.saturating_add(tree_bytes(connection, &tree, stopped)?);
        }
    }
    Ok(total)
}

/// The bytes of the pages of one tree.
fn tree_bytes(
    connection: &Connection,
    tree: &str,
    stopped: &dyn Fn() -> bool,
) -> Result<u64, StoreError> {
    let failed = |error: rusqlite::Error| StoreError::failed("measuring a redaction", &error);
    let mut statement = connection
        .prepare("SELECT pgsize FROM dbstat WHERE name = ?1")
        .map_err(failed)?;
    let mut rows = statement.query([tree]).map_err(failed)?;
    let mut pages = 0u64;
    let mut total = 0u64;
    loop {
        if pages.is_multiple_of(1024) && stopped() {
            return Err(StoreError::failed(
                "measuring a redaction",
                &"the measure ran out of its time",
            ));
        }
        let Some(row) = rows.next().map_err(failed)? else {
            return Ok(total);
        };
        let bytes: i64 = row.get(0).map_err(failed)?;
        total = total.saturating_add(bytes.unsigned_abs());
        pages += 1;
    }
}

/// The free space of the file system of the query log, or `None` with a warning where it cannot be
/// read.
pub(in crate::telemetry) fn free_space(path: &Path, stage: &str) -> Option<u64> {
    match free_bytes(path) {
        Ok(free) => Some(free),
        Err(error) => {
            tracing::warn!(
                %error,
                stage,
                "could not read the free space of the state root, so the redaction runs without \
                 that check"
            );
            None
        }
    }
}

/// Where SQLite's temporary directory is, against the disk of the query log.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(in crate::telemetry) enum TempDisk {
    /// On the same file system: the temporary files count with the log.
    Same,
    /// On another, with its free space.
    Apart { directory: PathBuf, free: u64 },
    /// Its place or its free space could not be read: the temporary files go unchecked.
    Unknown,
}

/// The directory where SQLite puts its temporary files, in the order of its unix file system: the
/// first of `SQLITE_TMPDIR`, `TMPDIR`, `/var/tmp`, `/usr/tmp`, `/tmp` and `.` that is a directory
/// this process can write and search.
pub(in crate::telemetry) fn temp_directory() -> Option<PathBuf> {
    let mut asked: Vec<PathBuf> = ["SQLITE_TMPDIR", "TMPDIR"]
        .iter()
        .filter_map(std::env::var_os)
        .map(PathBuf::from)
        .collect();
    asked.extend(["/var/tmp", "/usr/tmp", "/tmp", "."].map(PathBuf::from));
    asked.into_iter().find(|directory| {
        directory.is_dir()
            && rustix::fs::access(
                directory.as_path(),
                rustix::fs::Access::WRITE_OK | rustix::fs::Access::EXEC_OK,
            )
            .is_ok()
    })
}

/// Whether `directory` is on the file system of the query log at `path`, and its free space where
/// it is not. A test gives its own answer, so the disk of the host does not decide (RC-A-009).
pub(in crate::telemetry) fn temp_disk(path: &Path) -> TempDisk {
    #[cfg(test)]
    return crate::telemetry::gate::reported_temp(path).unwrap_or(TempDisk::Same);
    #[cfg(not(test))]
    match temp_directory() {
        Some(directory) => disk_of(path, directory),
        None => {
            tracing::warn!(
                "found no temporary directory that SQLite can write, so the redaction does not \
                 check the room of its temporary files"
            );
            TempDisk::Unknown
        }
    }
}

/// Where `directory` is, against the disk of the query log at `path`.
pub(in crate::telemetry) fn disk_of(path: &Path, directory: PathBuf) -> TempDisk {
    let unknown = |error: &dyn std::fmt::Display| {
        tracing::warn!(
            %error,
            directory = %directory.display(),
            "could not read the disk of SQLite's temporary directory, so the redaction does not \
             check the room of its temporary files"
        );
        TempDisk::Unknown
    };
    let parent = match crate::open::resolved(path) {
        Ok(resolved) => resolved.parent().map(Path::to_path_buf).unwrap_or_default(),
        Err(error) => return unknown(&error),
    };
    let (log, temp) = match (
        rustix::fs::stat(&parent),
        rustix::fs::stat(directory.as_path()),
    ) {
        (Ok(log), Ok(temp)) => (log, temp),
        (Err(error), _) | (_, Err(error)) => return unknown(&error),
    };
    if log.st_dev == temp.st_dev {
        return TempDisk::Same;
    }
    match rustix::fs::statvfs(directory.as_path()) {
        Ok(measured) => TempDisk::Apart {
            free: measured.f_bavail.saturating_mul(measured.f_frsize),
            directory,
        },
        Err(error) => unknown(&error),
    }
}

/// What a redaction can write, and what the disks hold, at the moment of the decision.
#[derive(Debug, Clone)]
pub(in crate::telemetry) struct Room {
    pub(in crate::telemetry) measured: Measured,
    /// The free space of the disk of the query log, or `None` where it could not be read.
    pub(in crate::telemetry) free: Option<u64>,
    pub(in crate::telemetry) temp: TempDisk,
}

/// Measure the room of a redaction of `column`, inside its transaction and before its first write.
/// The free space is read before the measure, which decides whether the exact one runs, and again
/// just before the answer: the other stores of the disk write meanwhile. A second reading that
/// fails leaves the first.
pub(in crate::telemetry) fn room_of(
    connection: &Connection,
    path: &Path,
    column: Column,
    purge: bool,
    privacy: &Privacy,
) -> Result<Room, StoreError> {
    let first = free_space(path, "before the measure");
    let temp = temp_disk(path);
    let fits = |figure: &Figure| -> Narrow {
        let short = first.is_some_and(|free| needed(figure, temp == TempDisk::Same) > free);
        let temp_short = matches!(&temp, TempDisk::Apart { free: room, .. } if figure.temp > *room);
        // Where only the temporary disk is short, the exact measure narrows only the sorts of the
        // fold (RC-A-008).
        match short || (temp_short && figure.fold > 0) {
            true => Narrow::Yes,
            false => Narrow::No,
        }
    };
    let measured = measure(connection, column, purge, privacy, &fits)?;
    #[cfg(test)]
    crate::telemetry::redaction_steps::run(crate::telemetry::redaction_steps::Step::Decision);
    // Read again whatever the first reading gave, and judge each disk on its own (RC-R2-004).
    let free = free_space(path, "before the decision").or(first);
    let temp = temp_disk(path);
    let (temp_dir, temp_free) = match &temp {
        TempDisk::Apart { directory, free } => (Some(directory.display().to_string()), Some(*free)),
        TempDisk::Same | TempDisk::Unknown => (None, None),
    };
    tracing::info!(
        column = column.label(),
        needed = needed(&measured.figure, temp == TempDisk::Same),
        free,
        temp = measured.figure.temp,
        temp_dir,
        temp_free,
        found = ?measured.found,
        "measured the room of a redaction"
    );
    Ok(Room {
        measured,
        free,
        temp,
    })
}

impl Room {
    /// The refusal where a disk does not hold the redaction, or `None` where it does or where its
    /// free space could not be read.
    pub(in crate::telemetry) fn refusal(&self, path: &Path, column: Column) -> Option<StoreError> {
        let figure = &self.measured.figure;
        let needed = needed(figure, self.temp == TempDisk::Same);
        if let Some(free) = self.free
            && needed > free
        {
            return Some(StoreError::NoRoomToRedact {
                path: path.to_path_buf(),
                column: column.label(),
                needed,
                free,
            });
        }
        match &self.temp {
            TempDisk::Apart {
                directory,
                free: room,
            } if figure.temp > *room => Some(StoreError::NoTempRoomToRedact {
                directory: directory.clone(),
                column: column.label(),
                needed: figure.temp,
                free: *room,
            }),
            _ => None,
        }
    }
}

/// What tests set and read of the figure.
#[cfg(test)]
pub(in crate::telemetry) mod tests {
    use std::cell::Cell;
    use std::time::Duration;

    use super::*;

    thread_local! {
        /// The time of the exact measure on this thread, in place of [`BUDGET`].
        pub(in crate::telemetry) static BUDGET: Cell<Option<Duration>> = const { Cell::new(None) };
    }

    /// The reading of the switches that a redaction of `column` folds with.
    fn folds(column: Column, privacy: &Privacy) -> Option<Reading> {
        (column == Column::Client && privacy.known()).then(|| privacy.reading())
    }

    /// The quick figure of a redaction of `column`.
    pub(in crate::telemetry) fn quick_figure(
        connection: &Connection,
        column: Column,
        purge: bool,
        privacy: &Privacy,
    ) -> Figure {
        let shape = shape(connection).unwrap_or_else(|error| panic!("{error}"));
        let rows = hour_rows(connection, &shape).unwrap_or_else(|error| panic!("{error}"));
        quick(&shape, rows, column, purge, folds(column, privacy))
    }

    /// The exact figure of a redaction of `column`, with no time limit.
    pub(in crate::telemetry) fn exact_figure(
        connection: &Connection,
        column: Column,
        purge: bool,
        privacy: &Privacy,
    ) -> (Figure, Found) {
        let shape = shape(connection).unwrap_or_else(|error| panic!("{error}"));
        measured(
            connection,
            &shape,
            column,
            purge,
            folds(column, privacy),
            &|| false,
        )
        .unwrap_or_else(|error| panic!("{error}"))
    }

    /// The pages of one list, for a test of its bound.
    pub(in crate::telemetry) fn pages_of_a_list(entries: u64, key: u64, page_size: u64) -> u64 {
        list_pages(entries, key, page_size)
    }

    /// The quick figure of a log of the shape given, whose waiting rows are in its last two hours,
    /// for a test of a size no test writes.
    #[allow(clippy::too_many_arguments)]
    pub(in crate::telemetry) fn quick_of(
        page_size: u64,
        live: u64,
        rows: u64,
        hours: u64,
        waiting: u64,
        hour_rows: u64,
        column: Column,
        reading: Option<Reading>,
    ) -> Figure {
        let last = 1_789_000_000_000;
        let shape = Shape {
            page_size,
            count: live,
            live,
            free: 0,
            lists: None,
            rows,
            hours,
            waiting,
            waiting_from: Some(last),
            last_at: Some(last),
        };
        quick(&shape, hour_rows, column, false, reading)
    }
}
