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
//! The figure is a sum of upper bounds, each of what one part of the redaction can write, from the
//! header of the file and a few seeks of its indexes.

use std::path::Path;

use rusqlite::{Connection, params};

use super::{FRAME_HEADER, ROOM_MARGIN, free_bytes};
use crate::error::StoreError;
use crate::telemetry::{
    Column, HOUR_MS, MAX_NAME_TEXT, Privacy, Reading, TOP_PER_HOUR, pages, scrub,
};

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
    if (last - first) / HOUR_MS + 1 > PROBE_HOURS as i64 {
        return Ok(shape.rows);
    }
    let failed = |error: rusqlite::Error| StoreError::failed("measuring a redaction", &error);
    let mut statement = connection.prepare(HOUR_ROWS).map_err(failed)?;
    let mut most = 0u64;
    let mut hour = first;
    while hour <= last {
        let rows: i64 = statement
            .query_row(params![hour, hour + HOUR_MS, PROBE_ROWS as i64], |row| {
                row.get(0)
            })
            .map_err(failed)?;
        let rows = rows.unsigned_abs();
        if rows >= PROBE_ROWS {
            return Ok(shape.rows);
        }
        most = most.max(rows);
        hour += HOUR_MS;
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

/// Measure the room of a redaction of `column`, inside its transaction and before its first write,
/// and write it to the log with the free space of the disk.
pub(in crate::telemetry) fn room_of(
    connection: &Connection,
    path: &Path,
    column: Column,
    purge: bool,
    privacy: &Privacy,
) -> Result<(), StoreError> {
    let shape = shape(connection)?;
    let folds = (column == Column::Client && privacy.known()).then(|| privacy.reading());
    let rows = match folds {
        Some(_) => hour_rows(connection, &shape)?,
        None => 0,
    };
    let figure = quick(&shape, rows, column, purge, folds);
    let free = free_space(path, "before the redaction");
    tracing::info!(
        column = column.label(),
        needed = needed(&figure, true),
        free,
        temp = figure.temp,
        "measured the room of a redaction"
    );
    Ok(())
}

/// What tests set and read of the figure.
#[cfg(test)]
pub(in crate::telemetry) mod tests {
    use super::*;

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
