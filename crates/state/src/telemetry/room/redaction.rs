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

use rusqlite::Connection;

use super::{FRAME_HEADER, ROOM_MARGIN, free_bytes};
use crate::error::StoreError;
use crate::telemetry::{Column, HOUR_MS, Privacy, pages, scrub};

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
}

/// The pages of the file and the bounds of its rows, from the header and four seeks: each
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
    let (first_id, last_id, first_at, last_at) = connection
        .query_row(SHAPE, [], |row| {
            Ok((
                row.get::<_, Option<i64>>(0)?,
                row.get::<_, Option<i64>>(1)?,
                row.get::<_, Option<i64>>(2)?,
                row.get::<_, Option<i64>>(3)?,
            ))
        })
        .map_err(failed)?;
    let span = |first: Option<i64>, last: Option<i64>, unit: i64| match (first, last) {
        (Some(first), Some(last)) => (last.div_euclid(unit) - first.div_euclid(unit) + 1)
            .max(0)
            .unsigned_abs(),
        _ => 0,
    };
    Ok(Shape {
        page_size,
        count,
        live: count.saturating_sub(free),
        free,
        lists,
        rows: span(first_id, last_id, 1),
        hours: span(first_at, last_at, HOUR_MS),
    })
}

/// The statement of [`shape`]: four seeks, each a query of its own.
pub(in crate::telemetry) const SHAPE: &str =
    "SELECT (SELECT MIN(id) FROM queries), (SELECT MAX(id) FROM queries),
            (SELECT MIN(at) FROM queries), (SELECT MAX(at) FROM queries)";

/// The pages that `bytes` take.
fn pages_of(bytes: u64, page_size: u64) -> u64 {
    bytes.div_ceil(page_size.max(1))
}

/// The figure from the trees `table` and `index`, in pages, and the other parts.
fn figure(
    shape: &Shape,
    column: Column,
    purge: bool,
    table: u64,
    index: u64,
    lists: u64,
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
    let purge_pages = match purge {
        true => lists,
        false => 0,
    };
    let new_pages = index.saturating_add(kept_pages);
    // Each page of the table and the index once, and up to `index` new pages: the cells of the
    // index with no value are smaller than the old ones, and the leaves that empty go to the free
    // list.
    let wal_pages = table.saturating_add(index.saturating_mul(2));
    let frames = wal_pages
        .saturating_add(purge_pages)
        .saturating_add(kept_pages);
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
        // The fold of `client` comes with the commit that bounds it.
        fold: 0,
        meta: pointer_maps.saturating_mul(frame).saturating_add(shm),
        growth: new_pages
            .saturating_add(new_pointer_maps)
            .saturating_sub(shape.free)
            .saturating_mul(shape.page_size),
        // A moved page, its parent and its pointer-map page, for each page of one chunk.
        scrub: scrub::SCRUB_PAGES.saturating_mul(3).saturating_mul(frame),
        margin: ROOM_MARGIN,
        temp: update_temp,
    }
}

/// The bound from the header and the seeks: the table and the index are at most the live pages
/// less those of the lists, and the lists are at most the live pages where their count is not
/// known.
fn quick(shape: &Shape, column: Column, purge: bool) -> Figure {
    let others = shape.live.saturating_sub(shape.lists.unwrap_or(0));
    // The table and the index together are at most `others`, and the index alone too, so the
    // table is counted in the index's place: `others` once for both, and once for the new pages.
    figure(
        shape,
        column,
        purge,
        0,
        others,
        shape.lists.unwrap_or(shape.live),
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
    _privacy: &Privacy,
) -> Result<(), StoreError> {
    let shape = shape(connection)?;
    let figure = quick(&shape, column, purge);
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

    /// The quick figure of a redaction of `column`.
    pub(in crate::telemetry) fn quick_figure(
        connection: &Connection,
        column: Column,
        purge: bool,
        _privacy: &Privacy,
    ) -> Figure {
        let shape = shape(connection).unwrap_or_else(|error| panic!("{error}"));
        quick(&shape, column, purge)
    }
}
