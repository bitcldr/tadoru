//! The room of a redaction of the query log, measured before its first write.
//!
//! A redaction rewrites about the whole table: each page of `queries` goes to the write-ahead log
//! once, and no index holds a column that it clears, and with `secure_delete = ON` each page that it frees
//! is zeroed there too. A redaction of `client` also folds the waiting rows first, which rebuilds
//! the lists of their hours. If the disk fills on the way, SQLite rolls the transaction back and
//! nothing is lost, but the other state stores share that disk. So the redaction measures what it
//! can write first.
//!
//! The figure is a sum of upper bounds, each of what one part of the redaction can write. A quick
//! figure reads the header and a few seeks of the indexes. Where it does not fit, an exact measure
//! of the trees and of the waiting hours runs, for [`BUDGET`] at most; past it the quick figure
//! decides. The free space is read again just before the decision.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::Instant;

use rusqlite::{Connection, params};

use super::{FRAME_HEADER, ROOM_MARGIN, free_bytes};
use crate::error::StoreError;
use crate::fold::HOURS_PER_PASS;
use crate::{Column, HOUR_MS, MAX_NAME_TEXT, TOP_PER_HOUR, hour_end, hour_of, pages, scrub};

/// The target of the events here. It is fixed, so that a move of the module keeps the target that
/// `manual/server/observability.md` names.
const TARGET: &str = "state::telemetry::room::redaction";

/// How long the exact measure may hold the writer.
pub(crate) const BUDGET: std::time::Duration = std::time::Duration::from_secs(5);

/// The trees of the counts that a rebuild of an hour writes or deletes in: `stats_hourly`,
/// `stats_kept`, `stats_qtypes` and `stats_rcodes`.
const COUNT_TREES: u64 = 4;

/// The most bytes of the key of a list of clients: an address, written as text.
const CLIENT_KEY_BYTES: u64 = 64;

/// The bytes of one row of `stats_kept`, past what it takes in a page.
const KEPT_ROW_BYTES: u64 = 64;

/// The temporary bytes of one row that a statement of a redaction can hold: the set of the rows
/// that its `UPDATE` reads before it writes, about 30 bytes a row where measured; or, past the key,
/// a record of the sort that a fold of an hour groups its rows by.
pub(crate) const TEMP_ROW_BYTES: u64 = 64;

/// The bytes of the `-shm` for each 4096 frames of the write-ahead log.
const SHM_PER_4096_FRAMES: u64 = 32 * 1024;

/// How the figure was found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Found {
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
pub(crate) struct Figure {
    /// The frames of the table, the index and their new pages in the write-ahead log.
    pub(crate) wal: u64,
    /// The frames of the pages of the lists that a purge frees and zeroes.
    pub(crate) purge: u64,
    /// The frames of the rows of `stats_kept` (`client`).
    pub(crate) kept: u64,
    /// The frames of the fold of the waiting hours (`client`): the lists and the counts that it
    /// writes, and the pages of the lists that it frees and zeroes.
    pub(crate) fold: u64,
    /// The pointer-map pages and the `-shm` that the frames above take.
    pub(crate) meta: u64,
    /// The pages that the checkpoint adds to the file, past its free pages.
    pub(crate) growth: u64,
    /// One chunk of the scrub after it.
    pub(crate) scrub: u64,
    /// The record, the count of the pages of the lists, and rounding.
    pub(crate) margin: u64,
    /// The temporary files of its statements, the largest of them, on the file system of
    /// SQLite's temporary directory.
    pub(crate) temp: u64,
}

impl Figure {
    /// The frames that the redaction writes to the write-ahead log before its commit.
    pub(crate) fn frames(&self) -> u64 {
        [self.wal, self.purge, self.kept, self.fold, self.meta]
            .iter()
            .fold(0u64, |sum, part| sum.saturating_add(*part))
    }

    /// What the redaction needs on the file system of the query log, without the temporary files.
    pub(crate) fn needed(&self) -> u64 {
        [self.frames(), self.growth, self.scrub, self.margin]
            .iter()
            .fold(0u64, |sum, part| sum.saturating_add(*part))
    }
}

/// What the redaction needs on the file system of the query log: the temporary files count there
/// where SQLite's temporary directory is on it.
pub(crate) fn needed(figure: &Figure, temp_here: bool) -> u64 {
    figure.needed().saturating_add(match temp_here {
        true => figure.temp,
        false => 0,
    })
}

/// The pages of the file, as its header says, and the bounds of its rows, from seeks.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Shape {
    page_size: u64,
    count: u64,
    live: u64,
    free: u64,
    /// The pages of the three lists, where their count is known.
    lists: Option<u64>,
    /// A bound of the rows: the span of their identifiers.
    rows: u64,
    /// The hours from the hour of the first row to the hour of the last, as [`hour_of`] takes them,
    /// which every row is in.
    hours: u64,
    /// A bound of the rows past the watermark of the fold: the span of their identifiers, which is
    /// more than their count where rows went.
    waiting: u64,
}

/// What the fold of the waiting hours of a redaction of `client` can write.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct Fold {
    /// The pages of the lists that it writes, and the pages of the count trees that it changes.
    pub(crate) new_pages: u64,
    /// The pages of the lists that it frees, which `ON` zeroes.
    freed_pages: u64,
    /// The largest temporary file of its sorts.
    temp: u64,
}

/// The size of a measure in a redaction.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Measured {
    pub(crate) figure: Figure,
    pub(crate) found: Found,
}

/// Measure what a redaction of `column` can write, inside its transaction and before its first
/// write. `fits` says whether a figure fits; where it does not, the exact measure runs, and its
/// figure, or the quick one past its time, is the answer.
///
/// A redaction of `client` folds the waiting rows, by the switches that the fold reads at each of
/// its passes. A reload of the switches does not wait for the writer, so it can land after the
/// measure, between two passes, or as the first reload before the fold. So the fold is counted
/// whatever the switches, known or not, with every list that a rebuild can write.
pub(crate) fn measure(
    connection: &mut Connection,
    column: Column,
    purge: bool,
    fits: &dyn Fn(&Figure) -> Narrow,
) -> Result<Measured, StoreError> {
    let shape = shape(connection)?;
    let folds = column == Column::Client;
    let waiting = match folds {
        true => Some(quick_walk(connection)?),
        false => None,
    };
    let backlog = match &waiting {
        Some(waiting) => backlog(connection, &shape, waiting)?,
        None => Backlog::default(),
    };
    if matches!(waiting, Some(Waiting::Past)) {
        tracing::info!(target: TARGET,
            walked = walk_rows(),
            "more rows wait for the fold of the hours than the first figure of a redaction reads \
             in its bound or its time, so it counts every hour of the log, and each waiting row as \
             a rebuild"
        );
    }
    // A redaction of `client` deletes the transports of the counts too.
    let counted = match folds {
        true => counted_transports(connection, &shape)?,
        false => 0,
    };
    let with_counts = |mut figure: Figure| {
        figure.kept = figure.kept.saturating_add(counted);
        figure
    };
    let quick = with_counts(quick(&shape, &backlog, column, purge, folds));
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
        match exact(connection, &shape, column, purge, folds, waiting.as_ref())? {
            Some((figure, found)) => Measured {
                figure: with_counts(figure),
                found,
            },
            None => Measured {
                figure: quick,
                found: Found::OutOfTime,
            },
        },
    )
}

/// The frames that the delete of the counted transports writes: each page of the table and of its
/// index that holds one, with the pages above them, at a row a page at worst for the index.
fn counted_transports(connection: &Connection, shape: &Shape) -> Result<u64, StoreError> {
    let rows: i64 = connection
        .query_row(
            "SELECT COUNT(*) FROM queries_counted WHERE facet = ?1",
            [crate::counted::Facet::Transport.number()],
            |row| row.get(0),
        )
        .map_err(|error| StoreError::failed("measuring a redaction", &error))?;
    if rows == 0 {
        return Ok(0);
    }
    let pages = rows.unsigned_abs().saturating_mul(2).saturating_add(4);
    Ok(pages.saturating_mul(shape.page_size.saturating_add(24)))
}

/// Whether the exact measure is worth its time.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Narrow {
    /// The quick figure decides: it fits, or the exact one could not make it fit.
    No,
    /// The quick figure does not fit, and the exact one can be smaller.
    Yes,
}

/// The pages of the file and the bounds of its rows, from the header and five seeks: each `MIN` and
/// `MAX` is a query of its own, which SQLite answers from one end of an index. One statement with
/// four aggregates walks the whole table instead.
pub(crate) fn shape(connection: &Connection) -> Result<Shape, StoreError> {
    let failed = |error: rusqlite::Error| StoreError::failed("measuring a redaction", &error);
    let number =
        |name: &str| -> Result<u64, StoreError> { pages::number(connection, name).map_err(failed) };
    let page_size = number("page_size")?.max(1);
    let count = number("page_count")?;
    let free = number("freelist_count")?;
    let lists = pages::Count::read(connection)?.pages();
    let (first_id, last_id, first_at, last_at, watermark) = connection
        .query_row(SHAPE, [], |row| {
            Ok((
                row.get::<_, Option<i64>>(0)?,
                row.get::<_, Option<i64>>(1)?,
                row.get::<_, Option<i64>>(2)?,
                row.get::<_, Option<i64>>(3)?,
                row.get::<_, Option<i64>>(4)?,
            ))
        })
        .map_err(failed)?;
    // In `i128`, so the span of the times at the two ends of `i64` does not overflow. The hours by
    // truncation, as the fold takes them: rows at -3,600,000 and -1 are in two hours.
    let span = |first: Option<i64>, last: Option<i64>, of: fn(i64) -> i64| match (first, last) {
        (Some(first), Some(last)) => {
            u64::try_from((i128::from(of(last)) - i128::from(of(first)) + 1).max(0))
                .unwrap_or(u64::MAX)
        }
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
        rows: span(first_id, last_id, |id| id),
        hours: span(first_at, last_at, |at| hour_of(at) / HOUR_MS),
        waiting,
    })
}

/// The statement of [`shape`]: five seeks, each a query of its own.
pub(crate) const SHAPE: &str =
    "SELECT (SELECT MIN(id) FROM queries), (SELECT MAX(id) FROM queries),
            (SELECT MIN(at) FROM queries), (SELECT MAX(at) FROM queries),
            (SELECT folded_rowid FROM stats_watermark WHERE id = 1)";

/// The most waiting rows that the quick figure reads before it counts every hour of the log. A
/// first figure, not a measured one.
const WALK_ROWS: u64 = 65_536;

/// [`WALK_ROWS`], or what a test sets on its thread.
fn walk_rows() -> u64 {
    #[cfg(test)]
    if let Some(rows) = tests::WALK_ROWS.with(std::cell::Cell::get) {
        return rows;
    }
    WALK_ROWS
}

/// The budget of time of the walk of the quick figure, past which it counts every hour of the log,
/// as past its bound of rows. A cooperative budget: the walk checks it after each
/// read, so a read that blocks on a slow disk runs to its end first, and the probe of the hours
/// walked, at most [`PROBE_HOURS`] seeks, runs after it with no limit of time.
const WALK_BUDGET: std::time::Duration = std::time::Duration::from_secs(2);

/// [`WALK_BUDGET`], or what a test sets on its thread.
fn walk_budget() -> std::time::Duration {
    #[cfg(test)]
    if let Some(budget) = tests::WALK_BUDGET.with(std::cell::Cell::get) {
        return budget;
    }
    WALK_BUDGET
}

/// The walk of the quick figure: at most [`walk_rows`] rows within [`walk_budget`]. A walk past
/// either is [`Waiting::Past`], whose figure is an upper bound of every walk.
fn quick_walk(connection: &Connection) -> Result<Waiting, StoreError> {
    let deadline = Instant::now() + walk_budget();
    let stopped = || Instant::now() >= deadline;
    match walk(connection, Some(walk_rows()), &stopped) {
        Err(_) if stopped() => Ok(Waiting::Past),
        walked => walked,
    }
}

/// The statement that reads the time of each waiting row, in the order of the key and at most `?1`
/// rows: a walk of the rows past the watermark with no sort, so the measure writes no temporary
/// file. `at` is the second column, so no overflow page is read.
pub(crate) const WAITING_AT: &str = "SELECT at FROM queries
  WHERE id > COALESCE((SELECT folded_rowid FROM stats_watermark WHERE id = 1), 0)
  ORDER BY id LIMIT ?1";

/// The rows that wait for the fold, as a walk of them in the order of their identifiers finds them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Waiting {
    /// Every waiting row was read: how many, and how many times the fold rebuilds each hour.
    Walked {
        rows: u64,
        rebuilds: BTreeMap<i64, u64>,
    },
    /// More rows wait than the walk reads.
    Past,
}

/// Walk the waiting rows, at most `limit` of them, and follow the passes of the fold over them: a
/// pass holds at most [`HOURS_PER_PASS`] hours, and the first row of one more hour starts the next,
/// as [`crate::fold::pending`] cuts them. Each hour of each pass is a rebuild. `stopped` is
/// asked after each read, the last one included, so a walk that ran past its time never answers
/// [`Waiting::Walked`]; a read that blocks is not cut short.
pub(crate) fn walk(
    connection: &Connection,
    limit: Option<u64>,
    stopped: &dyn Fn() -> bool,
) -> Result<Waiting, StoreError> {
    let failed = |error: rusqlite::Error| StoreError::failed("measuring a redaction", &error);
    let asked = limit.map_or(-1, |limit| {
        i64::try_from(limit.saturating_add(1)).unwrap_or(i64::MAX)
    });
    let mut statement = connection.prepare(WAITING_AT).map_err(failed)?;
    let mut rows = statement.query(params![asked]).map_err(failed)?;
    let mut rebuilds = BTreeMap::new();
    let mut pass: Vec<i64> = Vec::with_capacity(HOURS_PER_PASS);
    let mut read = 0u64;
    let close = |pass: &mut Vec<i64>, rebuilds: &mut BTreeMap<i64, u64>| {
        for hour in pass.drain(..) {
            *rebuilds.entry(hour).or_insert(0u64) += 1;
        }
    };
    let out_of_time =
        || StoreError::failed("measuring a redaction", &"the measure ran out of its time");
    loop {
        if stopped() {
            return Err(out_of_time());
        }
        let Some(row) = rows.next().map_err(failed)? else {
            break;
        };
        if limit.is_some_and(|limit| read >= limit) {
            return Ok(Waiting::Past);
        }
        let hour = hour_of(row.get(0).map_err(failed)?);
        if !pass.contains(&hour) {
            if pass.len() == HOURS_PER_PASS {
                close(&mut pass, &mut rebuilds);
            }
            pass.push(hour);
        }
        read += 1;
    }
    // The read that found no more rows can be the slow one.
    if stopped() {
        return Err(out_of_time());
    }
    close(&mut pass, &mut rebuilds);
    // The counted rows past their own watermark, which the fold reads as a second run, cut where
    // an hour does not fit its pass. The ids of one hour can interleave with those of others, so
    // each run of ids of one hour counts as a rebuild of it: no fewer than the passes give.
    let mut counted = connection
        .prepare(
            "SELECT hour FROM queries_counted
              WHERE id > COALESCE((SELECT counted_id FROM counted_watermark WHERE id = 1), 0)
              ORDER BY id",
        )
        .map_err(failed)?;
    let hours = counted
        .query_map([], |row| row.get::<_, i64>(0))
        .map_err(failed)?;
    let mut before = None;
    for hour in hours {
        let hour = hour.map_err(failed)?;
        if stopped() {
            return Err(out_of_time());
        }
        if before != Some(hour) {
            *rebuilds.entry(hour).or_insert(0u64) += 1;
        }
        before = Some(hour);
    }
    // The read that found no more counted rows can be the slow one, where it read any.
    if before.is_some() && stopped() {
        return Err(out_of_time());
    }
    Ok(Waiting::Walked {
        rows: read,
        rebuilds,
    })
}

/// What the quick figure takes of the waiting rows: the rebuilds of the fold, the hours rebuilt,
/// the rows of the largest of them, and a bound of the waiting rows.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct Backlog {
    pub(crate) rebuilds: u64,
    pub(crate) hours: u64,
    pub(crate) hour_rows: u64,
    pub(crate) rows: u64,
}

/// The most rows that the quick figure counts in one hour before it takes every row of the log.
const PROBE_ROWS: u64 = 200_000;

/// The most hours that the quick figure probes for the rows of the waiting hours.
const PROBE_HOURS: u64 = 24;

/// The statement that counts the rows of one hour, at most [`PROBE_ROWS`].
pub(crate) const HOUR_ROWS: &str =
    "SELECT COUNT(*) FROM (SELECT 1 FROM queries WHERE at >= ?1 AND at < ?2 LIMIT ?3)";

/// The backlog of a walk. Where every waiting row was read, each hour that the fold rebuilds is
/// counted up to [`PROBE_ROWS`] through the index of the time, over the rows that its fold reads;
/// past [`PROBE_HOURS`] hours, or an hour of [`PROBE_ROWS`], every row of the log. Past the bound
/// of the walk, every hour of the log, each waiting row as a rebuild, and every row of the log in
/// one hour.
pub(crate) fn backlog(
    connection: &Connection,
    shape: &Shape,
    waiting: &Waiting,
) -> Result<Backlog, StoreError> {
    let Waiting::Walked { rows, rebuilds } = waiting else {
        return Ok(Backlog {
            rebuilds: shape.waiting,
            hours: shape.hours.min(shape.waiting),
            hour_rows: shape.rows,
            rows: shape.waiting,
        });
    };
    let hours = rebuilds.len() as u64;
    let mut backlog = Backlog {
        rebuilds: rebuilds.values().sum(),
        hours,
        hour_rows: 0,
        rows: *rows,
    };
    if hours > PROBE_HOURS {
        backlog.hour_rows = shape.rows;
        return Ok(backlog);
    }
    let failed = |error: rusqlite::Error| StoreError::failed("measuring a redaction", &error);
    let mut statement = connection.prepare(HOUR_ROWS).map_err(failed)?;
    for &hour in rebuilds.keys() {
        let counted: i64 = statement
            .query_row(params![hour, hour_end(hour), PROBE_ROWS as i64], |row| {
                row.get(0)
            })
            .map_err(failed)?;
        let counted = counted.unsigned_abs();
        if counted >= PROBE_ROWS {
            backlog.hour_rows = shape.rows;
            return Ok(backlog);
        }
        backlog.hour_rows = backlog.hour_rows.max(counted);
    }
    Ok(backlog)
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

/// The pages that the three lists of one rebuild of an hour can take: the busiest names and the
/// most blocked names, at most `names` names of `name_key` bytes, and the busiest clients, at most
/// `clients` clients of `client_key` bytes. All three, whatever the switches, since a reload can
/// turn one on before a pass.
fn lists_pages(names: u64, name_key: u64, clients: u64, client_key: u64, page_size: u64) -> u64 {
    list_pages(names, name_key, page_size)
        .saturating_mul(2)
        .saturating_add(list_pages(clients, client_key, page_size))
}

/// The pages of the count trees that one rebuild of an hour can change: the rows of the hour, at
/// most about 1 KiB, sit together in each of [`COUNT_TREES`] trees, so a write or a delete of them
/// changes the leaves that hold them, and a balance of SQLite takes at most three pages of a level
/// and gives back at most five, new pages among them, then goes up to the parent. So five pages a
/// level, up to the root. The depth is a bound with much slack: a tree is at most as deep as the
/// bits of the live pages of the file, since each page above the leaves has two children at least,
/// and a tree of SQLite has many more. An hour of updates alone deletes in all four trees, so it
/// counts too.
fn count_pages(shape: &Shape) -> u64 {
    let depth = u64::from(u64::BITS - shape.live.leading_zeros());
    COUNT_TREES.saturating_mul(5).saturating_mul(depth + 1)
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

/// The pages of the three lists in the file: their count where it is known, or every live page.
fn held(shape: &Shape) -> u64 {
    shape.lists.unwrap_or(shape.live)
}

/// The bound from the header and the seeks: the table and the index are at most the live pages
/// less those of the lists, and the lists are at most the live pages where their count is not
/// known. The fold rebuilds the hours of the backlog, each rebuild with full lists of the longest
/// keys and its count trees, frees at most the lists of the file and what it wrote, and sorts at
/// most the rows of its largest hour.
fn quick(shape: &Shape, backlog: &Backlog, column: Column, purge: bool, folds: bool) -> Figure {
    let others = shape.live.saturating_sub(shape.lists.unwrap_or(0));
    let fold = folds.then(|| {
        let written = backlog.rebuilds.saturating_mul(lists_pages(
            LIST_ENTRIES,
            MAX_NAME_TEXT as u64,
            LIST_ENTRIES,
            CLIENT_KEY_BYTES,
            shape.page_size,
        ));
        Fold {
            new_pages: written.saturating_add(backlog.rebuilds.saturating_mul(count_pages(shape))),
            // The fold frees only lists that the file holds, or lists that it wrote in an earlier
            // pass: no bound for each hour holds the lists of an older build. With no rebuild, it
            // frees nothing.
            freed_pages: match backlog.rebuilds {
                0 => 0,
                _ => held(shape).saturating_add(written),
            },
            temp: match backlog.rebuilds {
                0 => 0,
                _ => sort_bytes(backlog.hour_rows, backlog.hour_rows, MAX_NAME_TEXT as u64)
                    .max(backlog.rows.saturating_mul(PENDING_ROW_BYTES)),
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
    connection: &mut Connection,
    shape: &Shape,
    column: Column,
    purge: bool,
    folds: bool,
    waiting: Option<&Waiting>,
) -> Result<Option<(Figure, Found)>, StoreError> {
    let deadline = Instant::now() + budget();
    let out_of_time = || Instant::now() >= deadline;
    // The guard of the writer's memory, where its store is in memory. The deadline replaces it for
    // the measure, and it replaces the deadline after: a put over the entry that is there
    // allocates nothing, so it cannot fail as the put of a new entry can (`guard::put_handler`).
    let watch = crate::guard::writer::get();
    let put = crate::guard::put_handler(connection, 1000, move || Instant::now() >= deadline);
    if let Err(error) = put {
        // The failed put took every handler off, the guard too.
        guarded_again(connection, watch.as_ref())?;
        return Err(StoreError::failed("measuring a redaction", &error));
    }
    let measured = measured(
        connection,
        shape,
        column,
        purge,
        folds,
        waiting,
        &out_of_time,
    );
    match &watch {
        Some(_) => guarded_again(connection, watch.as_ref())?,
        // Off on the disk, which has no guard: taking it off cannot fail.
        None => {
            let _ = connection.progress_handler(0, None::<fn() -> bool>);
        }
    }
    match measured {
        Ok(found) => Ok(Some(found)),
        Err(_) if out_of_time() => Ok(None),
        Err(error) => Err(error),
    }
}

/// `watch` back on the connection of the writer of a store in memory. Where SQLite has no memory to
/// put it back, the writer keeps why (`guard::writer::lose`), and the log turns off once the
/// redaction answers: only telemetry pays, and DNS answers. Before that, the connection runs only
/// the `ROLLBACK` of the redaction and the setting back of `secure_delete` and `synchronous`, which
/// sort nothing, so nothing that the guard bounds runs without it. The put replaces the deadline
/// after a measure, which allocates nothing, so it fails only after a put that failed before it.
fn guarded_again(
    connection: &mut Connection,
    watch: Option<&crate::guard::Watch>,
) -> Result<(), StoreError> {
    let Some(watch) = watch else {
        return Ok(());
    };
    watch.install(connection).map_err(|error| {
        crate::guard::writer::lose(format!(
            "the guard of the memory of its writer could not be put back after the measure of a \
             redaction: {error}"
        ));
        StoreError::failed("putting the guard of memory back on the writer", &error)
    })
}

/// The exact measure, which ends with an error where `stopped` answers true or SQLite interrupts.
fn measured(
    connection: &Connection,
    shape: &Shape,
    column: Column,
    purge: bool,
    folds: bool,
    waiting: Option<&Waiting>,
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
        true => Some(waiting_fold(connection, shape, waiting, stopped)?),
        false => None,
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
    // `dbstat` names the overflow pages of a row with the tree of its table. No index of `queries`
    // holds a column that a redaction clears, so the `UPDATE` rewrites the table alone.
    let table = pages_of(tree_bytes(connection, "queries", stopped)?, shape.page_size);
    Ok((
        figure(shape, column, purge, table, 0, lists, fold),
        Found::Exact,
    ))
}

/// The statement that reads the rows of one hour that the fold counts, and their longest keys,
/// with no sort. A row holds the bytes of its address, and the fold writes its text into
/// `stats_clients`. So the key of a client is the longest text of its family: 15 bytes for the 4
/// bytes of IPv4 (`address::V4_TEXT`), and 39 for the 16 of IPv6 (`address::V6_TEXT`).
pub(crate) const HOUR_KEYS: &str = "SELECT COUNT(*), COALESCE(MAX(length(CAST(name AS BLOB))), 0),
            COALESCE(MAX(CASE length(client) WHEN 4 THEN 15 WHEN 16 THEN 39
                                             ELSE length(client) END), 0)
       FROM queries WHERE at >= ?1 AND at < ?2 AND kind = 'query'";

/// What the fold of the waiting hours writes. It rebuilds an hour from all of its rows: its lists
/// from the keys of its questions, which bound the new pages, and in place of the lists that the
/// hour holds now, which it frees, whatever their size. All three lists, whatever the switches,
/// which a reload can change before a pass. The lists that it frees are every list page of the
/// file, as in the quick figure: a count and a longest key do not bound the pages of the rows of an
/// hour, which a file can hold scattered through the tree. An hour that the fold rebuilds in more
/// than one pass writes its lists again each time, and frees the ones that the pass before wrote;
/// each rebuild changes its count trees. The sorts: the one that finds the waiting hours, over
/// every waiting row, an update too, and those of the lists of one hour at a time. No statement
/// here sorts, so the measure itself writes no temporary file. A walk of the quick figure that read
/// every waiting row is not read again.
pub(crate) fn waiting_fold(
    connection: &Connection,
    shape: &Shape,
    waiting: Option<&Waiting>,
    stopped: &dyn Fn() -> bool,
) -> Result<Fold, StoreError> {
    let failed = |error: rusqlite::Error| StoreError::failed("measuring a redaction", &error);
    let walked = match waiting {
        Some(walked @ Waiting::Walked { .. }) => walked.clone(),
        Some(Waiting::Past) | None => walk(connection, None, stopped)?,
    };
    let Waiting::Walked { rows, rebuilds } = walked else {
        return Err(StoreError::failed(
            "measuring a redaction",
            &"a walk with no limit stopped at its limit",
        ));
    };
    let mut fold = Fold {
        temp: rows.saturating_mul(PENDING_ROW_BYTES),
        ..Fold::default()
    };
    // With no rebuild, the fold frees nothing; with one, every list of the file, and what a later
    // pass frees of the lists that an earlier one wrote.
    let any = !rebuilds.is_empty();
    let mut freed_later = 0u64;
    let counts = count_pages(shape);
    let mut keys = connection.prepare(HOUR_KEYS).map_err(failed)?;
    for (hour, times) in rebuilds {
        let (rows, name_key, client_key) = keys
            .query_row(params![hour, hour_end(hour)], |row| {
                Ok((
                    row.get::<_, i64>(0)?.unsigned_abs(),
                    row.get::<_, i64>(1)?.unsigned_abs(),
                    row.get::<_, i64>(2)?.unsigned_abs(),
                ))
            })
            .map_err(failed)?;
        // Each rebuild changes its count trees, an hour of updates alone too.
        fold.new_pages = fold.new_pages.saturating_add(counts.saturating_mul(times));
        // An hour of updates alone gets no list. An hour of counts alone gets one: its `other`.
        let counted: bool = connection
            .query_row(
                "SELECT EXISTS (SELECT 1 FROM queries_counted WHERE hour = ?1)",
                [hour],
                |row| row.get(0),
            )
            .map_err(failed)?;
        if rows == 0 && !counted {
            continue;
        }
        let entries = rows.saturating_add(1).min(LIST_ENTRIES);
        let written = lists_pages(entries, name_key, entries, client_key, shape.page_size);
        // Each rebuild writes the lists, and each after the first frees what the one before wrote.
        fold.new_pages = fold.new_pages.saturating_add(written.saturating_mul(times));
        freed_later = freed_later.saturating_add(written.saturating_mul(times - 1));
        let key = name_key.max(client_key);
        fold.temp = fold.temp.max(sort_bytes(rows, rows, key));
    }
    // The count trees are apart from the lists.
    fold.freed_pages = match any {
        true => held(shape).saturating_add(freed_later),
        false => 0,
    };
    Ok(fold)
}

/// The bytes of the pages of the tables `tables` and of every index on them, read a page a row so
/// that `stopped` is asked each 1024 pages (a sum of `aggregate = 1` walks a whole tree in one
/// step).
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
///
/// In memory it is the smaller of the free room of the mount and the room less what the store
/// takes now, and a measure that fails refuses the redaction.
pub(crate) fn free_space(
    connection: &Connection,
    path: &Path,
    stage: &str,
) -> Result<Option<u64>, StoreError> {
    if let Some(room) = crate::admit::writer::room() {
        return crate::admit::free_for_a_step(connection, path, room, free_bytes(path).ok())
            .map(Some)
            .map_err(|unmeasured| StoreError::Failed {
                operation: "measuring the room of a redaction of the query log in memory",
                problem: unmeasured.to_string(),
            });
    }
    Ok(match free_bytes(path) {
        Ok(free) => Some(free),
        Err(error) => {
            tracing::warn!(target: TARGET,
                %error,
                stage,
                "could not read the free space of the state root, so the redaction runs without \
                 that check"
            );
            None
        }
    })
}

/// Where SQLite's temporary directory is, against the disk of the query log.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum TempDisk {
    /// On the same file system: the temporary files count with the log.
    Same,
    /// On another, with its free space.
    Apart { directory: PathBuf, free: u64 },
    /// Its place or its free space could not be read: the temporary files go unchecked.
    Unknown,
    /// The store is in memory, with `temp_store = MEMORY`: its temporary files take memory of the
    /// process, which the guard bounds, and no room of a disk.
    InMemory,
}

/// The directory where SQLite puts its temporary files, in the order of its unix file system: the
/// first of `SQLITE_TMPDIR`, `TMPDIR`, `/var/tmp`, `/usr/tmp`, `/tmp` and `.` that is a directory
/// this process can write and search.
pub(crate) fn temp_directory() -> Option<PathBuf> {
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
/// it is not. A test gives its own answer, so the disk of the host does not decide.
pub(crate) fn temp_disk(path: &Path) -> TempDisk {
    // A store in memory sorts with `temp_store = MEMORY`, so no temporary file goes to a directory.
    // The redaction runs on the writer's thread, which holds the guard of a store in memory.
    if crate::guard::writer::get().is_some() {
        return TempDisk::InMemory;
    }
    #[cfg(test)]
    return crate::gate::reported_temp(path).unwrap_or(TempDisk::Same);
    #[cfg(not(test))]
    match temp_directory() {
        Some(directory) => disk_of(path, directory),
        None => {
            tracing::warn!(target: TARGET,
                "found no temporary directory that SQLite can write, so the redaction does not \
                 check the room of its temporary files"
            );
            TempDisk::Unknown
        }
    }
}

/// Where `directory` is, against the disk of the query log at `path`.
pub(crate) fn disk_of(path: &Path, directory: PathBuf) -> TempDisk {
    let unknown = |error: &dyn std::fmt::Display| {
        tracing::warn!(target: TARGET,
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
pub(crate) struct Room {
    pub(crate) measured: Measured,
    /// The free space of the disk of the query log, or `None` where it could not be read.
    pub(crate) free: Option<u64>,
    pub(crate) temp: TempDisk,
}

/// Measure the room of a redaction of `column`, inside its transaction and before its first write.
/// The free space is read before the measure, which decides whether the exact one runs, and again
/// just before the answer: the other stores of the disk write meanwhile. A second reading that
/// fails leaves the first.
pub(crate) fn room_of(
    connection: &mut Connection,
    path: &Path,
    column: Column,
    purge: bool,
) -> Result<Room, StoreError> {
    let first = free_space(connection, path, "before the measure")?;
    let temp = temp_disk(path);
    let fits = |figure: &Figure| -> Narrow {
        let short = first.is_some_and(|free| needed(figure, temp == TempDisk::Same) > free);
        let temp_short = matches!(&temp, TempDisk::Apart { free: room, .. } if figure.temp > *room);
        // Where only the temporary disk is short, the exact measure narrows only the sorts of the
        // fold.
        match short || (temp_short && figure.fold > 0) {
            true => Narrow::Yes,
            false => Narrow::No,
        }
    };
    let measured = measure(connection, column, purge, &fits)?;
    #[cfg(test)]
    crate::writer::redaction::redaction_steps::run(
        crate::writer::redaction::redaction_steps::Step::Decision,
    );
    // Read again whatever the first reading gave, and judge each disk on its own.
    let free = free_space(connection, path, "before the decision")?.or(first);
    let temp = temp_disk(path);
    let (temp_dir, temp_free) = match &temp {
        TempDisk::Apart { directory, free } => (Some(directory.display().to_string()), Some(*free)),
        TempDisk::Same | TempDisk::Unknown | TempDisk::InMemory => (None, None),
    };
    tracing::info!(target: TARGET,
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
    pub(crate) fn refusal(&self, path: &Path, column: Column) -> Option<StoreError> {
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
pub(crate) mod tests {
    use std::cell::Cell;
    use std::time::Duration;

    use super::*;

    thread_local! {
        /// The time of the exact measure on this thread, in place of [`BUDGET`].
        pub(crate) static BUDGET: Cell<Option<Duration>> = const { Cell::new(None) };
        /// The bound of the walk of the quick figure on this thread, in place of [`WALK_ROWS`].
        pub(crate) static WALK_ROWS: Cell<Option<u64>> = const { Cell::new(None) };
        /// The time of the walk of the quick figure on this thread, in place of [`WALK_BUDGET`].
        pub(crate) static WALK_BUDGET: Cell<Option<Duration>> =
            const { Cell::new(None) };
    }

    /// The walk of the quick figure, at its bound and in its time.
    pub(crate) fn waiting_of(connection: &Connection) -> Waiting {
        quick_walk(connection).unwrap_or_else(|error| panic!("{error}"))
    }

    /// The backlog that the quick figure of a redaction of `client` takes.
    pub(crate) fn backlog_of(connection: &Connection) -> Backlog {
        let shape = shape(connection).unwrap_or_else(|error| panic!("{error}"));
        backlog(connection, &shape, &waiting_of(connection))
            .unwrap_or_else(|error| panic!("{error}"))
    }

    /// Whether a redaction of `column` folds: one of `client`, whatever the switches.
    fn folds(column: Column) -> bool {
        column == Column::Client
    }

    /// The quick figure of a redaction of `column`. No switch changes it: the figure counts every
    /// switch that a reload can turn on.
    pub(crate) fn quick_figure(connection: &Connection, column: Column, purge: bool) -> Figure {
        let shape = shape(connection).unwrap_or_else(|error| panic!("{error}"));
        let folds = folds(column);
        let backlog = match folds {
            true => backlog_of(connection),
            false => Backlog::default(),
        };
        quick(&shape, &backlog, column, purge, folds)
    }

    /// The exact figure of a redaction of `column`, with no time limit. No switch changes it, as
    /// for [`quick_figure`].
    pub(crate) fn exact_figure(
        connection: &Connection,
        column: Column,
        purge: bool,
    ) -> (Figure, Found) {
        let shape = shape(connection).unwrap_or_else(|error| panic!("{error}"));
        measured(
            connection,
            &shape,
            column,
            purge,
            folds(column),
            None,
            &|| false,
        )
        .unwrap_or_else(|error| panic!("{error}"))
    }

    /// The pages of one list, for a test of its bound.
    pub(crate) fn pages_of_a_list(entries: u64, key: u64, page_size: u64) -> u64 {
        list_pages(entries, key, page_size)
    }

    /// The quick figure of a log of the shape given, whose waiting rows are in one hour of
    /// `hour_rows` rows, for a test of a size no test writes.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn quick_of(
        page_size: u64,
        live: u64,
        rows: u64,
        hours: u64,
        waiting: u64,
        hour_rows: u64,
        column: Column,
    ) -> Figure {
        let shape = Shape {
            page_size,
            count: live,
            live,
            free: 0,
            lists: None,
            rows,
            hours,
            waiting,
        };
        let backlog = Backlog {
            rebuilds: 1,
            hours: 1,
            hour_rows,
            rows: waiting,
        };
        quick(&shape, &backlog, column, false, column == Column::Client)
    }
}
