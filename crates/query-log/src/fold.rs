//! The fold of the rows of the query log into its hours: what the fold reads of an hour, and what it
//! writes. `folding` runs it off the writer thread.

use std::time::Duration;

use rusqlite::{Connection, OptionalExtension, params};

use crate::error::StoreError;
#[cfg(test)]
use crate::folding_tests;
use crate::hour::{BlockedRanked, Bucket, Tallied, Tally, blocked_of, bucket_of, tally_of, top_of};
use crate::reader::{Ranked, Top};
use crate::{HOUR_MS, Privacy, Switches, admit, pages, share};

/// A write of a fold that fails, for the tests, once, on the thread that arms it.
#[cfg(test)]
pub(crate) mod fail_a_fold {
    use std::cell::Cell;

    thread_local! {
        static ARMED: Cell<bool> = const { Cell::new(false) };
    }

    pub(crate) fn arm() {
        ARMED.with(|armed| armed.set(true));
    }

    pub(super) fn take() -> bool {
        ARMED.with(Cell::take)
    }
}

/// What decides whether a fold of the writer may publish what it read.
pub(crate) type FoldRoom<'a> = &'a dyn Fn(&Connection, &[HourFold]) -> Result<(), StoreError>;

/// What a folding pass did.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Folded {
    /// How many hours the pass rebuilt from their rows. An hour that holds dynamic updates alone
    /// counts too, though it gets no bucket.
    pub hours: usize,
    /// The row the folding reached, by insertion order.
    pub folded_to: i64,
    /// Whether the pass stopped at its bound with hours still to fold.
    pub more: bool,
}

/// The key the remainder of a bucket is written under.
///
/// Not an address and not a name, so it cannot collide with a real one. It is what
/// keeps a top list's total equal to the bucket's total, and without it every
/// percentage a dashboard draws is wrong.
pub const OTHER: &str = "other";

/// How many keys a top list keeps per hour, before the rest becomes `other`.
pub const TOP_PER_HOUR: usize = 1000;

/// How many record types an hour keeps, before the rest goes into one row under [`REMAINDER`].
/// A client chooses the type, out of 65 536 numbers, so the list has a bound.
pub const TOP_TYPES_PER_HOUR: usize = 32;

/// How many response codes an hour keeps, before the rest goes into one row under [`REMAINDER`].
pub const TOP_CODES_PER_HOUR: usize = 16;

/// The key of the row that holds the rest of the types or the codes of an hour. No type and no
/// code is negative, so it cannot collide with one.
pub const REMAINDER: i64 = -1;

/// The largest record type, and the largest response code with the extended bits of EDNS
/// (RFC 6891 section 6.1.3). A value past them, or below 0, names nothing.
pub(crate) const LARGEST_TYPE: i64 = 65_535;
pub(crate) const LARGEST_CODE: i64 = 4_095;

/// How often the rows are folded into buckets.
pub const AGGREGATE_EVERY: Duration = Duration::from_secs(5 * 60);

/// How many hours one folding pass rebuilds.
///
/// A day at a time. The writer takes nothing off its queue while it folds, so a
/// pass over a month of hours is a stall the query path pays for in dropped rows. A
/// pass that reaches this bound is followed by another at once. Found by review.
pub(crate) const HOURS_PER_PASS: usize = 24;

/// Fold the rows written since the last pass into hourly buckets.
///
/// Every hour that has a row or a counted row newer than its watermark is rebuilt from the rows
/// and the counts of that hour, and both watermarks move to the newest ones folded. Rebuilding rather
/// than adding is what makes this idempotent: running it twice over one range
/// writes the same buckets, so a crash in the middle costs nothing but the work.
///
/// The cost is reading the current hour again on every pass, which for the networks this server is
/// for is thousands of rows. A histogram per bucket would make it incremental, and it would also
/// make the percentiles approximate. Exactness first: a histogram is the way to go if this cost
/// ever hurts.
///
/// This runs on the writer, for [`TelemetryStore::fold_now`]. The passes of the writer loop read on
/// a snapshot of their own thread, and the writer writes what they read (`folding.rs`).
#[cfg(test)]
pub(crate) fn aggregate(connection: &Connection, privacy: &Switches) -> Result<Folded, StoreError> {
    aggregate_within(connection, privacy, &|_, _| Ok(()))
}

/// [`aggregate`], publishing only where `room` lets the folds that it read go.
pub(crate) fn aggregate_within(
    connection: &Connection,
    privacy: &Switches,
    room: FoldRoom<'_>,
) -> Result<Folded, StoreError> {
    // Not before a generation has said what may be written. The store opens before
    // the configuration is read, and a pass in that moment would build a top list of
    // names the operator had turned off. Found by review.
    if !privacy.known() {
        return Ok(Folded {
            hours: 0,
            folded_to: 0,
            more: true,
        });
    }

    let (hours, newest, more) = pending(connection, HOURS_PER_PASS)?;
    if hours.is_empty() {
        return Ok(Folded {
            hours: 0,
            folded_to: newest.rows,
            more: false,
        });
    }

    // One transaction for the whole pass, so a reader never sees half a bucket and
    // the watermark can never be ahead of the buckets it stands for.
    connection
        .execute_batch("BEGIN IMMEDIATE")
        .map_err(|error| StoreError::failed("starting a folding pass", &error))?;
    let folded = fold_hours_within(connection, &hours, newest, privacy, room);
    match folded {
        Ok(()) => {
            connection.execute_batch("COMMIT").map_err(|error| {
                let _ = connection.execute_batch("ROLLBACK");
                StoreError::failed("finishing a folding pass", &error)
            })?;
            // A publication went, so a store in memory holds its data to its bound again.
            admit::writer::clear_data_aim();
            Ok(Folded {
                hours: hours.len(),
                folded_to: newest.rows,
                more,
            })
        }
        Err(error) => {
            let _ = connection.execute_batch("ROLLBACK");
            Err(error)
        }
    }
}

/// The hours of the next pass, the last row and the last counted row that it folds, and whether
/// rows or counted rows wait past them. No hour where nothing is past either watermark, and then
/// the marks are the watermarks.
///
/// Two runs, the rows past their watermark and then the counted rows past theirs, share the
/// [`HOURS_PER_PASS`] of one pass. Each run is cut the same way: before its first row of an hour
/// that does not fit. An hour that the rows brought in takes no more room for its counted rows.
pub(crate) fn pending(
    connection: &Connection,
    most: usize,
) -> Result<(Vec<i64>, Marks, bool), StoreError> {
    let marks = marks_of(connection)?;
    let watermark = marks.rows;

    // The hours with something new in them, and how far this pass reaches. By
    // **insertion** order, because a row's own time is when its query arrived and a
    // slow query is written after rows with a later time: a watermark on the time
    // skipped it for ever. Found by review.
    //
    // Bounded, because one transaction over every hour of a month is a transaction
    // the queue waits behind: the writer takes nothing off the queue while it folds.
    // What is left goes to the next pass, which follows at once.
    //
    // The pass reads a run of rows past the watermark in insertion order, and the hours of
    // those rows, so the watermark never passes a row whose hour it did not rebuild. Each
    // hour comes in by its first new row. The 25th hour to come in ends the run just before
    // its first row, because every row before that one is in one of the first 24 hours. The
    // first version took the first 24 hours by time and moved the watermark to their
    // largest row: a row written late into an early hour, such as an update, carried it past
    // the questions of a later hour, which no pass read again. Review found it.
    let mut hours = Vec::new();
    let mut stop = None;
    {
        let mut statement = connection
            .prepare(
                "SELECT at / ?1 * ?1 AS hour, MIN(id) AS first FROM queries
                 WHERE id > ?2 GROUP BY hour ORDER BY first LIMIT ?3",
            )
            .map_err(|error| StoreError::failed("looking for hours to fold", &error))?;
        let found = statement
            .query_map(
                params![HOUR_MS, watermark, i64::try_from(most + 1).unwrap_or(25)],
                |row| Ok((row.get::<_, i64>(0)?, row.get::<_, i64>(1)?)),
            )
            .map_err(|error| StoreError::failed("looking for hours to fold", &error))?;
        for row in found {
            let (hour, first) =
                row.map_err(|error| StoreError::failed("reading an hour", &error))?;
            match hours.len() < most {
                true => hours.push(hour),
                false => stop = Some(first),
            }
        }
    }
    let (counted, counted_stop) = counted_run(connection, marks.counted, most, &mut hours)?;
    if hours.is_empty() {
        return Ok((hours, marks, false));
    }
    // The last row of the run: every row past the watermark, or every row before the first
    // row of the hour that ended it.
    let newest: i64 = connection
        .query_row(
            "SELECT MAX(id) FROM queries WHERE id > ?1 AND id < ?2",
            params![watermark, stop.unwrap_or(i64::MAX)],
            |row| row.get::<_, Option<i64>>(0),
        )
        .map_err(|error| StoreError::failed("looking for the end of a pass", &error))?
        .unwrap_or(watermark);
    // A pass that a 25th hour ended has rows behind it.
    let newest = Marks {
        rows: newest,
        counted,
    };
    Ok((hours, newest, stop.is_some() || counted_stop))
}

/// The run of the counted rows past `watermark`: the hours it adds to `hours` while they fit
/// `most`, the last counted row it reaches, and whether counted rows wait past it.
fn counted_run(
    connection: &Connection,
    watermark: i64,
    most: usize,
    hours: &mut Vec<i64>,
) -> Result<(i64, bool), StoreError> {
    let failed = |error: rusqlite::Error| StoreError::failed("looking for counts to fold", &error);
    let mut stop = None;
    {
        let mut statement = connection
            .prepare_cached(
                "SELECT hour, MIN(id) AS first FROM queries_counted
                 WHERE id > ?1 GROUP BY hour ORDER BY first LIMIT ?2",
            )
            .map_err(failed)?;
        let found = statement
            .query_map(
                params![watermark, i64::try_from(2 * most + 1).unwrap_or(i64::MAX)],
                |row| Ok((row.get::<_, i64>(0)?, row.get::<_, i64>(1)?)),
            )
            .map_err(failed)?;
        for row in found {
            let (hour, first) = row.map_err(failed)?;
            if hours.contains(&hour) {
                continue;
            }
            if hours.len() < most {
                hours.push(hour);
            } else {
                stop = Some(first);
                break;
            }
        }
    }
    let newest: Option<i64> = connection
        .query_row(
            "SELECT MAX(id) FROM queries_counted WHERE id > ?1 AND id < ?2",
            params![watermark, stop.unwrap_or(i64::MAX)],
            |row| row.get(0),
        )
        .map_err(failed)?;
    Ok((newest.unwrap_or(watermark), stop.is_some()))
}

/// How far the folding has read: the rows of `queries` and the counted rows of `queries_counted`,
/// each by its insertion order.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct Marks {
    pub(crate) rows: i64,
    pub(crate) counted: i64,
}

/// The two watermarks of the folding, 0 before the first pass.
pub(crate) fn marks_of(connection: &Connection) -> Result<Marks, StoreError> {
    let counted = connection
        .query_row(
            "SELECT counted_id FROM counted_watermark WHERE id = 1",
            [],
            |row| row.get(0),
        )
        .optional()
        .map_err(|error| StoreError::failed("reading the watermark of the counts", &error))?
        .unwrap_or(0);
    Ok(Marks {
        rows: watermark_of(connection)?,
        counted,
    })
}

/// The last row that the folding reached, 0 before the first pass.
pub(crate) fn watermark_of(connection: &Connection) -> Result<i64, StoreError> {
    // `folded_rowid` keeps the name it had before migration 10, and it names an `id` of
    // `queries`: the identifier that no row gets twice.
    connection
        .query_row(
            "SELECT folded_rowid FROM stats_watermark WHERE id = 1",
            [],
            |row| row.get(0),
        )
        .optional()
        .map(|watermark| watermark.unwrap_or(0))
        .map_err(|error| StoreError::failed("reading the stats watermark", &error))
}

/// Fold every hour past the watermark, pass after pass, inside the transaction of the caller.
///
/// For a redaction of `client`, which folds what waits before it clears the rows, so the counts
/// that it keeps hold every row that it clears. Before the first reload of the switches it
/// refuses rather than fold nothing, which kept no count of the rows that wait. The writer refuses
/// such a redaction before it begins, so this guards a call that does not pass through it.
pub(crate) fn fold_pending(connection: &Connection, privacy: &Switches) -> Result<(), StoreError> {
    if !privacy.known() {
        return Err(StoreError::PrivacyNotRead);
    }
    loop {
        let (hours, newest, more) = pending(connection, HOURS_PER_PASS)?;
        if hours.is_empty() {
            return Ok(());
        }
        fold_hours(connection, &hours, newest, privacy)?;
        if !more {
            return Ok(());
        }
    }
}

/// Rebuild each hour's buckets, and move the watermark. Inside a transaction.
///
/// One `Privacy` for the whole pass, so every hour of it follows the same switches.
pub(crate) fn fold_hours(
    connection: &Connection,
    hours: &[i64],
    newest: Marks,
    privacy: &Switches,
) -> Result<(), StoreError> {
    fold_hours_within(connection, hours, newest, privacy, &|_, _| Ok(()))
}

/// [`fold_hours`], where `room` decides whether what it read may be written.
fn fold_hours_within(
    connection: &Connection,
    hours: &[i64],
    newest: Marks,
    privacy: &Switches,
    room: FoldRoom<'_>,
) -> Result<(), StoreError> {
    let reading = privacy.reading();
    let folds = hours
        .iter()
        .map(|&hour| read_hour(connection, hour, reading))
        .collect::<Result<Vec<_>, _>>()?;
    room(connection, &folds)?;
    write_folds(connection, &folds, newest)
}

/// What the fold read of one hour: all that its write needs, from the rows and the counts of the
/// hour alone.
///
/// A pass holds one for each of its hours, at most [`HOURS_PER_PASS`], until it writes them. An
/// hour holds at most 3,053 rows: 1001 names, 1001 clients and 1001 blocked names with their
/// `other` rows, 33 record types and 17 response codes with theirs. So a pass holds at most
/// 24 x 3,053 rows, about 20 to 30 MB where every name is of the longest length.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum HourFold {
    /// An hour with no question, only dynamic updates. It has no bucket: a bucket of no queries
    /// would draw an hour of 0 µs on the latency chart. One that is there goes, and so do the
    /// lists of the hour, so a bucket always stands for the questions of its hour.
    Empty {
        hour: i64,
    },
    Counted(Box<Counted>),
}

impl HourFold {
    fn hour(&self) -> i64 {
        match self {
            Self::Empty { hour } => *hour,
            Self::Counted(counted) => counted.hour,
        }
    }

    /// The cells that the new rows of this hour take in their trees (`telemetry::admit`): a row of
    /// the counts for its bucket, its kept counts, each type and each code, and each key of a list
    /// in its table and in the index of its key.
    pub(crate) fn cells(&self, cells: &mut admit::Cells) {
        let Self::Counted(counted) = self else {
            return;
        };
        let mut listed = |keys: &mut dyn Iterator<Item = &str>| {
            keys.for_each(|key| cells.list_row(key.len() as u64));
        };
        if let Some(names) = &counted.names {
            listed(&mut names.domains.iter().map(|ranked| ranked.key.as_str()));
            listed(&mut names.blocked.iter().map(|ranked| ranked.key.as_str()));
        }
        if let Some(clients) = &counted.clients {
            listed(&mut clients.iter().map(|ranked| ranked.key.as_str()));
        }
        for _ in 0..2 + counted.types.len() + counted.codes.len() {
            cells.count_row();
        }
    }
}

/// The bound of the publication of `folds` in a store in memory: their new rows, and the rows of
/// their hours that the publication deletes, as they are in the store now.
pub(crate) fn fold_bound(connection: &Connection, folds: &[HourFold]) -> Result<u64, StoreError> {
    let mut new = admit::Cells::default();
    for fold in folds {
        fold.cells(&mut new);
    }
    let mut old = admit::Cells::default();
    for fold in folds {
        cells_of_hour(connection, fold.hour(), &mut old)?;
    }
    Ok(admit::publication_bound(new, old))
}

/// The cells that the rows of the fold of `hour` take in the store now: each key of its three
/// lists, and each row of its counts.
fn cells_of_hour(
    connection: &Connection,
    hour: i64,
    cells: &mut admit::Cells,
) -> Result<(), StoreError> {
    list_cells_of_hour(connection, hour, cells)?;
    for table in ["stats_hourly", "stats_kept", "stats_qtypes", "stats_rcodes"] {
        let count: i64 = connection
            .query_row(
                &format!("SELECT COUNT(*) FROM {table} WHERE hour = ?1"),
                [hour],
                |row| row.get(0),
            )
            .map_err(|error| StoreError::failed("measuring the rows of a fold", &error))?;
        for _ in 0..count {
            cells.count_row();
        }
    }
    Ok(())
}

/// The cells that the three lists of `hour` take in the store now, a key at a time.
pub(crate) fn list_cells_of_hour(
    connection: &Connection,
    hour: i64,
    cells: &mut admit::Cells,
) -> Result<(), StoreError> {
    let failed =
        |error: rusqlite::Error| StoreError::failed("measuring the lists of an hour", &error);
    for (table, key) in [
        ("stats_domains", "name"),
        ("stats_clients", "client"),
        ("stats_blocked", "name"),
    ] {
        let mut statement = connection
            .prepare_cached(&format!(
                "SELECT length(CAST({key} AS BLOB)) FROM {table} WHERE hour = ?1"
            ))
            .map_err(failed)?;
        let mut rows = statement.query([hour]).map_err(failed)?;
        while let Some(row) = rows.next().map_err(failed)? {
            cells.list_row(row.get::<_, i64>(0).map_err(failed)?.unsigned_abs());
        }
    }
    Ok(())
}

/// The counts and the lists of an hour with questions.
///
/// The switches that the hour was read with are the lists that it holds: `None` where a switch was
/// off, and the write then leaves those lists as they are, and the `devices` of the bucket with the
/// clients.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Counted {
    pub(crate) hour: i64,
    pub(crate) bucket: Bucket,
    /// The busiest names and the most blocked names, which follow `store_names`.
    pub(crate) names: Option<Names>,
    /// The busiest clients, which follow `store_clients`.
    pub(crate) clients: Option<Vec<Ranked>>,
    /// The types and the codes follow no switch, so every fold rebuilds them.
    pub(crate) types: Vec<Tallied>,
    pub(crate) codes: Vec<Tallied>,
}

/// The two lists of an hour that name what was asked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Names {
    pub(crate) domains: Vec<Ranked>,
    pub(crate) blocked: Vec<BlockedRanked>,
}

/// Read one hour for the fold. It writes nothing. It runs inside one read transaction with the
/// [`pending`] of its pass, and with the reads of the other hours of the pass, so the hours and the
/// watermark that the write moves to are of one state of the rows.
///
/// The top lists, and only for what is stored. A list built from older rows after the setting was
/// turned off would put back what the setting removed, so a switch that
/// is off reads no list, and the write leaves the list as it is.
pub(crate) fn read_hour(
    connection: &Connection,
    hour: i64,
    reading: Privacy,
) -> Result<HourFold, StoreError> {
    let bucket = bucket_of(connection, hour, reading)?;
    if bucket.queries == 0 {
        return Ok(HourFold::Empty { hour });
    }
    #[cfg(test)]
    folding_tests::held::stop(folding_tests::held::Stop::InHour);
    let names = match reading.store_names {
        true => Some(Names {
            domains: top_of(connection, hour, Top::Domains, reading)?,
            blocked: blocked_of(connection, hour, reading)?,
        }),
        false => None,
    };
    let clients = match reading.store_clients {
        true => Some(top_of(connection, hour, Top::Clients, reading)?),
        false => None,
    };
    Ok(HourFold::Counted(Box::new(Counted {
        hour,
        bucket,
        names,
        clients,
        types: tally_of(connection, hour, Tally::Types)?,
        codes: tally_of(connection, hour, Tally::Codes)?,
    })))
}

/// Write what the fold read of its hours, and move the watermark to `newest`, inside the
/// transaction of the caller. Each write of a list counts the pages that it takes and gives back.
pub(crate) fn write_folds(
    connection: &Connection,
    folds: &[HourFold],
    newest: Marks,
) -> Result<(), StoreError> {
    #[cfg(test)]
    if fail_a_fold::take() {
        return Err(StoreError::Failed {
            operation: "writing a fold",
            problem: String::from("the test failed it"),
        });
    }
    let mut pages = pages::ListPages::begin(connection)?;
    for fold in folds {
        match fold {
            // The hour is still in the pass, so the watermark below moves past its updates.
            HourFold::Empty { hour } => clear_hour(connection, *hour, &mut pages)?,
            HourFold::Counted(counted) => write_hour(connection, counted, &mut pages)?,
        }
    }
    pages.record(connection)?;
    connection
        .execute(
            "INSERT INTO stats_watermark (id, folded_rowid) VALUES (1, ?1)
             ON CONFLICT (id) DO UPDATE SET folded_rowid = excluded.folded_rowid",
            params![newest.rows],
        )
        .map_err(|error| StoreError::failed("moving the stats watermark", &error))?;
    connection
        .execute(
            "INSERT INTO counted_watermark (id, counted_id) VALUES (1, ?1)
             ON CONFLICT (id) DO UPDATE SET counted_id = excluded.counted_id",
            params![newest.counted],
        )
        .map_err(|error| StoreError::failed("moving the watermark of the counts", &error))?;
    Ok(())
}

/// Drop the bucket of an hour with no question, and its lists.
fn clear_hour(
    connection: &Connection,
    hour: i64,
    pages: &mut pages::ListPages,
) -> Result<(), StoreError> {
    let clear = |table: &str| {
        connection
            .execute(
                &format!("DELETE FROM {table} WHERE hour = ?1"),
                params![hour],
            )
            .map(drop)
            .map_err(|error| StoreError::failed("clearing an empty hour", &error))
    };
    for table in ["stats_hourly", "stats_kept", "stats_qtypes", "stats_rcodes"] {
        clear(table)?;
    }
    for table in share::LISTS {
        pages.measure(connection, || clear(table))?;
    }
    Ok(())
}

/// Write the bucket of an hour, its lists and its tallies.
fn write_hour(
    connection: &Connection,
    counted: &Counted,
    pages: &mut pages::ListPages,
) -> Result<(), StoreError> {
    let Counted { hour, bucket, .. } = counted;
    // `devices` with `store_clients` off keeps what the bucket holds, as a list of clients
    // does: the rows of the hour may name clients that the switch has turned off since.
    let parts = bucket.breakdown;
    connection
        .execute(
            "INSERT INTO stats_hourly
                 (hour, queries, blocked, cached, failed, p50_us, p95_us, p99_us, devices,
                  authoritative, forwarded, recursed, local, stale, synthesized, failures,
                  udp, tcp, tls, https, quic, bands, h3, one_in)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16,
                     ?17, ?18, ?19, ?20, ?21, ?23, ?24, ?25)
             ON CONFLICT (hour) DO UPDATE SET
                 queries = excluded.queries,
                 blocked = excluded.blocked,
                 cached = excluded.cached,
                 failed = excluded.failed,
                 p50_us = excluded.p50_us,
                 p95_us = excluded.p95_us,
                 p99_us = excluded.p99_us,
                 devices = CASE WHEN ?22 THEN excluded.devices ELSE devices END,
                 authoritative = excluded.authoritative,
                 forwarded = excluded.forwarded,
                 recursed = excluded.recursed,
                 local = excluded.local,
                 stale = excluded.stale,
                 synthesized = excluded.synthesized,
                 failures = excluded.failures,
                 udp = excluded.udp,
                 tcp = excluded.tcp,
                 tls = excluded.tls,
                 https = excluded.https,
                 quic = excluded.quic,
                 bands = excluded.bands,
                 h3 = excluded.h3,
                 one_in = excluded.one_in",
            params![
                hour,
                bucket.queries,
                bucket.blocked,
                bucket.cached,
                bucket.failed,
                bucket.p50_us,
                bucket.p95_us,
                bucket.p99_us,
                bucket.devices,
                parts.authoritative,
                parts.forwarded,
                parts.recursed,
                parts.local,
                parts.stale,
                parts.synthesized,
                parts.failures,
                parts.transports.udp,
                parts.transports.tcp,
                parts.transports.tls,
                parts.transports.https,
                parts.transports.quic,
                counted.clients.is_some(),
                bucket.bands.map(|bands| bands.encode()),
                parts.transports.h3,
                bucket.kept.stored(),
            ],
        )
        .map_err(|error| StoreError::failed("writing an hourly bucket", &error))?;
    #[cfg(test)]
    folding_tests::between_writes::run();

    // Each list counts the pages that it takes and gives back.
    if let Some(names) = &counted.names {
        pages.measure(connection, || {
            write_top(connection, *hour, Top::Domains, &names.domains)
        })?;
        pages.measure(connection, || {
            write_blocked(connection, *hour, &names.blocked)
        })?;
    }
    if let Some(list) = &counted.clients {
        pages.measure(connection, || {
            write_top(connection, *hour, Top::Clients, list)
        })?;
    }
    write_tally(connection, *hour, Tally::Types, &counted.types)?;
    write_tally(connection, *hour, Tally::Codes, &counted.codes)
}

/// Rebuild one hour's top list from the rows that `top_of` read.
fn write_top(
    connection: &Connection,
    hour: i64,
    which: Top,
    list: &[Ranked],
) -> Result<(), StoreError> {
    let (table, column) = which.table();

    // Rebuilt, not added to, so folding an hour twice writes the same rows. A key
    // that has left the top list has to go, or it stays for ever at its old count.
    connection
        .execute(
            &format!("DELETE FROM {table} WHERE hour = ?1"),
            params![hour],
        )
        .map_err(|error| StoreError::failed("clearing a top list", &error))?;
    let mut statement = connection
        .prepare(&format!(
            "INSERT INTO {table} (hour, {column}, queries, blocked) VALUES (?1, ?2, ?3, ?4)"
        ))
        .map_err(|error| StoreError::failed("writing a top list", &error))?;
    for ranked in list {
        statement
            .execute(params![hour, ranked.key, ranked.queries, ranked.blocked])
            .map_err(|error| StoreError::failed("writing a top list", &error))?;
    }
    Ok(())
}

/// Rebuild one hour's list of types or of codes from the rows that `tally_of` read. Rebuilt, not
/// added to, as a top list is, so folding an hour twice writes the same rows.
///
/// In place: a key that stays is updated where it is, a key that left is deleted, and a new key is
/// inserted. The current hour is written again at each pass of five minutes, and a delete and an
/// insert of the whole list left a hole of the old rows in each pass of these rowid tables. The
/// holes took about 330 bytes an hour more in the worst case, past the budget of the counts, a 24th
/// of `Retention::COUNTS_PER_DAY` (`budget_tests.rs`).
pub(crate) fn write_tally(
    connection: &Connection,
    hour: i64,
    which: Tally,
    list: &[Tallied],
) -> Result<(), StoreError> {
    const FAILED: &str = "writing the types or codes of an hour";
    let (table, column) = match which {
        Tally::Types => ("stats_qtypes", "qtype"),
        Tally::Codes => ("stats_rcodes", "rcode"),
    };
    let held: Vec<i64> = connection
        .prepare_cached(&format!("SELECT {column} FROM {table} WHERE hour = ?1"))
        .and_then(|mut statement| {
            statement
                .query_map(params![hour], |row| row.get(0))?
                .collect::<Result<_, _>>()
        })
        .map_err(|error| StoreError::failed(FAILED, &error))?;
    let mut gone = connection
        .prepare_cached(&format!(
            "DELETE FROM {table} WHERE hour = ?1 AND {column} = ?2"
        ))
        .map_err(|error| StoreError::failed(FAILED, &error))?;
    for key in held
        .iter()
        .filter(|key| !list.iter().any(|tallied| tallied.key == **key))
    {
        gone.execute(params![hour, key])
            .map_err(|error| StoreError::failed(FAILED, &error))?;
    }
    let mut statement = connection
        .prepare_cached(&format!(
            "INSERT INTO {table} (hour, {column}, queries) VALUES (?1, ?2, ?3)
             ON CONFLICT (hour, {column}) DO UPDATE SET queries = excluded.queries
             WHERE queries <> excluded.queries"
        ))
        .map_err(|error| StoreError::failed(FAILED, &error))?;
    for tallied in list {
        statement
            .execute(params![hour, tallied.key, tallied.queries])
            .map_err(|error| StoreError::failed(FAILED, &error))?;
    }
    Ok(())
}

/// Rebuild one hour's list of blocked names from the rows that `blocked_of` read, the same way.
fn write_blocked(
    connection: &Connection,
    hour: i64,
    list: &[BlockedRanked],
) -> Result<(), StoreError> {
    connection
        .execute("DELETE FROM stats_blocked WHERE hour = ?1", params![hour])
        .map_err(|error| StoreError::failed("clearing the blocked names of an hour", &error))?;
    let mut statement = connection
        .prepare("INSERT INTO stats_blocked (hour, name, blocked) VALUES (?1, ?2, ?3)")
        .map_err(|error| StoreError::failed("writing the blocked names of an hour", &error))?;
    for ranked in list {
        statement
            .execute(params![hour, ranked.key, ranked.blocked])
            .map_err(|error| StoreError::failed("writing the blocked names of an hour", &error))?;
    }
    Ok(())
}
