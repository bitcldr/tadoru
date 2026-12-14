//! The counts of an hour stay within their budget: `Retention::COUNTS_PER_DAY` for the 24 hours of
//! a day, which `config` checks against a quarter of `retention_mib`.
//!
//! The worst hour of the store, built through the code that the fold writes with, on the harsh path
//! of the current hour, which the fold writes again every five minutes ([`PASSES`] times):
//!
//! - every count of the bucket starts at 1 and grows to the widest that the budget assumes, so each
//!   row and the blob of the bands grow across the widths of their integers;
//! - the record types and the response codes join over the passes, from one key to 32 and 16;
//! - at each pass one tail key leaves the list and another joins it, as a key that drops out of
//!   the top of an hour does;
//! - the hour gets a row of `stats_kept`, and the keys are the largest that a type and a code take.
//! - the hour gets a mark in `stats_sampled`, as an hour of a sampled log does.
//!
//! The types and the codes are tables without a rowid since migration 18, so a key that joins sits
//! by its hour, and no rowid grows: a store whose rowids passed 2^21 before the migration has none
//! after it, so that case of a rowid table does not arise. `stats_hourly` and `stats_kept` are keyed
//! by the hour, whose rowid is the hour in milliseconds, 6 bytes, as in every store. The measure is
//! of the pages that the trees of the four tables and their indexes take, as `dbstat` gives them:
//! the pages that the size of the store counts, with their unused room.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use rusqlite::params;

use super::live_tests::{HOUR, log};
use super::*;
use crate::fold::{Counted, HourFold, LARGEST_CODE, LARGEST_TYPE, Marks, write_folds};
use crate::kept::HourKept;

/// How many hours the measure writes.
const HOURS: i64 = 2000;

/// How many times each hour is written: one fold every five minutes of the hour.
const PASSES: i64 = 12;

/// The widest count that the budget assumes: an hour of fewer than 2^31 questions.
const WIDEST: i64 = (1 << 31) - 1;

/// The tables of the counts of an hour.
const COUNTS: [&str; 5] = [
    "stats_hourly",
    "stats_kept",
    "stats_qtypes",
    "stats_rcodes",
    "stats_sampled",
];

/// What the trees of [`COUNTS`] and their indexes take, in bytes of pages.
fn allocated(connection: &Connection) -> i64 {
    let tables = COUNTS.map(|table| format!("'{table}'")).join(", ");
    connection
        .query_row(
            &format!(
                "SELECT COALESCE(SUM(pgsize), 0) FROM dbstat
                 WHERE name IN (SELECT name FROM sqlite_schema WHERE tbl_name IN ({tables}))"
            ),
            [],
            |row| row.get(0),
        )
        .unwrap()
}

/// `widest` at pass `pass`: 1 at the first pass, `widest` at the last, and the steps between of the
/// same ratio, so a count passes each width of its integer on the way.
fn grown(widest: i64, pass: i64) -> i64 {
    if pass + 1 >= PASSES {
        return widest;
    }
    #[allow(
        clippy::cast_precision_loss,
        clippy::cast_possible_truncation,
        reason = "a growth curve of a test, of whole numbers far below 2^53 but the last"
    )]
    let value = (widest as f64).powf((pass as f64) / ((PASSES - 1) as f64)) as i64;
    value.clamp(1, widest)
}

/// The widest bands that an hour of fewer than 2^31 questions can keep, at pass `pass`: seven
/// counts of five bytes and 35 of four at the last pass, a blob of 176 bytes, from counts of 1.
fn widest_bands(pass: i64) -> bands::Bands {
    let mut counts = [grown(1 << 21, pass).unsigned_abs(); bands::BANDS];
    for count in counts.iter_mut().take(7) {
        *count = grown(1 << 28, pass).unsigned_abs();
    }
    bands::Bands::new(counts).unwrap()
}

/// A list of `full` keys down from `largest` at pass `pass`: the keys join from one at the first
/// pass to `full` at the last, and the last key of the list is a tail key of this pass alone, so
/// one key leaves and one joins at each pass. The remainder row comes last.
fn joining(largest: i64, full: usize, pass: i64) -> Vec<Tallied> {
    let full = i64::try_from(full).unwrap();
    let held = 1 + (full - 1) * pass / (PASSES - 1);
    let share = u64::try_from(grown(WIDEST, pass) / (full + 1))
        .unwrap()
        .max(1);
    let mut keys: Vec<i64> = (0..held - 1).map(|place| largest - place).collect();
    keys.push(largest - full - pass);
    keys.push(REMAINDER);
    keys.into_iter()
        .map(|key| Tallied {
            key,
            queries: share,
        })
        .collect()
}

/// The fold of `hour` at pass `pass` of [`PASSES`].
fn worst(hour: i64, pass: i64) -> HourFold {
    let wide = grown(WIDEST, pass);
    let part = wide.unsigned_abs();
    let bucket = Bucket {
        queries: wide,
        blocked: wide,
        cached: wide,
        failed: wide,
        p50_us: grown(i64::MAX, pass),
        p95_us: grown(i64::MAX, pass),
        p99_us: grown(i64::MAX, pass),
        devices: Some(wide),
        bands: Some(widest_bands(pass)),
        // The widest value of the column: an N of 1000 takes two octets, the sentinels one.
        kept: HourKept::Kept(Kept::OneIn(OneIn::of(1000))),
        breakdown: Breakdown {
            authoritative: part,
            forwarded: part,
            recursed: part,
            local: part,
            stale: part,
            synthesized: part,
            failures: part,
            transports: Transports {
                udp: part,
                tcp: part,
                tls: part,
                https: part,
                quic: part,
                h3: part,
            },
        },
    };
    HourFold::Counted(Box::new(Counted {
        hour,
        bucket,
        names: None,
        clients: None,
        types: joining(LARGEST_TYPE, TOP_TYPES_PER_HOUR, pass),
        codes: joining(LARGEST_CODE, TOP_CODES_PER_HOUR, pass),
    }))
}

/// The worst hour, written as the fold writes the current hour, with the mark of a sampled hour,
/// takes no more than its share of `COUNTS_PER_DAY`: 1,495 bytes, of which the mark takes 17, with
/// `one_in` of version 22 at its widest. A bucket takes 306 bytes of its leaf, within the 532 that
/// the room of a publication counts for a row of the counts with its cell.
/// Break: keep the types and the codes in rowid tables, as before migration 18, and the holes of
/// the keys that leave, the larger rowids of the keys that join and the index beside each table
/// took the hour to 2,842 bytes before the mark, past the budget. Without a rowid, a delete and an
/// insert of the whole list took 1,478 bytes before the mark too, so the rewrite in place is not
/// what holds the budget.
#[test]
fn the_counts_of_the_worst_hour_fit_the_budget() {
    assert_eq!(widest_bands(PASSES - 1).encode().len(), 176);
    assert_eq!(widest_bands(0).encode().len(), 1 + bands::BANDS);
    let log = log();
    let connection = &log.writer;
    // No flush of the 24,000 commits, which took most of the time of the test. The pages and the
    // checkpoints of the log stay the same, so what the measure counts stays the same too.
    connection
        .execute_batch("PRAGMA synchronous = OFF")
        .unwrap();
    let before = allocated(connection);
    for at in 0..HOURS {
        let hour = HOUR + at * HOUR_MS;
        for pass in 0..PASSES {
            connection.execute_batch("BEGIN IMMEDIATE").unwrap();
            write_folds(connection, &[worst(hour, pass)], Marks::default()).unwrap();
            connection.execute_batch("COMMIT").unwrap();
        }
        // What a redaction of `client` keeps of the hour, at the widest.
        connection
            .execute(
                "INSERT INTO stats_kept (hour, devices, udp, tcp, tls, https, quic, h3)
                 VALUES (?1, ?2, ?2, ?2, ?2, ?2, ?2, ?2)",
                params![hour, WIDEST],
            )
            .unwrap();
        // The mark of an hour that a sampled log kept one question in N of.
        connection
            .execute(
                "INSERT OR IGNORE INTO stats_sampled (hour) VALUES (?1)",
                [hour],
            )
            .unwrap();
    }
    let per_hour = (allocated(connection) - before) / HOURS;
    // Each cell of the leaves of `stats_hourly`, a bucket with `one_in` at its widest, fits the
    // bound of a row of the counts that the room of a publication counts.
    let (used, cells): (i64, i64) = connection
        .query_row(
            "SELECT SUM(pgsize - unused), SUM(ncell) FROM dbstat
              WHERE name = 'stats_hourly' AND pagetype = 'leaf'",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .unwrap();
    let per_cell = used / cells.max(1);
    let bound = i64::try_from(admit::COUNT_ROW + admit::CELL_HEAD).unwrap();
    println!("the worst hour takes {per_hour} bytes, and a bucket {per_cell} of a leaf");
    assert!(
        per_cell <= bound,
        "a bucket takes {per_cell} bytes, past the {bound} that the room counts"
    );
    let budget = i64::try_from(Retention::COUNTS_PER_DAY / 24).unwrap();
    assert!(
        per_hour <= budget,
        "the worst hour takes {per_hour} bytes, past the {budget} of COUNTS_PER_DAY / 24"
    );
}
