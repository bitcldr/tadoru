//! The hours of the rows that wait, as the fold and the room of a redaction take them
//! (`room/redaction.rs`). The figure reads the file and writes nothing, so these tests
//! change the rows by SQL where the writer would not write them.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};

use rusqlite::params;

use super::gate::{Reported, Room, TempApart};
use super::live_tests::{HOUR, Log, asked, log};
use super::redact_figure_tests::filled;
use super::redact_room_tests::{long_named, redact, root, sizes};
use super::room::redaction::tests::{
    BUDGET, WALK_BUDGET, WALK_ROWS, backlog_of, exact_figure, quick_figure, waiting_of,
};
use super::room::redaction::{Backlog, Figure, Waiting, needed};
use super::*;
use crate::QueryFacts;
use crate::fold::{HOURS_PER_PASS, aggregate, fold_hours, fold_pending, pending};
use crate::testing as t;

/// Fold every row that waits, pass after pass.
fn fold_all(log: &Log) {
    while aggregate(&log.writer, &log.privacy).unwrap().more {}
}

/// `many` questions in `hour`, one a millisecond.
fn in_hour(hour: i64, many: i64) -> Vec<QueryRow> {
    (0..many)
        .map(|row| asked(hour + row, 1, 1, 0, Source::Forwarded))
        .map(t::row)
        .collect()
}

/// A witness that review found: the first waiting row is in `HOUR`, and after the clock steps back
/// 10,001 more wait five hours before it. The fold rebuilds that hour, and its sort can take far
/// more than the hours around the first waiting row. With a temporary disk one byte short of the
/// exact figure, the redaction refuses and folds nothing; with the exact figure free, it clears.
/// Break: find the waiting hours as the range from the hour before the first waiting row, and the
/// quick figure fits the short disk, so the redaction clears.
#[test]
fn a_waiting_hour_before_the_first_counts_its_sort() {
    let mut log = filled(100);
    log.write(&in_hour(HOUR, 1));
    log.write(&in_hour(HOUR - 5 * HOUR_MS, 10_001));
    let (exact, _) = exact_figure(&log.writer, Column::Client, false);
    let state_root = root(&log);
    let _room = Room::report(&state_root, Reported::Free(u64::MAX)).unwrap();
    let elsewhere = tempfile::tempdir().unwrap();
    let watermark = log.watermark();
    {
        let _apart = TempApart::report(&state_root, elsewhere.path(), Some(exact.temp - 1));
        match redact(&mut log, Column::Client, false) {
            Err(StoreError::NoTempRoomToRedact { needed, .. }) => assert_eq!(needed, exact.temp),
            other => panic!("{other:?}"),
        }
    }
    assert_eq!(log.watermark(), watermark, "a refused redaction folded");
    let _apart = TempApart::report(&state_root, elsewhere.path(), Some(exact.temp));
    assert_eq!(redact(&mut log, Column::Client, false).unwrap(), 10_102);
}

/// Two logs with the same rows, whose five waiting rows are in four hours: in one the clock stepped
/// back between them, in the other it went on. The fold rebuilds four hours in each, once each, so
/// the quick figure of the fold is the same, and the backlog of each is four hours, four rebuilds
/// and five rows. Break: the range from the hour before the first waiting row, which counts two
/// hours where the clock stepped back and five where it went on. A second: count the waiting rows
/// as hours, and each backlog has five.
#[test]
fn the_waiting_hours_follow_the_rows_not_the_clock() {
    let fold_of = |steps: [i64; 5]| {
        let log = log();
        log.write(&in_hour(HOUR - 20 * HOUR_MS, 10));
        log.fold();
        for step in steps {
            log.write(&in_hour(HOUR + step * HOUR_MS, 1));
        }
        let backlog = backlog_of(&log.writer);
        assert_eq!(
            (backlog.hours, backlog.rebuilds, backlog.rows),
            (4, 4, 5),
            "{steps:?}"
        );
        quick_figure(&log.writer, Column::Client, false).fold
    };
    let back = fold_of([0, -5, -10, -15, 0]);
    let on = fold_of([0, 1, 2, 3, 0]);
    assert!(back > 0);
    assert_eq!(back, on);
}

/// The passes of the fold over the waiting rows of `log`, as `pending` cuts them, folded inside a
/// savepoint that is rolled back: how many times each hour is rebuilt.
fn passes(log: &Log) -> BTreeMap<i64, u64> {
    log.writer.execute_batch("SAVEPOINT passes").unwrap();
    let mut rebuilt = BTreeMap::new();
    loop {
        let (hours, newest, more) = pending(&log.writer, HOURS_PER_PASS).unwrap();
        for &hour in &hours {
            *rebuilt.entry(hour).or_insert(0u64) += 1;
        }
        if hours.is_empty() {
            break;
        }
        fold_hours(&log.writer, &hours, newest, &log.privacy).unwrap();
        if !more {
            break;
        }
    }
    log.writer
        .execute_batch("ROLLBACK TO passes; RELEASE passes")
        .unwrap();
    rebuilt
}

/// A small generator of numbers, so the cases are the same at each run.
struct Seeded(u64);

impl Seeded {
    fn below(&mut self, bound: u64) -> u64 {
        self.0 = self
            .0
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        (self.0 >> 33) % bound
    }
}

/// The time of the next waiting row: in the same hour, forward up to 30 hours, back up to 48, near
/// the start of 1970 where a machine with no clock on its board starts, or in an hour seen before.
fn next_time(seeded: &mut Seeded, at: i64, seen: &[i64]) -> i64 {
    let millis = |seeded: &mut Seeded, bound: u64| i64::try_from(seeded.below(bound)).unwrap();
    match seeded.below(10) {
        0..=5 => at + millis(seeded, 60_000),
        6 => at + (1 + millis(seeded, 30)) * HOUR_MS,
        7 => at - (1 + millis(seeded, 48)) * HOUR_MS,
        8 => millis(seeded, 10_000) - 5_000,
        _ => seen[usize::try_from(seeded.below(seen.len() as u64)).unwrap()],
    }
}

/// The walk follows the passes of the fold: over 100 seeded cases of waiting rows whose times go
/// on, step back, come back to an hour, or lie near 0, a question or an update, the walk finds each
/// hour that the passes of `pending` rebuild, as many times as they rebuild it, and every waiting
/// row; the backlog of the quick figure has those hours. Written under switches at random, the
/// quick figure is at least the exact one in the fold and its sorts. Breaks: take the hour with
/// `div_euclid` (the rows before 1970); cut a pass at 25 hours; count each hour once; leave the
/// sort of one hour out of the temporary files of the quick figure.
#[test]
fn the_walk_follows_the_passes_of_the_fold() {
    let mut seeded = Seeded(17);
    let mut repeated = 0;
    for case in 0..100 {
        let log = log();
        for back in 1..=3 {
            log.write(&in_hour(HOUR - back * HOUR_MS, 5));
        }
        log.fold();
        log.privacy.set(crate::Privacy {
            store_names: seeded.below(2) == 0,
            store_clients: seeded.below(2) == 0,
        });
        let many = 1 + seeded.below(300);
        let mut at = HOUR;
        let mut seen = vec![HOUR];
        let rows: Vec<QueryRow> = (0..many)
            .map(|_| {
                at = next_time(&mut seeded, at, &seen);
                seen.push(at);
                let row = asked(at, 1, 1, 0, Source::Forwarded);
                match seeded.below(4) {
                    0 => t::row(QueryFacts {
                        kind: Kind::Update,
                        ..row
                    }),
                    _ => t::row(row),
                }
            })
            .collect();
        log.write(&rows);
        let rebuilt = passes(&log);
        repeated += usize::from(rebuilt.values().any(|&times| times > 1));
        match waiting_of(&log.writer) {
            Waiting::Walked { rows, rebuilds } => {
                assert_eq!(rows, many, "case {case}");
                assert_eq!(rebuilds, rebuilt, "case {case}");
            }
            Waiting::Past => panic!("case {case}: {many} rows past the walk"),
        }
        let backlog = backlog_of(&log.writer);
        assert_eq!(backlog.hours, rebuilt.len() as u64, "case {case}");
        assert_eq!(
            backlog.rebuilds,
            rebuilt.values().sum::<u64>(),
            "case {case}"
        );
        let quick = quick_figure(&log.writer, Column::Client, false);
        let (exact, _) = exact_figure(&log.writer, Column::Client, false);
        assert!(quick.fold >= exact.fold, "case {case}: {quick:?} {exact:?}");
        assert!(quick.temp >= exact.temp, "case {case}: {quick:?} {exact:?}");
    }
    assert!(repeated > 0, "no case rebuilt an hour twice");
}

/// The hour of a row is the hour that `pending` gives it, by SQLite's own division, at the ends of
/// `i64` and around 0. Break: take the hour with `div_euclid`, and -1 is in the hour before 0.
#[test]
fn the_hour_of_a_row_is_the_hour_that_pending_gives() {
    let log = log();
    for at in [
        i64::MIN,
        -3_600_001,
        -3_600_000,
        -1,
        0,
        3_599_999,
        3_600_000,
        i64::MAX,
    ] {
        let sqlite: i64 = log
            .writer
            .query_row("SELECT ?1 / 3600000 * 3600000", params![at], |row| {
                row.get(0)
            })
            .unwrap();
        assert_eq!(hour_of(at), sqlite, "{at}");
    }
}

/// One row of a statement of `sql` with one parameter, the hour.
fn row_of<T: rusqlite::types::FromSql>(log: &Log, sql: &str, hour: i64) -> Vec<T> {
    let mut statement = log.writer.prepare(sql).unwrap();
    statement
        .query_map(params![hour], |row| row.get(0))
        .unwrap()
        .map(Result::unwrap)
        .collect()
}

/// Rows at the ends of `i64`, around 0 and in the last whole millisecond of the last hour go
/// through the write, both figures and a redaction of `client` with both switches on, with no
/// panic: the measure and the fold read the same rows of each hour. The row at `i64::MAX - 1` is
/// counted in its hour, with its percentiles, its lists and its tallies; the row at `i64::MAX` is
/// past the end of every hour. With the exact figure less one byte free, the redaction refuses.
/// Breaks: add `HOUR_MS` to the hour without saturation at any of the six reads of the fold, or in
/// the measure, and a debug build panics on the overflow.
#[test]
fn rows_at_the_ends_of_time_measure_and_fold() {
    let ends = |log: &Log| {
        log.write(
            &[i64::MIN, -1, 0, i64::MAX - 1, i64::MAX]
                .map(|at| t::row(asked(at, 1, 1, 0, Source::Forwarded))),
        );
    };
    let mut log = log();
    ends(&log);
    let quick = quick_figure(&log.writer, Column::Client, false);
    let (exact, _) = exact_figure(&log.writer, Column::Client, false);
    assert!(quick.fold > 0 && exact.fold > 0, "{quick:?} {exact:?}");
    let mut refused = super::live_tests::log();
    ends(&refused);
    {
        let _room =
            Room::report(&root(&refused), Reported::Free(needed(&exact, true) - 1)).unwrap();
        assert!(matches!(
            redact(&mut refused, Column::Client, false),
            Err(StoreError::NoRoomToRedact { .. })
        ));
    }
    let _room = Room::report(&root(&log), Reported::Free(u64::MAX)).unwrap();
    assert_eq!(redact(&mut log, Column::Client, false).unwrap(), 5);
    assert_eq!(log.watermark(), Some(5));
    let last = hour_of(i64::MAX - 1);
    assert_eq!(
        row_of::<i64>(
            &log,
            "SELECT queries FROM stats_hourly WHERE hour = ?1",
            last
        ),
        [1]
    );
    for percentile in ["p50_us", "p95_us", "p99_us"] {
        assert_eq!(
            row_of::<i64>(
                &log,
                &format!("SELECT {percentile} FROM stats_hourly WHERE hour = ?1"),
                last
            ),
            [100],
            "{percentile}"
        );
    }
    assert_eq!(
        row_of::<String>(&log, "SELECT name FROM stats_domains WHERE hour = ?1", last),
        ["host1.example."]
    );
    assert_eq!(
        row_of::<String>(
            &log,
            "SELECT client FROM stats_clients WHERE hour = ?1",
            last
        ),
        ["192.0.2.1"]
    );
    assert_eq!(
        row_of::<i64>(&log, "SELECT qtype FROM stats_qtypes WHERE hour = ?1", last),
        [1]
    );
    assert_eq!(
        row_of::<i64>(&log, "SELECT rcode FROM stats_rcodes WHERE hour = ?1", last),
        [0]
    );
}

/// Past the bound of the walk, the quick figure counts every hour that the rows can be in, by the
/// division of the fold, and the span of the identifiers as the waiting rows and their rebuilds:
/// rows at -3,600,000 and -1 are in two hours, the rows that went leave their identifiers in the
/// span, and with the exact measure out of its time the quick figure decides. Break: take the
/// hours of the shape with `div_euclid`, and the backlog has one hour.
#[test]
fn a_walk_past_its_bound_counts_from_the_ends_of_the_log() {
    let mut log = log();
    log.write(
        &(0..10)
            .map(|row| t::row(asked([-3_600_000, -1][row % 2], 1, 1, 0, Source::Forwarded)))
            .collect::<Vec<_>>(),
    );
    log.writer
        .execute("DELETE FROM queries WHERE id % 3 = 0", [])
        .unwrap();
    WALK_ROWS.with(|rows| rows.set(Some(4)));
    BUDGET.with(|budget| budget.set(Some(std::time::Duration::ZERO)));
    let backlog = backlog_of(&log.writer);
    let quick = quick_figure(&log.writer, Column::Client, false);
    let _room = Room::report(&root(&log), Reported::Free(needed(&quick, true) - 1)).unwrap();
    let refused = redact(&mut log, Column::Client, false);
    WALK_ROWS.with(|rows| rows.set(None));
    BUDGET.with(|budget| budget.set(None));
    assert_eq!(
        backlog,
        Backlog {
            rebuilds: 10,
            hours: 2,
            hour_rows: 10,
            rows: 10,
        }
    );
    match refused {
        Err(StoreError::NoRoomToRedact { needed: asked, .. }) => {
            assert_eq!(asked, needed(&quick, true));
        }
        other => panic!("{other:?}"),
    }
}

/// The walk ends at its bound and not one row before: 100 waiting rows with a bound of 100 are
/// walked, in two hours of 60 and 40 rows; one more is past the bound, and the quick figure counts
/// the 32 hours of the log, every row of it in one hour, and each waiting row as a rebuild. Breaks:
/// take the rows read before the bound as the backlog; stop one row early.
#[test]
fn the_bound_of_the_walk_is_exact() {
    let log = log();
    for back in 1..=30 {
        log.write(&in_hour(HOUR - back * HOUR_MS, 1));
    }
    fold_all(&log);
    log.write(&in_hour(HOUR, 60));
    log.write(&in_hour(HOUR + HOUR_MS, 40));
    WALK_ROWS.with(|rows| rows.set(Some(100)));
    let walked = backlog_of(&log.writer);
    log.write(&in_hour(HOUR + HOUR_MS + 40, 1));
    let past = backlog_of(&log.writer);
    WALK_ROWS.with(|rows| rows.set(None));
    assert_eq!(
        walked,
        Backlog {
            rebuilds: 2,
            hours: 2,
            hour_rows: 60,
            rows: 100,
        }
    );
    assert_eq!(
        past,
        Backlog {
            rebuilds: 101,
            hours: 32,
            hour_rows: 131,
            rows: 101,
        }
    );
}

/// The SQLite steps of the walk of `log`, at the bound set on this thread.
fn steps_of_the_walk(log: &mut Log) -> u64 {
    let counted = Arc::new(AtomicU64::new(0));
    let seen = Arc::clone(&counted);
    crate::guard::put_handler(&mut log.writer, 1, move || {
        seen.fetch_add(1, Ordering::SeqCst);
        false
    })
    .unwrap();
    waiting_of(&log.writer);
    log.writer
        .progress_handler(1, None::<fn() -> bool>)
        .unwrap();
    counted.load(Ordering::SeqCst)
}

/// The walk reads the waiting rows alone, and no more of them than its bound: ten waiting rows take
/// the same steps beside 100 folded rows as beside 20,000, and 20,000 waiting rows with a bound of
/// 100 take the steps of 100. Breaks: walk with no `LIMIT`; walk every row of the table; walk the
/// index of the time.
#[test]
fn the_walk_reads_no_more_than_its_bound() {
    let beside = |folded: i64| {
        let mut log = log();
        log.write(&in_hour(HOUR, folded));
        log.fold();
        log.write(&in_hour(HOUR + HOUR_MS, 10));
        steps_of_the_walk(&mut log)
    };
    let (few, many) = (beside(100), beside(20_000));
    assert!(
        many <= few + 50,
        "{few} steps beside 100 rows, {many} beside 20,000"
    );
    let waiting = |rows: i64| {
        let mut log = log();
        log.write(&in_hour(HOUR, rows));
        WALK_ROWS.with(|bound| bound.set(Some(100)));
        let steps = steps_of_the_walk(&mut log);
        WALK_ROWS.with(|bound| bound.set(None));
        steps
    };
    let (at_bound, past) = (waiting(100), waiting(20_000));
    assert!(
        past <= at_bound + 50,
        "{at_bound} steps for 100 rows, {past} for 20,000"
    );
}

/// The frames that the fold of the waiting rows of `log` commits, alone and with `ON`, under a
/// cache of 16 pages, and what the file grew by at the checkpoint after it.
fn fold_alone(log: &mut Log) -> (u64, u64) {
    room::checkpoint_now(&log.writer, &log.path);
    let (file, wal) = sizes(&log.path);
    {
        let mut redacting = scrub::Redacting::begin(&mut log.writer).unwrap();
        let writer = redacting.connection();
        writer.execute_batch("PRAGMA cache_size = 16").unwrap();
        writer.execute_batch("BEGIN IMMEDIATE").unwrap();
        fold_pending(writer, &log.privacy).unwrap();
        writer.execute_batch("COMMIT").unwrap();
    }
    let frames = sizes(&log.path).1.saturating_sub(wal);
    room::checkpoint_now(&log.writer, &log.path);
    (frames, sizes(&log.path).0.saturating_sub(file))
}

/// An hour that the fold rebuilds in two passes: 25 hours of long names, folded with the names off,
/// so their hours hold no list of names, then one row waiting in each and one more in the first,
/// with the names on, so the first comes back in the second pass and every hour gets new lists. The
/// file grows (the control), and the frames of the fold alone stay under the fold and the pointer
/// maps of each figure, and the growth of the file at the checkpoint under the growth of each
/// figure. Break: leave the lists that the fold writes out of the new pages of the exact figure,
/// and its growth is short of the file's. "Count each hour once" is caught by
/// `the_walk_follows_the_passes_of_the_fold` alone: SQLite rebuilds an hour in a later pass in the
/// pages that the earlier pass freed, so the file shows no extra page for it.
#[test]
fn a_fold_that_rebuilds_an_hour_twice_stays_under_its_figure() {
    let mut log = log();
    for hour in 0..25 {
        log.write(&long_named(HOUR - (40 - hour) * HOUR_MS, 200, 1000));
    }
    log.privacy.set(crate::Privacy {
        store_names: false,
        store_clients: true,
    });
    fold_all(&log);
    log.privacy.set(crate::Privacy::STORE_ALL);
    for hour in 0..25 {
        log.write(&in_hour(HOUR - (40 - hour) * HOUR_MS + 900_000, 1));
    }
    log.write(&in_hour(HOUR - 40 * HOUR_MS + 1_800_000, 1));
    let rebuilt = passes(&log);
    assert_eq!(rebuilt.get(&(HOUR - 40 * HOUR_MS)), Some(&2), "{rebuilt:?}");
    room::checkpoint_now(&log.writer, &log.path);
    let quick = quick_figure(&log.writer, Column::Client, false);
    let (exact, _) = exact_figure(&log.writer, Column::Client, false);
    let (frames, growth) = fold_alone(&mut log);
    assert!(growth > 0, "the fold did not grow the file");
    for figure in [quick, exact] {
        let Figure { fold, meta, .. } = figure;
        assert!(frames <= fold + meta, "{frames} frames, {figure:?}");
        assert!(
            growth <= figure.growth,
            "{growth} bytes of growth, {figure:?}"
        );
    }
}

/// Past its time, the walk of the quick figure counts every hour of the log, each waiting row as a
/// rebuild and every row in one hour, as past its bound of rows: ten waiting rows in two hours of a
/// log of 32 hours. Control: in its time, the walk finds the two hours. Break: walk with no
/// deadline, and the walk past its time finds the two hours.
#[test]
fn a_walk_past_its_time_counts_every_hour() {
    let log = log();
    for back in 1..=30 {
        log.write(&in_hour(HOUR - back * HOUR_MS, 1));
    }
    fold_all(&log);
    log.write(&in_hour(HOUR, 6));
    log.write(&in_hour(HOUR + HOUR_MS, 4));
    let walked = backlog_of(&log.writer);
    WALK_BUDGET.with(|budget| budget.set(Some(std::time::Duration::ZERO)));
    let late = backlog_of(&log.writer);
    WALK_BUDGET.with(|budget| budget.set(None));
    assert_eq!(
        walked,
        Backlog {
            rebuilds: 2,
            hours: 2,
            hour_rows: 6,
            rows: 10,
        }
    );
    assert_eq!(
        late,
        Backlog {
            rebuilds: 10,
            hours: 10,
            hour_rows: 40,
            rows: 10,
        }
    );
}

/// A walk that runs past its time while it reads never answers that it read every row: ten waiting
/// rows, and a deadline that passes after the first read, or after the read that finds no more
/// rows, end the walk out of time, which the quick figure takes as past its bound. Control: a
/// deadline that does not pass answers the ten rows. Breaks: check the deadline only every 1,024
/// rows, and the walk past its time after the first read answers the rows; check it only before
/// each read, and the walk past its time at the last read answers them.
#[test]
fn a_walk_that_runs_out_of_time_while_it_reads_is_past() {
    let log = log();
    log.write(&in_hour(HOUR, 10));
    // The deadline passes after the `n`th time that the walk asks for it.
    let walk_until = |n: u64| {
        let asked = std::cell::Cell::new(0u64);
        room::redaction::walk(&log.writer, Some(100), &|| {
            asked.set(asked.get() + 1);
            asked.get() > n
        })
    };
    let out_of_time = |n: u64| matches!(walk_until(n), Err(StoreError::Failed { .. }));
    assert!(out_of_time(1), "a deadline past after the first read");
    assert!(
        out_of_time(11),
        "a deadline past at the read that found no more rows"
    );
    assert!(matches!(
        walk_until(12),
        Ok(Waiting::Walked { rows: 10, .. })
    ));
}

/// The time of the quick figure of a redaction of `client` with `TADORU_WAITING_ROWS` rows waiting
/// (65,536 by default), each with a path of `TADORU_PATH_BYTES` bytes (3,000 by default), beside
/// `TADORU_FOLDED_ROWS` folded rows (100,000): the header, the walk and the probes, from a cold
/// cache of the file and again warm. A measure, not a bound.
/// `cargo test --release -p query-log --lib -- --ignored measure_the_quick_figure_of_a_redaction`
/// with `--nocapture`.
#[test]
#[ignore = "a measure, run by hand in release mode"]
fn measure_the_quick_figure_of_a_redaction() {
    let number = |name: &str, default: i64| {
        std::env::var(name)
            .ok()
            .and_then(|value| value.parse().ok())
            .unwrap_or(default)
    };
    let (waiting, path_bytes, folded) = (
        number("TADORU_WAITING_ROWS", 65_536),
        usize::try_from(number("TADORU_PATH_BYTES", 3_000)).unwrap(),
        number("TADORU_FOLDED_ROWS", 100_000),
    );
    let log = log();
    let rows = |first: i64, many: i64| -> Vec<QueryRow> {
        (0..many)
            .map(|row| {
                t::row(QueryFacts {
                    path: Some(format!(
                        r#"{{"steps":[{{"server":"192.0.2.53:53","name":"{}"}}]}}"#,
                        "p".repeat(path_bytes)
                    )),
                    ..asked(first + row * 10, 1, 1, 0, Source::Forwarded)
                })
            })
            .collect()
    };
    for chunk in 0..(folded + 9_999) / 10_000 {
        log.write(&rows(HOUR - 30 * HOUR_MS + chunk * 100_000, 10_000));
    }
    fold_all(&log);
    for chunk in 0..(waiting + 9_999) / 10_000 {
        log.write(&rows(
            HOUR + chunk * 100_000,
            10_000.min(waiting - chunk * 10_000),
        ));
    }
    room::checkpoint_now(&log.writer, &log.path);
    let file = std::fs::File::open(&log.path).unwrap();
    for pass in ["cold", "warm"] {
        if pass == "cold" {
            file.sync_all().unwrap();
            // rustix has no fadvise on macOS, so the cold pass there reads what the page cache
            // holds.
            #[cfg(any(target_os = "linux", target_os = "android"))]
            rustix::fs::fadvise(&file, 0, None, rustix::fs::Advice::DontNeed).unwrap();
        }
        let began = std::time::Instant::now();
        let figure = quick_figure(&log.writer, Column::Client, false);
        println!(
            "{pass}: {:?} for {waiting} waiting rows of {path_bytes}-byte paths beside {folded}, \
             {} bytes, figure {figure:?}",
            began.elapsed(),
            sizes(&log.path).0
        );
    }
}
