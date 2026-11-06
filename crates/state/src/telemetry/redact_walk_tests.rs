//! The hours of the rows that wait, as the fold and the room of a redaction take them
//! (`telemetry/room/redaction.rs`, ADR-333, reviews RC-R3-001 and RG-P-008). The figure reads the
//! file and writes nothing, so these tests change the rows by SQL where the writer would not write
//! them.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use super::gate::{Reported, Room};
use super::live_tests::{Log, asked, log};
use super::redact_room_tests::{redact, root};
use super::room::redaction::needed;
use super::room::redaction::tests::{exact_figure, quick_figure};
use super::*;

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
/// the measure, and a debug build panics on the overflow (review RG-P-008, RG-003).
#[test]
fn rows_at_the_ends_of_time_measure_and_fold() {
    let ends = |log: &Log| {
        log.write(
            &[i64::MIN, -1, 0, i64::MAX - 1, i64::MAX]
                .map(|at| asked(at, 1, 1, 0, Source::Forwarded)),
        );
    };
    let log = log();
    ends(&log);
    let quick = quick_figure(&log.writer, Column::Client, false, &log.privacy);
    let (exact, _) = exact_figure(&log.writer, Column::Client, false, &log.privacy);
    assert!(quick.fold > 0 && exact.fold > 0, "{quick:?} {exact:?}");
    let refused = super::live_tests::log();
    ends(&refused);
    {
        let _room =
            Room::report(&root(&refused), Reported::Free(needed(&exact, true) - 1)).unwrap();
        assert!(matches!(
            redact(&refused, Column::Client, false),
            Err(StoreError::NoRoomToRedact { .. })
        ));
    }
    let _room = Room::report(&root(&log), Reported::Free(u64::MAX)).unwrap();
    assert_eq!(redact(&log, Column::Client, false).unwrap(), 5);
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
