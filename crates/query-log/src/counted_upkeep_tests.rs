//! A sampled log over time: the writer's flushes, the prune, the runs that the prune keeps, the
//! redaction of `client`, and the step of version 21.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::atomic::AtomicU64;
use std::time::{Duration, Instant};

use rusqlite::params;
use tadoru_core::UnixMillis;

use super::counted::{Counts, flush, prune_by_age, prune_older_than_rows};
use super::live_tests::{HOUR, Log, log};
use super::*;
use crate::QueryFacts;
use crate::testing as t;

fn question(at: i64, transport: Transport) -> QueryFacts<'static> {
    QueryFacts {
        client: Some(IpAddr::from([192, 0, 2, 9])),
        name: Some(t::name("host.example.")),
        transport: Some(transport),
        elapsed: Duration::from_micros(100),
        ..t::facts(at, 1, 0, Source::Forwarded)
    }
}

fn count(at: i64, transport: Transport) -> QueryCount {
    QueryCount::new(&question(at, transport), Privacy::STORE_ALL)
}

fn flush_counts(log: &Log, counts: &[QueryCount]) {
    let mut map = Counts::default();
    for count in counts {
        map.add(count, Privacy::STORE_ALL);
    }
    flush(&log.writer, &map.take(), Privacy::STORE_ALL).unwrap();
}

fn counted_hours(connection: &Connection) -> Vec<i64> {
    let mut statement = connection
        .prepare("SELECT DISTINCT hour FROM queries_counted ORDER BY hour")
        .unwrap();
    statement
        .query_map([], |row| row.get(0))
        .unwrap()
        .map(Result::unwrap)
        .collect()
}

/// The prune by age keeps the counts of an hour while its cutoff is inside it, and takes them once
/// the cutoff passes its end. Break: compare the start of the hour to the cutoff, and the counts
/// of an hour that still holds rows go.
#[test]
fn the_prune_by_age_takes_the_counts_of_whole_hours() {
    let log = log();
    flush_counts(&log, &[count(HOUR + 5, Transport::Udp)]);
    prune_by_age(&log.writer, HOUR + HOUR_MS / 2, 10_000).unwrap();
    assert_eq!(counted_hours(&log.writer), [HOUR]);
    prune_by_age(&log.writer, HOUR + HOUR_MS, 10_000).unwrap();
    assert!(counted_hours(&log.writer).is_empty());
}

/// The prune by size takes the counts of the hours older than every row, oldest first, and keeps
/// the counts of an hour that holds a row. With no row left, the counts go oldest hour first.
/// Break: take the counts of the hour of the oldest row too, and its counts go before its rows.
#[test]
fn the_prune_by_size_takes_the_counts_older_than_every_row() {
    let log = log();
    let hours = [HOUR, HOUR + HOUR_MS, HOUR + 2 * HOUR_MS];
    flush_counts(&log, &hours.map(|hour| count(hour + 5, Transport::Udp)));
    log.write(&[t::row(question(HOUR + HOUR_MS + 9, Transport::Udp))]);
    while prune_older_than_rows(&log.writer, 100).unwrap() > 0 {}
    assert_eq!(counted_hours(&log.writer), hours[1..]);
    log.writer.execute_batch("DELETE FROM queries").unwrap();
    // Each counted hour holds 5 rows: how, code, type, transport and band.
    assert_eq!(prune_older_than_rows(&log.writer, 5).unwrap(), 5);
    assert_eq!(counted_hours(&log.writer), hours[2..]);
}

/// After the clock steps back, a row with a newer time and a smaller id keeps its weight once the
/// prune took the rows of the older time: the runs follow the smallest id that stays. Break:
/// follow the id of the newest row, and the run of the row that stays goes, so it weighs 1.
#[test]
fn a_run_stays_while_a_row_of_it_stays() {
    let log = log();
    let named = |at: i64, name: &str| QueryFacts {
        name: Some(t::name(name)),
        ..question(at, Transport::Udp)
    };
    // The first row, at a later time, kept one in 10. Then the clock steps back: a row of one in 1
    // at an earlier time, and one more after it.
    log.write(&[t::row(named(HOUR + 50, "kept.example.")).kept_one_in(OneIn::of(10))]);
    log.write(&[
        t::row(named(HOUR + 10, "gone.example.")).kept_one_in(OneIn::EVERY),
        t::row(named(HOUR + 60, "other.example.")).kept_one_in(OneIn::EVERY),
    ]);
    // The questions of the sample of 10 that no row holds.
    flush_counts(
        &log,
        &(0..9)
            .map(|at| count(HOUR + 100 + at, Transport::Udp))
            .collect::<Vec<_>>(),
    );
    // The prune by time takes the oldest time, which is not the oldest id.
    log.writer
        .execute("DELETE FROM queries WHERE at = ?1", [HOUR + 10])
        .unwrap();
    runs::prune(&log.writer).unwrap();
    log.fold();
    let top = log
        .reader
        .top_at(Top::Domains, HOUR, HOUR, 10, HOUR + 3 * HOUR_MS)
        .unwrap()
        .ranked;
    let of = |key: &str| top.iter().find(|r| r.key == key).map(|r| r.queries);
    assert_eq!(
        (of("kept.example."), of("other.example.")),
        (Some(10), Some(1))
    );
    let runs: i64 = log
        .writer
        .query_row("SELECT COUNT(*) FROM sample_runs", [], |row| row.get(0))
        .unwrap();
    assert_eq!(runs, 2, "the run of the row that stays went");
}

/// Wait for `done` to hold, for 30 s at most.
fn wait_until(what: &str, done: impl Fn() -> bool) {
    let stop = Instant::now() + Duration::from_secs(30);
    while !done() {
        assert!(Instant::now() < stop, "waited 30 s for {what}");
        std::thread::sleep(Duration::from_millis(50));
    }
}

fn counted_in(store: &TelemetryStore) -> i64 {
    let reader = store.reader().unwrap();
    reader
        .connection
        .query_row("SELECT COUNT(*) FROM queries_counted", [], |row| row.get(0))
        .unwrap()
}

/// The writer flushes a count by itself within about 5 s, with no other work, and a count that
/// waits at the stop is in the file after it. Break: drop the flush at the end of each turn of the
/// writer, and the first wait runs out.
#[test]
fn the_writer_flushes_its_counts_when_idle_and_at_the_stop() {
    let dir = tempfile::tempdir().unwrap();
    let telemetry = TelemetryStore::open(dir.path(), Retention::default()).unwrap();
    telemetry
        .store
        .reload(Retention::default(), Privacy::STORE_ALL);
    telemetry.log.count(count(HOUR, Transport::Udp));
    wait_until("the idle flush", || counted_in(&telemetry.store) > 0);
    telemetry.log.count(count(HOUR + HOUR_MS, Transport::Udp));
    drop(telemetry.writer);
    let again = TelemetryStore::open(dir.path(), Retention::default()).unwrap();
    assert_eq!(
        counted_in(&again.store),
        10,
        "5 counted rows of each of 2 hours: how, code, type, transport and band"
    );
}

fn transports_of(store: &TelemetryStore, hour: i64) -> Transports {
    store.reader().unwrap().hourly(hour, hour).unwrap()[0]
        .breakdown
        .unwrap()
        .transports
}

/// At one in 3, a redaction of `client` and a new fold of the hour keep the transports of before,
/// and no counted row holds a transport after it. An hour of counts alone keeps its transports
/// too. Break: leave the counted transports in place, and the fold counts them twice; leave the
/// hours of counts alone out of `keep_counts`, and that hour loses them.
#[test]
fn a_redaction_of_client_keeps_the_transports_of_the_counts() {
    let dir = tempfile::tempdir().unwrap();
    let telemetry = TelemetryStore::open(dir.path(), Retention::default()).unwrap();
    telemetry
        .store
        .reload(Retention::default(), Privacy::STORE_ALL);
    let next = HOUR + HOUR_MS;
    telemetry
        .log
        .record(t::row(question(HOUR + 1, Transport::Tcp)).kept_one_in(OneIn::of(3)));
    telemetry.log.count(count(HOUR + 2, Transport::Udp));
    telemetry.log.count(count(HOUR + 3, Transport::Https));
    telemetry.log.count(count(next + 1, Transport::Tls));
    telemetry.store.fold_now(&telemetry.log).unwrap();
    let before = (
        transports_of(&telemetry.store, HOUR),
        transports_of(&telemetry.store, next),
    );
    assert_eq!((before.0.tcp, before.0.udp, before.0.https), (1, 1, 1));
    assert_eq!(before.1.tls, 1);

    telemetry
        .log
        .redact(
            Column::Client,
            false,
            "a test",
            UnixMillis::new(HOUR + 2 * HOUR_MS),
        )
        .unwrap();
    // A new row in each hour makes the fold rebuild both from what is left.
    telemetry
        .log
        .record(t::row(question(HOUR + 4, Transport::Udp)).kept_one_in(OneIn::of(3)));
    telemetry.log.count(count(next + 2, Transport::Udp));
    telemetry.store.fold_now(&telemetry.log).unwrap();
    let after = (
        transports_of(&telemetry.store, HOUR),
        transports_of(&telemetry.store, next),
    );
    assert_eq!((after.0.tcp, after.0.udp, after.0.https), (1, 2, 1));
    assert_eq!((after.1.tls, after.1.udp), (1, 1));
    let reader = telemetry.store.reader().unwrap();
    let counted_transports: i64 = reader
        .connection
        .query_row(
            "SELECT COUNT(*) FROM queries_counted WHERE facet = 3 AND hour = ?1",
            [HOUR],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(counted_transports, 0);
}

/// The step of version 21 costs the same on a file of 100,000 rows as on an empty one: it adds
/// tables and changes none, so it reads no row. Break: add a column to `queries` in the step, and
/// the full file takes far more steps of the SQLite machine.
#[test]
fn the_step_of_version_21_does_not_read_the_rows() {
    let steps = |rows: i64| -> u64 {
        let dir = tempfile::tempdir().unwrap();
        let mut connection = open(
            &dir.path().join(FILE),
            Durability::Relaxed,
            &MIGRATIONS[..20],
        )
        .unwrap();
        connection.execute_batch("BEGIN").unwrap();
        for id in 1..=rows {
            connection
                .execute(
                    "INSERT INTO queries (id, at, name, qtype, rcode, answers, elapsed_us, source)
                     VALUES (?1, ?2, 'host.example.', 1, 0, 1, 10, 'forwarded')",
                    params![id, HOUR + id],
                )
                .unwrap();
        }
        connection.execute_batch("COMMIT").unwrap();
        let counted = Arc::new(AtomicU64::new(0));
        let counting = Arc::clone(&counted);
        connection
            .progress_handler(
                1,
                Some(move || {
                    counting.fetch_add(1, Ordering::Relaxed);
                    false
                }),
            )
            .unwrap();
        let step = MIGRATIONS
            .iter()
            .find(|migration| migration.version == 21)
            .unwrap();
        connection.execute_batch(step.statements).unwrap();
        counted.load(Ordering::Relaxed)
    };
    let (empty, full) = (steps(0), steps(100_000));
    assert_eq!(
        empty, full,
        "the step read rows: {empty} steps empty, {full} full"
    );
}
