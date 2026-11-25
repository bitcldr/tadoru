//! A sampled log at its edges: the stop, the bound of a flush, failed batches and flushes, the runs
//! of a rolled-back batch, the mark of a sampled hour, the cost of the weights, and the step of
//! version 21 cut short.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::time::Duration;

use rand::rngs::StdRng;
use rand::{Rng, SeedableRng};

use super::counted::{Counts, flush, prune_by_age};
use super::live_tests::{HOUR, Log, log};
use super::*;
use crate::QueryFacts;
use crate::testing as t;

const LATER: i64 = HOUR + 3 * HOUR_MS;

fn question(at: i64, name: &str, source: Source) -> QueryFacts<'static> {
    QueryFacts {
        client: Some(IpAddr::from([192, 0, 2, 3])),
        name: Some(t::name(name)),
        transport: Some(Transport::Udp),
        elapsed: Duration::from_micros(100),
        ..t::facts(at, 1, 0, source)
    }
}

fn count(at: i64) -> QueryCount {
    QueryCount::new(
        &question(at, "x.example.", Source::Forwarded),
        Privacy::STORE_ALL,
    )
}

fn flush_counts(log: &Log, counts: &[QueryCount]) {
    let mut map = Counts::default();
    for count in counts {
        map.add(count, Privacy::STORE_ALL);
    }
    flush(&log.writer, &map.take(), Privacy::STORE_ALL).unwrap();
}

fn rows_of(connection: &Connection, table: &str) -> i64 {
    connection
        .query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |row| {
            row.get(0)
        })
        .unwrap()
}

fn opened(dir: &Path) -> Telemetry {
    let telemetry = TelemetryStore::open(dir, Retention::default()).unwrap();
    telemetry
        .store
        .reload(Retention::default(), Privacy::STORE_ALL);
    telemetry
}

/// The questions that the counted rows of the facet of how they were answered hold.
fn counted_questions(store: &TelemetryStore) -> i64 {
    store
        .reader()
        .unwrap()
        .connection
        .query_row(
            "SELECT COALESCE(SUM(count), 0) FROM queries_counted WHERE facet = 0",
            [],
            |row| row.get(0),
        )
        .unwrap()
}

/// The handle dropped with no stop asked, as the drop of a whole `Telemetry` drops it before its
/// writer: the writer sees the queue close and ends there, and still flushes the counts that wait,
/// within the 5 s before a flush is due. The test waits until the writer ended at the close, so the
/// stop that the drop of the writer asks for comes after it. Break: drop the flush before the
/// writer ends at a queue that closed, and the counts are gone.
#[test]
fn counts_that_wait_when_the_handle_closes_are_flushed() {
    let dir = tempfile::tempdir().unwrap();
    let Telemetry { log, store, writer } = opened(dir.path());
    for at in 0..3 {
        log.count(count(HOUR + at));
    }
    drop(log);
    let file = dir.path().join(FILE);
    let stop = std::time::Instant::now() + Duration::from_secs(30);
    while !counted::ended_at_close::has(&file) {
        assert!(
            std::time::Instant::now() < stop,
            "the writer did not end at the close in 30 s"
        );
        std::thread::sleep(Duration::from_millis(10));
    }
    drop(writer);
    drop(store);
    let again = TelemetryStore::open(dir.path(), Retention::default()).unwrap();
    assert_eq!(counted_questions(&again.store), 3);
}

/// Over random histories of flushes, the frames that each flush adds to the write-ahead log stay
/// within the bound of its flush: rare types written long ago sit on leaves of their own, and a
/// flush that adds to many of them touches a leaf for each. Break: bound a flush by a few hundred
/// octets a value, as the first version did, and a flush of rare values passes it.
#[test]
fn a_flush_stays_within_its_bound() {
    let log = log();
    log.writer
        .pragma_update(None, "wal_autocheckpoint", 0)
        .unwrap();
    let wal = PathBuf::from(format!("{}-wal", log.path.display()));
    let mut random = StdRng::seed_from_u64(42);
    for round in 0..40 {
        let mut map = Counts::default();
        let questions = random.random_range(1..600);
        for _ in 0..questions {
            let hour = HOUR + random.random_range(0..6) * HOUR_MS;
            let facts = QueryFacts {
                transport: Some(Transport::Udp),
                elapsed: Duration::from_micros(random.random_range(1..20_000_000)),
                ..t::facts(
                    hour + random.random_range(0..HOUR_MS),
                    random.random_range(1..400),
                    random.random_range(0..24),
                    Source::Forwarded,
                )
            };
            map.add(
                &QueryCount::new(&facts, Privacy::STORE_ALL),
                Privacy::STORE_ALL,
            );
        }
        let values = map.values() as u64;
        log.writer
            .query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |_| Ok(()))
            .unwrap();
        flush(&log.writer, &map.take(), Privacy::STORE_ALL).unwrap();
        let grown = std::fs::metadata(&wal).map_or(0, |metadata| metadata.len());
        assert!(
            grown <= admit::flush_bound(values),
            "round {round}: a flush of {values} values grew the log by {grown}, past {}",
            admit::flush_bound(values)
        );
    }
    // Rare values written long ago: 200 hours of 300 types each, then one count in each hour,
    // whose rows sit on leaves of their own, far apart.
    let hours: Vec<i64> = (0..200).map(|at| HOUR + (10 + at) * HOUR_MS).collect();
    for &hour in &hours {
        let mut map = Counts::default();
        for qtype in 1..=300 {
            let facts = QueryFacts {
                elapsed: Duration::from_micros(100),
                ..t::facts(hour, qtype, 0, Source::Forwarded)
            };
            map.add(
                &QueryCount::new(&facts, Privacy::STORE_ALL),
                Privacy::STORE_ALL,
            );
        }
        flush(&log.writer, &map.take(), Privacy::STORE_ALL).unwrap();
    }
    let mut map = Counts::default();
    for &hour in &hours {
        let facts = QueryFacts {
            elapsed: Duration::from_micros(100),
            ..t::facts(hour + 1, 7, 0, Source::Forwarded)
        };
        map.add(
            &QueryCount::new(&facts, Privacy::STORE_ALL),
            Privacy::STORE_ALL,
        );
    }
    let values = map.values() as u64;
    log.writer
        .query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |_| Ok(()))
        .unwrap();
    flush(&log.writer, &map.take(), Privacy::STORE_ALL).unwrap();
    let grown = std::fs::metadata(&wal).map_or(0, |metadata| metadata.len());
    assert!(
        grown <= admit::flush_bound(values),
        "a flush of {values} rare values grew the log by {grown}, past {}",
        admit::flush_bound(values)
    );
}

/// A batch that rolls back takes its run of N with it, and the next batch writes the run again,
/// as the file says no run yet. Break: take the N of the batch for the newest run in place of the
/// file, and the second batch writes none.
#[test]
fn a_rolled_back_batch_writes_its_run_again() {
    let log = log();
    let refused = HOUR + 2;
    log.writer
        .execute(
            &format!(
                "CREATE TRIGGER refuse BEFORE INSERT ON queries WHEN NEW.at = {refused}
                 BEGIN SELECT RAISE(ABORT, 'a test refuses the row'); END"
            ),
            [],
        )
        .unwrap();
    let kept =
        |at: i64| t::row(question(at, "a.example.", Source::Forwarded)).kept_one_in(OneIn::of(10));
    assert!(log.try_write(&[kept(HOUR + 1), kept(refused)]).is_err());
    assert_eq!(rows_of(&log.writer, "sample_runs"), 0);
    log.writer.execute_batch("DROP TRIGGER refuse").unwrap();
    log.write(&[kept(HOUR + 3)]);
    assert_eq!(rows_of(&log.writer, "sample_runs"), 1);
}

/// A batch that does not commit loses its rows, and only them: the counts of the same turn are
/// still flushed and folded, and the counter of losses holds the row alone. Break: drop the counts
/// that wait with a failed batch, and the hour holds no question.
#[test]
fn a_failed_batch_loses_its_rows_and_keeps_the_counts() {
    let dir = tempfile::tempdir().unwrap();
    let telemetry = opened(dir.path());
    let refused = HOUR + 1;
    Connection::open(dir.path().join(FILE))
        .unwrap()
        .execute(
            &format!(
                "CREATE TRIGGER refuse BEFORE INSERT ON queries WHEN NEW.at = {refused}
                 BEGIN SELECT RAISE(ABORT, 'a test refuses the row'); END"
            ),
            [],
        )
        .unwrap();
    telemetry
        .log
        .record(t::row(question(refused, "a.example.", Source::Forwarded)));
    for at in 0..3 {
        telemetry.log.count(count(HOUR + 10 + at));
    }
    telemetry.store.fold_now(&telemetry.log).unwrap();
    assert_eq!(telemetry.log.dropped_ever(), 1, "the row alone was lost");
    let hours = telemetry
        .store
        .reader()
        .unwrap()
        .hourly(HOUR, HOUR)
        .unwrap();
    assert_eq!(hours[0].queries, 3);
}

/// A flush that does not commit counts its questions lost. Break: let a failed flush count
/// nothing, and the counter holds 0.
#[test]
fn a_failed_flush_counts_its_questions_lost() {
    let dir = tempfile::tempdir().unwrap();
    let telemetry = opened(dir.path());
    Connection::open(dir.path().join(FILE))
        .unwrap()
        .execute_batch(
            "CREATE TRIGGER refuse BEFORE INSERT ON queries_counted
             BEGIN SELECT RAISE(ABORT, 'a test refuses the counts'); END",
        )
        .unwrap();
    telemetry.log.count(count(HOUR + 5));
    telemetry.log.count(count(HOUR + 9));
    telemetry.store.fold_now(&telemetry.log).unwrap();
    assert_eq!(telemetry.log.dropped_ever(), 2);
    assert_eq!(counted_questions(&telemetry.store), 0);
}

/// An hour with a row kept one in 2 and no count flushed yet is not exact, live and folded, and
/// stays so once its counted rows are pruned. Break: mark the hour only at a flush, and the hour
/// of one kept row reads exact.
#[test]
fn a_kept_row_alone_marks_its_hour_as_sampled() {
    let log = log();
    let blocked = question(HOUR + 1, "ads.example.", Source::Blocked);
    log.write(&[t::row(blocked).kept_one_in(OneIn::of(2))]);
    let live = log
        .reader
        .top_blocked_at(HOUR, HOUR, 10, HOUR + HOUR_MS / 2)
        .unwrap();
    assert!(!live.exact, "the live hour read exact");
    log.fold();
    let folded = log.reader.top_blocked_at(HOUR, HOUR, 10, LATER).unwrap();
    assert!(!folded.exact, "the folded hour read exact");
    flush_counts(
        &log,
        &[QueryCount::new(
            &question(HOUR + 2, "ads.example.", Source::Blocked),
            Privacy::STORE_ALL,
        )],
    );
    log.fold();
    log.writer
        .execute_batch("DELETE FROM queries_counted")
        .unwrap();
    let pruned = log.reader.top_blocked_at(HOUR, HOUR, 10, LATER).unwrap();
    assert!(!pruned.exact, "the hour read exact once its counts went");
}

/// The steps of SQLite of a top list over an hour of 200 updates more cost no more at one in 10
/// than at one in 1, beside the walk of the time index of the hour: the updates start no run, so
/// the weight is one number for the hour. Break: let a row with no N start a run, and each update
/// splits the runs, so each question reads its weight by a seek.
#[test]
fn the_weights_cost_nothing_for_each_update() {
    let steps = |updates: usize, n: u32| -> u64 {
        let mut log = log();
        let mut rows = Vec::new();
        for at in 0..20 {
            rows.push(
                t::row(question(HOUR + at * 2, "q.example.", Source::Forwarded))
                    .kept_one_in(OneIn::of(n)),
            );
            for update in 0..updates / 20 {
                rows.push(t::row(QueryFacts {
                    kind: Kind::Update,
                    ..question(
                        HOUR + at * 2 + 1,
                        &format!("u{update}.example."),
                        Source::Local,
                    )
                }));
            }
        }
        log.write(&rows);
        let counted = Arc::new(AtomicU64::new(0));
        let counting = Arc::clone(&counted);
        log.writer
            .progress_handler(
                1,
                Some(move || {
                    counting.fetch_add(1, Ordering::Relaxed);
                    false
                }),
            )
            .unwrap();
        top_of(&log.writer, HOUR, Top::Domains, Privacy::STORE_ALL).unwrap();
        counted.load(Ordering::Relaxed)
    };
    let every = steps(200, 1) - steps(0, 1);
    let sampled = steps(200, 10) - steps(0, 10);
    // At one in 10 the span of ids of the hour is read once more, which walks the updates once.
    assert!(
        sampled <= 2 * every + 64,
        "200 updates cost {sampled} steps at one in 10, and {every} at one in 1"
    );
}

/// Two keys of weight 10 each, in an hour of 10 questions: the second gets none and leaves the
/// list, so no hour names it. Break: keep a key cut to 0, and the list names `b.example.`.
#[test]
fn a_key_cut_to_no_question_leaves_the_list() {
    let log = log();
    log.write(&[
        t::row(question(HOUR + 1, "a.example.", Source::Forwarded)).kept_one_in(OneIn::of(10)),
        t::row(question(HOUR + 2, "b.example.", Source::Forwarded)).kept_one_in(OneIn::of(10)),
    ]);
    flush_counts(
        &log,
        &(0..8).map(|at| count(HOUR + 10 + at)).collect::<Vec<_>>(),
    );
    log.fold();
    let top = log
        .reader
        .top_at(Top::Domains, HOUR, HOUR, 10, LATER)
        .unwrap();
    let keys: Vec<(&str, u64)> = top
        .ranked
        .iter()
        .map(|r| (r.key.as_str(), r.queries))
        .collect();
    assert_eq!(keys, [("a.example.", 10)]);
}

/// A step of version 21 cut short, as by a crash, leaves the file at 20, and the next open makes
/// version 21 whole. Break: none in this crate; it holds the rule of `sqlite-base` that a step
/// commits whole or not at all.
#[test]
fn a_crash_in_the_step_of_version_21_leaves_a_store_that_opens() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join(FILE);
    drop(open(&path, Durability::Relaxed, &MIGRATIONS[..20]).unwrap());
    let cut = Connection::open(&path).unwrap();
    cut.execute_batch(
        "BEGIN;
         CREATE TABLE queries_counted (id INTEGER PRIMARY KEY AUTOINCREMENT, hour INTEGER) STRICT;",
    )
    .unwrap();
    drop(cut);
    assert_eq!(gate::version(dir.path()).unwrap(), 20);
    let telemetry = opened(dir.path());
    telemetry.log.count(count(HOUR));
    telemetry.store.fold_now(&telemetry.log).unwrap();
    assert_eq!(gate::version(dir.path()).unwrap(), 21);
    assert_eq!(counted_questions(&telemetry.store), 1);
}

/// The room of a redaction walks the counted rows that wait as the fold does: each run of ids of
/// one hour is a rebuild of it, so an hour whose counts came, then another hour's, then its own
/// again, counts twice. Break: count each hour of counts once, and hour A counts once.
#[test]
fn the_walk_of_a_redaction_counts_each_run_of_counted_ids() {
    let log = log();
    let next = HOUR + HOUR_MS;
    flush_counts(&log, &[count(HOUR + 1)]);
    flush_counts(&log, &[count(next + 1)]);
    // Another type, code and band, so the first rows of the hour keep their ids and the new ones
    // come after those of the next hour.
    let other = QueryFacts {
        elapsed: Duration::from_micros(5_000),
        ..t::facts(HOUR + 2, 28, 3, Source::Forwarded)
    };
    flush_counts(&log, &[QueryCount::new(&other, Privacy::STORE_ALL)]);
    let walked = room::redaction::walk(&log.writer, None, &|| false).unwrap();
    let room::redaction::Waiting::Walked { rebuilds, .. } = walked else {
        panic!("the walk did not end");
    };
    assert_eq!(rebuilds.get(&HOUR), Some(&2));
    assert_eq!(rebuilds.get(&next), Some(&1));
}

/// A flood of new types within one flush keeps the map at its cap of types for the hour, so the
/// bound of the flush stays small. Break: apply the cap only at the flush, and the map holds a
/// value for each type.
#[test]
fn the_map_holds_the_cap_of_types_of_an_hour() {
    let mut map = Counts::default();
    for qtype in 1..=2_000u16 {
        let facts = QueryFacts {
            elapsed: Duration::from_micros(100),
            ..t::facts(HOUR, qtype, 0, Source::Forwarded)
        };
        map.add(
            &QueryCount::new(&facts, Privacy::STORE_ALL),
            Privacy::STORE_ALL,
        );
    }
    // How, code, 256 types and the rest, and a band.
    assert!(map.values() <= 1 + 1 + 257 + 1, "{} values", map.values());
}

/// The prune by age keeps the counts of an hour while a row of it stays, though the cutoff passed
/// the hour: a prune of the rows that stopped early left them. Break: bound the delete by the
/// cutoff alone, and the counts go before their rows.
#[test]
fn the_prune_by_age_keeps_the_counts_while_a_row_of_their_hour_stays() {
    let log = log();
    log.write(&[t::row(question(HOUR + 10, "a.example.", Source::Forwarded))]);
    flush_counts(&log, &[count(HOUR + 20)]);
    prune_by_age(&log.writer, HOUR + 2 * HOUR_MS).unwrap();
    assert!(rows_of(&log.writer, "queries_counted") > 0);
    log.writer.execute_batch("DELETE FROM queries").unwrap();
    prune_by_age(&log.writer, HOUR + 2 * HOUR_MS).unwrap();
    assert_eq!(rows_of(&log.writer, "queries_counted"), 0);
}
