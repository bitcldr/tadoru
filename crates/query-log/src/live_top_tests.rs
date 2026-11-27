//! The live hours in `top` and `top-blocked`: the merge of the counted lists with the folded ones,
//! the switches, the live `exact`, and a purge that reaches a count in memory.
//! The harness of `live_tests.rs`.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use rand::rngs::StdRng;
use rand::{Rng, SeedableRng};
use rusqlite::params;
use tadoru_core::UnixMillis;

use super::live::HourState;
use super::live_tests::{EVERY, HOUR, Log, NOW, asked, log, log_with};
use super::*;
use crate::QueryFacts;
use crate::testing as t;

/// A question for `name` at `at` from `client`, answered by `source`.
fn named(at: i64, name: &str, client: u8, source: Source) -> QueryRow {
    t::row(QueryFacts {
        name: Some(t::name(name)),
        ..asked(at, client, 1, 0, source)
    })
}

/// A top list as key, questions and blocked questions.
fn top(
    log: &Log,
    which: Top,
    from: i64,
    to: i64,
    limit: usize,
    now: i64,
) -> Vec<(String, u64, u64)> {
    log.reader
        .top_at(which, from, to, limit, now)
        .unwrap()
        .ranked
        .into_iter()
        .map(|ranked| (ranked.key, ranked.queries, ranked.blocked))
        .collect()
}

/// The most blocked names as key and blocked questions, and `exact`. A list that misses names is
/// never exact.
fn blocked(log: &Log, from: i64, to: i64, now: i64) -> (Vec<(String, u64)>, bool) {
    let top = log.reader.top_blocked_at(from, to, 10, now).unwrap();
    assert!(!(top.names_missing && top.exact), "{top:?}");
    let names = top
        .names
        .into_iter()
        .map(|ranked| (ranked.key, ranked.blocked))
        .collect();
    (names, top.exact)
}

fn row(key: &str, queries: u64, blocked: u64) -> (String, u64, u64) {
    (key.to_owned(), queries, blocked)
}

fn name(key: &str, blocked: u64) -> (String, u64) {
    (key.to_owned(), blocked)
}

/// Rows of the hour of now, with no fold, are in both top lists and the blocked names. A fold then
/// gives the same answers. Read from a moment three hours on, the hour is no longer a clock hour,
/// and the same rows answer nothing, which is the control. Break: drop the live lists from the
/// statement of `top`, and the first read is empty.
#[test]
fn the_current_hour_is_in_the_top_lists() {
    let log = log();
    log.write(&[
        named(HOUR + 1, "a.example.", 1, Source::Forwarded),
        named(HOUR + 2, "a.example.", 1, Source::Blocked),
        named(HOUR + 3, "a.example.", 2, Source::Forwarded),
        named(HOUR + 4, "b.example.", 2, Source::Blocked),
    ]);
    let read = |now: i64| {
        (
            top(&log, Top::Domains, HOUR, HOUR, 10, now),
            top(&log, Top::Clients, HOUR, HOUR, 10, now),
            blocked(&log, HOUR, HOUR, now),
        )
    };
    let later = read(NOW + 3 * HOUR_MS);
    assert_eq!(later, (vec![], vec![], (vec![], true)), "control");

    let live = read(NOW);
    assert_eq!(
        live,
        (
            vec![row("a.example.", 3, 1), row("b.example.", 1, 1)],
            vec![row("192.0.2.1", 2, 1), row("192.0.2.2", 2, 1)],
            (vec![name("a.example.", 1), name("b.example.", 1)], true),
        )
    );
    log.fold();
    assert_eq!(read(NOW + 1), live, "the fold gives the same answers");
}

/// A live list replaces the folded list of its hour: one row folded, one more in the hour, and the
/// name counts 2, in `top` and in `top-blocked`. Break: keep the folded rows of the hour beside the
/// live list, in either statement, and the name counts 3.
#[test]
fn a_live_list_replaces_the_folded_list_of_its_hour() {
    let log = log();
    log.write(&[named(HOUR + 1, "a.example.", 1, Source::Blocked)]);
    log.fold();
    log.write(&[named(HOUR + 2, "a.example.", 1, Source::Blocked)]);
    assert_eq!(
        top(&log, Top::Domains, HOUR, HOUR, 10, NOW),
        [row("a.example.", 2, 2)]
    );
    assert_eq!(
        blocked(&log, HOUR, HOUR, NOW),
        (vec![name("a.example.", 2)], true)
    );
}

/// The limit holds after the merge: a name second in a folded hour that the live hour lifts is
/// first. Break: drop the live lists, and the name of the folded hour is first.
#[test]
fn the_limit_holds_after_the_merge() {
    let log = log();
    let old = HOUR - 3 * HOUR_MS;
    let mut rows: Vec<QueryRow> = (0..5)
        .map(|at| named(old + at, "b.example.", 1, Source::Forwarded))
        .collect();
    rows.extend((5..8).map(|at| named(old + at, "a.example.", 1, Source::Forwarded)));
    log.write(&rows);
    log.fold();
    let live: Vec<QueryRow> = (1..=4)
        .map(|at| named(HOUR + at, "a.example.", 1, Source::Forwarded))
        .collect();
    log.write(&live);
    assert_eq!(
        top(&log, Top::Domains, old, HOUR, 1, NOW),
        [row("a.example.", 7, 0), row(OTHER, 5, 0)]
    );
}

/// With `store_names` off, a live hour keeps the lists of names that the last fold left, as the
/// next fold does, and its `other` takes the new rows. A name written with the switch on after the
/// fold is not in the answer, and `exact` is false, as the folded list is short of the blocked
/// questions of the rows. The control with the switch on lists it, and leaves its count in `Live`.
/// The read after the switch comes a millisecond later, at the same watermark, so only the switches
/// in the key keep the count of the names from it. Break: let a live hour with no list replace its
/// folded list, and the folded name is gone. A second: judge the hour by its own list alone, and
/// `exact` is true. A third: leave the switches out of the key, and the read after the switch lists
/// the name.
#[test]
fn a_live_hour_keeps_its_folded_names_with_the_switch_off() {
    let log = log();
    log.write(&[named(HOUR + 1, "a.example.", 1, Source::Blocked)]);
    log.fold();
    log.write(&[named(HOUR + 2, "b.example.", 1, Source::Blocked)]);
    assert_eq!(
        top(&log, Top::Domains, HOUR, HOUR, 10, NOW),
        [row("a.example.", 1, 1), row("b.example.", 1, 1)],
        "control"
    );

    log.privacy.set(crate::Privacy {
        store_names: false,
        store_clients: true,
    });
    assert_eq!(
        top(&log, Top::Domains, HOUR, HOUR, 10, NOW + 1),
        [row("a.example.", 1, 1), row(OTHER, 1, 1)]
    );
    assert_eq!(
        blocked(&log, HOUR, HOUR, NOW + 1),
        (vec![name("a.example.", 1), name(OTHER, 1)], false)
    );
}

/// With `store_clients` off, a live hour keeps the list of clients that the last fold left, the
/// same way, though a count with the switch on is a millisecond old. Break: let a live hour with no
/// list replace its folded list, and the folded client is gone. A second: leave the switches out of
/// the key, and the read lists the new client.
#[test]
fn a_live_hour_keeps_its_folded_clients_with_the_switch_off() {
    let log = log();
    log.write(&[t::row(asked(HOUR + 1, 1, 1, 0, Source::Forwarded))]);
    log.fold();
    log.write(&[t::row(asked(HOUR + 2, 2, 1, 0, Source::Forwarded))]);
    assert_eq!(
        top(&log, Top::Clients, HOUR, HOUR, 10, NOW),
        [row("192.0.2.1", 1, 0), row("192.0.2.2", 1, 0)],
        "control"
    );
    log.privacy.set(crate::Privacy {
        store_names: true,
        store_clients: false,
    });
    assert_eq!(
        top(&log, Top::Clients, HOUR, HOUR, 10, NOW + 1),
        [row("192.0.2.1", 1, 0), row(OTHER, 1, 0)]
    );
}

/// `exact` of a live hour: 1200 blocked names in the hour, with no fold, is not exact, and 10 are.
/// A fold of every row keeps the 10 exact, as the hour is folded then and its list is whole.
/// Break: call every counted hour whole, and the 1200 are exact. A second: call a folded clock
/// hour not whole, and the 10 are not exact after the fold.
#[test]
fn exact_of_a_live_hour() {
    let names = |n: i64| -> Vec<QueryRow> {
        (0..n)
            .map(|at| named(HOUR + at, &format!("n{at}.example."), 1, Source::Blocked))
            .collect()
    };
    let many = log();
    many.write(&names(1200));
    assert!(!blocked(&many, HOUR, HOUR, NOW).1);

    let few = log();
    few.write(&names(10));
    let (listed, exact) = blocked(&few, HOUR, HOUR, NOW);
    assert!(exact);
    few.fold();
    assert_eq!(blocked(&few, HOUR, HOUR, NOW + 1), (listed, true));
}

/// A live hour past [`LIVE_ROWS`] answers its bucket, and is not exact, though its folded list is
/// whole. Break: judge the hour by its folded list alone, and it is exact.
#[test]
fn a_live_hour_past_the_bound_is_not_exact() {
    let log = log_with(Live::bounded(10));
    let rows: Vec<QueryRow> = (0..3)
        .map(|at| named(HOUR + at, &format!("n{at}.example."), 1, Source::Blocked))
        .collect();
    log.write(&rows);
    log.fold();
    let (listed, exact) = blocked(&log, HOUR, HOUR, NOW);
    assert!(exact, "control: the folded list is whole");
    let more: Vec<QueryRow> = (10..18)
        .map(|at| named(HOUR + at, "late.example.", 1, Source::Blocked))
        .collect();
    log.write(&more);
    assert_eq!(blocked(&log, HOUR, HOUR, NOW + EVERY), (listed, false));
}

/// An hour past the bound that the folding has reached keeps the folded rule, though more rows wait
/// in another hour than one walk of the bound reads: 11 folded rows of one blocked name with a
/// bound of 10, and 11 rows waiting in an older hour, read exact. So does the hour where the writer
/// wrote down a row of it that the snapshot does not hold yet. Break: answer the hour as one that
/// waits wherever the walk cannot settle it, and it is not exact. A second: take a run that the
/// writer wrote down as a row that waits, and the second read is not exact.
#[test]
fn a_folded_hour_past_the_bound_is_exact() {
    let log = log_with(Live::bounded(10));
    let before = HOUR - HOUR_MS;
    let rows = |start: i64| -> Vec<QueryRow> {
        (0..11)
            .map(|at| named(start + at, "a.example.", 1, Source::Blocked))
            .collect()
    };
    log.write(&rows(before + 1));
    log.fold();
    log.write(&rows(HOUR - 5 * HOUR_MS));
    assert_eq!(
        blocked(&log, before, before, NOW),
        (vec![name("a.example.", 11)], true)
    );
    log.live.wrote(before, 23);
    assert_eq!(
        blocked(&log, before, before, NOW + EVERY),
        (vec![name("a.example.", 11)], true)
    );
}

/// What the live read answers is what the fold then writes. 200 rounds of random rows over three
/// hours, folded, then random switches and more rows in the two clock hours. `hourly`, both top
/// lists and the blocked names before the fold equal those after it, `exact` too. `counting` is
/// left out, as the hour before the hour of now ends it at the fold. Each round is three hours
/// after the one before, in one file. Break: keep the folded rows of a live hour beside its live
/// list, and a round differs.
#[test]
fn a_live_read_answers_what_the_fold_then_writes() {
    let mut rng = StdRng::seed_from_u64(350);
    let random = |rng: &mut StdRng, hour: i64| {
        let source = match rng.random_bool(0.3) {
            true => Source::Blocked,
            false => Source::Forwarded,
        };
        let at = hour + rng.random_range(0..HOUR_MS);
        let name = format!("n{}.example.", rng.random_range(0..6));
        named(at, &name, rng.random_range(1..5), source)
    };
    let log = log();
    for round in 0..200 {
        let base = HOUR + round * 3 * HOUR_MS;
        let hours = [base - 2 * HOUR_MS, base - HOUR_MS, base];
        let now = base + HOUR_MS / 2;
        log.privacy.set(crate::Privacy::STORE_ALL);
        let older: Vec<QueryRow> = (0..rng.random_range(0..20))
            .map(|_| {
                let hour = hours[rng.random_range(0..3)];
                random(&mut rng, hour)
            })
            .collect();
        log.write(&older);
        log.fold();
        log.privacy.set(crate::Privacy {
            store_names: rng.random_bool(0.5),
            store_clients: rng.random_bool(0.5),
        });
        let newer: Vec<QueryRow> = (0..rng.random_range(0..20))
            .map(|_| {
                let hour = hours[rng.random_range(1..3)];
                random(&mut rng, hour)
            })
            .collect();
        log.write(&newer);

        let read = |now: i64| {
            let hourly: Vec<Hourly> = log
                .reader
                .hourly_at(hours[0], base, now)
                .unwrap()
                .into_iter()
                .map(|hour| Hourly {
                    counting: false,
                    ..hour
                })
                .collect();
            (
                hourly,
                top(&log, Top::Domains, hours[0], base, 3, now),
                top(&log, Top::Clients, hours[0], base, 3, now),
                blocked(&log, hours[0], base, now),
            )
        };
        let live = read(now);
        log.fold();
        assert_eq!(read(now + EVERY), live, "round {round}");
    }
}

/// Wait for the writer to have written `count` rows, ten seconds at most.
fn wait_for_rows(store: &TelemetryStore, count: u64) {
    let stop = Instant::now() + Duration::from_secs(10);
    while store.reader().unwrap().count().unwrap() < count {
        assert!(Instant::now() < stop, "waited ten seconds for {count} rows");
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// A purge reaches the live read at once, through the writer thread and the real clock. The live
/// hour is filled, `top` and `top-blocked` are read so that the count in memory holds the name,
/// `name` is purged, and a read within [`LIVE_EVERY`] holds no name. Then `client` is purged, and
/// a read holds neither. The control with no purge still lists both. The writer folds once after
/// its start, so a round whose row it folded before the read drops the count and writes another.
/// Break: void neither in the writer nor in `QueryLog::redact`, and the name comes back from
/// memory.
#[test]
fn a_purge_reaches_the_live_read_at_once() {
    for purge in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let telemetry = TelemetryStore::open(dir.path(), Retention::default()).unwrap();
        telemetry
            .store
            .reload(Retention::default(), crate::Privacy::STORE_ALL);
        let read = |now: i64| {
            let reader = telemetry.store.reader().unwrap();
            let (from, to) = (now - 2 * HOUR_MS, now + HOUR_MS);
            let domains = reader.top(Top::Domains, from, to, 10).unwrap().ranked;
            let clients = reader.top(Top::Clients, from, to, 10).unwrap().ranked;
            let blocked = reader.top_blocked(from, to, 10).unwrap();
            let named = domains
                .iter()
                .any(|ranked| ranked.key.starts_with("secret"))
                || blocked
                    .names
                    .iter()
                    .any(|ranked| ranked.key.starts_with("secret"));
            let addressed = clients.iter().any(|ranked| ranked.key == "192.0.2.7");
            (named, addressed)
        };
        let held = || {
            let counted = telemetry.store.live.held().and_then(|held| held.upgrade());
            counted.is_some_and(|counted| {
                counted.hours.iter().any(|hour| match &hour.state {
                    HourState::Counted(count) => count
                        .domains
                        .iter()
                        .flatten()
                        .any(|ranked| ranked.key.starts_with("secret")),
                    HourState::Folded | HourState::Uncounted => false,
                })
            })
        };
        let mut rows = 0;
        let now = loop {
            rows += 1;
            assert!(rows <= 3, "the writer folded every row before the read");
            let now = now_millis();
            telemetry.log.record(named(
                now,
                &format!("secret{rows}.example."),
                7,
                Source::Blocked,
            ));
            wait_for_rows(&telemetry.store, rows);
            assert_eq!(read(now), (true, true), "control: the rows are listed");
            if held() {
                break now;
            }
            // The count of the folded row would answer the next round for ten seconds.
            telemetry.store.live.void();
        };

        // The name first, and a read before the purge of the client: that one folds first, so
        // the watermark moves and the count goes with it, epoch or not.
        if purge {
            telemetry
                .log
                .redact(Column::Name, true, "alice", UnixMillis::new(now))
                .unwrap();
        }
        assert_eq!(read(now_millis()), (!purge, true), "purge {purge}, name");
        if purge {
            telemetry
                .log
                .redact(Column::Client, true, "alice", UnixMillis::new(now))
                .unwrap();
        }
        assert_eq!(
            read(now_millis()),
            (!purge, !purge),
            "purge {purge}, client"
        );
    }
}

/// The time of one count of the two clock hours, each with `TADORU_LIVE_ROWS` rows, `LIVE_ROWS`
/// by default: 2000 names, 50 clients, a fifth of the rows blocked. Ignored, because it measures:
/// `cargo test --release -p query-log --lib -- --ignored the_time_of_one_count --nocapture`.
#[test]
#[ignore = "a measure, run by hand in release mode"]
fn the_time_of_one_count() {
    let rows: i64 = std::env::var("TADORU_LIVE_ROWS")
        .ok()
        .and_then(|rows| rows.parse().ok())
        .unwrap_or(i64::try_from(LIVE_ROWS).unwrap());
    let log = log_with(Live::bounded(usize::try_from(rows).unwrap()));
    for hour in [HOUR - HOUR_MS, HOUR] {
        log.writer
            .execute(
                "WITH RECURSIVE n(i) AS (SELECT 0 UNION ALL SELECT i + 1 FROM n WHERE i < ?2 - 1)
                 INSERT INTO queries (at, client, name, qtype, rcode, answers, elapsed_us, source,
                                      kind, transport)
                 SELECT ?1 + i * 3600000 / ?2, unhex(printf('c00002%02x', i % 50)), 'n' || (i % 2000) || '.example.',
                        1 + i % 3, 0, 1, i % 5000,
                        CASE WHEN i % 5 = 0 THEN 'blocked' ELSE 'forwarded' END, 'query', 'udp'
                 FROM n",
                params![hour, rows],
            )
            .unwrap();
    }
    let started = Instant::now();
    let top = log
        .reader
        .top_at(Top::Domains, HOUR - HOUR_MS, HOUR, 10, NOW)
        .unwrap()
        .ranked;
    let took = started.elapsed();
    assert_eq!(log.live.counts(), 1);
    let first = top.iter().find(|ranked| ranked.key == "n0.example.");
    assert_eq!(
        first.map(|ranked| ranked.queries),
        Some(u64::try_from(2 * ((rows + 1999) / 2000)).unwrap()),
        "control: both hours were counted"
    );
    println!("one count of two hours of {rows} rows: {took:?}");
}
