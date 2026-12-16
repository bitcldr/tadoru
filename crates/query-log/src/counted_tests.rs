//! A sampled log: the questions kept as rows, the counts of the others, and what the statistics
//! read of both.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::time::Duration;

use rand::rngs::StdRng;
use rand::{Rng, SeedableRng};

use super::counted::{Counts, flush};
use super::hour::hand_out;
use super::live_tests::{HOUR, Log, log};
use super::*;
use crate::QueryFacts;
use crate::fold::aggregate;
use crate::testing as t;

/// A moment two hours past [`HOUR`], so no hour of these tests is a clock hour.
const LATER: i64 = HOUR + 3 * HOUR_MS;

/// One question of the hour, with the fields that the counts read.
fn question(
    at: i64,
    source: Source,
    rcode: u16,
    qtype: u16,
    transport: Transport,
    elapsed_us: u64,
) -> QueryFacts<'static> {
    QueryFacts {
        client: Some(IpAddr::from([192, 0, 2, 1])),
        name: Some(t::name("host.example.")),
        transport: Some(transport),
        authoritative: Some(source == Source::Local),
        elapsed: Duration::from_micros(elapsed_us),
        ..t::facts(at, qtype, rcode, source)
    }
}

/// Ten fixed questions of one hour, of every source and of five transports. By hand: 2 blocked,
/// 2 from the cache, 1 SERVFAIL, 1 failure, 1 answered by a zone with the AA bit.
fn ten() -> Vec<QueryFacts<'static>> {
    use Source::*;
    use Transport::*;
    vec![
        question(HOUR + 1, Forwarded, 0, 1, Udp, 100),
        question(HOUR + 2, Cache, 0, 1, Udp, 50),
        question(HOUR + 3, Blocked, 3, 1, Tcp, 30),
        question(HOUR + 4, Forwarded, 2, 28, Udp, 5_000),
        question(HOUR + 5, Local, 0, 6, Tls, 200),
        question(HOUR + 6, Recursed, 0, 15, Https, 2_000),
        question(HOUR + 7, Cache, 3, 28, Udp, 40),
        question(HOUR + 8, Stale, 0, 1, Quic, 300),
        question(HOUR + 9, Synthesized, 3, 1, Http3, 60),
        question(HOUR + 10, Blocked, 5, 1, Udp, 20),
    ]
}

/// Flush `counts` into the store of `log`, as the writer does.
fn flush_counts(log: &Log, counts: &[QueryCount]) {
    let mut map = Counts::default();
    for count in counts {
        map.add(count, Privacy::STORE_ALL);
    }
    flush(&log.writer, &map.take(), Privacy::STORE_ALL).unwrap();
}

/// The ten questions into `log`, keeping the 1st, 4th, 7th and 10th as rows of one in `n`, and
/// counting the others. With `n` = 1 every one is a row.
fn sampled(log: &Log, n: u32) {
    let mut rows = Vec::new();
    let mut counts = Vec::new();
    for (index, facts) in ten().into_iter().enumerate() {
        if n == 1 || index % 3 == 0 {
            rows.push(t::row(facts).kept_one_in(OneIn::of(n)));
        } else {
            counts.push(QueryCount::new(&facts, Privacy::STORE_ALL));
        }
    }
    log.write(&rows);
    flush_counts(log, &counts);
}

/// The figures of an hour that the counts keep exact: its counts, its breakdown, its tallies.
type Exact = (
    u64,
    u64,
    u64,
    u64,
    Option<Breakdown>,
    Option<Vec<Tallied>>,
    Option<Vec<Tallied>>,
);

fn exact_figures(hour: &Hourly) -> Exact {
    (
        hour.queries,
        hour.blocked,
        hour.cached,
        hour.failed,
        hour.breakdown,
        hour.qtypes.clone(),
        hour.rcodes.clone(),
    )
}

fn count_rows(log: &Log, table: &str) -> i64 {
    log.writer
        .query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |row| {
            row.get(0)
        })
        .unwrap()
}

/// The statistics count every question, sampled or not: ten questions as 4 rows and 6 counts give
/// the counts, the breakdown, the transports, the types, the codes and the bands of time of the
/// same ten as rows, which are written out by hand here. The live read before the fold says the
/// same as the fold. Break: leave the counts out of `bucket_of`, and the sampled hour holds 4
/// questions; leave them out of `tally_of`, and its types sum to 4.
#[test]
fn the_statistics_count_every_question_sampled_or_not() {
    let rows = log();
    sampled(&rows, 1);
    let mixed = log();
    sampled(&mixed, 3);
    assert_eq!(count_rows(&mixed, "queries"), 4);

    // Live first: the hour is a clock hour, counted from its rows and its counts.
    let now = HOUR + HOUR_MS / 2;
    let live = mixed.reader.hourly_at(HOUR, HOUR, now).unwrap();
    rows.fold();
    mixed.fold();
    let whole = rows.reader.hourly_at(HOUR, HOUR, LATER).unwrap();
    let folded = mixed.reader.hourly_at(HOUR, HOUR, LATER).unwrap();

    let expected = (
        10,
        2,
        2,
        1,
        Some(Breakdown {
            authoritative: 1,
            forwarded: 2,
            recursed: 1,
            local: 1,
            stale: 1,
            synthesized: 1,
            failures: 1,
            transports: Transports {
                udp: 5,
                tcp: 1,
                tls: 1,
                https: 1,
                quic: 1,
                h3: 1,
            },
        }),
        Some(vec![
            Tallied { key: 1, queries: 6 },
            Tallied {
                key: 28,
                queries: 2,
            },
            Tallied { key: 6, queries: 1 },
            Tallied {
                key: 15,
                queries: 1,
            },
        ]),
        Some(vec![
            Tallied { key: 0, queries: 5 },
            Tallied { key: 3, queries: 3 },
            Tallied { key: 2, queries: 1 },
            Tallied { key: 5, queries: 1 },
        ]),
    );
    assert_eq!(exact_figures(&whole[0]), expected, "the ten as rows");
    assert_eq!(
        exact_figures(&folded[0]),
        expected,
        "4 rows and 6 counts, folded"
    );
    assert_eq!(
        exact_figures(&live[0]),
        expected,
        "4 rows and 6 counts, live"
    );
    assert!(live[0].counting);

    let bands = |log: &Log| log.reader.latency_at(HOUR, HOUR, LATER).unwrap();
    let (a, b) = (bands(&rows), bands(&mixed));
    assert_eq!((a.answers, a.queries), (10, 10));
    assert_eq!((b.answers, b.queries), (10, 10));
    assert_eq!(
        (a.p50, a.p95, a.p99),
        (b.p50, b.p95, b.p99),
        "the bands of time"
    );
}

/// One in 1 keeps every row, and writes no count, no run and no mark of a sampled hour. Break:
/// write a run for a row kept one in 1, and the table of runs holds one.
#[test]
fn one_in_one_keeps_every_row_and_writes_nothing_else() {
    let log = log();
    sampled(&log, 1);
    log.fold();
    assert_eq!(count_rows(&log, "queries"), 10);
    for table in ["queries_counted", "sample_runs", "stats_sampled"] {
        assert_eq!(count_rows(&log, table), 0, "{table}");
    }
}

/// `keeps` over a fixed sequence of ten at one in 3 keeps the 1st, 4th, 7th and 10th, by hand
/// count, and two clones of one handle together keep exactly one in 3. At one in 1 it keeps every
/// one. Break: keep the question after each one in N, and the first is not kept.
#[test]
fn one_question_in_n_is_kept() {
    let (sender, _waiting) = std::sync::mpsc::sync_channel(1);
    let log = QueryLog {
        rows: sender,
        dropped: Arc::default(),
        stage: Arc::new(Stage::new(Lifecycle::Ready)),
        live: Arc::default(),
        seen: Arc::default(),
        feed: None,
    };
    let three = OneIn::of(3);
    let kept: Vec<bool> = (0..10).map(|_| log.keeps(three)).collect();
    assert_eq!(
        kept,
        [
            true, false, false, true, false, false, true, false, false, true
        ]
    );
    let other = log.clone();
    let together: Vec<bool> = (0..6)
        .map(|at| match at % 2 {
            0 => log.keeps(three),
            _ => other.keeps(three),
        })
        .collect();
    // The shared count is at 10, so the 12th and the 15th questions are kept.
    assert_eq!(together, [false, false, true, false, false, true]);
    assert!((0..5).all(|_| log.keeps(OneIn::EVERY)));
    assert_eq!(OneIn::of(0), OneIn::EVERY);
}

/// A client sends 10 questions at one in 10: the first is answered and kept, weighing 10, and the
/// other 9 are blocked and counted. Its list holds 10 questions and 9 blocked: both sums are
/// exact, and no row holds more blocked than questions, `other` too. Break: take `other` blocked
/// as what is left of the blocked, and the 9 blocked are lost with an `other` of no question.
#[test]
fn a_list_sums_to_the_totals_and_holds_no_more_blocked_than_questions() {
    let ranked = |key: &str, queries, blocked| Ranked {
        key: key.to_owned(),
        queries,
        blocked,
    };
    assert_eq!(
        hand_out(vec![ranked("192.0.2.1", 10, 0)], 10, 9),
        [ranked("192.0.2.1", 10, 9)]
    );
    // 15 questions at one in 10 keep 3 rows of 3 keys, each of weight 10: the third key gets no
    // question, and leaves the list.
    assert_eq!(
        hand_out(
            vec![ranked("a", 10, 0), ranked("b", 10, 0), ranked("c", 10, 0)],
            15,
            0
        ),
        [ranked("a", 10, 0), ranked("b", 5, 0)]
    );
    // An hour of counts alone: no row, and `other` holds the whole.
    assert_eq!(hand_out(Vec::new(), 7, 3), [ranked(OTHER, 7, 3)]);
}

/// Over random lists and totals, a handed-out list sums to exactly the totals, holds no key with
/// no question, and no row with more blocked than questions. Break: skip the last step that hands
/// out what is left of the blocked, and a list short of questions for `other` loses blocked.
#[test]
fn a_handed_out_list_always_sums_to_its_totals() {
    let mut random = StdRng::seed_from_u64(19);
    for _ in 0..2_000 {
        let keys = random.random_range(0..6);
        let list: Vec<Ranked> = (0..keys)
            .map(|key| {
                let queries = random.random_range(1..60);
                Ranked {
                    key: format!("k{key}"),
                    queries,
                    blocked: random.random_range(0..=queries),
                }
            })
            .collect();
        let total = random.random_range(0..200);
        let blocked = random.random_range(0..=total);
        let out = hand_out(list.clone(), total, blocked);
        let sums = out
            .iter()
            .fold((0, 0), |(q, b), r| (q + r.queries, b + r.blocked));
        assert_eq!(
            sums,
            (total, blocked),
            "{list:?} {total} {blocked}: {out:?}"
        );
        for row in &out {
            assert!(row.queries > 0 && row.blocked <= row.queries, "{out:?}");
        }
    }
}

/// One hour: 10 questions of `a.example.` kept one in 1, then 1,000 of `b.example.` kept one in
/// 100 (10 rows and 990 counts), with 5 updates and 2 transfers among them. `a` reads 10 and `b`
/// 1,000, a transfer weighs 1, and the updates and transfers start no run. Break: read one N for
/// the whole hour, the N of its first row, and `b` reads 10; weigh a transfer by its run, and the
/// transfers read more than 2.
#[test]
fn each_row_weighs_the_n_of_its_run() {
    let log = log();
    let named = |at: i64, name: &str, qtype: u16| QueryFacts {
        name: Some(t::name(name)),
        ..question(at, Source::Forwarded, 0, qtype, Transport::Udp, 100)
    };
    let mut rows: Vec<QueryRow> = (0..10)
        .map(|at| t::row(named(HOUR + at, "a.example.", 1)).kept_one_in(OneIn::EVERY))
        .collect();
    for at in 0..10 {
        rows.push(t::row(named(HOUR + 100 + at, "b.example.", 1)).kept_one_in(OneIn::of(100)));
        if at < 5 {
            rows.push(t::row(QueryFacts {
                kind: Kind::Update,
                ..named(HOUR + 100 + at, "zone.example.", 6)
            }));
        }
        if at < 2 {
            rows.push(t::row(named(HOUR + 100 + at, "x.example.", 252)));
        }
    }
    log.write(&rows);
    let counts: Vec<QueryCount> = (0..990)
        .map(|at| QueryCount::new(&named(HOUR + 200 + at, "b.example.", 1), Privacy::STORE_ALL))
        .collect();
    flush_counts(&log, &counts);
    log.fold();
    assert_eq!(count_rows(&log, "sample_runs"), 1, "one change of N");
    let top = log
        .reader
        .top_at(Top::Domains, HOUR, HOUR, 10, LATER)
        .unwrap()
        .ranked;
    let of = |key: &str| top.iter().find(|r| r.key == key).map(|r| r.queries);
    assert_eq!(of("b.example."), Some(1_000));
    assert_eq!(of("a.example."), Some(10));
    assert_eq!(of("x.example."), Some(2));
    assert_eq!(top.iter().map(|r| r.queries).sum::<u64>(), 1_012);
}

/// A sampled hour is never `exact`, though its list sums whole. Break: leave the mark of
/// `stats_sampled` out of the answer, and the hour reads exact.
#[test]
fn a_sampled_hour_is_not_exact() {
    let log = log();
    let blocked = |at: i64| QueryFacts {
        name: Some(t::name("ads.example.")),
        ..question(at, Source::Blocked, 3, 1, Transport::Udp, 10)
    };
    log.write(&[t::row(blocked(HOUR + 1)).kept_one_in(OneIn::of(2))]);
    flush_counts(
        &log,
        &[QueryCount::new(&blocked(HOUR + 2), Privacy::STORE_ALL)],
    );
    log.fold();
    let top = log.reader.top_blocked_at(HOUR, HOUR, 10, LATER).unwrap();
    assert_eq!(
        top.names,
        [BlockedRanked {
            key: "ads.example.".to_owned(),
            blocked: 2
        }]
    );
    assert!(!top.exact, "a sampled hour read exact");
}

/// A flood of random types over 3 flushes in one hour keeps at most 256 types and one row for
/// the rest, and its tally still sums to its questions. Break: hold the cap within one flush
/// alone, and the hour holds up to 768 type rows.
#[test]
fn the_cap_on_the_types_holds_across_flushes() {
    let log = log();
    let mut random = StdRng::seed_from_u64(3);
    for flushed in 0..3 {
        let counts: Vec<QueryCount> = (0..400)
            .map(|at| {
                let facts = question(
                    HOUR + flushed * 1_000 + at,
                    Source::Forwarded,
                    0,
                    random.random_range(1..60_000),
                    Transport::Udp,
                    100,
                );
                QueryCount::new(&facts, Privacy::STORE_ALL)
            })
            .collect();
        flush_counts(&log, &counts);
    }
    let types: i64 = log
        .writer
        .query_row(
            "SELECT COUNT(*) FROM queries_counted WHERE facet = 2",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert!(types <= 257, "{types} type rows");
    log.fold();
    let hour = &log.reader.hourly_at(HOUR, HOUR, LATER).unwrap()[0];
    assert_eq!(hour.queries, 1_200);
    let summed: u64 = hour
        .qtypes
        .as_ref()
        .unwrap()
        .iter()
        .map(|t| t.queries)
        .sum();
    assert_eq!(summed, 1_200);
}

/// A flush that adds to a value an earlier fold read gives it a new id, so the next fold reads
/// the hour again: 5 from the cache, a fold, 3 more, a fold, and the hour holds 8. Break: add to
/// the row in place, keeping its id, and the second fold keeps 5.
#[test]
fn a_count_added_after_a_fold_is_folded_again() {
    let log = log();
    let cached = |at: i64| {
        QueryCount::new(
            &question(at, Source::Cache, 0, 1, Transport::Udp, 10),
            Privacy::STORE_ALL,
        )
    };
    flush_counts(
        &log,
        &(0..5).map(|at| cached(HOUR + at)).collect::<Vec<_>>(),
    );
    log.fold();
    assert_eq!(
        log.reader.hourly_at(HOUR, HOUR, LATER).unwrap()[0].cached,
        5
    );
    flush_counts(
        &log,
        &(0..3).map(|at| cached(HOUR + 10 + at)).collect::<Vec<_>>(),
    );
    log.fold();
    let hour = &log.reader.hourly_at(HOUR, HOUR, LATER).unwrap()[0];
    assert_eq!((hour.queries, hour.cached), (8, 8));
}

/// The counted rows that a prune took leave no id behind the watermark: new counts after every
/// counted row is gone are still folded. Break: drop `AUTOINCREMENT` from the table, and the new
/// rows take ids the fold has passed.
#[test]
fn counts_after_every_counted_row_is_gone_are_folded() {
    let log = log();
    let count = |at: i64| {
        QueryCount::new(
            &question(at, Source::Forwarded, 0, 1, Transport::Udp, 10),
            Privacy::STORE_ALL,
        )
    };
    flush_counts(&log, &(0..4).map(|at| count(HOUR + at)).collect::<Vec<_>>());
    log.fold();
    log.writer
        .execute_batch("DELETE FROM queries_counted")
        .unwrap();
    let next = HOUR + HOUR_MS;
    flush_counts(&log, &[count(next)]);
    log.fold();
    let hour = log.reader.hourly_at(next, next, LATER).unwrap();
    assert_eq!(hour.len(), 1);
    assert_eq!(hour[0].queries, 1);
}

/// With 24 hours of rows and 25 other hours of counts waiting, one pass folds 24 hours, and the
/// next one the rest. Break: give each run 24 hours of its own, and the first pass folds 48.
#[test]
fn one_pass_takes_24_hours_of_rows_and_counts_together() {
    let log = log();
    let rows: Vec<QueryRow> = (0..24)
        .map(|hour| {
            t::row(question(
                HOUR + hour * HOUR_MS,
                Source::Cache,
                0,
                1,
                Transport::Udp,
                1,
            ))
        })
        .collect();
    log.write(&rows);
    let counts: Vec<QueryCount> = (24..49)
        .map(|hour| {
            QueryCount::new(
                &question(
                    HOUR + hour * HOUR_MS,
                    Source::Cache,
                    0,
                    1,
                    Transport::Udp,
                    1,
                ),
                Privacy::STORE_ALL,
            )
        })
        .collect();
    flush_counts(&log, &counts);
    let first = aggregate(&log.writer, &log.privacy).unwrap();
    assert_eq!((first.hours, first.more), (24, true));
    let second = aggregate(&log.writer, &log.privacy).unwrap();
    assert_eq!((second.hours, second.more), (24, true));
    let third = aggregate(&log.writer, &log.privacy).unwrap();
    assert_eq!((third.hours, third.more), (1, false));
    assert_eq!(log.buckets(), 49);
}

/// The live read sees counts flushed after the rows of its hour were folded, and a pass that moves
/// only the watermark of the counts lets no stored count answer. Break: compare the watermark of
/// the rows alone to reuse a count, and the last read counts nothing again.
#[test]
fn the_live_read_sees_counts_flushed_after_the_fold() {
    let log = log();
    let now = HOUR + HOUR_MS / 2;
    let later = now + 10_001;
    let count = |at: i64| {
        QueryCount::new(
            &question(at, Source::Forwarded, 0, 1, Transport::Udp, 10),
            Privacy::STORE_ALL,
        )
    };
    let questions = |at: i64| log.reader.hourly_at(HOUR, HOUR, at).unwrap()[0].queries;
    log.write(&[t::row(question(
        HOUR + 1,
        Source::Forwarded,
        0,
        1,
        Transport::Udp,
        10,
    ))
    .kept_one_in(OneIn::of(1_000))]);
    flush_counts(&log, &[count(HOUR + 2)]);
    log.fold();
    assert_eq!(questions(now), 2);
    flush_counts(&log, &[count(HOUR + 3), count(HOUR + 4)]);
    assert_eq!(questions(later), 4, "the counts past the watermark");
    let counted = log.live.counts();
    log.fold();
    assert_eq!(questions(later), 4);
    assert!(
        log.live.counts() > counted,
        "a count of other watermarks answered"
    );
}

/// A count made while `store_clients` is off holds no transport, and neither does one counted by a
/// writer whose switch went off after it was made, nor one counted while the switch was on and
/// flushed after it went off. Breaks: keep the transport of the count in `Counts::add` whatever
/// the switch says, and the second road holds one; write the transports at the flush whatever the
/// switch says, and the third does.
#[test]
fn a_count_with_clients_off_holds_no_transport() {
    let off = Privacy {
        store_names: true,
        store_clients: false,
    };
    let facts = question(HOUR, Source::Forwarded, 0, 1, Transport::Https, 10);
    let all = Privacy::STORE_ALL;
    for (made, counted, flushed) in [(off, all, all), (all, off, all), (all, all, off)] {
        let log = log();
        let mut map = Counts::default();
        map.add(&QueryCount::new(&facts, made), counted);
        flush(&log.writer, &map.take(), flushed).unwrap();
        let transports: i64 = log
            .writer
            .query_row(
                "SELECT COUNT(*) FROM queries_counted WHERE facet = 3",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(transports, 0);
        assert_eq!(
            count_rows(&log, "queries_counted"),
            4,
            "how, code, type, band"
        );
    }
}

/// The percentiles of a sampled hour place the counts of each band at their mean time among the
/// rows of the band: the ten questions at one in 3 give a median of 46, the mean of the three
/// counts under 100 us, between the rows of 20 and 40 and the row of 100; the 95th and 99th are
/// the row of 5,000. Then an hour of each kind: the rank before the block of counts, inside it,
/// and after it. Break: answer the rows of the band alone, and the median of the ten is 40.
#[test]
fn the_percentiles_place_the_counts_of_a_band_at_their_mean() {
    let mixed = log();
    sampled(&mixed, 3);
    mixed.fold();
    let hour = &mixed.reader.hourly_at(HOUR, HOUR, LATER).unwrap()[0];
    assert_eq!((hour.p50_us, hour.p95_us, hour.p99_us), (46, 5_000, 5_000));
    // Rows and counts of band 0, below 100 us: the rank of each share, of 5 questions, is 3 for
    // the median and 5 for the 95th.
    let of = |rows: &[u64], counts: &[u64]| {
        let log = log();
        let at = |n: usize| HOUR + n as i64;
        let facts =
            |n: usize, us: u64| question(at(n), Source::Forwarded, 0, 1, Transport::Udp, us);
        log.write(
            &rows
                .iter()
                .enumerate()
                .map(|(n, us)| t::row(facts(n, *us)).kept_one_in(OneIn::of(2)))
                .collect::<Vec<_>>(),
        );
        flush_counts(
            &log,
            &counts
                .iter()
                .enumerate()
                .map(|(n, us)| QueryCount::new(&facts(10 + n, *us), Privacy::STORE_ALL))
                .collect::<Vec<_>>(),
        );
        log.fold();
        let hour = &log.reader.hourly_at(HOUR, HOUR, LATER).unwrap()[0];
        (hour.p50_us, hour.p95_us)
    };
    assert_eq!(
        of(&[10, 20, 30], &[80, 90]),
        (30, 85),
        "the median before the counts"
    );
    assert_eq!(
        of(&[10, 90], &[40, 50, 60]),
        (50, 90),
        "the median inside them"
    );
    assert_eq!(
        of(&[95, 97], &[10, 20, 30]),
        (20, 97),
        "the 95th after them"
    );
}
