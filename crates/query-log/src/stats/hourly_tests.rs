//! `hourly` and `latency` on the bench of the rollups and on month files written by hand: each
//! hour equals the log up to the frame that its view counted, the conditions of `estimated`, the
//! percentiles, `counting`, the cut of the types and the codes, the states of the hours of a read,
//! the early parts of an hour, the places of the reads and the views that live.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr};
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::Ordering;

use rand::rngs::StdRng;
use rand::{Rng, SeedableRng};
use tadoru_core::Transport;

use super::catalog_tests::{path_of, seal, sealed, store, write};
use super::span::State;
use super::view::ViewHour;
use super::{HOURLY_HOURS, HourStats, STATS_AT_ONCE, Stats, StatsError, View};
use crate::bands::{BANDS, Sums};
use crate::durable::Tree;
use crate::frame::{self, Body, Client, Correction, Counters, Mark, Position, Row, Sampling, Seal};
use crate::keep_out::Hold;
use crate::rollup::bench::{Bench, segment_paths};
use crate::rollup::{
    Bounds, DAY_MS, Figures, HOUR_MS, LIST_KEYS, OPEN_HOUR, Origin, OwnedLists, SealKey, TOP_KEYS,
    add_counters, each_frame, hour_of,
};
use crate::{Kind, OneIn, PolicyState, REMAINDER, Source};

/// 2026-12-03 00:00 UTC, in milliseconds.
pub(super) const DAY: i64 = 1_796_256_000_000;
pub(super) const MINUTE: i64 = 60_000;

/// The tree of the store of the bench under `root`.
pub(super) fn tree(root: &Path) -> Tree {
    Tree::make(
        root,
        "telemetry",
        Arc::new(|| Ok(Some(Box::new(()) as Hold))),
    )
    .unwrap()
}

/// The reads of the store under `root`, which keeps 400 days, as the bench does.
pub(super) fn stats(root: &Path) -> Stats {
    Stats::new(tree(root), 400)
}

/// Publish the view of `bench` to `stats`, and give its last position counted.
pub(super) fn publish(stats: &Stats, bench: &mut Bench) -> Option<Position> {
    let view = View::of(&mut bench.rollups).expect("a view");
    let covers = view.covers();
    stats.publish(view);
    covers
}

/// A question at `at` for `name` from `10.0.0.<client>`, answered from `source`, taking
/// `elapsed_us`.
pub(super) fn row(at: i64, name: &'static str, client: u8, source: Source) -> Row<'static> {
    Row {
        id: 0,
        at,
        elapsed_us: 1_000,
        qtype: 1,
        rcode: 0,
        answers: 1,
        source,
        dnssec: None,
        policy: PolicyState::Applied,
        block_origin: None,
        kind: Kind::Query,
        authoritative: None,
        extended_errors: None,
        transport: Some(Transport::Udp),
        name: Some(name),
        client: Some(Client {
            address: Some(IpAddr::V4(Ipv4Addr::new(10, 0, 0, client))),
            name: None,
            group: None,
        }),
        via: None,
        upstream: None,
        block_list: None,
        block_rule: None,
        block_name: None,
        chain: None,
        path: None,
        block_group: None,
    }
}

/// Random questions near `now`, each of a random type, code, source, transport and time.
pub(super) fn questions(bench: &mut Bench, rng: &mut StdRng, now: i64) {
    const NAMES: [&str; 4] = ["a.example.", "b.example.", "c.example.", "d.example."];
    const SOURCES: [Source; 4] = [
        Source::Cache,
        Source::Forwarded,
        Source::Blocked,
        Source::Local,
    ];
    let mut rows: Vec<Row<'static>> = (0..rng.random_range(1..10))
        .map(|_| {
            let mut row = row(
                now - rng.random_range(0..5 * MINUTE),
                NAMES[rng.random_range(0..4)],
                rng.random_range(1..5),
                SOURCES[rng.random_range(0..4)],
            );
            row.qtype = rng.random_range(1..40);
            row.rcode = [0, 0, 2, 3][rng.random_range(0..4)];
            row.elapsed_us = rng.random_range(10..2_000_000);
            row
        })
        .collect();
    rows.sort_by_key(|row| row.at);
    let one_in = [1, 1, 3][rng.random_range(0..3)];
    bench.rows(rows, OneIn::of(one_in));
}

/// The questions of the frames of rows and counts of the log under `root`, by hour, up to the
/// frame `covers`.
pub(super) fn log_to(root: &Path, covers: Option<Position>) -> BTreeMap<i64, Counters> {
    let tree = tree(root);
    let mut by_hour: BTreeMap<i64, Counters> = BTreeMap::new();
    for path in segment_paths(&root.join("telemetry")) {
        let mut segment = 0;
        each_frame(&tree, &path, &mut |frame, body| {
            let at = Some(Position { segment, frame });
            match body {
                Body::Head(head) => segment = head.segment,
                Body::Rows(rows) if at <= covers => {
                    for row in rows.iter().filter(|row| row.kind == Kind::Query) {
                        let mut one = crate::rollup::Hour::new(hour_of(row.at), OPEN_HOUR);
                        one.count_row(row, 1);
                        add_counters(by_hour.entry(hour_of(row.at)).or_default(), one.counters());
                    }
                }
                Body::Counts(groups) if at <= covers => {
                    for group in groups {
                        add_counters(by_hour.entry(group.hour).or_default(), &group.counters);
                    }
                }
                _ => {}
            }
        })
        .unwrap();
    }
    by_hour.retain(|_, counters| counters.queries > 0);
    by_hour
}

/// Whether each hour of `hours` holds the counters of the same hour of `log`, and no hour is left
/// out.
pub(super) fn equal(hours: &[HourStats], log: &BTreeMap<i64, Counters>) -> Result<(), String> {
    let read: BTreeMap<i64, &HourStats> =
        hours.iter().map(|hour| (hour.hourly.hour, hour)).collect();
    if read.keys().collect::<Vec<_>>() != log.keys().collect::<Vec<_>>() {
        return Err(format!("hours {:?} against {:?}", read.keys(), log.keys()));
    }
    for (hour, counters) in log {
        let got = &read[hour].hourly;
        let breakdown = got.breakdown.unwrap();
        let want = (
            counters.queries,
            counters.blocked,
            counters.cached,
            counters.failed,
            counters.failures,
            counters.source(Source::Forwarded),
            counters.transport(Transport::Udp),
        );
        let found = (
            got.queries,
            got.blocked,
            got.cached,
            got.failed,
            breakdown.failures,
            breakdown.forwarded,
            breakdown.transports.udp,
        );
        let types: u64 = got
            .qtypes
            .as_ref()
            .unwrap()
            .iter()
            .map(|tallied| tallied.queries)
            .sum();
        if want != found || types != counters.queries {
            return Err(format!("hour {hour}: {found:?} {types} against {want:?}"));
        }
    }
    Ok(())
}

/// A store with an hour of questions, closed, and the open hour: `hourly` gives both hours, the
/// sealed one from its seal and the open one from the view. Break: leave the view out.
#[test]
fn hourly_gives_the_sealed_hours_and_the_open_hour() {
    let root = tempfile::tempdir().unwrap();
    let mut now = DAY + 10 * MINUTE;
    let mut bench = Bench::fresh(root.path(), now);
    bench.rows(vec![row(now, "a.example.", 1, Source::Cache)], OneIn::of(1));
    now += HOUR_MS;
    bench.flush(now);
    bench.rows(
        vec![row(now, "b.example.", 2, Source::Blocked)],
        OneIn::of(1),
    );
    let stats = stats(root.path());
    let covers = publish(&stats, &mut bench);
    let log = log_to(root.path(), covers);
    let hours = stats.hourly(DAY, now, now).unwrap();
    equal(&hours, &log).unwrap();
    assert_eq!(hours.len(), 2);
    assert!(hours[1].hourly.counting);
    assert!(!hours[0].hourly.counting);
    assert!(!hours[0].estimated, "{hours:?}");
}

/// The latency that the hours of `log` from `from` to `to` give: their questions, and the
/// percentiles of their summed bands.
fn latency_of(
    log: &BTreeMap<i64, Counters>,
    from: i64,
    to: i64,
) -> (u64, [Option<crate::bands::Band>; 3]) {
    let mut bands = [0u64; BANDS];
    let mut queries = 0;
    for counters in log.range(from..=to).map(|(_, counters)| counters) {
        queries += counters.queries;
        for (sum, count) in bands.iter_mut().zip(counters.bands) {
            *sum += count;
        }
    }
    let sums = Sums::from(bands);
    (
        queries,
        [
            sums.percentile(50),
            sums.percentile(95),
            sums.percentile(99),
        ],
    )
}

/// Check each range of at most [`HOURLY_HOURS`] hours from a day before `first` to three hours
/// after `now`, with the view in the slot that counted up to `covers` and has `open` as its open
/// hour: each hour of `hourly` equals the log up to `covers`, `latency` takes the bands of the
/// same questions, and `counting` holds the open hour, the next hour and the hour of the clock
/// alike in both.
fn check_ranges(
    stats: &Stats,
    root: &Path,
    at: (i64, i64),
    covers: Option<Position>,
    open: i64,
    what: &str,
) {
    let (first, now) = at;
    let log = log_to(root, covers);
    let (mut from, end) = (hour_of(first) - DAY_MS, now + 3 * HOUR_MS);
    while from <= end {
        let to = end.min(from + (HOURLY_HOURS - 1) * HOUR_MS);
        let part: BTreeMap<i64, Counters> = log
            .range(from..=to)
            .map(|(hour, counters)| (*hour, counters.clone()))
            .collect();
        let hours = stats.hourly(from, to, now).unwrap();
        equal(&hours, &part).unwrap_or_else(|error| panic!("{what}: {error}"));
        for hour in &hours {
            let counted = [hour_of(now), open, open + HOUR_MS].contains(&hour.hourly.hour);
            assert_eq!(
                hour.hourly.counting, counted,
                "{what} hour {}",
                hour.hourly.hour
            );
            assert!(!hour.hourly.behind);
        }
        let latency = stats.latency(from, to, now).unwrap();
        let (queries, percentiles) = latency_of(&log, from, to);
        assert_eq!(
            (latency.queries, latency.answers),
            (queries, queries),
            "{what}"
        );
        assert_eq!(
            [latency.p50, latency.p95, latency.p99],
            percentiles,
            "{what}"
        );
        let counting = hours.iter().any(|hour| hour.hourly.counting);
        assert!(latency.counting == counting && !latency.behind, "{what}");
        for hour in hours.iter().filter(|hour| !hour.hourly.counting).take(3) {
            let one = stats
                .latency(hour.hourly.hour, hour.hourly.hour, now)
                .unwrap();
            assert!(!one.counting, "{what} hour {}", hour.hourly.hour);
            assert_eq!(one.queries, hour.hourly.queries);
        }
        from = to + HOUR_MS;
    }
}

/// The bench of 30 days with sampling, steps of the clock both ways, late questions, a month
/// crossed and starts: at each check, the ranges of [`check_ranges`] equal the log up to the
/// frame that the view counted. After the next step, with its seals, its daily lists and its
/// starts, the old view is still in the slot, and the ranges still equal the log up to its frame.
/// Break: leave out the corrections that wait in the view, or take the seals past the last seal
/// of the view.
#[test]
fn hourly_and_latency_equal_the_log_up_to_the_view() {
    for seed in 0..3 {
        let root = tempfile::tempdir().unwrap();
        let mut rng = StdRng::seed_from_u64(seed);
        let first = DAY - 10 * DAY_MS + 10 * MINUTE;
        let mut now = first;
        let mut bench = Bench::fresh(root.path(), now);
        let stats = stats(root.path());
        let (mut step, mut old) = (0, None);
        while now < first + 30 * DAY_MS {
            step += 1;
            match rng.random_range(0..20) {
                0 => now -= rng.random_range(1..3) * HOUR_MS,
                1 => {
                    drop(bench);
                    bench = Bench::start(root.path(), now, OPEN_HOUR, 400).0;
                }
                _ => now += rng.random_range(10 * MINUTE..4 * HOUR_MS),
            }
            questions(&mut bench, &mut rng, now);
            bench.flush(now);
            if let Some((covers, open)) = old.take() {
                let what = format!("seed {seed} step {step}, the old view");
                check_ranges(&stats, root.path(), (first, now), covers, open, &what);
            }
            if step % 40 != 0 {
                continue;
            }
            let Some(view) = View::of(&mut bench.rollups) else {
                continue;
            };
            let (covers, open) = (view.covers(), view.open.start);
            stats.publish(view);
            let what = format!("seed {seed} step {step}");
            check_ranges(&stats, root.path(), (first, now), covers, open, &what);
            old = Some((covers, open));
        }
        assert!(now - first >= 30 * DAY_MS);
    }
}

/// A view taken in an hour, then the seal of that hour, the same seal written again by hand, and
/// daily lists after the view. A read with the old view equals the log up to its frame, and a
/// read with each new view equals the log up to its own: nothing counts twice. Break: take the
/// seals past the last seal of the view.
#[test]
fn a_view_counts_nothing_twice() {
    let root = tempfile::tempdir().unwrap();
    let mut now = DAY + 22 * HOUR_MS + 10 * MINUTE;
    let mut bench = Bench::fresh(root.path(), now);
    let stats = stats(root.path());
    bench.rows(vec![row(now, "a.example.", 1, Source::Cache)], OneIn::of(1));
    bench.flush(now);
    let old = publish(&stats, &mut bench);
    bench.rows(
        vec![row(now + MINUTE, "b.example.", 2, Source::Forwarded)],
        OneIn::of(1),
    );
    now += HOUR_MS;
    bench.flush(now);
    bench.rows(vec![row(now, "c.example.", 3, Source::Cache)], OneIn::of(1));
    bench.flush(now);
    // The seal of the first hour, written again by hand.
    let tree = tree(root.path());
    let month = crate::rollup::month_of(DAY);
    let found = crate::rollup::read_month(&tree, month.0, month.1)
        .unwrap()
        .unwrap();
    let again = found.seals.last().unwrap().1.clone();
    assert_eq!(again.hour, hour_of(DAY + 22 * HOUR_MS));
    write(&tree, month, &[sealed(again)]);
    let range = (DAY, DAY + 2 * DAY_MS);
    equal(
        &stats.hourly(range.0, range.1, now).unwrap(),
        &log_to(root.path(), old),
    )
    .unwrap();
    let new = publish(&stats, &mut bench);
    let hours = stats.hourly(range.0, range.1, now).unwrap();
    equal(&hours, &log_to(root.path(), new)).unwrap();
    assert_eq!(hours[0].hourly.queries, 2);
    // A day ends: its daily lists go into the month file, after the view.
    now += 2 * HOUR_MS;
    bench.rows(vec![row(now, "d.example.", 4, Source::Cache)], OneIn::of(1));
    bench.flush(now);
    equal(
        &stats.hourly(range.0, range.1, now).unwrap(),
        &log_to(root.path(), new),
    )
    .unwrap();
    let last = publish(&stats, &mut bench);
    equal(
        &stats.hourly(range.0, range.1, now).unwrap(),
        &log_to(root.path(), last),
    )
    .unwrap();
}

/// A seal of `hour` with `queries` questions, each in band 3 with a time of 1 ms, covering
/// frame `frame`.
fn banded_seal(hour: i64, queries: u64, frame: u32) -> Seal {
    let mut seal = seal(hour, frame);
    seal.counters.queries = queries;
    seal.counters.bands[3] = queries;
    seal.counters.band_sums[3] = queries * 1_000;
    seal
}

/// The answer of `hourly` for the hour that starts at `hour`.
pub(super) fn hour_in(hours: &[HourStats], hour: i64) -> &HourStats {
    hours
        .iter()
        .find(|one| one.hourly.hour == hour)
        .unwrap_or_else(|| panic!("no hour {hour} in {hours:?}"))
}

/// Each condition alone makes its hour an estimate, with month files written by hand and no view:
/// devices and times past their bounds, a purge, a sealed correction, an early seal beside its
/// seal, an early part that went, a mark of the day, a mark of the month, damage and a torn
/// tail. An hour of one part keeps its own percentiles, and an hour with a correction takes them
/// from its summed bands. Break: leave each condition out in turn.
#[test]
fn each_condition_alone_makes_its_hour_an_estimate() {
    let (root, tree) = store();
    let at = |day: i64| DAY - day * DAY_MS;
    let mut plain = banded_seal(at(1), 2, 1);
    let mut devices = banded_seal(at(2), 2, 2);
    devices.devices_estimated = true;
    let mut times = banded_seal(at(3), 2, 3);
    times.times_estimated = true;
    let mut purged = banded_seal(at(4), 2, 4);
    purged.purged = true;
    let corrected = banded_seal(at(5), 2, 5);
    let mut correcting = banded_seal(at(5) + HOUR_MS, 2, 6);
    let mut late = Counters {
        queries: 2,
        ..Counters::default()
    };
    late.bands[3] = 2;
    late.band_sums[3] = 6_000;
    correcting.corrections = vec![Correction {
        hour: at(5),
        counters: late,
        sampling: Sampling::default(),
    }];
    let mut early = banded_seal(at(6), 1, 7);
    early.early = true;
    let mut rest = banded_seal(at(6), 2, 8);
    rest.early_parts = 1;
    let mut lost = banded_seal(at(7), 2, 9);
    lost.early_parts = 1;
    plain.percentiles = Some([1, 2, 3]);
    write(
        &tree,
        (2026, 11),
        &[
            plain, devices, times, purged, corrected, correcting, early, rest, lost,
        ]
        .into_iter()
        .map(sealed)
        .chain([Body::Mark(Mark::Day(at(8)))])
        .collect::<Vec<_>>(),
    );
    write(
        &tree,
        (2026, 11),
        &[
            sealed(banded_seal(at(8), 2, 10)),
            sealed(banded_seal(at(9), 2, 11)),
        ],
    );
    let now = DAY + HOUR_MS;
    let stats = Stats::new(self::tree(root.path()), 400);
    let hours = stats.hourly(at(9), at(1) + HOUR_MS, now).unwrap();
    let estimated = |hour: i64| hour_in(&hours, hour).estimated;
    assert!(!estimated(at(1)) && !estimated(at(9)) && !estimated(at(5) + HOUR_MS));
    assert_eq!(hour_in(&hours, at(1)).hourly.p50_us, 1);
    for day in 2..=8 {
        assert!(estimated(at(day)), "day {day}");
    }
    let corrected = &hour_in(&hours, at(5)).hourly;
    assert_eq!(
        (corrected.queries, corrected.p50_us, corrected.p99_us),
        (4, 2_000, 2_000)
    );
    assert_eq!(hour_in(&hours, at(6)).hourly.queries, 3);
    // A mark of the month, damage and a torn tail, each in a month file of its own.
    write(
        &tree,
        (2026, 10),
        &[
            sealed(banded_seal(DAY - 40 * DAY_MS, 2, 1)),
            Body::Mark(Mark::Month {
                year: 2026,
                month: 10,
            }),
        ],
    );
    write(
        &tree,
        (2026, 9),
        &[
            sealed(banded_seal(DAY - 70 * DAY_MS, 2, 1)),
            sealed(banded_seal(DAY - 70 * DAY_MS + HOUR_MS, 2, 2)),
        ],
    );
    let september = path_of(root.path(), (2026, 9));
    let mut bytes = std::fs::read(&september).unwrap();
    let first = frame::Envelope::parse(&bytes).unwrap().frame_len();
    bytes[first - 1] ^= 0xff;
    std::fs::write(&september, &bytes).unwrap();
    write(
        &tree,
        (2026, 8),
        &[sealed(banded_seal(DAY - 100 * DAY_MS, 2, 1))],
    );
    let august = path_of(root.path(), (2026, 8));
    let mut bytes = std::fs::read(&august).unwrap();
    let next = frame::write(1, &sealed(banded_seal(DAY - 100 * DAY_MS + HOUR_MS, 2, 2))).unwrap();
    bytes.extend_from_slice(&next[..next.len() / 2]);
    std::fs::write(&august, &bytes).unwrap();
    for hour in [
        DAY - 40 * DAY_MS,
        DAY - 70 * DAY_MS + HOUR_MS,
        DAY - 100 * DAY_MS,
    ] {
        let hours = stats.hourly(hour, hour, now).unwrap();
        assert!(hours.len() == 1 && hours[0].estimated, "{hour} {hours:?}");
    }
}

/// The states of the hours of a read with no view. A correction before the first seal and one
/// three days ahead of the clock are hours of the answer, with `estimated` and no `devices`. A run
/// of empty hours is absent from `hourly`. Hours before the origin are outside, and a hole inside
/// the coverage is missing. With no origin, the hours from the floor are inside. An hour before
/// the floor is outside, with its correction. Break: take a hole as outside.
#[test]
fn the_states_of_the_hours_of_a_read() {
    let (root, tree) = store();
    let mut first = seal(DAY, 1);
    first.origin = Some(DAY);
    let mut run = seal(DAY + 3 * HOUR_MS, 2);
    run.hours = 3;
    run.counters = Counters::default();
    run.origin = Some(DAY);
    let mut last = seal(DAY + 6 * HOUR_MS, 3);
    last.origin = Some(DAY);
    let late = |hour: i64| Correction {
        hour,
        counters: Counters {
            queries: 1,
            ..Counters::default()
        },
        sampling: Sampling::default(),
    };
    last.corrections = vec![
        late(DAY - 3 * DAY_MS),
        late(DAY - 5 * HOUR_MS),
        late(DAY + 3 * DAY_MS),
    ];
    write(
        &tree,
        (2026, 12),
        &[sealed(first), sealed(run), sealed(last)],
    );
    let now = DAY + 7 * HOUR_MS;
    let stats = Stats::new(self::tree(root.path()), 2);
    let (_, hours) = stats
        .hours(DAY - 3 * DAY_MS, DAY + 3 * DAY_MS, now)
        .unwrap();
    let state = |hour: i64| hours.iter().find(|one| one.hour == hour).unwrap().state;
    assert_eq!(state(DAY - 3 * DAY_MS), State::Outside);
    assert_eq!(state(DAY - 5 * HOUR_MS), State::Corrections);
    assert_eq!(state(DAY - 4 * HOUR_MS), State::Outside);
    assert_eq!(state(DAY), State::Whole);
    assert_eq!(state(DAY + HOUR_MS), State::Missing);
    assert_eq!(state(DAY + 4 * HOUR_MS), State::Whole);
    assert_eq!(state(DAY + 7 * HOUR_MS), State::Outside);
    assert_eq!(state(DAY + 3 * DAY_MS), State::Corrections);
    let answer = stats
        .hourly(DAY - 3 * DAY_MS, DAY + 3 * DAY_MS, now)
        .unwrap();
    let listed: Vec<i64> = answer.iter().map(|hour| hour.hourly.hour).collect();
    assert_eq!(
        listed,
        vec![DAY - 5 * HOUR_MS, DAY, DAY + 6 * HOUR_MS, DAY + 3 * DAY_MS]
    );
    for hour in [DAY - 5 * HOUR_MS, DAY + 3 * DAY_MS] {
        let one = hour_in(&answer, hour);
        assert!(one.estimated && one.hourly.devices.is_none(), "{one:?}");
    }
    // With no origin, the hours from the floor are inside.
    let (root, tree) = store();
    write(&tree, (2026, 12), &[sealed(seal(DAY + 2 * HOUR_MS, 1))]);
    let stats = Stats::new(self::tree(root.path()), 2);
    let (_, hours) = stats
        .hours(DAY - 3 * DAY_MS, DAY + 3 * HOUR_MS, now)
        .unwrap();
    let state = |hour: i64| hours.iter().find(|one| one.hour == hour).unwrap().state;
    assert_eq!(state(DAY - 3 * DAY_MS), State::Outside);
    assert_eq!(state(DAY - 2 * DAY_MS), State::Missing);
    assert_eq!(state(DAY), State::Missing);
    assert_eq!(state(DAY + 2 * HOUR_MS), State::Whole);
    assert_eq!(state(DAY + 3 * HOUR_MS), State::Outside);
    assert!(matches!(
        stats.hourly(DAY, DAY + 744 * HOUR_MS, now),
        Err(StatsError::Range)
    ));
    assert!(stats.hourly(DAY, DAY + 743 * HOUR_MS, now).is_ok());
}

/// The edges of `i64`: a range at the top of it reads its few hours and ends, a range from the
/// bottom to the top is refused, and `latency` sums them both with no overflow. A range of more
/// than 744 hours is refused at once, with every place held, and takes no place. Break: count the
/// hours in 64 bits, step past the last hour, or take the place before the range.
#[test]
fn the_edges_of_a_range_neither_overflow_nor_wait() {
    let (root, tree) = store();
    let last = seal(DAY, 1);
    write(&tree, (2026, 12), &[sealed(last.clone())]);
    let stats = Stats::new(self::tree(root.path()), 400);
    let now = DAY + HOUR_MS;
    stats.publish(view_of(DAY + HOUR_MS, 3, Some(SealKey::of(&last)), 0));
    let top = stats
        .hourly(i64::MAX - 10 * HOUR_MS, i64::MAX, now)
        .unwrap();
    assert!(top.is_empty(), "{top:?}");
    assert!(stats.hourly(i64::MAX, i64::MAX, now).unwrap().is_empty());
    let (_, hours) = stats.hours(i64::MAX - 10 * HOUR_MS, i64::MAX, now).unwrap();
    assert_eq!(hours.len(), 10);
    assert!(
        stats
            .hourly(i64::MIN, i64::MIN + 10 * HOUR_MS, now)
            .unwrap()
            .is_empty()
    );
    assert!(matches!(
        stats.hourly(i64::MIN, i64::MAX, now),
        Err(StatsError::Range)
    ));
    let latency = stats.latency(i64::MIN, i64::MAX, now).unwrap();
    assert_eq!((latency.queries, latency.counting), (5, true));
    let held: Vec<_> = (0..STATS_AT_ONCE).map(|_| stats.place().unwrap()).collect();
    let start = std::time::Instant::now();
    assert!(matches!(
        stats.hourly(DAY, DAY + HOURLY_HOURS * HOUR_MS, now),
        Err(StatsError::Range)
    ));
    assert!(start.elapsed() < super::STATS_WAIT);
    drop(held);
}

/// A new store owes its origin: its hours start at the open hour of the view. Its first seal
/// gives the origin, and the hours before it stay outside. A start keeps the view whole: a view
/// before any new seal holds every seal. Break: take the floor for a store that owes its origin.
#[test]
fn the_coverage_of_a_view_starts_at_its_origin() {
    let root = tempfile::tempdir().unwrap();
    let mut now = DAY + 10 * MINUTE;
    let mut bench = Bench::fresh(root.path(), now);
    bench.rows(vec![row(now, "a.example.", 1, Source::Cache)], OneIn::of(1));
    let stats = stats(root.path());
    publish(&stats, &mut bench);
    assert_eq!(bench.rollups.origin(), Origin::Owed);
    let (_, hours) = stats.hours(DAY - 2 * HOUR_MS, DAY + HOUR_MS, now).unwrap();
    let states: Vec<State> = hours.iter().map(|hour| hour.state).collect();
    assert_eq!(
        states,
        vec![State::Outside, State::Outside, State::Open, State::Open]
    );
    now += HOUR_MS;
    bench.flush(now);
    bench.rows(vec![row(now, "b.example.", 1, Source::Cache)], OneIn::of(1));
    publish(&stats, &mut bench);
    assert_eq!(bench.rollups.origin(), Origin::At(DAY));
    let (_, hours) = stats.hours(DAY - HOUR_MS, DAY + HOUR_MS, now).unwrap();
    let states: Vec<State> = hours.iter().map(|hour| hour.state).collect();
    assert_eq!(states, vec![State::Outside, State::Whole, State::Open]);
    // A start, then a view before any new seal.
    drop(bench);
    now += 5 * MINUTE;
    let mut bench = Bench::start(root.path(), now, OPEN_HOUR, 400).0;
    let covers = publish(&stats, &mut bench);
    let hours = stats.hourly(DAY - HOUR_MS, now, now).unwrap();
    equal(&hours, &log_to(root.path(), covers)).unwrap();
    assert_eq!(hours.len(), 2);
}

/// After a step of the clock back, a late question waits as a correction of its sealed hour. The
/// hour of the clock, the open hour and the next hour are `counting`, in `hourly` and `latency`
/// alike, and a sealed hour is not. A waiting correction makes each hour of its day an estimate,
/// as the seal that takes it marks the day. Break: take `counting` from the open hour alone.
#[test]
fn counting_after_a_step_of_the_clock_back() {
    let root = tempfile::tempdir().unwrap();
    let mut now = DAY + 10 * MINUTE;
    let mut bench = Bench::fresh(root.path(), now);
    bench.rows(vec![row(now, "a.example.", 1, Source::Cache)], OneIn::of(1));
    now += HOUR_MS;
    bench.flush(now);
    bench.rows(vec![row(now, "a.example.", 1, Source::Cache)], OneIn::of(1));
    now += HOUR_MS;
    bench.flush(now);
    bench.rows(vec![row(now, "a.example.", 1, Source::Cache)], OneIn::of(1));
    // The clock steps back into the first hour.
    now = DAY + 30 * MINUTE;
    bench.flush(now);
    bench.rows(vec![row(now, "b.example.", 2, Source::Cache)], OneIn::of(1));
    let stats = stats(root.path());
    let covers = publish(&stats, &mut bench);
    assert_eq!(bench.rollups.counting().open().start(), DAY + 2 * HOUR_MS);
    let hours = stats.hourly(DAY, DAY + 3 * HOUR_MS, now).unwrap();
    equal(&hours, &log_to(root.path(), covers)).unwrap();
    let counting: Vec<(i64, bool, bool)> = hours
        .iter()
        .map(|hour| (hour.hourly.hour, hour.hourly.counting, hour.estimated))
        .collect();
    assert_eq!(
        counting,
        vec![
            (DAY, true, true),
            (DAY + HOUR_MS, false, true),
            (DAY + 2 * HOUR_MS, true, true)
        ]
    );
    for (hour, counted) in [
        (DAY, true),
        (DAY + HOUR_MS, false),
        (DAY + 2 * HOUR_MS, true),
    ] {
        let latency = stats.latency(hour, hour, now).unwrap();
        assert_eq!(
            (latency.counting, latency.behind),
            (counted, false),
            "{hour}"
        );
    }
}

/// The types and the codes of an hour are cut at 32 and 16, the most frequent first and ties by
/// the code, with the rest under `REMAINDER`, so each list sums to the questions. Break: drop
/// the rest.
#[test]
fn the_types_and_the_codes_are_cut_with_their_rest() {
    let (root, tree) = store();
    let mut one = seal(DAY, 1);
    one.counters.types = (1..=40u16)
        .map(|code| (code, u64::from(code % 5) + 1))
        .collect();
    one.counters.rcodes = (0..20u16).map(|code| (code, 2)).collect();
    one.counters.other_types = 7;
    let types: u64 = one.counters.types.iter().map(|(_, count)| count).sum();
    one.counters.queries = types + one.counters.other_types;
    one.counters.other_rcodes = one.counters.queries - 40;
    write(&tree, (2026, 12), &[sealed(one.clone())]);
    let stats = Stats::new(self::tree(root.path()), 400);
    let hours = stats.hourly(DAY, DAY, DAY + HOUR_MS).unwrap();
    let hourly = &hours[0].hourly;
    let (qtypes, rcodes) = (
        hourly.qtypes.as_ref().unwrap(),
        hourly.rcodes.as_ref().unwrap(),
    );
    assert_eq!((qtypes.len(), rcodes.len()), (33, 17));
    assert_eq!((qtypes[32].key, rcodes[16].key), (REMAINDER, REMAINDER));
    for list in [qtypes, rcodes] {
        assert_eq!(
            list.iter().map(|tallied| tallied.queries).sum::<u64>(),
            one.counters.queries
        );
    }
    assert_eq!((qtypes[0].key, qtypes[0].queries), (4, 5));
    assert!(
        qtypes[..32]
            .windows(2)
            .all(|pair| pair[0].queries > pair[1].queries
                || (pair[0].queries == pair[1].queries && pair[0].key < pair[1].key))
    );
}

/// The figures of `queries` questions of an hour of a view.
pub(super) fn figures(queries: u64) -> Figures {
    let mut counters = Counters {
        queries,
        ..Counters::default()
    };
    counters.bands[3] = queries;
    counters.band_sums[3] = queries * 1_000;
    Figures {
        counters,
        devices: 1,
        percentiles: Some([1, 2, 3]),
        devices_estimated: false,
        times_estimated: false,
        sampling: Sampling::default(),
    }
}

/// A view built by hand, of the open hour `open` with `queries` questions, after the seal `sealed`.
pub(super) fn view_of(open: i64, queries: u64, sealed: Option<SealKey>, early_parts: u8) -> View {
    View {
        open: ViewHour {
            start: open,
            figures: figures(queries),
        },
        next: ViewHour {
            start: open + HOUR_MS,
            figures: figures(0),
        },
        lists: [OwnedLists::default(), OwnedLists::default()],
        corrections: Vec::new(),
        late_days: std::collections::BTreeSet::new(),
        covers: Some(Position {
            segment: 1,
            frame: 20,
        }),
        sealed,
        origin: Origin::Unknown,
        early_parts,
        alive: None,
    }
}

/// An early seal of the open hour, then a view with the rest of the hour: the hour sums both,
/// as an estimate. A view taken before the early seal holds the whole hour, and the early seal
/// past its cutoff counts nothing. Break: take every seal, whatever the cutoff.
#[test]
fn an_early_seal_and_the_rest_of_its_hour_count_once() {
    let (root, tree) = store();
    let open = DAY + 5 * HOUR_MS;
    let before = seal(open - HOUR_MS, 1);
    let mut early = seal(open, 5);
    early.early = true;
    write(
        &tree,
        (2026, 12),
        &[sealed(before.clone()), sealed(early.clone())],
    );
    let stats = Stats::new(self::tree(root.path()), 400);
    let now = open + 10 * MINUTE;
    stats.publish(view_of(open, 3, Some(SealKey::of(&early)), 1));
    let hours = stats.hourly(open - HOUR_MS, open, now).unwrap();
    let hour = hour_in(&hours, open);
    assert_eq!(
        (hour.hourly.queries, hour.estimated, hour.hourly.counting),
        (5, true, true)
    );
    let (_, read) = stats.hours(open, open, now).unwrap();
    assert_eq!(read[0].state, State::Open);
    // The view before the early seal: its open hour holds all of it.
    stats.publish(view_of(open, 5, Some(SealKey::of(&before)), 0));
    let hours = stats.hourly(open - HOUR_MS, open, now).unwrap();
    let hour = hour_in(&hours, open);
    assert_eq!((hour.hourly.queries, hour.estimated), (5, false));
    assert_eq!(hour_in(&hours, open - HOUR_MS).hourly.queries, 2);
}

/// The case at the end of a month: an early seal of 30 November 23:00 in the November file, the
/// rest of that hour in the December file, then later December seals. The hour is whole and an
/// estimate. Damage then takes its December seal: the hour is missing a part and an estimate,
/// and the hours after it keep their questions. The same for an hour of October whose seal a
/// replay wrote into the December file. Break: count the early parts by month file.
#[test]
fn a_part_lost_in_the_file_of_another_month() {
    let (root, tree) = store();
    let hour = DAY - 2 * DAY_MS - HOUR_MS;
    assert_eq!(crate::rollup::month_of(hour), (2026, 11));
    let october = DAY - 32 * DAY_MS - 2 * HOUR_MS;
    assert_eq!(crate::rollup::month_of(october), (2026, 10));
    let mut early = seal(hour, 1);
    early.early = true;
    let mut early_october = seal(october, 0);
    early_october.early = true;
    write(&tree, (2026, 11), &[sealed(early)]);
    write(&tree, (2026, 10), &[sealed(early_october)]);
    let mut rest = seal(hour, 2);
    rest.early_parts = 1;
    let mut rest_october = seal(october, 3);
    rest_october.early_parts = 1;
    write(
        &tree,
        (2026, 12),
        &[
            sealed(rest),
            sealed(seal(hour + HOUR_MS, 4)),
            sealed(rest_october),
            sealed(seal(hour + 2 * HOUR_MS, 5)),
        ],
    );
    let now = DAY;
    let stats = Stats::new(self::tree(root.path()), 400);
    let states = |stats: &Stats, at: i64| stats.hours(at, at, now).unwrap().1[0].state;
    assert_eq!(
        (states(&stats, hour), states(&stats, october)),
        (State::Whole, State::Whole)
    );
    let whole = stats.hourly(october, hour + 2 * HOUR_MS, now).unwrap();
    assert!(hour_in(&whole, hour).estimated && !hour_in(&whole, hour + HOUR_MS).estimated);
    // Damage takes the first and the third December seal.
    let december = path_of(root.path(), (2026, 12));
    let mut bytes = std::fs::read(&december).unwrap();
    let mut at = 0;
    for number in 0..3 {
        let len = frame::Envelope::parse(&bytes[at..]).unwrap().frame_len();
        if number != 1 {
            bytes[at + len - 1] ^= 0xff;
        }
        at += len;
    }
    std::fs::write(&december, &bytes).unwrap();
    assert_eq!(
        (states(&stats, hour), states(&stats, october)),
        (State::PartMissing, State::PartMissing)
    );
    let lost = stats.hourly(october, hour + 2 * HOUR_MS, now).unwrap();
    assert!(hour_in(&lost, hour).estimated && hour_in(&lost, october).estimated);
    for after in [hour + HOUR_MS, hour + 2 * HOUR_MS] {
        assert_eq!(
            hour_in(&lost, after).hourly.queries,
            hour_in(&whole, after).hourly.queries
        );
    }
}

/// A seal that the catalog listed but that does not read again as its entry, here its bytes
/// spoiled in place with the length of the file and its last frame kept: its hour counts
/// nothing, and the other hours of its day are estimates. Break: do not take the day of such a
/// seal as not exact.
#[test]
fn a_seal_that_does_not_read_again_makes_its_day_not_exact() {
    let (root, tree) = store();
    write(
        &tree,
        (2026, 12),
        &[
            sealed(seal(DAY, 1)),
            sealed(seal(DAY + HOUR_MS, 2)),
            sealed(seal(DAY + DAY_MS, 3)),
        ],
    );
    let stats = Stats::new(self::tree(root.path()), 400);
    let now = DAY + 2 * DAY_MS;
    let listed = |stats: &Stats| -> Vec<(i64, bool)> {
        stats
            .hourly(DAY, DAY + DAY_MS, now)
            .unwrap()
            .iter()
            .map(|hour| (hour.hourly.hour, hour.estimated))
            .collect()
    };
    assert_eq!(
        listed(&stats),
        vec![(DAY, false), (DAY + HOUR_MS, false), (DAY + DAY_MS, false)]
    );
    let december = path_of(root.path(), (2026, 12));
    let mut bytes = std::fs::read(&december).unwrap();
    let first = frame::Envelope::parse(&bytes).unwrap().frame_len();
    bytes[first - 1] ^= 0xff;
    std::fs::write(&december, &bytes).unwrap();
    assert_eq!(
        listed(&stats),
        vec![(DAY + HOUR_MS, true), (DAY + DAY_MS, false)]
    );
}

/// A start that rebuilt 45 days of hours into one month file: `hourly` gives each of the 1,080
/// hours as the file holds it, in two ranges. Break: a limit of seals by file.
#[test]
fn hourly_reads_every_hour_that_a_start_rebuilt() {
    let (root, tree) = store();
    let first = DAY - 45 * DAY_MS;
    let seals: Vec<Body<'static>> = (0..1_080)
        .map(|at| sealed(seal(first + at * HOUR_MS, at as u32)))
        .collect();
    write(&tree, (2026, 12), &seals);
    let stats = Stats::new(self::tree(root.path()), 400);
    let mut hours = stats.hourly(first, first + 743 * HOUR_MS, DAY).unwrap();
    hours.extend(stats.hourly(first + 744 * HOUR_MS, DAY, DAY).unwrap());
    assert_eq!(hours.len(), 1_080);
    assert!(
        hours
            .iter()
            .all(|hour| hour.hourly.queries == 2 && !hour.estimated)
    );
}

/// Four reads hold their places, and a fifth waits, then is busy, until one ends. Views swapped
/// while reads copy them: no more than two live at once, and one after. Break: no bound of reads.
#[test]
fn four_reads_at_once_and_two_views() {
    let (root, tree) = store();
    write(&tree, (2026, 12), &[sealed(seal(DAY, 1))]);
    let stats = Arc::new(Stats::new(self::tree(root.path()), 400));
    let held: Vec<_> = (0..STATS_AT_ONCE).map(|_| stats.place().unwrap()).collect();
    let start = std::time::Instant::now();
    assert!(matches!(
        stats.hourly(DAY, DAY, DAY + HOUR_MS),
        Err(StatsError::Busy)
    ));
    assert!(start.elapsed() >= super::STATS_WAIT);
    assert!(matches!(
        stats.latency(DAY, DAY, DAY + HOUR_MS),
        Err(StatsError::Busy)
    ));
    drop(held);
    assert_eq!(stats.hourly(DAY, DAY, DAY + HOUR_MS).unwrap().len(), 1);
    let readers: Vec<_> = (0..3)
        .map(|_| {
            let stats = Arc::clone(&stats);
            std::thread::spawn(move || {
                let mut most = 0;
                for _ in 0..200 {
                    stats.hourly(DAY, DAY + 2 * HOUR_MS, DAY + HOUR_MS).unwrap();
                    most = most.max(stats.slot.views.load(Ordering::Acquire));
                }
                most
            })
        })
        .collect();
    for at in 0..300 {
        stats.publish(view_of(DAY + HOUR_MS, at, None, 0));
        assert_eq!(stats.slot.views.load(Ordering::Acquire), 1);
    }
    for reader in readers {
        assert!(reader.join().unwrap() <= 2);
    }
}

/// A view of an hour with more names than its map keeps holds at most `TOP_KEYS` of each, and a
/// view of an hour with more names than a list keeps holds [`LIST_KEYS`] of them, with the rest
/// in `other`. Break: copy the whole map of the hour into the view.
#[test]
fn a_view_holds_the_lists_within_their_bound() {
    let names: Vec<&'static str> = (0..LIST_KEYS + 200)
        .map(|at| &*Box::leak(format!("n{at}.example.").into_boxed_str()))
        .collect();
    let now = DAY + 10 * MINUTE;
    for (top_keys, count, kept, other) in [
        (50, 200, 50, None),
        (TOP_KEYS, LIST_KEYS + 200, LIST_KEYS, Some(200)),
    ] {
        let root = tempfile::tempdir().unwrap();
        let (mut bench, _) = Bench::start(
            root.path(),
            now,
            Bounds {
                top_keys,
                ..OPEN_HOUR
            },
            400,
        );
        for chunk in names[..count].chunks(100) {
            let rows = chunk
                .iter()
                .map(|name| row(now, name, 1, Source::Cache))
                .collect();
            bench.rows(rows, OneIn::of(1));
        }
        let view = View::of(&mut bench.rollups).unwrap();
        let names = &view.lists()[0].names;
        assert!(names.entries.len() <= kept, "{}", names.entries.len());
        if let Some(other) = other {
            assert_eq!((names.entries.len(), names.other), (kept, other));
        }
        assert!(!names.whole);
    }
}
