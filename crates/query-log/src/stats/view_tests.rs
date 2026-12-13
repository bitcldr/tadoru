//! The view of the open hour in a read: no view while a seal waits or a start counts frames, the
//! next hour of a view counting, the late days of a view, and the early seals of its open hour.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use rustix::io::Errno;

use super::catalog_tests::{seal, sealed, store, write};
use super::hourly_tests::{
    DAY, MINUTE, equal, figures, hour_in, log_to, publish, row, stats, tree as tree_of, view_of,
};
use super::span::State;
use super::{Stats, View};
use crate::durable::Step;
use crate::durable::hooks::Recorder;
use crate::frame::{Correction, Counters, Sampling};
use crate::rollup::bench::Bench;
use crate::rollup::{Closed, DAY_MS, HOUR_MS, OPEN_HOUR, SealKey, month_of, month_path};
use crate::{OneIn, Source};

/// The path of the month file of `at`, below the base of the recorder.
fn month_file(at: i64) -> String {
    let (year, month) = month_of(at);
    format!("telemetry/{}", month_path(year, month))
}

/// A seal that finds no room waits, and a start whose close waits still has frames to count: in
/// both, the writer gives no view, as its counting holds what a seal already holds, or not yet
/// all that it will. Once the seal is written, a view comes again and a read equals the log up
/// to it. Break: give a view in those states.
#[test]
fn no_view_while_a_seal_waits_or_a_start_counts() {
    let root = tempfile::tempdir().unwrap();
    let recorder = Recorder::attach(root.path());
    let open = DAY + 10 * HOUR_MS;
    let mut bench = Bench::fresh(root.path(), open);
    bench.rows(
        vec![row(open + 1, "a.example.", 1, Source::Cache)],
        OneIn::of(1),
    );
    recorder.fail(Step::Write, &month_file(open), Errno::NOSPC);
    let closed = bench.flush(open + HOUR_MS + 1);
    assert!(matches!(closed, Closed::Waits(_)), "{closed:?}");
    assert!(bench.rollups.waits() && !bench.rollups.replaying());
    assert!(View::of(&mut bench.rollups).is_none());
    let now = open + HOUR_MS + 60_001;
    assert_eq!(bench.close(now), Closed::Done);
    let stats = stats(root.path());
    let covers = publish(&stats, &mut bench);
    equal(
        &stats.hourly(open, now, now).unwrap(),
        &log_to(root.path(), covers),
    )
    .unwrap();
    // Hours that a run with the rollups off wrote, then a start whose close finds no room twice.
    drop(bench);
    let (mut off, _) = Bench::start(root.path(), now + MINUTE, OPEN_HOUR, 400);
    let hours: Vec<i64> = (2..5).map(|n| open + n * HOUR_MS).collect();
    for hour in &hours {
        off.rows_unseen(
            vec![row(hour + 10 * MINUTE, "b.example.", 2, Source::Cache)],
            OneIn::of(1),
        );
    }
    drop(off);
    recorder.fail(Step::Write, &month_file(open), Errno::NOSPC);
    recorder.fail(Step::Write, &month_file(open), Errno::NOSPC);
    let now = open + 5 * HOUR_MS + MINUTE;
    let (mut bench, closed) = Bench::start(root.path(), now, OPEN_HOUR, 400);
    assert!(matches!(closed, Closed::Waits(_)), "{closed:?}");
    assert!(bench.rollups.replaying());
    assert!(View::of(&mut bench.rollups).is_none());
    assert_eq!(bench.close(now), Closed::Done);
    assert!(!bench.rollups.replaying() && !bench.rollups.waits());
    let covers = publish(&stats, &mut bench);
    let read = stats.hourly(open, now, now).unwrap();
    equal(&read, &log_to(root.path(), covers)).unwrap();
    assert_eq!(read.len(), 4);
}

/// A view whose next hour holds questions while the clock is still in the open hour: the open
/// hour and the next hour are both counting, in `hourly` and `latency` alike, and the sealed hour
/// before them is not. Break: take `counting` from the open hour alone, in `hourly` or in
/// `latency`.
#[test]
fn the_next_hour_of_a_view_is_counting() {
    let (root, tree) = store();
    let open = DAY + 5 * HOUR_MS;
    let before = seal(open - HOUR_MS, 1);
    write(&tree, (2026, 12), &[sealed(before.clone())]);
    let stats = Stats::new(tree_of(root.path()), 400);
    let mut view = view_of(open, 3, Some(SealKey::of(&before)), 0);
    view.next.figures = figures(4);
    stats.publish(view);
    let now = open + 10 * MINUTE;
    let hours = stats.hourly(open - HOUR_MS, open + HOUR_MS, now).unwrap();
    let counting: Vec<(i64, u64, bool)> = hours
        .iter()
        .map(|hour| (hour.hourly.hour, hour.hourly.queries, hour.hourly.counting))
        .collect();
    assert_eq!(
        counting,
        vec![
            (open - HOUR_MS, 2, false),
            (open, 3, true),
            (open + HOUR_MS, 4, true)
        ]
    );
    for (hour, queries, counted) in counting {
        let latency = stats.latency(hour, hour, now).unwrap();
        assert_eq!(
            (latency.queries, latency.counting),
            (queries, counted),
            "{hour}"
        );
    }
}

/// A question that dropped since the last seal makes its day not exact while the view holds it,
/// and so does a correction that waits for an hour of the day, also outside the range of the
/// read: a sealed hour of that day is an estimate, and a sealed hour of the day before is not.
/// Break: leave the late days of the view out, the days of the corrections that wait, or those
/// of the corrections outside the range.
#[test]
fn the_late_days_of_a_view_make_their_hours_estimates() {
    let (root, tree) = store();
    let open = DAY + 5 * HOUR_MS;
    let (yesterday, today) = (DAY - 2 * HOUR_MS, DAY + 2 * HOUR_MS);
    let last = seal(today, 2);
    write(
        &tree,
        (2026, 12),
        &[sealed(seal(yesterday, 1)), sealed(last.clone())],
    );
    let stats = Stats::new(tree_of(root.path()), 400);
    let now = open + 10 * MINUTE;
    let estimated = |stats: &Stats| {
        let hours = stats.hourly(yesterday, today, now).unwrap();
        (
            hour_in(&hours, yesterday).estimated,
            hour_in(&hours, today).estimated,
        )
    };
    stats.publish(view_of(open, 3, Some(SealKey::of(&last)), 0));
    assert_eq!(estimated(&stats), (false, false));
    let mut view = view_of(open, 3, Some(SealKey::of(&last)), 0);
    view.late_days.insert(DAY);
    stats.publish(view);
    assert_eq!(estimated(&stats), (false, true));
    // A correction that waits for another hour of the day, past the range of the read and before
    // the open hour: its seal will mark the day, so the view does now.
    let mut view = view_of(open, 3, Some(SealKey::of(&last)), 0);
    view.corrections.push(Correction {
        hour: DAY + 4 * HOUR_MS,
        counters: Counters {
            queries: 1,
            ..Counters::default()
        },
        sampling: Sampling::default(),
    });
    stats.publish(view);
    assert_eq!(estimated(&stats), (false, true));
}

/// The writer committed an early seal of the open hour that the read does not find: the open
/// hour misses a part and is an estimate, and the next hour is open. Once the early seal is in
/// the month file, the open hour is open too. Break: leave the early seals of the open hour
/// unchecked.
#[test]
fn an_open_hour_whose_early_seal_went_misses_a_part() {
    let (root, tree) = store();
    let open = DAY + 5 * HOUR_MS;
    let before = seal(open - HOUR_MS, 1);
    let mut early = seal(open, 2);
    early.early = true;
    write(&tree, (2026, 12), &[sealed(before)]);
    let stats = Stats::new(tree_of(root.path()), 400);
    let now = open + 10 * MINUTE;
    stats.publish(view_of(open, 3, Some(SealKey::of(&early)), 1));
    let (_, read) = stats.hours(open, open + HOUR_MS, now).unwrap();
    assert_eq!(
        (read[0].state, read[1].state),
        (State::PartMissing, State::Open)
    );
    let hours = stats.hourly(open, open, now).unwrap();
    assert_eq!(
        (
            hours[0].hourly.queries,
            hours[0].estimated,
            hours[0].hourly.counting
        ),
        (3, true, true)
    );
    write(&tree, (2026, 12), &[sealed(early)]);
    let (_, read) = stats.hours(open, open, now).unwrap();
    assert_eq!(read[0].state, State::Open);
}

/// The clock stepped back into an hour that was sealed with no question, and a late question
/// waits as its correction: the hour is counting in `latency` as in `hourly`, from that
/// correction alone. Break: take the hour of the clock as not counting for a correction.
#[test]
fn a_correction_of_the_hour_of_the_clock_is_counting() {
    let (root, tree) = store();
    let hour = DAY + 2 * HOUR_MS;
    let mut empty = seal(hour, 1);
    empty.counters = Counters::default();
    write(&tree, (2026, 12), &[sealed(empty.clone())]);
    let stats = Stats::new(tree_of(root.path()), 400);
    let mut view = view_of(hour + 3 * HOUR_MS, 0, Some(SealKey::of(&empty)), 0);
    view.corrections.push(Correction {
        hour,
        counters: figures(2).counters,
        sampling: Sampling::default(),
    });
    stats.publish(view);
    let now = hour + 10 * MINUTE;
    let hours = stats.hourly(hour, hour, now).unwrap();
    assert_eq!(
        (hours[0].hourly.queries, hours[0].hourly.counting),
        (2, true)
    );
    let latency = stats.latency(hour, hour, now).unwrap();
    assert_eq!((latency.queries, latency.counting), (2, true));
}

/// A correction three or seven days ahead makes its day not exact in the view before its seal,
/// and in the month files after it. A correction eight days ahead makes its day not exact in
/// neither. So a read gives the same flags before and after the seal. Break: no upper bound on
/// the mark range in the view, or a bound other than the one of the seal.
#[test]
fn a_correction_of_a_later_day_reads_the_same_before_and_after_its_seal() {
    let root = tempfile::tempdir().unwrap();
    let _recorder = Recorder::attach(root.path());
    let open = DAY + 10 * HOUR_MS;
    let mut bench = Bench::fresh(root.path(), open);
    let (three, seven, eight) = (DAY + 3 * DAY_MS, DAY + 7 * DAY_MS, DAY + 8 * DAY_MS);
    let group = |hour: i64, queries: u64| crate::frame::CountGroup {
        hour,
        counters: Counters {
            queries,
            ..Counters::default()
        },
    };
    bench.counts_raw(vec![
        group(open, 1),
        group(three + 2 * HOUR_MS, 2),
        group(seven + 2 * HOUR_MS, 2),
        group(eight + 2 * HOUR_MS, 2),
    ]);
    let view = View::of(&mut bench.rollups).expect("a view");
    let taken = view.take(DAY, eight + DAY_MS, DAY, None, &mut |_| {});
    let before = (
        taken.late_days.contains(&three),
        taken.late_days.contains(&seven),
        taken.late_days.contains(&eight),
    );
    assert_eq!(before, (true, true, false));
    bench.flush(open + HOUR_MS + 1);
    let months = crate::rollup::Months::read(&bench.log.tree).unwrap();
    assert_eq!(
        (
            months.day_not_exact(three),
            months.day_not_exact(seven),
            months.day_not_exact(eight)
        ),
        before
    );
}
