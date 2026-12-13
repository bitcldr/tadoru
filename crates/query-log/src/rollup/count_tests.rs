//! The counting of the rollups: where the questions of each hour go, the next hour that a close
//! carries, the corrections and their bounds, and the plans of a close.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use super::count::{Counting, MAX_CORRECTIONS, Plan};
use super::hour::OPEN_HOUR;
use super::hour_tests::{DAY, row};
use super::runs::Runs;
use super::{DAY_MS, HOUR_MS};
use crate::OneIn;
use crate::frame::{CountGroup, Counters, Position};

fn at(frame: u32) -> Position {
    Position { segment: 1, frame }
}

fn group(hour: i64, queries: u64) -> CountGroup {
    CountGroup {
        hour,
        counters: Counters {
            queries,
            ..Counters::default()
        },
    }
}

/// A question of the open hour counts in it, one of the next hour in the next hour, and one of
/// any other hour in a correction of that hour. Break: count a question of the next hour into a
/// correction.
#[test]
fn each_question_goes_to_its_hour_the_next_hour_or_a_correction() {
    let open = DAY + 10 * HOUR_MS;
    let mut counting = Counting::new(open, OPEN_HOUR, 30);
    let runs = Runs::new();
    let rows = vec![
        row(1, open + 5, Some("a.example"), 1),
        row(2, open + HOUR_MS + 5, Some("b.example"), 2),
        row(3, open - 3 * HOUR_MS, Some("c.example"), 3),
        row(4, open + 4 * HOUR_MS, Some("d.example"), 4),
    ];
    counting.count_rows(at(3), &rows, &runs);
    counting.count_groups(
        at(4),
        &[
            group(open, 2),
            group(open + HOUR_MS, 3),
            group(open - HOUR_MS, 5),
        ],
    );
    assert_eq!(counting.open().counters().queries, 3);
    assert_eq!(counting.next().counters().queries, 4);
    let corrections: Vec<(i64, u64)> = counting
        .corrections()
        .iter()
        .map(|(hour, counters)| (*hour, counters.queries))
        .collect();
    assert_eq!(
        corrections,
        [
            (open - 3 * HOUR_MS, 1),
            (open - HOUR_MS, 5),
            (open + 4 * HOUR_MS, 1)
        ]
    );
    assert_eq!(counting.covers(), Some(at(4)));
    assert_eq!(counting.late_dropped(), 0);
}

/// A seal of the open hour makes the next hour the open hour, with what it counted, and clears
/// the corrections. Break: drop the next hour at a seal.
#[test]
fn a_seal_carries_the_next_hour_into_the_open_hour() {
    let open = DAY + 10 * HOUR_MS;
    let mut counting = Counting::new(open, OPEN_HOUR, 30);
    counting.count_groups(
        at(1),
        &[
            group(open, 1),
            group(open + HOUR_MS, 7),
            group(open - HOUR_MS, 2),
        ],
    );
    assert_eq!(counting.plan(open + HOUR_MS), Some(Plan::Hour(open)));
    counting.sealed(Plan::Hour(open));
    assert_eq!(counting.open().start(), open + HOUR_MS);
    assert_eq!(counting.open().counters().queries, 7);
    assert_eq!(counting.next().start(), open + 2 * HOUR_MS);
    assert!(counting.next().is_empty());
    assert!(counting.corrections().is_empty());
    assert_eq!(counting.plan(open + HOUR_MS), None);
}

/// Empty hours close as one run up to the next hour that counted questions, or up to the hour of
/// the clock. Break: end a run past an hour with questions.
#[test]
fn empty_hours_close_as_one_run() {
    let open = DAY;
    let mut counting = Counting::new(open, OPEN_HOUR, 30);
    // Nothing counted: one run up to the target.
    assert_eq!(
        counting.plan(open + 5 * HOUR_MS),
        Some(Plan::Run {
            start: open,
            end: open + 5 * HOUR_MS
        })
    );
    assert_eq!(
        Plan::Run {
            start: open,
            end: open + 5 * HOUR_MS
        }
        .hours(),
        5
    );
    // A question of the next hour ends the run there.
    counting.count_groups(at(1), &[group(open + HOUR_MS, 1)]);
    let plan = counting.plan(open + 5 * HOUR_MS).unwrap();
    assert_eq!(
        plan,
        Plan::Run {
            start: open,
            end: open + HOUR_MS
        }
    );
    counting.sealed(plan);
    assert_eq!(
        counting.plan(open + 5 * HOUR_MS),
        Some(Plan::Hour(open + HOUR_MS))
    );
    counting.sealed(Plan::Hour(open + HOUR_MS));
    let plan = counting.plan(open + 5 * HOUR_MS).unwrap();
    assert_eq!(
        plan,
        Plan::Run {
            start: open + 2 * HOUR_MS,
            end: open + 5 * HOUR_MS
        }
    );
    counting.sealed(plan);
    assert_eq!(counting.open().start(), open + 5 * HOUR_MS);
    assert_eq!(counting.next().start(), open + 6 * HOUR_MS);
}

/// A question of an hour before the days of the stats drops and counts under `late_dropped`,
/// with no mark, and one past the bound of the corrections drops with a mark of its day. A day
/// more than `LATER_MARK_DAYS` after the day of the open hour takes no mark. Break: keep a
/// correction past the bound, or no upper bound on the mark range.
#[test]
fn a_late_question_past_the_days_or_the_bound_drops() {
    let open = DAY + 10 * HOUR_MS;
    let mut counting = Counting::new(open, OPEN_HOUR, 2);
    counting.count_groups(at(1), &[group(DAY - 3 * DAY_MS, 4)]);
    assert_eq!(counting.late_dropped(), 4);
    assert!(counting.late_days().is_empty());
    assert!(counting.corrections().is_empty());
    let hours: Vec<CountGroup> = (0..MAX_CORRECTIONS as i64)
        .map(|n| group(open + (2 + n) * HOUR_MS, 1))
        .collect();
    counting.count_groups(at(2), &hours);
    assert_eq!(counting.corrections().len(), MAX_CORRECTIONS);
    // Another hour: dropped, with a mark of its day where that is at most `LATER_MARK_DAYS`
    // after the day of the open hour. The hour 43 days ahead takes none. An hour that has a
    // correction takes more.
    let last = open + (2 + MAX_CORRECTIONS as i64) * HOUR_MS;
    let earlier = open - 3 * HOUR_MS;
    counting.count_groups(
        at(3),
        &[
            group(earlier, 1),
            group(last, 2),
            group(open + 2 * HOUR_MS, 1),
        ],
    );
    assert_eq!(counting.late_dropped(), 7);
    let marked: Vec<i64> = counting.late_days().iter().copied().collect();
    assert_eq!(marked, [super::day_of(earlier)]);
    assert_eq!(counting.corrections()[&(open + 2 * HOUR_MS)].queries, 2);
}

/// A recount takes only the questions of the hours that it names, and no correction. Break:
/// count a correction in a recount.
#[test]
fn a_recount_takes_only_the_hours_that_it_names() {
    let open = DAY + 10 * HOUR_MS;
    let mut counting = Counting::new(open, OPEN_HOUR, 30);
    let rows = vec![
        row(1, open + 1, Some("a.example"), 1),
        row(2, open + HOUR_MS + 1, Some("a.example"), 1),
        row(3, open - HOUR_MS, Some("a.example"), 1),
    ];
    counting.recount_rows(at(5), &rows, &Runs::of(OneIn::of(4)), &[open]);
    assert_eq!(counting.open().counters().queries, 1);
    assert!(counting.next().is_empty());
    assert!(counting.corrections().is_empty());
    counting.recount_groups(
        at(6),
        &[group(open, 1), group(open + HOUR_MS, 2)],
        &[open, open + HOUR_MS],
    );
    assert_eq!(counting.open().counters().queries, 2);
    assert_eq!(counting.next().counters().queries, 2);
    assert_eq!(counting.covers(), Some(at(6)));
    // A row of a run of one in 4 weighs 4 in the lists.
    let lists = counting.open().lists();
    assert_eq!(lists.names.entries, vec![("a.example".into(), 4, 0)]);
}

/// The bound of the corrections in memory is the bound of a seal: a seal with that many reads,
/// and one more does not. Break: a larger bound.
#[test]
fn the_bound_of_the_corrections_is_that_of_a_seal() {
    use crate::frame::{self, Body, Correction, Seal};
    let seal = |count: usize| Seal {
        hour: DAY,
        hours: 1,
        counters: Counters::default(),
        devices: 0,
        percentiles: None,
        devices_estimated: false,
        times_estimated: false,
        early: false,
        purged: false,
        sampling: frame::Sampling::default(),
        origin: None,
        early_parts: 0,
        lists: None,
        covers: None,
        corrections: (0..count as i64)
            .map(|n| Correction {
                hour: DAY + (1 + n) * HOUR_MS,
                counters: Counters::default(),
                sampling: frame::Sampling::default(),
            })
            .collect(),
    };
    let read = |seal: Seal| {
        let Ok(bytes) = frame::write(0, &Body::Seal(Box::new(seal))) else {
            return false;
        };
        let mut unpacked = Vec::new();
        matches!(
            frame::read(&bytes, 0, frame::Before::default(), &mut unpacked),
            Ok(frame::Read::Valid { .. })
        )
    };
    assert!(read(seal(MAX_CORRECTIONS)));
    assert!(!read(seal(MAX_CORRECTIONS + 1)));
}
