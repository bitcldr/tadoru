//! Damage to the seals of a month file: a seal that does not read loses its part of its hours,
//! the start counts again from the floor of the valid seals, an early part that went, an hour of
//! corrections alone, a mark of a day of another month, and a lost seal whose input retention
//! deleted, which leaves its hour dark. After each damage, new rows land and a close seals them.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::Path;

use super::bench::Bench;
use super::close::{Closed, Log};
use super::damage_tests::{
    LATE_DAY, MINUTE, bytes_of, month_not_exact, overwrite, put, read, seal_places, start, tree,
};
use super::hour_tests::{DAY, row};
use super::month::{Months, month_days};
use super::{DAY_MS, HOUR_MS, hour_of};
use crate::OneIn;
use crate::frame::{Kind, Row};
use crate::retention::{Ask, Policy, bind, prune};
use crate::segment::{Damaged, Evidence, survey};
use crate::stats::{HourStats, Stats};

/// The month file of December 2026, the month of [`DAY`].
const DECEMBER: &str = "rollups/2026-12.rollup";

/// The month file of November 2026.
const NOVEMBER: &str = "rollups/2026-11.rollup";

/// `count` questions from `at` on, one a second, each from its own client.
pub(super) fn asked(at: i64, count: u8) -> Vec<Row<'static>> {
    (0..count)
        .map(|n| row(0, at + i64::from(n) * 1_000, Some("a.example"), n + 1))
        .collect()
}

/// The hours from `from` to `to` that `hourly` gives on the store under `root` at `now`, with no
/// view.
fn hourly(root: &Path, (from, to): (i64, i64), now: i64) -> Vec<HourStats> {
    Stats::new(tree(root), 400).hourly(from, to, now).unwrap()
}

/// The state of the read of `hour` on the store under `root` at `now`, by its name.
fn state_of(root: &Path, hour: i64, now: i64) -> String {
    let stats = Stats::new(tree(root), 400);
    let (_, hours) = stats.hours(hour, hour, now).unwrap();
    format!("{:?}", hours[0].state)
}

fn hour_in(hours: &[HourStats], hour: i64) -> Option<&HourStats> {
    hours.iter().find(|one| one.hourly.hour == hour)
}

/// The hour, whether it is early, and the questions of each valid seal with a question of the
/// month file of `month` under `root`, in the order of the file.
fn seals_of(root: &Path, month: (i32, u8)) -> Vec<(i64, bool, u64)> {
    read(root, month)
        .seals
        .iter()
        .filter(|(_, seal)| seal.counters.queries > 0 || !seal.corrections.is_empty())
        .map(|(_, seal)| (seal.hour, seal.early, seal.counters.queries))
        .collect()
}

/// The questions of the valid seals of `hour` that are not early in the month file of `month`.
fn sealed(root: &Path, month: (i32, u8), hour: i64) -> Vec<u64> {
    seals_of(root, month)
        .into_iter()
        .filter(|(at, early, _)| *at == hour && !early)
        .map(|(_, _, queries)| queries)
        .collect()
}

/// Overwrite the middle of the seal of each hour of `which`, with whether it is early, in the
/// month file of `month` at `path`. The place and the length of each of those seals before the
/// damage.
fn damage_seals(
    root: &Path,
    (path, month): (&str, (i32, u8)),
    which: &[(i64, bool)],
) -> Vec<(usize, usize)> {
    let before = read(root, month);
    let places = seal_places(&before);
    let mut bytes = bytes_of(root, path).unwrap();
    let mut hit = Vec::new();
    for (hour, early) in which {
        let index = before
            .seals
            .iter()
            .position(|(_, seal)| seal.hour == *hour && seal.early == *early)
            .expect("a seal of the hour");
        let (at, len) = places[index];
        overwrite(&mut bytes, at + len / 2, 8);
        hit.push(places[index]);
    }
    put(root, path, &bytes);
    hit
}

/// Rows sent at `now` land, and the close of their hour writes their seal into the month file of
/// December.
pub(super) fn still_writes(bench: &mut Bench, root: &Path, now: i64) {
    let hour = hour_of(now);
    bench.rows(asked(now + MINUTE, 2), OneIn::EVERY);
    assert_eq!(bench.flush(hour + HOUR_MS + MINUTE), Closed::Done);
    let queries = sealed(root, (2026, 12), hour);
    assert!(queries.iter().any(|count| *count >= 2), "{queries:?}");
}

/// The seal of `bench` of its open hour at `now`, early, as a redaction asks it.
fn seal_early(bench: &mut Bench, now: i64) {
    Log::sync(&mut bench.log).unwrap();
    bench.log.now = now;
    let closed = bench.rollups.close_early(&mut bench.log, now).unwrap();
    bench.log.take_runs(&mut bench.rollups);
    assert_eq!(closed, Closed::Done);
}

/// The last two hours of a day, each sealed, and the daily lists of the day after the second
/// seal. Its body is then overwritten, so an intact frame follows it. A later start counts the
/// hour again from the log into a new seal with every question of it. `hourly` gives the hour
/// its count again as an estimate, every day of the month is not exact, and the sink lists the
/// frame. Break: skip every frame of the log at the start.
#[test]
fn a_seal_that_does_not_read_is_counted_again_from_the_log() {
    let root = tempfile::tempdir().unwrap();
    let (h0, h1) = (DAY + 22 * HOUR_MS, DAY + 23 * HOUR_MS);
    let mut bench = Bench::fresh(root.path(), h0 + MINUTE);
    bench.rows(asked(h0 + 10 * MINUTE, 2), OneIn::EVERY);
    bench.flush(h1 + MINUTE);
    bench.rows(asked(h1 + 10 * MINUTE, 3), OneIn::EVERY);
    bench.flush(h1 + HOUR_MS + MINUTE);
    drop(bench);
    let before = read(root.path(), (2026, 12));
    assert_eq!(
        seals_of(root.path(), (2026, 12)),
        [(h0, false, 2), (h1, false, 3)]
    );
    assert_ne!(before.valid_frames().last().unwrap().1, Kind::Seal);
    let places = damage_seals(root.path(), (DECEMBER, (2026, 12)), &[(h1, false)]);
    let sink = Damaged::new();
    let now = h1 + 3 * HOUR_MS + 10 * MINUTE;
    let mut bench = start(root.path(), now, &sink).unwrap();
    assert_eq!(sealed(root.path(), (2026, 12), h1), [3]);
    let hours = hourly(root.path(), (h0, h1), now);
    let again = hour_in(&hours, h1).expect("the hour counted again");
    assert_eq!(again.hourly.queries, 3);
    assert!(again.estimated);
    assert!(month_not_exact(root.path(), (2026, 12)));
    let listed = sink.listed();
    assert_eq!(listed.len(), 1, "{listed:?}");
    assert_eq!(listed[0].path, DECEMBER);
    assert!(
        matches!(listed[0].evidence, Evidence::MonthFrame { from, .. } if from == places[0].0 as u64),
        "{listed:?}"
    );
    still_writes(&mut bench, root.path(), now);
}

/// Three seals of three hours, the second damaged and the third intact. `hourly` does not give
/// the second hour, and the first and the third keep their counts. The start writes no seal of
/// the second hour, as the valid seals around it cover its frames. The read of the file says that
/// no day of its month is exact. Break: do not take a frame that does not read, with a valid
/// frame after it, as damage in the scan of a month file.
#[test]
fn a_seal_between_valid_seals_loses_its_hour() {
    let root = tempfile::tempdir().unwrap();
    let hour = |n: i64| DAY + (2 + n) * HOUR_MS;
    let mut bench = Bench::fresh(root.path(), hour(0) + MINUTE);
    for n in 0..3 {
        bench.rows(asked(hour(n) + 10 * MINUTE, 2 + n as u8), OneIn::EVERY);
        bench.flush(hour(n + 1) + MINUTE);
    }
    drop(bench);
    damage_seals(root.path(), (DECEMBER, (2026, 12)), &[(hour(1), false)]);
    let damaged = read(root.path(), (2026, 12));
    assert!(damaged.month_not_exact() && damaged.damaged && !damaged.torn);
    let now = hour(3) + 20 * MINUTE;
    let mut bench = start(root.path(), now, &Damaged::new()).unwrap();
    assert!(sealed(root.path(), (2026, 12), hour(1)).is_empty());
    assert_eq!(sealed(root.path(), (2026, 12), hour(0)), [2]);
    assert_eq!(sealed(root.path(), (2026, 12), hour(2)), [4]);
    let hours = hourly(root.path(), (hour(0), hour(2)), now);
    assert!(hour_in(&hours, hour(1)).is_none(), "{hours:?}");
    assert_eq!(hour_in(&hours, hour(0)).unwrap().hourly.queries, 2);
    assert_eq!(hour_in(&hours, hour(2)).unwrap().hourly.queries, 4);
    still_writes(&mut bench, root.path(), now);
}

/// An hour with an early seal and the seal that ends it, and an intact seal after both. The early
/// seal is damaged. The hour keeps the count of the seal that ends it, it misses a part, and it
/// is never exact. The start writes no new seal of it. Break: count a damaged early seal as a
/// part that is there.
#[test]
fn an_early_seal_that_does_not_read_leaves_its_hour_short_of_a_part() {
    let root = tempfile::tempdir().unwrap();
    let (h0, h1, h2) = (DAY + 2 * HOUR_MS, DAY + 3 * HOUR_MS, DAY + 4 * HOUR_MS);
    let mut bench = Bench::fresh(root.path(), h0 + MINUTE);
    bench.rows(asked(h0 + 5 * MINUTE, 2), OneIn::EVERY);
    seal_early(&mut bench, h0 + 10 * MINUTE);
    bench.rows(asked(h0 + 20 * MINUTE, 3), OneIn::EVERY);
    bench.flush(h1 + MINUTE);
    bench.rows(asked(h1 + 5 * MINUTE, 1), OneIn::EVERY);
    bench.flush(h2 + MINUTE);
    drop(bench);
    assert_eq!(
        seals_of(root.path(), (2026, 12)),
        [(h0, true, 2), (h0, false, 3), (h1, false, 1)]
    );
    damage_seals(root.path(), (DECEMBER, (2026, 12)), &[(h0, true)]);
    let now = h2 + 20 * MINUTE;
    let hours = hourly(root.path(), (h0, h1), now);
    let short = hour_in(&hours, h0).unwrap();
    assert_eq!(short.hourly.queries, 3);
    assert!(short.estimated);
    assert_eq!(state_of(root.path(), h0, now), "PartMissing");
    let mut bench = start(root.path(), now, &Damaged::new()).unwrap();
    assert_eq!(
        seals_of(root.path(), (2026, 12)),
        [(h0, false, 3), (h1, false, 1)]
    );
    assert_eq!(state_of(root.path(), h0, now), "PartMissing");
    still_writes(&mut bench, root.path(), now);
}

/// The seal of an hour is damaged, and a later valid seal holds a correction of that hour.
/// `hourly` gives the hour with the count of the correction alone, and it is never exact. The
/// start writes no new seal of the hour. Break: give an hour with no seal as absent, also where a
/// correction names it.
#[test]
fn an_hour_with_a_lost_seal_keeps_its_correction() {
    let root = tempfile::tempdir().unwrap();
    let hour = |n: i64| DAY + (2 + n) * HOUR_MS;
    let mut bench = Bench::fresh(root.path(), hour(0) + MINUTE);
    bench.rows(asked(hour(0) + 5 * MINUTE, 2), OneIn::EVERY);
    bench.flush(hour(1) + MINUTE);
    bench.rows(asked(hour(1) + 5 * MINUTE, 3), OneIn::EVERY);
    bench.flush(hour(2) + MINUTE);
    bench.rows(asked(hour(2) + 5 * MINUTE, 2), OneIn::EVERY);
    // A late question of the second hour, after its seal: a correction in the next seal.
    bench.rows(asked(hour(1) + 30 * MINUTE, 1), OneIn::EVERY);
    bench.flush(hour(3) + MINUTE);
    bench.rows(asked(hour(3) + 5 * MINUTE, 1), OneIn::EVERY);
    bench.flush(hour(4) + MINUTE);
    drop(bench);
    let before = read(root.path(), (2026, 12));
    assert!(
        before.seals.iter().any(|(_, seal)| seal.hour == hour(2)
            && seal.corrections.iter().any(|one| one.hour == hour(1))),
        "{:?}",
        before.seals
    );
    damage_seals(root.path(), (DECEMBER, (2026, 12)), &[(hour(1), false)]);
    let now = hour(4) + 20 * MINUTE;
    let check = |root: &Path| {
        let hours = hourly(root, (hour(0), hour(3)), now);
        let corrected = hour_in(&hours, hour(1)).expect("the hour of the correction");
        assert_eq!(corrected.hourly.queries, 1);
        assert!(corrected.estimated);
        assert_eq!(state_of(root, hour(1), now), "Corrections");
    };
    check(root.path());
    let mut bench = start(root.path(), now, &Damaged::new()).unwrap();
    assert!(sealed(root.path(), (2026, 12), hour(1)).is_empty());
    check(root.path());
    still_writes(&mut bench, root.path(), now);
}

/// A late question of a day of November, with the clock in December: the mark of that day in the
/// November file, and its correction in a seal of December, which a later intact seal follows.
/// That seal is damaged. After a start the correction is gone, the day is not exact, and
/// `hourly` gives its hours as estimates. The other days of November stay exact, and every day
/// of December is not exact. Break: leave the marks of the days out of the days that a read of
/// the stats takes as not exact.
#[test]
fn a_lost_seal_that_names_another_month_leaves_that_day_not_exact() {
    let root = tempfile::tempdir().unwrap();
    let other = LATE_DAY - DAY_MS + 9 * HOUR_MS;
    let marked = LATE_DAY + 9 * HOUR_MS;
    let mut bench = Bench::fresh(root.path(), other + MINUTE);
    bench.rows(asked(other + 5 * MINUTE, 2), OneIn::EVERY);
    bench.flush(marked + MINUTE);
    bench.rows(asked(marked + 5 * MINUTE, 2), OneIn::EVERY);
    bench.flush(marked + HOUR_MS + MINUTE);
    bench.rows(asked(DAY + 5 * MINUTE, 2), OneIn::EVERY);
    bench.rows(asked(LATE_DAY + 12 * HOUR_MS, 1), OneIn::EVERY);
    bench.flush(DAY + HOUR_MS + MINUTE);
    bench.rows(asked(DAY + HOUR_MS + 5 * MINUTE, 1), OneIn::EVERY);
    bench.flush(DAY + 2 * HOUR_MS + MINUTE);
    drop(bench);
    assert!(
        read(root.path(), (2026, 11))
            .marked_days
            .contains(&LATE_DAY)
    );
    let december = read(root.path(), (2026, 12));
    let correcting = december
        .seals
        .iter()
        .position(|(_, seal)| !seal.corrections.is_empty())
        .expect("a seal with the correction");
    assert!(correcting + 1 < december.seals.len());
    let key = &december.seals[correcting].1;
    damage_seals(
        root.path(),
        (DECEMBER, (2026, 12)),
        &[(key.hour, key.early)],
    );
    let now = DAY + 2 * HOUR_MS + 20 * MINUTE;
    let mut bench = start(root.path(), now, &Damaged::new()).unwrap();
    let december = read(root.path(), (2026, 12));
    assert!(
        december
            .seals
            .iter()
            .all(|(_, seal)| seal.corrections.is_empty())
    );
    let months = Months::read(&tree(root.path())).unwrap();
    assert!(months.day_not_exact(LATE_DAY));
    let (first, next) = month_days(2026, 11);
    let exact: Vec<i64> = (first..next)
        .step_by(DAY_MS as usize)
        .filter(|day| !months.day_not_exact(*day))
        .collect();
    assert_eq!(exact.len(), 29, "{exact:?}");
    assert!(month_not_exact(root.path(), (2026, 12)));
    let hours = hourly(root.path(), (other, marked), now);
    assert!(hour_in(&hours, marked).unwrap().estimated, "{hours:?}");
    assert!(!hour_in(&hours, other).unwrap().estimated, "{hours:?}");
    assert!(bytes_of(root.path(), NOVEMBER).is_some());
    still_writes(&mut bench, root.path(), now);
}

/// The case of the old known limit, which the rule of a hole now meets: four seals of four hours
/// in the month of the clock, and the floor of the writer at the second seal. The second seal
/// covers the first questions of the third hour, and a real prune deletes the segment that holds
/// them. The roll before them writes the open hour of the rollups into the next head, as the
/// writer does. Then the third and the fourth seals are damaged. The start finds that the
/// segment of its floor is gone, and the head left bounds the frames that went: the third hour is
/// dark, with no seal, and the dark range counts its questions that are left. The fourth hour
/// counts all of its input, and the month is not exact, so `hourly` gives it as an estimate.
/// Break: no rule of a hole, which seals the third hour too low.
#[test]
fn a_lost_seal_whose_input_went_leaves_its_hour_dark() {
    let root = tempfile::tempdir().unwrap();
    let hour = |n: i64| DAY + (2 + n) * HOUR_MS;
    let mut bench = Bench::fresh(root.path(), hour(0) + MINUTE);
    bench.rows(asked(hour(0) + 5 * MINUTE, 2), OneIn::EVERY);
    bench.rows(asked(hour(1) + 5 * MINUTE, 2), OneIn::EVERY);
    bench.flush(hour(1) + 6 * MINUTE);
    bench.rows(asked(hour(2) + 5 * MINUTE, 3), OneIn::EVERY);
    // The first questions of the third hour end the first segment, under the seal of the second.
    super::hole_tests::roll_bound(&mut bench, crate::segment::Rule::Redaction);
    bench.flush(hour(2) + 6 * MINUTE);
    bench.rows(asked(hour(2) + 20 * MINUTE, 2), OneIn::EVERY);
    bench.rows(asked(hour(3) + 5 * MINUTE, 4), OneIn::EVERY);
    bench.flush(hour(3) + 6 * MINUTE);
    bench.rows(asked(hour(4) + 5 * MINUTE, 1), OneIn::EVERY);
    bench.flush(hour(4) + 6 * MINUTE);
    drop(bench);
    let before = read(root.path(), (2026, 12));
    let hours: Vec<i64> = seals_of(root.path(), (2026, 12))
        .iter()
        .map(|(hour, _, _)| *hour)
        .collect();
    assert_eq!(hours, [hour(0), hour(1), hour(2), hour(3)]);
    let floor = before
        .seals
        .iter()
        .find(|(_, seal)| seal.hour == hour(1))
        .and_then(|(_, seal)| seal.covers);
    let tree = tree(root.path());
    let account = bind(
        &tree,
        Policy {
            limit: 64 << 20,
            target: 0,
            max_segments: 8,
        },
    )
    .unwrap();
    let mut segments = survey(&tree).unwrap();
    let out = tree.backups_out().unwrap().unwrap();
    let ask = Ask {
        now: hour(4) + 10 * MINUTE,
        days: 400,
        floor,
        open: None,
        keep_newest: true,
        keep: None,
        slots: 0,
        source: None,
    };
    let pruned = prune(&tree, &out, &account, &mut segments, &ask);
    assert_eq!(pruned.deleted.len(), 1, "{:?}", pruned.deleted);
    drop((out, tree));
    damage_seals(
        root.path(),
        (DECEMBER, (2026, 12)),
        &[(hour(2), false), (hour(3), false)],
    );
    let now = hour(4) + 30 * MINUTE;
    let sink = Damaged::new();
    let mut bench = start(root.path(), now, &sink).unwrap();
    let dark = sink.uncounted().unwrap();
    assert_eq!(
        (dark.from, dark.through, dark.questions),
        (hour(2), hour(2), 2)
    );
    assert!(sealed(root.path(), (2026, 12), hour(2)).is_empty());
    assert_eq!(sealed(root.path(), (2026, 12), hour(3)), [4]);
    let hours = hourly(root.path(), (hour(2), hour(3)), now);
    assert!(
        hour_in(&hours, hour(2)).is_none_or(|one| one.hourly.queries == 0),
        "{hours:?}"
    );
    assert!(hour_in(&hours, hour(3)).unwrap().estimated, "{hours:?}");
    still_writes(&mut bench, root.path(), now);
}
