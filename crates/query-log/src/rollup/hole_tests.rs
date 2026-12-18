//! The rule of a hole: a lost seal whose frames retention deleted. The start finds that the
//! segment of the floor is gone, takes the bound of the hours of those frames from the first head
//! past the gap, and leaves the hours from its open hour through that bound dark. No seal holds a
//! dark hour, each question of one counts in the dark range alone, and the counting opens at the
//! hour after them. Where no head past the gap holds a bound, the clock gives it. A month file
//! that a fault deleted whole is made again with a mark of its month.
//!
//! The runs here are of the bench, whose own rolls write `Unknown`. A roll of a test writes the
//! bound of the rollups into the next head, as a live roll of the writer does.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::Path;

use super::bench::{Bench, STORE};
use super::close::{Closed, Log};
use super::damage_tests::{
    MINUTE, aside_names, bytes_of, junk, overwrite, put, read, seal_places, start, tree,
};
use super::hour_tests::{DAY, row};
use super::month::{Months, month_days};
use super::runs::Runs;
use super::{DAY_MS, HOUR_MS, day_of};
use crate::durable::hooks::Recorder;
use crate::frame::{CountGroup, Counters, HeadBound, Position, Row};
use crate::retention::{Ask, Policy, bind, prune};
use crate::segment::{self, Damaged, DarkBound, Rule, Uncounted, segment_bytes, survey};
use crate::stats::Stats;
use crate::{Kind, OneIn};

/// The month file of December 2026, the month of [`DAY`].
const DECEMBER: &str = "rollups/2026-12.rollup";

/// The hour `n` of the runs here: 02:00 UTC of [`DAY`] and on.
pub(super) const fn hour(n: i64) -> i64 {
    DAY + (2 + n) * HOUR_MS
}

/// `count` questions from `at` on, one a second, each from its own client.
pub(super) fn asked(at: i64, count: u8) -> Vec<Row<'static>> {
    (0..count)
        .map(|n| row(0, at + i64::from(n) * 1_000, Some("a.example"), n + 1))
        .collect()
}

/// Seal the open segment of `bench` by `rule`, and open the next one with the bound of its
/// rollups, as a live roll of the writer does.
pub(super) fn roll_bound(bench: &mut Bench, rule: Rule) {
    Log::sync(&mut bench.log).unwrap();
    let open = bench.log.open.take().unwrap();
    let number = open.number();
    open.seal(rule).unwrap();
    let next = segment::open_next_with(
        &bench.log.tree,
        STORE,
        number + 1,
        (bench.log.now, segment_bytes(1024)),
        bench.rollups.open_bound(),
    )
    .unwrap();
    bench.log.open = Some(next);
    bench.log.runs = Runs::new();
}

/// A run on a new store: for each hour `n` of `per`, `per[n]` questions at five past it, a close
/// of the hour once it ends, and a roll to a head with the bound of the rollups. So the frames of
/// hour `n` are in segment `n + 1`, its seal covers them, and the head of segment `n + 2` holds
/// `Open` of hour `n + 1`.
pub(super) fn hours_run(root: &Path, per: &[u8]) -> Bench {
    let mut bench = Bench::fresh(root, hour(0) + MINUTE);
    for (n, count) in (0..).zip(per) {
        bench.rows(asked(hour(n) + 5 * MINUTE, *count), OneIn::EVERY);
        assert_eq!(bench.flush(hour(n + 1) + MINUTE), Closed::Done);
        roll_bound(&mut bench, Rule::Size);
    }
    bench
}

/// The bound of the head of each segment under `root`, by its number.
pub(super) fn heads(root: &Path) -> Vec<(u64, HeadBound)> {
    let mut heads: Vec<(u64, HeadBound)> = survey(&tree(root))
        .unwrap()
        .iter()
        .filter_map(|known| known.number.zip(known.bound))
        .collect();
    heads.sort_unstable_by_key(|(number, _)| *number);
    heads
}

/// The position that the seal of `hour` covers, in the month file of December.
pub(super) fn covers_of(root: &Path, hour: i64) -> Option<Position> {
    read(root, (2026, 12))
        .seals
        .iter()
        .find(|(_, seal)| seal.hour == hour && !seal.early)
        .and_then(|(_, seal)| seal.covers)
}

/// A real prune of the log under `root` by retention, with the floor `floor`, as the writer of a
/// later run would have it. The numbers of the segments that went.
pub(super) fn prune_to(root: &Path, floor: Option<Position>, now: i64) -> Vec<u64> {
    let tree = tree(root);
    let account = bind(
        &tree,
        Policy {
            limit: 64 << 20,
            target: 0,
            max_segments: 64,
        },
    )
    .unwrap();
    let mut segments = survey(&tree).unwrap();
    let out = tree.backups_out().unwrap().unwrap();
    let ask = Ask {
        now,
        days: 400,
        floor,
        open: None,
        keep_newest: true,
        keep: None,
        slots: 0,
        source: None,
    };
    let pruned = prune(&tree, &out, &account, &mut segments, &ask);
    pruned
        .deleted
        .iter()
        .filter_map(|(_, number, _)| *number)
        .collect()
}

/// Overwrite the middle of the seal of each hour of `hours` in the month file of December, so
/// an intact frame follows each.
pub(super) fn damage(root: &Path, hours: &[i64]) {
    let before = read(root, (2026, 12));
    let places = seal_places(&before);
    let mut bytes = bytes_of(root, DECEMBER).unwrap();
    for at in hours {
        let index = before
            .seals
            .iter()
            .position(|(_, seal)| seal.hour == *at && !seal.early)
            .expect("a seal of the hour");
        let (place, len) = places[index];
        overwrite(&mut bytes, place + len / 2, 8);
    }
    put(root, DECEMBER, &bytes);
}

/// The questions of each valid seal of `hour` that is not early, in the month files under
/// `root`.
pub(super) fn sealed(root: &Path, hour: i64) -> Vec<u64> {
    Months::read(&tree(root))
        .unwrap()
        .seals()
        .iter()
        .filter(|seal| seal.hour == hour && seal.hours == 1 && !seal.early)
        .map(|seal| seal.counters.queries)
        .collect()
}

/// Whether a valid seal of the month files under `root` holds `hour`, in its hours.
pub(super) fn holds(root: &Path, hour: i64) -> bool {
    Months::read(&tree(root))
        .unwrap()
        .seals()
        .iter()
        .any(|seal| {
            let end = seal.hour + i64::from(seal.hours) * HOUR_MS;
            (seal.hour..end).contains(&hour) && !seal.early
        })
}

/// The state of the read of `hour` by the stats of the store under `root` at `now`, by name.
fn state_of(root: &Path, hour: i64, now: i64) -> String {
    let stats = Stats::new(tree(root), 400);
    let (_, hours) = stats.hours(hour, hour, now).unwrap();
    format!("{:?}", hours[0].state)
}

/// Whether each day of the month `month` is not exact by the month files under `root`.
fn month_not_exact(root: &Path, (year, month): (i32, u8)) -> bool {
    let months = Months::read(&tree(root)).unwrap();
    let (first, next) = month_days(year, month);
    (first..next)
        .step_by(DAY_MS as usize)
        .all(|day| months.day_not_exact(day))
}

/// The run of five hours of 1 to 5 questions, so seals S0 to S4. The seal of the fourth
/// hour covers its frames, and a later writer prunes up to there. The start at 30 minutes past
/// hour 5 then finds the seals of hours 3 and 4 damaged.
fn lost_run(root: &Path) -> i64 {
    let mut bench = hours_run(root, &[1, 2, 3, 4, 5]);
    bench.rows(asked(hour(5) + 5 * MINUTE, 6), OneIn::EVERY);
    Log::sync(&mut bench.log).unwrap();
    drop(bench);
    let floor = covers_of(root, hour(3));
    let now = hour(5) + 30 * MINUTE;
    assert_eq!(prune_to(root, floor, now), [1, 2, 3, 4]);
    now
}

/// The seals of hours 3 and 4 are lost, and a real prune deleted the frames of hours 0 to
/// 3 under the floor of the seal of hour 3. The start finds that the segment of its floor is
/// gone. The first head left, of segment 5, holds `Open` of hour 4, so the hours from 3 through 5
/// are dark: no seal holds them through the closes of hours 6 and 7, and the stats read them as
/// missing. The dark range counts the questions of those hours in the frames that are left, and
/// the rows of them that come after the start. Hours 6 and 7 hold their input. Breaks: no bound
/// (C as none), a dark range that ends at O, and a question of a dark hour that counts nowhere.
#[test]
fn a_lost_seal_whose_frames_went_leaves_its_hours_dark() {
    let root = tempfile::tempdir().unwrap();
    let now = lost_run(root.path());
    damage(root.path(), &[hour(3), hour(4)]);
    assert_eq!(
        heads(root.path())[0],
        (
            5,
            HeadBound::Open {
                hour: hour(4),
                policy: false
            }
        )
    );
    let sink = Damaged::new();
    let mut bench = start(root.path(), now, &sink).unwrap();
    let dark = Uncounted {
        from: hour(3),
        through: hour(5),
        questions: 5 + 6,
        bound: DarkBound::Head,
    };
    assert_eq!(sink.uncounted(), Some(dark));
    // A late row of hour 5, and rows of hours 6 and 7.
    bench.rows(asked(hour(5) + 40 * MINUTE, 2), OneIn::EVERY);
    assert_eq!(bench.flush(hour(5) + 50 * MINUTE), Closed::Done);
    bench.rows(asked(hour(6) + 5 * MINUTE, 3), OneIn::EVERY);
    assert_eq!(bench.flush(hour(7) + MINUTE), Closed::Done);
    bench.rows(asked(hour(7) + 5 * MINUTE, 4), OneIn::EVERY);
    assert_eq!(bench.flush(hour(8) + MINUTE), Closed::Done);
    let uncounted = bench.rollups.uncounted().unwrap();
    assert_eq!(uncounted.questions, 5 + 6 + 2, "{uncounted:?}");
    for at in [hour(3), hour(4), hour(5)] {
        assert!(!holds(root.path(), at), "a seal of a dark hour {at}");
        assert_eq!(state_of(root.path(), at, hour(8) + MINUTE), "Missing");
    }
    assert_eq!(sealed(root.path(), hour(6)), [3]);
    assert_eq!(sealed(root.path(), hour(7)), [4]);
}

/// A counts frame of one group of `queries` questions of `hour`.
pub(super) fn group(hour: i64, queries: u64) -> CountGroup {
    CountGroup {
        hour,
        counters: Counters {
            queries,
            ..Counters::default()
        },
    }
}

/// `Open` of `hour`, of no policy.
pub(super) const fn open(hour: i64) -> HeadBound {
    HeadBound::Open {
        hour,
        policy: false,
    }
}

/// The month file of December, which holds every seal, goes
/// whole, so no valid seal is left, and the start is on the next day. The dark hours start at
/// the day of the first question that is left, not at the day of the clock, and run through the
/// bound of the first head left. December has no file, so the start makes it again with a mark of
/// its month first, and its folder: no day of it is exact. Breaks: the first dark hour at the day
/// of the clock, the trigger that also needs a month file that is not exact, a start that leaves
/// out the mark of a month that lost its file, and a mark that does not make its folder.
#[test]
fn a_month_file_that_went_whole_leaves_its_hours_dark_from_the_first_question() {
    let root = tempfile::tempdir().unwrap();
    lost_run(root.path());
    // The folder of the month files goes with its only file.
    std::fs::remove_dir_all(root.path().join("telemetry").join("rollups")).unwrap();
    let now = DAY + DAY_MS + hour(0) - DAY + 30 * MINUTE;
    let sink = Damaged::new();
    let mut bench = start(root.path(), now, &sink).unwrap();
    let dark = sink.uncounted().unwrap();
    assert_eq!((dark.from, dark.through), (DAY, hour(5)), "{dark:?}");
    bench.log.now = now + 5 * MINUTE;
    assert_eq!(dark.questions, 5 + 6, "{dark:?}");
    assert!(read(root.path(), (2026, 12)).month_marked);
    assert!(month_not_exact(root.path(), (2026, 12)));
    bench.rows(asked(now + 5 * MINUTE, 3), OneIn::EVERY);
    assert_eq!(bench.flush(now + HOUR_MS + MINUTE), Closed::Done);
    for at in [hour(0), hour(3), hour(5)] {
        assert!(!holds(root.path(), at), "a seal of a dark hour {at}");
    }
    assert_eq!(sealed(root.path(), hour_of_clock(now)), [3]);
    assert!(month_not_exact(root.path(), (2026, 12)));
}

/// The start of the hour of `at`.
const fn hour_of_clock(at: i64) -> i64 {
    at - at.rem_euclid(HOUR_MS)
}

/// The day of November 10, 2026.
const NOVEMBER_10: i64 = DAY - 23 * DAY_MS;

/// On November 10 a question of November 11 counts while the open hour
/// is November 10: a correction, and a mark of its day in the month file of November. A real
/// prune then deletes its frame, and the month file of November goes whole, with that mark. The
/// start finds the hole and no month file of November, so it makes that file again with a mark of
/// its month before any seal. The run goes on through November 11, and the count of that hour is
/// never exact. Break: a start that leaves out the marks of the months that lost their file.
#[test]
fn a_month_file_that_went_whole_keeps_the_days_of_its_marks_not_exact() {
    let root = tempfile::tempdir().unwrap();
    let at = |n: i64| NOVEMBER_10 + (2 + n) * HOUR_MS;
    // The next day, within the span of a segment, so no roll of the bench comes of it.
    let later = NOVEMBER_10 + DAY_MS + HOUR_MS;
    let mut bench = Bench::fresh(root.path(), at(0) + MINUTE);
    for n in 0..4 {
        bench.rows(asked(at(n) + 5 * MINUTE, 2), OneIn::EVERY);
        if n == 1 {
            bench.rows_raw(asked(later, 1), OneIn::EVERY);
        }
        assert_eq!(bench.flush(at(n + 1) + MINUTE), Closed::Done);
        roll_bound(&mut bench, Rule::Size);
    }
    let november = "rollups/2026-11.rollup";
    assert!(
        read(root.path(), (2026, 11))
            .marked_days
            .contains(&day_of(later))
    );
    bench.rows(asked(at(4) + 5 * MINUTE, 2), OneIn::EVERY);
    Log::sync(&mut bench.log).unwrap();
    drop(bench);
    let floor = Months::read(&tree(root.path()))
        .unwrap()
        .seals()
        .iter()
        .find(|seal| seal.hour == at(2))
        .and_then(|seal| seal.covers);
    assert_eq!(prune_to(root.path(), floor, at(4) + 10 * MINUTE), [1, 2, 3]);
    std::fs::remove_file(root.path().join("telemetry").join(november)).unwrap();
    let now = at(4) + 30 * MINUTE;
    let sink = Damaged::new();
    let mut bench = start(root.path(), now, &sink).unwrap();
    assert!(sink.uncounted().is_some());
    assert!(read(root.path(), (2026, 11)).month_marked);
    bench.log.now = later + 5 * MINUTE;
    bench.rows(asked(later + 5 * MINUTE, 3), OneIn::EVERY);
    assert_eq!(bench.flush(later + HOUR_MS + MINUTE), Closed::Done);
    assert_eq!(sealed(root.path(), hour_of_clock(later)), [3]);
    let months = Months::read(&tree(root.path())).unwrap();
    assert!(months.day_not_exact(day_of(later)));
}

/// Every seal is valid, and the prune deletes the segment of the floor,
/// as its last frame is the floor: no frame went that no seal holds. The first head left holds
/// `Open` of hour 3, more than an hour before the open hour 5, so its bound is before the open
/// hour and no hour is dark. No hour gets a second seal. The store holds a month file of October
/// and none of November, and the start makes no month file again, as no hour is dark. Breaks: a
/// dark range from the open hour through the later of the bound and the open hour, and a start
/// with no dark hour that makes the lost months again.
#[test]
fn a_prune_of_the_segment_of_the_floor_with_no_loss_leaves_no_hour_dark() {
    let root = tempfile::tempdir().unwrap();
    let mut bench = hours_run(root.path(), &[1, 2, 3, 4, 5]);
    Log::sync(&mut bench.log).unwrap();
    drop(bench);
    crate::flow::testing::put_seal(&tree(root.path()), OCTOBER_20, None);
    let floor = covers_of(root.path(), hour(2));
    let now = hour(5) + 30 * MINUTE;
    assert_eq!(prune_to(root.path(), floor, now), [1, 2, 3]);
    assert_eq!(heads(root.path())[0], (4, open(hour(3))));
    let sink = Damaged::new();
    let mut bench = start(root.path(), now, &sink).unwrap();
    assert_eq!(sink.uncounted(), None);
    assert_eq!(bench.rollups.counting().open().start(), hour(5));
    bench.rows(asked(hour(5) + 40 * MINUTE, 2), OneIn::EVERY);
    assert_eq!(bench.flush(hour(6) + MINUTE), Closed::Done);
    for n in 0..6 {
        assert_eq!(sealed(root.path(), hour(n)).len(), 1, "hour {n}");
    }
    assert_eq!(sealed(root.path(), hour(5)), [2]);
    assert!(bytes_of(root.path(), NOVEMBER).is_none());
}

/// 10:00 UTC of October 20, 2026, an hour of a month file that a test holds before December.
const OCTOBER_20: i64 = DAY - 44 * DAY_MS + 10 * HOUR_MS;

/// The month file of November 2026.
const NOVEMBER: &str = "rollups/2026-11.rollup";

/// The lost seal of the hours 3 and 4, with a month file of October and of December and none of
/// November between them. The start makes the file of November again, with a mark of its month,
/// and leaves the two others as they are. Break: a range of the lost months that starts at the
/// month of the open hour.
#[test]
fn the_lost_months_start_at_the_oldest_month_file() {
    let root = tempfile::tempdir().unwrap();
    let now = lost_run(root.path());
    damage(root.path(), &[hour(3), hour(4)]);
    crate::flow::testing::put_seal(&tree(root.path()), OCTOBER_20, None);
    let sink = Damaged::new();
    drop(start(root.path(), now, &sink).unwrap());
    assert!(sink.uncounted().is_some());
    assert!(read(root.path(), (2026, 11)).month_marked);
    assert!(!read(root.path(), (2026, 10)).month_marked);
    assert!(!read(root.path(), (2026, 12)).month_marked);
}

/// The lost seal of the hours 3 and 4, and a start with the clock three years ahead. The range of
/// the lost months runs to the month of the clock, but the start makes no more files than the
/// months of the stats: 400 days give 17 months from December 2026, so April 2028 is the last one
/// marked, and May 2028 is not. Break: a range with no cap.
#[test]
fn the_lost_months_of_a_clock_far_ahead_stay_within_the_months_of_the_stats() {
    let root = tempfile::tempdir().unwrap();
    let now = lost_run(root.path());
    damage(root.path(), &[hour(3), hour(4)]);
    let far = now + 3 * 365 * DAY_MS;
    let sink = Damaged::new();
    drop(start(root.path(), far, &sink).unwrap());
    assert_eq!(sink.uncounted().unwrap().through, hour(5));
    let tree = tree(root.path());
    let marked = |month: (i32, u8)| {
        super::month::read_month(&tree, month.0, month.1)
            .unwrap()
            .is_some_and(|file| file.month_marked)
    };
    assert!(marked((2027, 1)));
    assert!(marked((2028, 4)));
    assert!(!marked((2028, 5)));
}

/// A cut leaves a segment past the floor with no head, which the start deletes, so a number
/// is missing in the middle of the log. The segment of the floor stands, so no hour is dark, and
/// the start counts every frame left. Break: a trigger that holds for each number that is missing.
#[test]
fn a_number_missing_past_the_floor_leaves_no_hour_dark() {
    let root = tempfile::tempdir().unwrap();
    let mut bench = hours_run(root.path(), &[1, 2, 3, 4]);
    bench.rows(asked(hour(4) + 5 * MINUTE, 5), OneIn::EVERY);
    Log::sync(&mut bench.log).unwrap();
    drop(bench);
    // The head of segment 4, past the floor of the seal of hour 1, cut to a few bytes.
    let path = crate::segment::survey(&tree(root.path()))
        .unwrap()
        .iter()
        .find(|known| known.number == Some(4))
        .map(|known| known.place.path())
        .unwrap();
    put(root.path(), &path, &[0x54, 0x51]);
    let now = hour(4) + 30 * MINUTE;
    let sink = Damaged::new();
    let bench = start(root.path(), now, &sink).unwrap();
    assert!(!heads(root.path()).iter().any(|(number, _)| *number == 4));
    assert_eq!(sink.uncounted(), None);
    assert_eq!(bench.rollups.counting().open().start(), hour(4));
    assert_eq!(bench.rollups.counting().open().counters().queries, 5);
}

/// A step of the clock back. The clock goes ahead to hour 10, a close takes the open
/// hour there, and a roll writes `Open` of hour 11. The clock comes back to hour 3, the seals of
/// hours 9 and 10 are lost, and a prune deletes the frames of hour 10. The bound is hour 12,
/// later than the clock, so the counting opens at hour 13, and no close runs while the clock is
/// before it. A live row of hour 10, as the clock passes it again, counts in the dark range. Once
/// the clock passes hour 13 the closes go on, and no seal holds hours 9 to 12. Break: a bound
/// that the clock hour of the start caps.
#[test]
fn after_a_step_of_the_clock_back_the_closes_wait_for_the_bound() {
    let root = tempfile::tempdir().unwrap();
    let mut bench = hours_run(root.path(), &[1, 2]);
    bench.log.now = hour(10) + 5 * MINUTE;
    bench.rows(asked(hour(10) + 5 * MINUTE, 3), OneIn::EVERY);
    assert_eq!(bench.flush(hour(11) + MINUTE), Closed::Done);
    roll_bound(&mut bench, Rule::Size);
    // The clock back at hour 3: late questions of hour 3, which count into corrections.
    bench.log.now = hour(3) + 5 * MINUTE;
    bench.rows(asked(hour(3) + 5 * MINUTE, 4), OneIn::EVERY);
    Log::sync(&mut bench.log).unwrap();
    drop(bench);
    let floor = covers_of(root.path(), hour(10));
    damage(root.path(), &[hour(9), hour(10)]);
    assert_eq!(
        prune_to(root.path(), floor, hour(3) + 10 * MINUTE),
        [1, 2, 3]
    );
    assert_eq!(heads(root.path())[0], (4, open(hour(11))));
    let now = hour(3) + 30 * MINUTE;
    let sink = Damaged::new();
    let mut bench = start(root.path(), now, &sink).unwrap();
    let dark = sink.uncounted().unwrap();
    assert_eq!((dark.from, dark.through), (hour(9), hour(12)), "{dark:?}");
    assert_eq!(bench.rollups.counting().open().start(), hour(13));
    let before = Months::read(&tree(root.path())).unwrap().seals().len();
    for n in 4..13 {
        assert!(
            !bench.rollups.due(hour(n) + MINUTE),
            "a close due at hour {n}"
        );
        assert_eq!(bench.flush(hour(n) + MINUTE), Closed::Done);
        if n == 10 {
            bench.rows(asked(hour(10) + 5 * MINUTE, 2), OneIn::EVERY);
        }
    }
    assert_eq!(
        Months::read(&tree(root.path())).unwrap().seals().len(),
        before
    );
    assert_eq!(bench.rollups.uncounted().unwrap().questions, 2);
    bench.rows(asked(hour(13) + 5 * MINUTE, 5), OneIn::EVERY);
    assert_eq!(bench.flush(hour(14) + MINUTE), Closed::Done);
    assert_eq!(sealed(root.path(), hour(13)), [5]);
    for n in 9..13 {
        assert!(!holds(root.path(), hour(n)), "a seal of the dark hour {n}");
    }
}

/// A question of a later day counts while the open hour stays at
/// hour 1. It goes into a correction, and its day takes a mark. No head holds its hour. So after
/// the fault of the lost seal, the dark hours end at the bound of the first head left, far before
/// it, and its day stays marked. Break: the bound of a head that takes the latest hour that the
/// counting holds.
#[test]
fn a_question_of_a_later_day_moves_no_head() {
    let root = tempfile::tempdir().unwrap();
    // Within the span of a segment, so no roll of the bench comes of it.
    let later = DAY + DAY_MS + HOUR_MS;
    let mut bench = Bench::fresh(root.path(), hour(0) + MINUTE);
    for (n, count) in (0..).zip([1u8, 2, 3, 4, 5]) {
        bench.rows(asked(hour(n) + 5 * MINUTE, count), OneIn::EVERY);
        assert_eq!(bench.flush(hour(n + 1) + MINUTE), Closed::Done);
        // The correction waits for the next seal as the roll comes.
        if n == 1 {
            bench.rows_raw(asked(later, 1), OneIn::EVERY);
        }
        roll_bound(&mut bench, Rule::Size);
    }
    bench.rows(asked(hour(5) + 5 * MINUTE, 6), OneIn::EVERY);
    Log::sync(&mut bench.log).unwrap();
    drop(bench);
    for (number, bound) in heads(root.path()).into_iter().skip(1) {
        assert_eq!(
            bound,
            open(hour(i64::try_from(number).unwrap() - 1)),
            "{number}"
        );
    }
    let floor = covers_of(root.path(), hour(3));
    let now = hour(5) + 30 * MINUTE;
    assert_eq!(prune_to(root.path(), floor, now), [1, 2, 3, 4]);
    damage(root.path(), &[hour(3), hour(4)]);
    let sink = Damaged::new();
    drop(start(root.path(), now, &sink).unwrap());
    let dark = sink.uncounted().unwrap();
    assert_eq!((dark.from, dark.through), (hour(3), hour(5)), "{dark:?}");
    let months = Months::read(&tree(root.path())).unwrap();
    assert!(months.day_not_exact(day_of(later)));
}

/// Under the recorder: the run of the lost seal, with the newest head at hour 7, two hours past the
/// bound of the first head left. Each crash image of the start, through the reopen and the first
/// seal at the hour after the bound, gives that bound, from the first head left and not from the
/// newest one: the counting opens at hour 6, or the seal of hour 6 is there. No image seals a
/// dark hour. Break: the bound from the newest head.
#[test]
fn each_crash_image_of_a_hole_start_keeps_the_bound_of_the_first_head() {
    let root = tempfile::tempdir().unwrap();
    let mut bench = hours_run(root.path(), &[1, 2, 3, 4, 5]);
    bench.rows(asked(hour(5) + 5 * MINUTE, 6), OneIn::EVERY);
    assert_eq!(bench.flush(hour(7) + MINUTE), Closed::Done);
    roll_bound(&mut bench, Rule::Size);
    Log::sync(&mut bench.log).unwrap();
    drop(bench);
    let floor = covers_of(root.path(), hour(3));
    assert_eq!(
        prune_to(root.path(), floor, hour(7) + 2 * MINUTE),
        [1, 2, 3, 4]
    );
    damage(root.path(), &[hour(3), hour(4), hour(5), hour(6)]);
    let heads = heads(root.path());
    assert_eq!(heads[0], (5, open(hour(4))));
    assert_eq!(heads.last().unwrap().1, open(hour(7)));
    let recorder = Recorder::attach(root.path());
    let now = hour(7) + 30 * MINUTE;
    let mark = recorder.mark();
    let mut bench = start(root.path(), now, &Damaged::new()).unwrap();
    assert_eq!(bench.rollups.uncounted().unwrap().through, hour(5));
    bench.rows(asked(hour(7) + 40 * MINUTE, 2), OneIn::EVERY);
    assert_eq!(bench.flush(hour(8) + MINUTE), Closed::Done);
    assert!(holds(root.path(), hour(6)));
    drop(bench);
    let mut images = 0;
    recorder.each_image(mark, &mut |image| {
        let copy = tempfile::tempdir().unwrap();
        image.write_to(copy.path()).unwrap();
        let had = holds(copy.path(), hour(6));
        let sink = Damaged::new();
        let again = start(copy.path(), now + 1_000, &sink).unwrap();
        // Without the seal of hour 6 the start finds the same bound. With it, the hours through
        // the bound are before the open hour, and none is dark.
        match had {
            false => {
                let dark = sink.uncounted().expect("a dark range");
                assert_eq!(
                    (dark.from, dark.through),
                    (hour(3), hour(5)),
                    "{}",
                    image.describe()
                );
            }
            true => assert_eq!(sink.uncounted(), None, "{}", image.describe()),
        }
        drop(again);
        for n in 3..6 {
            assert!(!holds(copy.path(), hour(n)), "{} {n}", image.describe());
        }
        images += 1;
    });
    assert!(images > 2, "{images}");
}

/// The day of the open hour holds the bytes of the corrections of its valid seals, the open
/// hour is an early seal last on the disk, and a question of an hour before it is in a frame that
/// is left. The reopen at the hour after the bound keeps the bytes of the share of that day, as it
/// is the same day, and it drops the early parts, as their hour is dark: the seal of that hour is
/// whole. The question before the dark hours counts as a correction, and its day takes a mark.
/// Breaks: a reopen that sets the share to zero, and a reopen that keeps the early parts.
#[test]
fn the_reopen_keeps_the_share_and_drops_the_early_parts_of_a_dark_hour() {
    let root = tempfile::tempdir().unwrap();
    let mut bench = Bench::fresh(root.path(), hour(0) + MINUTE);
    for (n, count) in (0..).zip([1u8, 2, 3]) {
        bench.rows(asked(hour(n) + 5 * MINUTE, count), OneIn::EVERY);
        // A late question of the day before: a correction in the seal of hour 1.
        if n == 1 {
            bench.rows(asked(hour(-5) + 10 * MINUTE, 1), OneIn::EVERY);
        }
        assert_eq!(bench.flush(hour(n + 1) + MINUTE), Closed::Done);
        roll_bound(&mut bench, Rule::Size);
    }
    bench.rows(asked(hour(3) + 5 * MINUTE, 4), OneIn::EVERY);
    Log::sync(&mut bench.log).unwrap();
    bench.log.now = hour(3) + 10 * MINUTE;
    let early = bench
        .rollups
        .close_early(&mut bench.log, hour(3) + 10 * MINUTE)
        .unwrap();
    assert_eq!(early, Closed::Done);
    bench.rows(asked(hour(3) + 20 * MINUTE, 2), OneIn::EVERY);
    assert_eq!(bench.flush(hour(4) + MINUTE), Closed::Done);
    roll_bound(&mut bench, Rule::Size);
    bench.rows(asked(hour(4) + 5 * MINUTE, 5), OneIn::EVERY);
    // A late question of hour 1, before the open hour of the start, in a frame that is left.
    bench.rows(asked(hour(1) + 30 * MINUTE, 1), OneIn::EVERY);
    Log::sync(&mut bench.log).unwrap();
    drop(bench);
    let floor = covers_of(root.path(), hour(3));
    let now = hour(4) + 30 * MINUTE;
    assert_eq!(prune_to(root.path(), floor, now), [1, 2, 3, 4]);
    damage(root.path(), &[hour(3)]);
    let day_bytes = read(root.path(), (2026, 12))
        .correction_bytes
        .get(&DAY)
        .copied()
        .unwrap_or(0);
    assert!(day_bytes > 0);
    let sink = Damaged::new();
    let mut bench = start(root.path(), now, &sink).unwrap();
    let dark = sink.uncounted().unwrap();
    assert_eq!((dark.from, dark.through), (hour(3), hour(5)), "{dark:?}");
    assert_eq!(bench.rollups.share, (DAY, day_bytes));
    assert_eq!(bench.rollups.early_parts, 0);
    bench.rows(asked(hour(6) + 5 * MINUTE, 3), OneIn::EVERY);
    assert_eq!(bench.flush(hour(7) + MINUTE), Closed::Done);
    let months = Months::read(&tree(root.path())).unwrap();
    let seal = months
        .seals()
        .into_iter()
        .find(|seal| seal.hour == hour(6) && !seal.early)
        .cloned()
        .expect("the seal of hour 6");
    assert_eq!((seal.counters.queries, seal.early_parts), (3, 0));
    assert!(seal.corrections.iter().any(|one| one.hour == hour(1)));
    assert_eq!(state_of(root.path(), hour(6), hour(7) + MINUTE), "Whole");
    assert!(months.day_not_exact(DAY));
}

/// A counts frame up to the last valid seal holds questions of the open hour, as the next
/// hour of the seal before. They count in the dark range, and so do the rows of that hour past the
/// seal. The first close of the start, before a frame of a later hour, waits on a write that
/// fails, and the replay goes on from that frame at the next close. Each dark question counts
/// once: the dark range holds what the same start with no fault holds. Break: a replay that goes
/// on counts its dark range again from none.
#[test]
fn a_replay_that_goes_on_counts_each_dark_question_once() {
    let mut counts = Vec::new();
    for fails in [false, true] {
        let root = tempfile::tempdir().unwrap();
        let recorder = Recorder::attach(root.path());
        let mut bench = hours_run(root.path(), &[1, 2]);
        bench.rows(asked(hour(2) + 5 * MINUTE, 3), OneIn::EVERY);
        // Questions of hour 3, the next hour, in a counts frame of hour 2.
        bench.counts_raw(vec![group(hour(3), 4)]);
        assert_eq!(bench.flush(hour(3) + MINUTE), Closed::Done);
        bench.rows(asked(hour(3) + 5 * MINUTE, 5), OneIn::EVERY);
        assert_eq!(bench.flush(hour(4) + MINUTE), Closed::Done);
        roll_bound(&mut bench, Rule::Size);
        bench.rows(asked(hour(4) + 5 * MINUTE, 6), OneIn::EVERY);
        bench.counts_raw(vec![group(hour(4), 7)]);
        assert_eq!(bench.flush(hour(5) + MINUTE), Closed::Done);
        roll_bound(&mut bench, Rule::Size);
        bench.rows(asked(hour(5) + 5 * MINUTE, 8), OneIn::EVERY);
        bench.counts_raw(vec![group(hour(6), 9)]);
        Log::sync(&mut bench.log).unwrap();
        drop(bench);
        let floor = covers_of(root.path(), hour(2));
        assert_eq!(prune_to(root.path(), floor, hour(5) + 10 * MINUTE), [1, 2]);
        damage(root.path(), &[hour(3), hour(4)]);
        let path = format!("telemetry/{DECEMBER}");
        if fails {
            recorder.fail(crate::durable::Step::Write, &path, rustix::io::Errno::NOSPC);
        }
        let now = hour(8) + 10 * MINUTE;
        let sink = Damaged::new();
        let bench = start(root.path(), now, &sink).unwrap();
        let dark = bench.rollups.uncounted().unwrap();
        assert_eq!((dark.from, dark.through), (hour(3), hour(3)), "{dark:?}");
        assert!(!holds(root.path(), hour(3)));
        assert_eq!(sealed(root.path(), hour(4)), [6 + 7]);
        counts.push(dark.questions);
    }
    assert_eq!(counts, [4 + 5, 4 + 5]);
}

/// The segment of the floor holds frames that do not read, so the start sets it
/// aside, in the middle of the log, and two seals of its hours are lost. The bound comes from the
/// head of the next segment, not from the oldest one, and the hours from the open hour through it
/// are dark. Break: the bound from the oldest segment.
#[test]
fn a_segment_of_the_floor_set_aside_leaves_the_hours_of_the_next_head_dark() {
    let root = tempfile::tempdir().unwrap();
    let mut bench = Bench::fresh(root.path(), hour(0) + MINUTE);
    for (n, count) in (0..).zip([1u8, 2, 3, 4, 5]) {
        bench.rows(asked(hour(n) + 5 * MINUTE, count), OneIn::EVERY);
        assert_eq!(bench.flush(hour(n + 1) + MINUTE), Closed::Done);
        // Hours 1 to 3 share segment 2.
        if n == 0 || n >= 3 {
            roll_bound(&mut bench, Rule::Size);
        }
    }
    Log::sync(&mut bench.log).unwrap();
    drop(bench);
    assert_eq!(heads(root.path())[2], (3, open(hour(4))));
    damage(root.path(), &[hour(4)]);
    let path = survey(&tree(root.path()))
        .unwrap()
        .iter()
        .find(|known| known.number == Some(2))
        .map(|known| known.place.path())
        .unwrap();
    put(root.path(), &path, &junk(4096, 11));
    let now = hour(5) + 30 * MINUTE;
    let sink = Damaged::new();
    drop(start(root.path(), now, &sink).unwrap());
    assert!(bytes_of(root.path(), &path).is_none());
    assert_eq!(aside_names(root.path()).len(), 1);
    let dark = sink.uncounted().unwrap();
    assert_eq!((dark.from, dark.through), (hour(4), hour(5)), "{dark:?}");
    assert!(!holds(root.path(), hour(4)));
}

/// A segment of updates alone, of an hour later than every question,
/// before the fault. The rollups count no update, so the heads hold the open hour of the
/// questions, the dark hours end at the bound of the first head left, and the dark range counts
/// the questions of those hours and no update, of the frames left or live. Break: a counting that takes an update as a
/// question.
#[test]
fn update_rows_move_no_head() {
    let root = tempfile::tempdir().unwrap();
    let mut bench = hours_run(root.path(), &[1, 2, 3]);
    let mut updates = asked(hour(4) + 30 * MINUTE, 2);
    for row in &mut updates {
        row.kind = Kind::Update;
    }
    bench.rows_raw(updates, OneIn::EVERY);
    roll_bound(&mut bench, Rule::Size);
    bench.rows(asked(hour(3) + 5 * MINUTE, 4), OneIn::EVERY);
    assert_eq!(bench.flush(hour(4) + MINUTE), Closed::Done);
    roll_bound(&mut bench, Rule::Size);
    bench.rows(asked(hour(4) + 5 * MINUTE, 5), OneIn::EVERY);
    Log::sync(&mut bench.log).unwrap();
    drop(bench);
    let heads = heads(root.path());
    assert_eq!(
        heads[3..],
        [(4, open(hour(3))), (5, open(hour(3))), (6, open(hour(4)))]
    );
    let floor = covers_of(root.path(), hour(2));
    let now = hour(4) + 40 * MINUTE;
    // The segment of the updates alone holds input, so the prune stops at it.
    assert_eq!(prune_to(root.path(), floor, now), [1, 2, 3]);
    damage(root.path(), &[hour(3)]);
    let sink = Damaged::new();
    let mut bench = start(root.path(), now, &sink).unwrap();
    let dark = sink.uncounted().unwrap();
    assert_eq!((dark.from, dark.through), (hour(3), hour(4)), "{dark:?}");
    assert_eq!(dark.questions, 4 + 5);
    // Live updates of a dark hour count nowhere either.
    let mut live = asked(hour(4) + 45 * MINUTE, 3);
    for row in &mut live {
        row.kind = Kind::Update;
    }
    bench.rows_raw(live, OneIn::EVERY);
    assert_eq!(bench.rollups.uncounted().unwrap().questions, 4 + 5);
}

/// The mark of a month that lost its file does not write, as the create of its new file fails:
/// the start goes on, and its closes wait with no seal. The next close makes the file with the
/// mark of its month, then seals. Break: a mark that fails and leaves the closes going.
#[test]
fn the_seals_wait_for_the_mark_of_a_month_that_lost_its_file() {
    let root = tempfile::tempdir().unwrap();
    lost_run(root.path());
    std::fs::remove_file(root.path().join("telemetry").join(DECEMBER)).unwrap();
    let recorder = Recorder::attach(root.path());
    let new = format!("telemetry/{DECEMBER}{}", crate::durable::NEW);
    // The start tries the mark, and so does its first close.
    for _ in 0..2 {
        recorder.fail(crate::durable::Step::Create, &new, rustix::io::Errno::IO);
    }
    let now = hour(7) + 30 * MINUTE;
    let mut bench = start(root.path(), now, &Damaged::new()).unwrap();
    assert!(bytes_of(root.path(), DECEMBER).is_none());
    assert!(bench.rollups.replaying());
    assert!(matches!(bench.close(now), Closed::Done));
    assert!(read(root.path(), (2026, 12)).month_marked);
    assert!(holds(root.path(), hour(6)));
    assert!(!holds(root.path(), hour(5)));
}

/// A close writes the mark of the day of each correction before its seal. In each
/// crash image of a close whose seal holds a correction of the day before, a valid seal with that
/// correction comes with the mark of its day. Break: a close that writes its marks after the seal.
#[test]
fn each_crash_image_of_a_close_holds_the_marks_of_its_seal() {
    let root = tempfile::tempdir().unwrap();
    let recorder = Recorder::attach(root.path());
    let late = hour(-5) + 10 * MINUTE;
    let mut bench = Bench::fresh(root.path(), hour(0) + MINUTE);
    bench.rows(asked(hour(0) + 5 * MINUTE, 2), OneIn::EVERY);
    bench.rows(asked(late, 1), OneIn::EVERY);
    let mark = recorder.mark();
    assert_eq!(bench.flush(hour(1) + MINUTE), Closed::Done);
    drop(bench);
    let mut images = 0;
    let mut sealed_images = 0;
    recorder.each_image(mark, &mut |image| {
        let copy = tempfile::tempdir().unwrap();
        image.write_to(copy.path()).unwrap();
        let Some(months) = Months::read(&tree(copy.path())).ok() else {
            return;
        };
        let corrected = months.seals().iter().any(|seal| {
            seal.corrections
                .iter()
                .any(|one| one.hour == hour_of_clock(late))
        });
        if corrected {
            sealed_images += 1;
            assert!(months.day_not_exact(day_of(late)), "{}", image.describe());
        }
        images += 1;
    });
    assert!(images > 2 && sealed_images > 0, "{images} {sealed_images}");
}

/// The prune deletes the oldest numbered segment first and stops at the first one that the floor
/// does not cover: here segment 2, whose torn tail leaves its input not known in full, though a
/// floor covers every number. Segment 3, which the floor covers, stays behind it. Break: a prune
/// that passes over a segment that it cannot delete.
#[test]
fn the_prune_stops_at_an_old_segment_that_it_cannot_delete() {
    use crate::segment::{OpenSegment, Place};
    let root = tempfile::tempdir().unwrap();
    let tree = tree(root.path());
    let open = |number: u64| {
        let place = Place::of_day(DAY, u32::try_from(number).unwrap()).unwrap();
        let mut open = OpenSegment::open(&tree, place, number, STORE, DAY, 8 << 20).unwrap();
        let mut rows = asked(DAY + i64::try_from(number).unwrap() * MINUTE, 1);
        rows[0].id = number * 1_000;
        open.append(&crate::frame::Body::Rows(rows)).unwrap();
        open.sync().unwrap();
        open
    };
    open(1).seal(Rule::Size).unwrap();
    let torn = open(2);
    let path = torn.place().path();
    let size = std::fs::metadata(tree.path().join(&path)).unwrap().len();
    drop(torn);
    let file = tree.reopen(&path).unwrap();
    file.cut(size - 9).unwrap();
    file.sync_data().unwrap();
    drop(file);
    open(3).seal(Rule::Size).unwrap();
    open(4).seal(Rule::Size).unwrap();
    let flags: Vec<bool> = survey(&tree)
        .unwrap()
        .iter()
        .map(|known| known.input_known)
        .collect();
    assert_eq!(flags, [true, false, true, true]);
    let floor = Some(Position {
        segment: 9,
        frame: u32::MAX,
    });
    assert_eq!(prune_to(root.path(), floor, DAY + 10 * MINUTE), [1]);
    let left: Vec<u64> = heads(root.path())
        .iter()
        .map(|(number, _)| *number)
        .collect();
    assert_eq!(left, [2, 3, 4]);
}
