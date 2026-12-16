//! The record of the files that a job of a redaction deleted, at a start of the rollups: each live
//! entry darkens the hours from the open hour through its latest hour, and marks the days of its
//! corrections. An entry below the floor, or whose files stand, does nothing. An entry whose hours
//! are not known in full takes the bound of a hole past its number. The record joins the rule of a
//! hole, and the word of the clock stays where a part rests on it.
//!
//! The runs here are of the bench. A file that the job deleted is a file that the test deletes,
//! and its record is the one that the test gives to the start.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::Path;

use super::DAY_MS;
use super::bench::Bench;
use super::damage_tests::{MINUTE, tree};
use super::hole_tests::{asked, hour, hours_run, roll_bound};
use super::hour_tests::DAY;
use super::month::Months;
use crate::OneIn;
use crate::frame::Gone;
use crate::segment::{DarkBound, Rule};

/// The path of the open segment of `bench`, below the root of its tree.
fn open_path(bench: &Bench) -> String {
    bench.log.open.as_ref().unwrap().place().path()
}

/// Delete the file at `path` below the tree of the store under `root`.
fn delete(root: &Path, path: &str) {
    std::fs::remove_file(tree(root).path().join(path)).unwrap();
}

/// A run of three sealed hours with a fourth hour that no count saw, in segment 4: the rows of a
/// run whose rollups were off. The path of segment 4. The next run opens past it.
fn unseen_fourth(root: &Path) -> String {
    let mut bench = hours_run(root, &[2, 2, 2]);
    let path = open_path(&bench);
    bench.rows_unseen(asked(hour(3) + 5 * MINUTE, 3), OneIn::EVERY);
    roll_bound(&mut bench, Rule::Size);
    path
}

/// Seal the open segment of `bench`, and open the next one with no bound in its head, as a run
/// of an older build does.
fn roll_unknown(bench: &mut Bench) {
    use super::close::Log;
    Log::sync(&mut bench.log).unwrap();
    let open = bench.log.open.take().unwrap();
    let number = open.number();
    open.seal(Rule::Size).unwrap();
    let next = crate::segment::open_next_with(
        &bench.log.tree,
        super::bench::STORE,
        number + 1,
        (bench.log.now, crate::segment::segment_bytes(1024)),
        crate::frame::HeadBound::Unknown,
    )
    .unwrap();
    bench.log.open = Some(next);
    bench.log.runs = super::runs::Runs::new();
}

/// A live entry past the floor: the hours from the open hour through its latest hour are dark,
/// with `Deleted`, and the counting opens at the hour after them. A question of a dark hour in a
/// frame that is left counts in the dark range alone. Break: the start takes no record.
#[test]
fn a_live_entry_darkens_through_its_latest_hour() {
    let root = tempfile::tempdir().unwrap();
    let path = unseen_fourth(root.path());
    {
        let mut bench = Bench::start(root.path(), hour(3) + 20 * MINUTE, super::OPEN_HOUR, 400).0;
        bench.rows_unseen(asked(hour(3) + 25 * MINUTE, 2), OneIn::EVERY);
    }
    delete(root.path(), &path);
    let gone = vec![Gone::of(4, Some((hour(3), hour(3))), false)];
    let (bench, _) = Bench::start_gone(root.path(), hour(3) + 30 * MINUTE, gone.clone());
    let dark = bench.rollups.uncounted().expect("a dark range");
    assert_eq!(
        (dark.from, dark.through, dark.bound),
        (hour(3), hour(3), DarkBound::Deleted)
    );
    assert_eq!(dark.questions, 2);
    assert_eq!(bench.rollups.counting.open().start(), hour(4));
    assert!(bench.rollups.accounts_gone(&gone[0]));
}

/// An entry below the floor of the start, and an entry whose file stands, darken no
/// hour and mark no day. The entry below the floor is settled. Breaks: drop the check of the floor,
/// and drop the check of a missing number.
#[test]
fn an_entry_below_the_floor_or_whose_file_stands_does_nothing() {
    let root = tempfile::tempdir().unwrap();
    drop(hours_run(root.path(), &[2, 2, 2, 2, 2]));
    delete(root.path(), &segment_path(root.path(), 1));
    let below = Gone::of(1, Some((hour(0), hour(0))), false);
    let stands = Gone::of(5, Some((hour(4), hour(6))), false);
    let (bench, _) = Bench::start_gone(root.path(), hour(5) + 30 * MINUTE, vec![below, stands]);
    assert_eq!(bench.rollups.uncounted(), None);
    assert!(bench.rollups.counting.late_days().is_empty());
    assert!(bench.rollups.gone_settled(&below));
    assert!(!bench.rollups.gone_settled(&stands));
}

/// Two entries whose files stand, with a number between them that a start passed over: no
/// hour is dark and no day marked. A range that the bound of the entries made, with that number in
/// it, is live, and marks the days of its hours. Break: one entry for the whole range in the first
/// case.
#[test]
fn a_skipped_number_makes_only_a_range_live() {
    let root = tempfile::tempdir().unwrap();
    let bench = hours_run(root.path(), &[2, 2, 2, 2, 2]);
    drop(bench);
    // Segment 4 goes with no entry, as a number that a start passed over.
    let fourth = super::hole_tests::heads(root.path())
        .iter()
        .any(|(number, _)| *number == 4);
    assert!(fourth);
    let path = segment_path(root.path(), 4);
    delete(root.path(), &path);
    let apart = vec![
        Gone::of(3, Some((hour(2), hour(2))), false),
        Gone::of(5, Some((hour(4), hour(4))), false),
    ];
    let (bench, _) = Bench::start_gone(root.path(), hour(5) + 30 * MINUTE, apart);
    assert_eq!(bench.rollups.uncounted(), None);
    assert!(bench.rollups.counting.late_days().is_empty());
    drop(bench);
    let range = Gone {
        first: 3,
        last: 5,
        hours: Some((hour(2), hour(4))),
        unknown: false,
    };
    let (bench, _) = Bench::start_gone(root.path(), hour(5) + 40 * MINUTE, vec![range]);
    assert!(bench.rollups.counting.late_days().contains(&DAY));
}

/// The path below the tree of the segment `number` under `root`.
fn segment_path(root: &Path, number: u64) -> String {
    crate::segment::survey(&tree(root))
        .unwrap()
        .iter()
        .find(|known| known.number == Some(number))
        .map(|known| known.place.path())
        .unwrap()
}

/// A live entry whose hours run from two days before the open hour to one day before:
/// no hour is dark, and the first close marks each day from its least hour to its latest, before
/// its seal, and not the day of the open hour. Breaks: no marks, and marks through the day of the
/// open hour.
#[test]
fn the_days_of_a_live_entry_take_their_marks_at_the_next_close() {
    let root = tempfile::tempdir().unwrap();
    drop(hours_run(root.path(), &[2, 2, 2]));
    let gone = vec![Gone::of(9, Some((DAY - 2 * DAY_MS, DAY - DAY_MS)), false)];
    let (bench, _) = Bench::start_gone(root.path(), hour(4) + MINUTE, gone);
    assert_eq!(bench.rollups.uncounted(), None);
    drop(bench);
    let months = Months::read(&tree(root.path())).unwrap();
    assert!(months.day_not_exact(DAY - 2 * DAY_MS));
    assert!(months.day_not_exact(DAY - DAY_MS));
    assert!(!months.day_not_exact(DAY));
}

/// With no valid seal, the counting opens at the day of the least hour of a live entry, where
/// that is before the first question left. Break: take the frames left alone.
#[test]
fn with_no_seal_the_counting_opens_at_the_least_day_of_a_live_entry() {
    let root = tempfile::tempdir().unwrap();
    {
        let mut bench = Bench::fresh(root.path(), DAY + MINUTE);
        bench.rows_unseen(asked(DAY + 5 * MINUTE, 2), OneIn::EVERY);
    }
    let gone = vec![Gone::of(7, Some((DAY - DAY_MS, DAY - DAY_MS)), false)];
    let (bench, _) = Bench::start_gone(root.path(), DAY + 10 * MINUTE, gone);
    let dark = bench.rollups.uncounted().expect("a dark range");
    assert_eq!((dark.from, dark.through), (DAY - DAY_MS, DAY - DAY_MS));
}

/// An entry with `unknown` and no hours takes the bound of the first head past its number:
/// the hour after the open hour of that head. Its marks cover the range of the marks. Break: an
/// entry with `unknown` reads as no entry.
#[test]
fn an_unknown_entry_takes_the_bound_of_the_head_past_it() {
    let root = tempfile::tempdir().unwrap();
    drop(hours_run(root.path(), &[2, 2, 2, 2]));
    delete(root.path(), &segment_path(root.path(), 3));
    let gone = vec![Gone::of(3, None, true)];
    let (bench, _) = Bench::start_gone(root.path(), hour(4) + MINUTE, gone);
    let dark = bench.rollups.uncounted().expect("a dark range");
    assert_eq!((dark.through, dark.bound), (hour(4), DarkBound::Head));
    let (from, to) = bench.rollups.counting.mark_range();
    let days = bench.rollups.counting.late_days();
    assert!(days.contains(&from) && days.contains(&to), "{from} {to}");
}

/// An entry with `unknown` and a known latest hour past the bound of the head past it, and a
/// second entry of a later latest hour: the dark range runs through the latest of them, with
/// `Deleted`. Break: an entry with `unknown` takes the bound of the head alone.
#[test]
fn an_unknown_entry_keeps_its_known_latest_hour() {
    let root = tempfile::tempdir().unwrap();
    drop(hours_run(root.path(), &[2, 2, 2, 2]));
    delete(root.path(), &segment_path(root.path(), 3));
    let one = vec![Gone::of(3, Some((hour(2), hour(7))), true)];
    let (bench, _) = Bench::start_gone(root.path(), hour(4) + MINUTE, one);
    let dark = bench.rollups.uncounted().expect("a dark range");
    assert_eq!((dark.through, dark.bound), (hour(7), DarkBound::Deleted));
    drop(bench);
    let two = vec![
        Gone::of(3, None, true),
        Gone::of(9, Some((hour(3), hour(8))), false),
    ];
    let (bench, _) = Bench::start_gone(root.path(), hour(4) + 2 * MINUTE, two);
    let dark = bench.rollups.uncounted().expect("a dark range");
    assert_eq!((dark.through, dark.bound), (hour(8), DarkBound::Deleted));
}

/// A hole of the floor whose bound is before the open hour, and a live entry of a
/// later hour: the dark range runs through the latest hour of the entry. Break: the hole alone.
#[test]
fn a_hole_and_a_live_entry_take_the_later_bound() {
    let root = tempfile::tempdir().unwrap();
    drop(hours_run(root.path(), &[2, 2, 2, 2]));
    delete(root.path(), &segment_path(root.path(), 2));
    let gone = vec![Gone::of(9, Some((hour(4), hour(6))), false)];
    let (bench, _) = Bench::start_gone(root.path(), hour(4) + MINUTE, gone);
    let dark = bench.rollups.uncounted().expect("a dark range");
    assert_eq!((dark.through, dark.bound), (hour(6), DarkBound::Deleted));
}

/// A hole whose heads hold no bound, so the clock bounds it, and a live entry of a later
/// hour: the dark range runs through the hour of the entry, the word is that of the clock, and the
/// heads of the run carry the mark of the policy. Break: the word `Deleted` there.
#[test]
fn a_hole_of_the_clock_keeps_its_word_beside_a_later_entry() {
    let root = tempfile::tempdir().unwrap();
    {
        let mut bench = Bench::fresh(root.path(), hour(0) + MINUTE);
        for n in 0..4 {
            bench.rows(asked(hour(n) + 5 * MINUTE, 2), OneIn::EVERY);
            assert_eq!(
                bench.flush(hour(n + 1) + MINUTE),
                super::close::Closed::Done
            );
            roll_unknown(&mut bench);
        }
    }
    delete(root.path(), &segment_path(root.path(), 2));
    let gone = vec![Gone::of(9, Some((hour(6), hour(9))), false)];
    let (bench, _) = Bench::start_gone(root.path(), hour(4) + MINUTE, gone);
    let dark = bench.rollups.uncounted().expect("a dark range");
    assert_eq!((dark.through, dark.bound), (hour(9), DarkBound::Clock));
    assert!(bench.rollups.counting.policy_mark());
}

/// Rollups whose replay is done hold an entry of a file that they counted in
/// full, with no dark hour. The entry is settled once a seal passes its latest hour, and an entry
/// with `unknown` once a seal passes the hour after the open hour. A held entry that grows waits
/// for a seal past its new hour. Breaks: settle with no seal past the hour, and keep the old hour
/// of an entry that grows.
#[test]
fn rollups_that_counted_a_file_hold_its_entry_until_a_seal_passes_it() {
    let root = tempfile::tempdir().unwrap();
    let mut bench = hours_run(root.path(), &[2, 2]);
    let entry = Gone::of(2, Some((hour(1), hour(1))), false);
    bench.rollups.hold_gone(&entry);
    assert_eq!(bench.rollups.uncounted(), None);
    assert!(!bench.rollups.gone_settled(&entry));
    let grown = Gone::of(2, Some((hour(1), hour(3))), false);
    bench.rollups.hold_gone(&grown);
    bench.rows(asked(hour(2) + 5 * MINUTE, 2), OneIn::EVERY);
    assert_eq!(bench.flush(hour(3) + MINUTE), super::close::Closed::Done);
    assert!(!bench.rollups.gone_settled(&grown), "a seal at the hour");
    bench.rows(asked(hour(3) + 5 * MINUTE, 2), OneIn::EVERY);
    assert_eq!(bench.flush(hour(4) + MINUTE), super::close::Closed::Done);
    assert!(bench.rollups.gone_settled(&grown));
    let unknown = Gone::of(3, Some((hour(0), hour(0))), true);
    bench.rollups.hold_gone(&unknown);
    assert_eq!(bench.flush(hour(5) + MINUTE), super::close::Closed::Done);
    assert!(
        !bench.rollups.gone_settled(&unknown),
        "the hour after the open hour"
    );
    assert_eq!(bench.flush(hour(6) + MINUTE), super::close::Closed::Done);
    assert!(bench.rollups.gone_settled(&unknown));
}

/// In memory mode, an entry with `unknown` whose open hour is 26 November: its marks run from
/// the first day of the stats to 3 December, so the settling close writes them into the files of
/// October, November and December before its seal. The room then refuses that seal unless the
/// files of October and of December go. A prune by room takes October and keeps the file of the
/// marks of December, so the seal waits and the entry does not settle. With room again, the seal
/// lands and the entry settles, with the marks of December on the disk. Break: no file of the
/// marks of the record among the protected files.
#[test]
fn a_prune_by_room_keeps_the_file_of_the_marks_of_an_entry() {
    use std::sync::Arc;

    use rustix::io::Errno;

    use super::HOUR_MS;
    use super::hour::OPEN_HOUR;
    use super::month::{month_days, month_path, read_month};
    use super::room::{MonthRoom, months_held};
    use crate::durable::Step;
    use crate::durable::hooks::Recorder;
    use crate::flow::testing::free;
    use crate::segment::Damaged;

    const GIB: u64 = 1 << 30;
    const PAGE: u64 = 4096;
    const OCTOBER: (i32, u8) = (2026, 10);
    const NOVEMBER: (i32, u8) = (2026, 11);
    const DECEMBER: (i32, u8) = (2026, 12);
    let set_half = |bench: &mut Bench, half: u64| {
        let room = Arc::new(MonthRoom::new(half, bench.log.tree.block_size().unwrap()));
        bench.rollups.room = Some(Arc::clone(&room));
        bench.log.room = Some(room);
    };
    let root = tempfile::tempdir().unwrap();
    let recorder = Recorder::attach(root.path());
    // 10:00 on 26 November, and three hours of questions, one segment each.
    let base = month_days(2026, 12).0 - 5 * DAY_MS + 10 * HOUR_MS;
    {
        let (mut bench, _) = Bench::in_memory(root.path(), base + MINUTE, 30, GIB);
        for n in 0..3 {
            bench.rows(asked(base + n * HOUR_MS + 5 * MINUTE, 2), OneIn::EVERY);
            assert_eq!(
                bench.flush(base + (n + 1) * HOUR_MS + MINUTE),
                super::close::Closed::Done
            );
            roll_bound(&mut bench, Rule::Size);
        }
    }
    delete(root.path(), &segment_path(root.path(), 2));
    let entry = Gone::of(2, None, true);
    let (mut bench, _) = Bench::try_start_gone(
        root.path(),
        (base + 3 * HOUR_MS + 2 * MINUTE, OPEN_HOUR, 30),
        free(),
        (None, &Damaged::new()),
        (Some(GIB), vec![entry]),
    )
    .unwrap();
    let days = bench.rollups.counting.late_days().clone();
    let december = month_days(2026, 12).0;
    assert!(days.contains(&(december + 2 * DAY_MS)), "{days:?}");
    assert!(!bench.rollups.gone_settled(&entry));
    // The settling close writes the marks of each day, then its seal: the seal does not land
    // this time.
    let november = format!("telemetry/{}", month_path(2026, 11));
    let of_november = days
        .iter()
        .filter(|day| super::month_of(**day) == NOVEMBER)
        .count();
    for _ in 0..of_november {
        recorder.pass(Step::Write, &november);
    }
    recorder.fail(Step::Write, &november, Errno::NOSPC);
    let settling = base + 5 * HOUR_MS + MINUTE;
    let closed = bench.flush(settling);
    assert!(
        matches!(closed, super::close::Closed::Waits(_)),
        "{closed:?}"
    );
    let marked = |bench: &Bench| {
        read_month(&bench.log.tree, 2026, 12)
            .unwrap()
            .map(|read| read.marked_days)
            .unwrap_or_default()
    };
    assert_eq!(marked(&bench).len(), 3, "the marks of December");
    // The room: the seal fits only once the files of October and of December go.
    let room = bench.rollups.room.clone().unwrap();
    bench.rollups.set_hold(bench.log.hold, settling);
    let measure = room.measure(&bench.log.tree).unwrap();
    assert_eq!(
        months_held(&bench.log.tree).unwrap(),
        [OCTOBER, NOVEMBER, DECEMBER]
    );
    let blocks = measure.files[&OCTOBER].blocks + measure.files[&DECEMBER].blocks;
    let lens: Vec<u64> = measure
        .files
        .iter()
        .filter(|(month, _)| **month == NOVEMBER)
        .map(|(month, sizes)| match *month == NOVEMBER {
            true => sizes.len + PAGE,
            false => sizes.len,
        })
        .collect();
    let reserve = room.reserve(&lens, true);
    let protected = bench.rollups.protected(Some(NOVEMBER));
    let held = bench
        .rollups
        .held(&room, &measure, &protected, reserve, true);
    set_half(&mut bench, measure.used - blocks + reserve + PAGE + held);
    let closed = bench.close(settling + MINUTE);
    assert!(
        matches!(closed, super::close::Closed::Waits(_)),
        "{closed:?}"
    );
    assert_eq!(
        months_held(&bench.log.tree).unwrap(),
        [NOVEMBER, DECEMBER],
        "the file of the marks stays"
    );
    assert!(!bench.rollups.gone_settled(&entry));
    set_half(&mut bench, GIB);
    assert_eq!(
        bench.close(settling + 2 * MINUTE),
        super::close::Closed::Done
    );
    assert!(bench.rollups.gone_settled(&entry));
    assert_eq!(marked(&bench).len(), 3, "the marks of December");
}
