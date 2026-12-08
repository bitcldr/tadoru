//! The tries again of the rollups on the bench: a seal that waits across a step of the clock
//! back, a frame of a month file whose syncs failed, a day whose hourly lists do not read while
//! the days after it go on, and the bounds of what the rollups keep for the daily lists.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use rustix::io::Errno;

use super::bench::{Bench, in_the_log, in_the_seals, same, segment_paths};
use super::close::{Closed, HOURLY_KEPT, OWED_TRIES, Owed};
use super::hour_tests::{DAY, row};
use super::lists::OwnedLists;
use super::month::{Months, month_path};
use super::{DAY_MS, HOUR_MS};
use crate::OneIn;
use crate::durable::hooks::Recorder;
use crate::durable::{Step, Tree};
use crate::frame::{self, Before, Body, Budget, Kind, Mark, Position, Seal, State};
use crate::keep_out::{Hold, KeepBackupsOut};

const MINUTE: i64 = 60_000;

fn months(root: &tempfile::TempDir) -> Months {
    let keep_out: std::sync::Arc<dyn KeepBackupsOut> =
        std::sync::Arc::new(|| Ok(Some(Box::new(()) as Hold)));
    let tree = Tree::make(root.path(), "telemetry", keep_out).unwrap();
    Months::read(&tree).unwrap()
}

fn seals(root: &tempfile::TempDir) -> Vec<Seal> {
    months(root).seals().into_iter().cloned().collect()
}

/// The path of the month file of `at`, below the base of the recorder.
fn month_file(at: i64) -> String {
    let (year, month) = super::month_of(at);
    format!("telemetry/{}", month_path(year, month))
}

fn counted_once(root: &tempfile::TempDir) {
    let logged = in_the_log(root.path());
    let sealed = in_the_seals(root.path());
    assert!(same(&logged, &sealed), "{logged:?} {sealed:?}");
}

/// A seal whose write found no room waits, and the clock then steps back into the hour that it
/// seals: the close still goes to the target of the close that waits, and the seal is on the disk
/// before the close says that it is done. Break: close only to the hour of the clock, and plan the
/// seal that waits again.
#[test]
fn a_seal_that_waits_is_written_after_a_step_of_the_clock_back() {
    let root = tempfile::tempdir().unwrap();
    let recorder = Recorder::attach(root.path());
    let open = DAY + 10 * HOUR_MS;
    let mut bench = Bench::fresh(root.path(), open + 20 * MINUTE);
    bench.rows(
        vec![row(0, open + 25 * MINUTE, Some("a.example"), 1)],
        OneIn::EVERY,
    );
    recorder.fail(Step::Write, &month_file(open), Errno::NOSPC);
    let closed = bench.flush(open + HOUR_MS + MINUTE);
    assert!(matches!(closed, Closed::Waits(_)), "{closed:?}");
    assert!(bench.rollups.waits() && bench.rollups.full());
    let back = open + 30 * MINUTE;
    assert!(bench.rollups.due(back));
    assert_eq!(bench.close(back), Closed::Done);
    assert!(!bench.rollups.waits() && !bench.rollups.full());
    let seal = seals(&root).pop().unwrap();
    assert_eq!((seal.hour, seal.counters.queries), (open, 1));
    counted_once(&root);
}

/// A seal whose sync failed twice, in one try or in several: the frame that the file still holds
/// is written again and synced at the next open of the file, and the try after it appends no copy
/// of it. The month file grows by one frame of the seal, and the hour counts once. A seal whose
/// write failed for another cause than room waits, and says that the store is not full. Break:
/// append the seal again at each try.
#[test]
fn a_seal_whose_syncs_failed_is_written_once() {
    for tries in [1, 3] {
        let root = tempfile::tempdir().unwrap();
        let recorder = Recorder::attach(root.path());
        let open = DAY + 10 * HOUR_MS;
        let mut bench = Bench::fresh(root.path(), open + 20 * MINUTE);
        bench.rows(
            vec![row(0, open + 25 * MINUTE, Some("a.example"), 1)],
            OneIn::EVERY,
        );
        let path = month_file(open);
        let before = std::fs::metadata(root.path().join(&path)).unwrap().len();
        for _ in 0..2 * tries {
            recorder.fail(Step::SyncData, &path, Errno::IO);
        }
        let mut closed = bench.flush(open + HOUR_MS + MINUTE);
        let mut waits = 0;
        while closed != Closed::Done {
            assert!(matches!(closed, Closed::Waits(_)), "{closed:?}");
            assert!(
                !bench.rollups.full(),
                "a sync that failed is no lack of room"
            );
            waits += 1;
            assert!(waits <= 2 * tries, "the seal never passed");
            // The clock steps back as the close goes again.
            closed = bench.close(open + 30 * MINUTE);
        }
        assert!(waits >= tries, "tries {tries}: {waits} waits");
        let read = months(&root);
        let file = &read.files[0];
        let own: Vec<&(u32, Seal)> = file
            .seals
            .iter()
            .filter(|(_, seal)| seal.hour == open && seal.hours == 1)
            .collect();
        assert_eq!(own.len(), 1, "tries {tries}: {:#?}", file.seals);
        let (number, seal) = own[0];
        let frame = frame::write(*number, &Body::Seal(Box::new(seal.clone()))).unwrap();
        let size = std::fs::metadata(root.path().join(&path)).unwrap().len();
        assert_eq!(size, before + frame.len() as u64, "tries {tries}");
        counted_once(&root);
    }
}

/// The daily lists of `day` in the month files under `root`: the hours that they miss.
fn daily_missing(root: &tempfile::TempDir, day: i64) -> Option<u32> {
    months(root)
        .files
        .iter()
        .flat_map(|file| file.daily.iter())
        .find(|lists| lists.day == day)
        .map(|lists| lists.missing)
}

/// A day whose hourly lists are in a segment that does not read stays owed, and the days after it
/// get their daily lists. After `OWED_TRIES` reads that failed, its daily lists are written with
/// the hours of that segment missing. Break: end the daily lists of a close at the first day that
/// fails.
#[test]
fn a_day_whose_lists_do_not_read_holds_no_later_day() {
    let root = tempfile::tempdir().unwrap();
    let _recorder = Recorder::attach(root.path());
    let open = DAY + 10 * HOUR_MS;
    let mut bench = Bench::fresh(root.path(), open + 20 * MINUTE);
    bench.rows(
        vec![row(0, open + 30 * MINUTE, Some("a.example"), 1)],
        OneIn::EVERY,
    );
    bench.flush(open + HOUR_MS + 5 * MINUTE);
    drop(bench);
    let telemetry = root.path().join("telemetry");
    let first = telemetry.join(segment_paths(&telemetry).pop().unwrap());
    let (mut bench, _) = Bench::start(
        root.path(),
        open + HOUR_MS + 10 * MINUTE,
        super::OPEN_HOUR,
        400,
    );
    // The segment of the lists of the first day no longer reads: a link takes its place.
    let kept = first.with_extension("kept");
    std::fs::rename(&first, &kept).unwrap();
    std::os::unix::fs::symlink(&kept, &first).unwrap();
    // The clock comes to the next day, whose daily lists the first day then holds back once.
    bench.close(open + DAY_MS + 20 * MINUTE);
    bench.rows(
        vec![row(0, open + DAY_MS + 30 * MINUTE, Some("b.example"), 2)],
        OneIn::EVERY,
    );
    let after = DAY + 2 * DAY_MS + 10 * MINUTE;
    assert_eq!(bench.flush(after), Closed::Done);
    assert_eq!(daily_missing(&root, DAY + DAY_MS), Some(0), "the later day");
    assert_eq!(daily_missing(&root, DAY), None);
    assert_eq!(bench.rollups.owed.get(&DAY).map(|owed| owed.tries), Some(2));
    for _ in 2..OWED_TRIES {
        bench.close(after);
        assert_eq!(daily_missing(&root, DAY), None);
    }
    bench.close(after);
    assert_eq!(daily_missing(&root, DAY), Some(1 << 10));
    assert!(bench.rollups.owed.is_empty());
}

/// The rollups keep the hourly lists of `HOURLY_KEPT` hours at most, the newest, and drop the
/// debts and the lists of the days before the days of the stats: no daily lists of such a day are
/// written. Break: keep the debts and the lists of the days before the days of the stats.
#[test]
fn the_lists_and_the_debts_in_memory_have_bounds() {
    let root = tempfile::tempdir().unwrap();
    let _recorder = Recorder::attach(root.path());
    let open = DAY + 10 * HOUR_MS;
    let mut bench = Bench::fresh(root.path(), open + 20 * MINUTE);
    let old = DAY - 500 * DAY_MS;
    bench.rollups.owed.insert(old, Owed::default());
    // The lists sit before every frame of the log, in a segment that the log never numbers.
    let at = |frame: u32| Position { segment: 0, frame };
    for n in 0..60 {
        let hour = open - 3 * DAY_MS + i64::from(n) * HOUR_MS;
        bench
            .rollups
            .hourly
            .insert(at(n), (hour, OwnedLists::default()));
    }
    bench
        .rollups
        .hourly
        .insert(at(999), (old, OwnedLists::default()));
    bench.rows(
        vec![row(0, open + 25 * MINUTE, Some("a.example"), 1)],
        OneIn::EVERY,
    );
    bench.flush(open + HOUR_MS + MINUTE);
    assert!(!bench.rollups.owed.contains_key(&old));
    assert!(
        !root.path().join(month_file(old)).exists(),
        "the daily lists of a day before the days of the stats"
    );
    let hours: Vec<i64> = bench
        .rollups
        .hourly
        .values()
        .map(|(hour, _)| *hour)
        .collect();
    assert!(!hours.contains(&old));
    assert!(
        bench.rollups.hourly.len() <= HOURLY_KEPT,
        "{}",
        bench.rollups.hourly.len()
    );
    assert!(hours.contains(&open));
}

/// The kinds of the frames of the month file at `path` past `from` bytes, and their bytes.
fn frames_past(path: &std::path::Path, from: u64) -> (Vec<Kind>, u64) {
    let bytes = std::fs::read(path).unwrap();
    let mut budget = Budget::of_file(&bytes);
    let mut before = Before::default();
    let (mut at, mut kinds) = (0, Vec::new());
    while at < bytes.len() {
        let mut unpacked = Vec::new();
        match frame::state(&bytes, at, before, &mut unpacked, &mut budget) {
            State::Valid { header, .. } => {
                before.number = Some(header.number);
                if at as u64 >= from {
                    kinds.push(header.kind);
                }
                at += header.frame_len();
            }
            _ => break,
        }
    }
    (kinds, bytes.len() as u64 - from)
}

/// A seal with a correction of the same month, whose mark syncs and whose own sync fails twice,
/// in one try and in three: the mark that the next try opens the file for takes no frame, and
/// the seal is appended once. Break: let the open of a mark drop the frame in doubt, and plan the
/// seal that waits again.
#[test]
fn a_seal_after_a_mark_whose_syncs_failed_is_written_once() {
    for tries in [1, 3] {
        let root = tempfile::tempdir().unwrap();
        let recorder = Recorder::attach(root.path());
        let open = DAY + 10 * HOUR_MS;
        let mut bench = Bench::fresh(root.path(), open + 20 * MINUTE);
        bench.rows(
            vec![
                row(0, open + 25 * MINUTE, Some("a.example"), 1),
                // A late question of the hour before: a correction, and a mark of its day.
                row(0, open - 30 * MINUTE, Some("b.example"), 2),
            ],
            OneIn::EVERY,
        );
        let path = month_file(open);
        let before = std::fs::metadata(root.path().join(&path)).unwrap().len();
        recorder.pass(Step::SyncData, &path);
        for _ in 0..2 * tries {
            recorder.fail(Step::SyncData, &path, Errno::IO);
        }
        let mut closed = bench.flush(open + HOUR_MS + MINUTE);
        let mut waits = 0;
        while closed != Closed::Done {
            assert!(matches!(closed, Closed::Waits(_)), "{closed:?}");
            waits += 1;
            assert!(waits <= 2 * tries, "the seal never passed");
            closed = bench.close(open + HOUR_MS + 2 * MINUTE);
        }
        let (kinds, grew) = frames_past(&root.path().join(&path), before);
        assert_eq!(kinds, [Kind::Mark, Kind::Seal], "tries {tries}");
        let file = &months(&root).files[0];
        let own: Vec<&(u32, Seal)> = file
            .seals
            .iter()
            .filter(|(_, seal)| seal.hour == open && seal.hours == 1)
            .collect();
        assert_eq!(own.len(), 1, "tries {tries}: {:#?}", file.seals);
        assert_eq!(own[0].1.corrections.len(), 1);
        let (number, seal) = own[0];
        let frame = frame::write(*number, &Body::Seal(Box::new(seal.clone()))).unwrap();
        let mark = frame::write(number - 1, &Body::Mark(Mark::Day(DAY))).unwrap();
        assert_eq!(grew, (frame.len() + mark.len()) as u64, "tries {tries}");
        counted_once(&root);
    }
}

/// The daily lists of a day whose sync fails twice, then the close of the next hour: the seal
/// of that hour, whose open of the file wrote the frame in doubt again, takes no copy of it, and
/// the daily lists that go again after the seal are not appended twice. Break: give the frame in
/// doubt only to the append of the open, and append the daily lists of a day that the file holds
/// already.
#[test]
fn daily_lists_whose_syncs_failed_are_written_once() {
    let root = tempfile::tempdir().unwrap();
    let recorder = Recorder::attach(root.path());
    let open = DAY + 22 * HOUR_MS;
    let mut bench = Bench::fresh(root.path(), open + 20 * MINUTE);
    bench.rows(
        vec![row(0, open + 25 * MINUTE, Some("a.example"), 1)],
        OneIn::EVERY,
    );
    bench.flush(open + HOUR_MS + MINUTE);
    bench.rows(
        vec![row(0, open + HOUR_MS + 25 * MINUTE, Some("b.example"), 2)],
        OneIn::EVERY,
    );
    let path = month_file(open);
    let before = std::fs::metadata(root.path().join(&path)).unwrap().len();
    // The seal of the last hour of the day syncs, its daily lists do not.
    recorder.pass(Step::SyncData, &path);
    recorder.fail(Step::SyncData, &path, Errno::IO);
    recorder.fail(Step::SyncData, &path, Errno::IO);
    let midnight = DAY + DAY_MS;
    assert_eq!(bench.flush(midnight + MINUTE), Closed::Done);
    assert!(bench.rollups.owed.contains_key(&DAY));
    bench.rows(
        vec![row(0, midnight + 25 * MINUTE, Some("c.example"), 3)],
        OneIn::EVERY,
    );
    let mut closed = bench.flush(midnight + HOUR_MS + MINUTE);
    let mut waits = 0;
    while closed != Closed::Done {
        assert!(matches!(closed, Closed::Waits(_)), "{closed:?}");
        waits += 1;
        assert!(waits <= 2, "the seal never passed");
        closed = bench.close(midnight + HOUR_MS + 2 * MINUTE);
    }
    let (kinds, _) = frames_past(&root.path().join(&path), before);
    let daily = kinds
        .iter()
        .filter(|kind| **kind == Kind::DailyLists)
        .count();
    assert_eq!(daily, 1, "{kinds:?}");
    assert_eq!(
        kinds.iter().filter(|kind| **kind == Kind::Seal).count(),
        2,
        "{kinds:?}"
    );
    assert!(daily_missing(&root, DAY).is_some());
    assert!(!bench.rollups.owed.contains_key(&DAY));
    counted_once(&root);
}

/// The daily lists of a day whose sync fails twice, then the seal of the next hour whose sync
/// fails twice, then the try again: the file holds the daily lists of the day once, and grows by
/// the frames of its two seals and of the daily lists alone, though the open of the seal put its
/// own frame in doubt in place of that of the daily lists. Break: append the daily lists of a day
/// that the file holds already.
#[test]
fn daily_lists_and_a_seal_whose_syncs_failed_are_written_once() {
    let root = tempfile::tempdir().unwrap();
    let recorder = Recorder::attach(root.path());
    let open = DAY + 22 * HOUR_MS;
    let mut bench = Bench::fresh(root.path(), open + 20 * MINUTE);
    bench.rows(
        vec![row(0, open + 25 * MINUTE, Some("a.example"), 1)],
        OneIn::EVERY,
    );
    bench.flush(open + HOUR_MS + MINUTE);
    bench.rows(
        vec![row(0, open + HOUR_MS + 25 * MINUTE, Some("b.example"), 2)],
        OneIn::EVERY,
    );
    let path = month_file(open);
    let before = std::fs::metadata(root.path().join(&path)).unwrap().len();
    // The seal of the last hour of the day syncs, its daily lists do not.
    recorder.pass(Step::SyncData, &path);
    recorder.fail(Step::SyncData, &path, Errno::IO);
    recorder.fail(Step::SyncData, &path, Errno::IO);
    let midnight = DAY + DAY_MS;
    assert_eq!(bench.flush(midnight + MINUTE), Closed::Done);
    assert!(bench.rollups.owed.contains_key(&DAY));
    bench.rows(
        vec![row(0, midnight + 25 * MINUTE, Some("c.example"), 3)],
        OneIn::EVERY,
    );
    // The open writes the daily lists again and syncs them, then the seal does not sync.
    recorder.pass(Step::SyncData, &path);
    recorder.fail(Step::SyncData, &path, Errno::IO);
    recorder.fail(Step::SyncData, &path, Errno::IO);
    let closed = bench.flush(midnight + HOUR_MS + MINUTE);
    assert!(matches!(closed, Closed::Waits(_)), "{closed:?}");
    assert_eq!(bench.close(midnight + HOUR_MS + 2 * MINUTE), Closed::Done);
    let (kinds, grew) = frames_past(&root.path().join(&path), before);
    assert_eq!(kinds, [Kind::Seal, Kind::DailyLists, Kind::Seal]);
    let file = months(&root).files.remove(0);
    let mut frames = 0;
    for (number, seal) in file.seals.iter().filter(|(_, seal)| seal.hour > open) {
        frames += frame::write(*number, &Body::Seal(Box::new(seal.clone())))
            .unwrap()
            .len();
    }
    let daily: Vec<_> = file.daily.iter().filter(|lists| lists.day == DAY).collect();
    assert_eq!(daily.len(), 1);
    let lists = frame::DailyLists {
        day: DAY,
        missing: daily[0].missing,
        named: daily[0].named,
        origin: daily[0].origin,
        lists: daily[0].lists.view(),
    };
    frames += frame::write(daily[0].number, &Body::DailyLists(Box::new(lists)))
        .unwrap()
        .len();
    assert_eq!(grew, frames as u64);
    assert!(!bench.rollups.owed.contains_key(&DAY));
    assert!(
        bench.rollups.settled.is_empty(),
        "{:?}",
        bench.rollups.settled.keys()
    );
    counted_once(&root);
}

/// The seals of every month file under `root` whose hours hold `hour`, each as the file holds
/// it, with no seal that two files hold left out.
fn seals_of_hour(root: &tempfile::TempDir, hour: i64) -> Vec<Seal> {
    months(root)
        .files
        .into_iter()
        .flat_map(|file| file.seals.into_iter().map(|(_, seal)| seal))
        .filter(|seal| hour >= seal.hour && hour < seal.hour + i64::from(seal.hours) * HOUR_MS)
        .collect()
}

/// A seal of the last hours of a month whose sync failed twice, and whose try again comes after
/// the end of the month: it goes again into the file of its month, which the open wrote it into
/// again, and no file of the next month holds it. Break: put the seal of a try again into the
/// file of the month of the clock.
#[test]
fn a_seal_that_waits_past_the_end_of_its_month_is_written_once() {
    let root = tempfile::tempdir().unwrap();
    let recorder = Recorder::attach(root.path());
    let (year, month) = super::month_of(DAY);
    let end = super::month::month_days(year, month).1;
    let open = end - 2 * HOUR_MS;
    let mut bench = Bench::fresh(root.path(), open + 20 * MINUTE);
    bench.rows(
        vec![row(0, open + 25 * MINUTE, Some("a.example"), 1)],
        OneIn::EVERY,
    );
    let path = month_file(open);
    recorder.fail(Step::SyncData, &path, Errno::IO);
    recorder.fail(Step::SyncData, &path, Errno::IO);
    let closed = bench.flush(open + HOUR_MS + MINUTE);
    assert!(matches!(closed, Closed::Waits(_)), "{closed:?}");
    assert_eq!(bench.close(end + MINUTE), Closed::Done);
    let own = seals_of_hour(&root, open);
    assert_eq!(own.len(), 1, "{own:#?}");
    assert_eq!((own[0].hour, own[0].hours), (open, 1));
    let in_the_month = months(&root)
        .files
        .iter()
        .find(|file| (file.year, file.month) == (year, month))
        .map(|file| {
            file.seals
                .iter()
                .filter(|(_, seal)| seal.hour == open)
                .count()
        });
    assert_eq!(in_the_month, Some(1));
    // The empty hour after it, sealed after the end of the month.
    assert_eq!(seals_of_hour(&root, end - HOUR_MS).len(), 1);
    counted_once(&root);
}

/// An empty open hour with a correction, whose seal of a run syncs its mark and fails its own
/// sync twice, and whose try again comes once the hour of the clock moved on: the try again
/// writes the same seal, and the seal of the hours after it holds no correction. So the
/// correction counts once. Break: plan the seal of the try again to the target of that try.
#[test]
fn a_run_that_waits_while_the_clock_moves_on_holds_its_correction_once() {
    let root = tempfile::tempdir().unwrap();
    let recorder = Recorder::attach(root.path());
    let open = DAY + 10 * HOUR_MS;
    let mut bench = Bench::fresh(root.path(), open + 20 * MINUTE);
    // A late question of the hour before, and none of the open hour.
    bench.rows(
        vec![row(0, open - 30 * MINUTE, Some("b.example"), 2)],
        OneIn::EVERY,
    );
    let path = month_file(open);
    recorder.pass(Step::SyncData, &path);
    recorder.fail(Step::SyncData, &path, Errno::IO);
    recorder.fail(Step::SyncData, &path, Errno::IO);
    let closed = bench.flush(open + HOUR_MS + MINUTE);
    assert!(matches!(closed, Closed::Waits(_)), "{closed:?}");
    assert_eq!(bench.close(open + 3 * HOUR_MS + MINUTE), Closed::Done);
    let corrected: Vec<Seal> = months(&root)
        .files
        .into_iter()
        .flat_map(|file| file.seals.into_iter().map(|(_, seal)| seal))
        .filter(|seal| !seal.corrections.is_empty())
        .collect();
    assert_eq!(corrected.len(), 1, "{corrected:#?}");
    assert_eq!((corrected[0].hour, corrected[0].hours), (open, 1));
    for hour in [open, open + HOUR_MS, open + 2 * HOUR_MS] {
        assert_eq!(seals_of_hour(&root, hour).len(), 1, "hour {hour}");
    }
    counted_once(&root);
}

/// A mark that finds no room after the hourly lists of the hour: the close waits before it tries
/// the seal, and the clock then steps back into the hour. The next try still goes to the target
/// of the close that waits, writes the mark and the seal, and the seal names the lists of the
/// first try. Break: write the lists again at each try, or close only to the hour of the clock.
#[test]
fn a_mark_that_waits_keeps_the_lists_and_the_target_of_its_close() {
    let root = tempfile::tempdir().unwrap();
    let recorder = Recorder::attach(root.path());
    let open = DAY + 10 * HOUR_MS;
    let mut bench = Bench::fresh(root.path(), open + 20 * MINUTE);
    bench.rows(
        vec![
            row(0, open + 25 * MINUTE, Some("a.example"), 1),
            // A late question of the hour before: a correction, and a mark of its day.
            row(0, open - 30 * MINUTE, Some("b.example"), 2),
        ],
        OneIn::EVERY,
    );
    recorder.fail(Step::Write, &month_file(open), Errno::NOSPC);
    let closed = bench.flush(open + HOUR_MS + MINUTE);
    assert!(matches!(closed, Closed::Waits(_)), "{closed:?}");
    assert!(bench.rollups.pending.is_none(), "the seal was not tried");
    let lists = bench
        .rollups
        .lists
        .as_ref()
        .and_then(|(_, at, _)| *at)
        .unwrap();
    assert_eq!(bench.close(open + 30 * MINUTE), Closed::Done);
    let own = seals_of_hour(&root, open);
    assert_eq!(own.len(), 1, "{own:#?}");
    assert_eq!((own[0].lists, own[0].corrections.len()), (Some(lists), 1));
    assert!(months(&root).day_not_exact(DAY));
    counted_once(&root);
}

/// A count while a seal waits breaks the rule that the seal that goes again holds what the
/// counting holds: a build with debug checks says so. Break: drop the check of `counting_mut`.
#[cfg(debug_assertions)]
#[test]
#[should_panic(expected = "a count while a seal waits")]
fn a_count_while_a_seal_waits_is_refused_in_a_debug_build() {
    let root = tempfile::tempdir().unwrap();
    let recorder = Recorder::attach(root.path());
    let open = DAY + 10 * HOUR_MS;
    let mut bench = Bench::fresh(root.path(), open + 20 * MINUTE);
    bench.rows(
        vec![row(0, open + 25 * MINUTE, Some("a.example"), 1)],
        OneIn::EVERY,
    );
    let path = month_file(open);
    recorder.fail(Step::SyncData, &path, Errno::IO);
    recorder.fail(Step::SyncData, &path, Errno::IO);
    let closed = bench.flush(open + HOUR_MS + MINUTE);
    assert!(matches!(closed, Closed::Waits(_)), "{closed:?}");
    assert!(bench.rollups.pending.is_some());
    bench.rows(
        vec![row(0, open + HOUR_MS + 5 * MINUTE, Some("b.example"), 2)],
        OneIn::EVERY,
    );
}
