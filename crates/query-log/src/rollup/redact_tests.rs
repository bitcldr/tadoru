//! What a redaction asks of the rollups, on the bench: the early seal of the open hour and its
//! share of the day, the hour that still needs a seal, the purge of the keys of a column from
//! memory, and the rewrite of a month file with its crash images and its retry.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::Path;

use rustix::io::Errno;

use super::bench::{Bench, in_the_log, in_the_seals, same};
use super::close::{Closed, Log, Owing};
use super::hour::OPEN_HOUR;
use super::hour_tests::{DAY, row};
use super::month::{MonthFile, Months, month_of, month_path, read_month};
use super::redact::{Due, EARLY_SEALS_A_DAY, NoShare, Rewritten};
use super::{DAY_MS, HOUR_MS};
use crate::durable::hooks::Recorder;
use crate::durable::images::Image;
use crate::durable::{Step, Tree};
use crate::frame::{self, Before, Body, Mark, Seal};
use crate::keep_out::{Hold, KeepBackupsOut};
use crate::{Column, OneIn};

const MINUTE: i64 = 60_000;

/// The hour of most tests: 10:00 of [`DAY`].
const H: i64 = DAY + 10 * HOUR_MS;

fn tree(root: &Path) -> Tree {
    let keep_out: std::sync::Arc<dyn KeepBackupsOut> =
        std::sync::Arc::new(|| Ok(Some(Box::new(()) as Hold)));
    Tree::make(root, "telemetry", keep_out).unwrap()
}

fn seals(root: &Path) -> Vec<Seal> {
    Months::read(&tree(root))
        .unwrap()
        .seals()
        .into_iter()
        .cloned()
        .collect()
}

/// The path of the month file of `at`, below the root of the store.
fn month_file(at: i64) -> String {
    let (year, month) = month_of(at);
    format!("telemetry/{}", month_path(year, month))
}

fn counted_once(root: &Path) {
    let logged = in_the_log(root);
    let sealed = in_the_seals(root);
    assert!(same(&logged, &sealed), "{logged:?} {sealed:?}");
}

/// The sync of the log and the early seal at `now`, as the writer asks it.
fn early(bench: &mut Bench, now: i64) -> Result<Closed, NoShare> {
    Log::sync(&mut bench.log).unwrap();
    bench.log.now = now;
    let closed = bench.rollups.close_early(&mut bench.log, now);
    bench.log.take_runs(&mut bench.rollups);
    closed
}

/// What a frame of a month file is, for the tests of a rewrite.
#[derive(Debug, Clone, PartialEq, Eq)]
enum What {
    Seal(i64, bool),
    Daily(i64, Vec<Box<str>>, Vec<Box<str>>),
    Day(i64),
    Month,
    Other,
}

/// Each frame of the month file of `at` up to the first that does not read: its number and what
/// it is.
fn frames_of(root: &Path, at: i64) -> Vec<(u32, What)> {
    let bytes = std::fs::read(root.join(month_file(at))).unwrap();
    let mut found = Vec::new();
    let mut place = 0;
    while place < bytes.len() {
        let mut unpacked = Vec::new();
        let Ok(frame::Read::Valid { header, body }) =
            frame::read(&bytes, place, Before::default(), &mut unpacked)
        else {
            break;
        };
        let what = match body {
            Body::Seal(seal) => What::Seal(seal.hour, seal.early),
            Body::DailyLists(daily) => {
                let keys = |list: &frame::List<'_>| -> Vec<Box<str>> {
                    list.entries.iter().map(|entry| entry.key.into()).collect()
                };
                What::Daily(
                    daily.day,
                    keys(&daily.lists.names),
                    keys(&daily.lists.clients),
                )
            }
            Body::Mark(Mark::Day(day)) => What::Day(day),
            Body::Mark(Mark::Month { .. }) => What::Month,
            _ => What::Other,
        };
        found.push((header.number, what));
        place += header.frame_len();
    }
    found
}

/// The day of a frame of daily lists, with the keys of its names and of its clients.
type DayKeys = (i64, Vec<Box<str>>, Vec<Box<str>>);

/// The keys of the names and of the clients of the daily lists in the month file of `at`.
fn daily_keys(root: &Path, at: i64) -> Vec<DayKeys> {
    frames_of(root, at)
        .into_iter()
        .filter_map(|(_, what)| match what {
            What::Daily(day, names, clients) => Some((day, names, clients)),
            _ => None,
        })
        .collect()
}

/// Two seals of one hour, an early one and the one that ends it: the daily lists of the day sum
/// the lists of both parts, in this run and where a start writes them from the log. Break: key
/// the hourly lists by their hour.
#[test]
fn the_daily_lists_sum_both_parts_of_an_hour_that_sealed_early() {
    for restart in [false, true] {
        let root = tempfile::tempdir().unwrap();
        let _recorder = Recorder::attach(root.path());
        let mut bench = Bench::fresh(root.path(), H + MINUTE);
        bench.rows(
            vec![row(0, H + 5 * MINUTE, Some("a.example"), 1)],
            OneIn::EVERY,
        );
        assert_eq!(early(&mut bench, H + 10 * MINUTE), Ok(Closed::Done));
        bench.rows(
            vec![
                row(0, H + 20 * MINUTE, Some("a.example"), 1),
                row(0, H + 21 * MINUTE, Some("b.example"), 2),
            ],
            OneIn::EVERY,
        );
        let after = DAY + DAY_MS + HOUR_MS + MINUTE;
        if restart {
            bench.flush(H + HOUR_MS + MINUTE);
            drop(bench);
            let (_bench, closed) = Bench::start(root.path(), after, OPEN_HOUR, 400);
            assert_eq!(closed, Closed::Done);
        } else {
            assert_eq!(bench.flush(after), Closed::Done);
        }
        let found = Months::read(&tree(root.path())).unwrap();
        let daily: Vec<_> = found
            .files
            .iter()
            .flat_map(|file| file.daily.iter())
            .filter(|daily| daily.day == DAY)
            .collect();
        assert_eq!(daily.len(), 1, "restart {restart}");
        assert_eq!(
            daily[0].lists.names.entries,
            vec![("a.example".into(), 2, 0), ("b.example".into(), 1, 0)],
            "restart {restart}"
        );
        assert_eq!(daily[0].missing, 0, "restart {restart}");
        counted_once(root.path());
    }
}

/// An early seal and then the close of its hour: the seal that ends the hour counts the early
/// part, and the early seal itself counts none. Break: leave the early parts at zero.
#[test]
fn the_close_after_an_early_seal_counts_one_early_part() {
    let root = tempfile::tempdir().unwrap();
    let _recorder = Recorder::attach(root.path());
    let mut bench = Bench::fresh(root.path(), H + MINUTE);
    bench.rows(
        vec![row(0, H + 2 * MINUTE, Some("a.example"), 1)],
        OneIn::EVERY,
    );
    assert_eq!(early(&mut bench, H + 3 * MINUTE), Ok(Closed::Done));
    bench.flush(H + HOUR_MS + MINUTE);
    let of_h: Vec<_> = seals(root.path())
        .into_iter()
        .filter(|seal| seal.hour == H)
        .collect();
    assert_eq!(of_h.len(), 2);
    assert!(of_h[0].early && of_h[0].early_parts == 0);
    assert!(!of_h[1].early && of_h[1].early_parts == 1);
}

/// An early seal, more questions of its hour, and the close: each question counts once, in this
/// run and across a start, and no seal holds a correction of the hour. Break: keep the counts of
/// the open hour after its early seal.
#[test]
fn the_questions_after_an_early_seal_count_once() {
    let root = tempfile::tempdir().unwrap();
    let _recorder = Recorder::attach(root.path());
    let mut bench = Bench::fresh(root.path(), H + MINUTE);
    bench.rows(
        vec![row(0, H + 2 * MINUTE, Some("a.example"), 1)],
        OneIn::EVERY,
    );
    assert_eq!(early(&mut bench, H + 3 * MINUTE), Ok(Closed::Done));
    bench.rows(
        vec![
            row(0, H + 4 * MINUTE, Some("b.example"), 2),
            row(0, H + 5 * MINUTE, Some("c.example"), 3),
        ],
        OneIn::EVERY,
    );
    bench.flush(H + HOUR_MS + MINUTE);
    counted_once(root.path());
    let sealed = seals(root.path());
    assert!(sealed.iter().all(|seal| seal.corrections.is_empty()));
    let of_h: Vec<u64> = sealed
        .iter()
        .filter(|seal| seal.hour == H)
        .map(|seal| seal.counters.queries)
        .collect();
    assert_eq!(of_h, [1, 2]);
}

/// Two early seals with no question between them: the second writes nothing, and takes no share.
/// The close then ends the hour with one early part. Break: seal an hour early with no question
/// since its last seal.
#[test]
fn an_early_seal_of_an_hour_with_no_new_question_writes_nothing() {
    let root = tempfile::tempdir().unwrap();
    let _recorder = Recorder::attach(root.path());
    let mut bench = Bench::fresh(root.path(), H + MINUTE);
    bench.rows(
        vec![row(0, H + 2 * MINUTE, Some("a.example"), 1)],
        OneIn::EVERY,
    );
    assert_eq!(early(&mut bench, H + 3 * MINUTE), Ok(Closed::Done));
    assert_eq!(early(&mut bench, H + 4 * MINUTE), Ok(Closed::Done));
    let of_h = seals(root.path())
        .into_iter()
        .filter(|seal| seal.hour == H)
        .count();
    assert_eq!(of_h, 1);
    assert_eq!(bench.rollups.share_left(H), EARLY_SEALS_A_DAY - 1);
    bench.flush(H + HOUR_MS + MINUTE);
    let of_h: Vec<(bool, u8, u64)> = seals(root.path())
        .iter()
        .filter(|seal| seal.hour == H)
        .map(|seal| (seal.early, seal.early_parts, seal.counters.queries))
        .collect();
    assert_eq!(of_h, [(true, 0, 1), (false, 1, 0)]);
    counted_once(root.path());
}

/// One frame with a question of the hour before the open one and a question of the open hour:
/// the hour before seals first, the early seal of the open hour holds its question, each due
/// hour reads as sealed through, and a start counts each question once with its devices.
/// Break: answer sealed through for the open hour by its start alone.
#[test]
fn a_frame_across_two_hours_seals_both_and_counts_once_across_a_start() {
    let root = tempfile::tempdir().unwrap();
    let _recorder = Recorder::attach(root.path());
    let before = H - HOUR_MS;
    let mut bench = Bench::fresh(root.path(), before + 10 * MINUTE);
    bench.log.now = H + 6 * MINUTE;
    let at = bench.rows_raw(
        vec![
            row(0, before + 50 * MINUTE, Some("a.example"), 1),
            row(0, H + 5 * MINUTE, Some("b.example"), 2),
        ],
        OneIn::EVERY,
    );
    let due = bench.rollups.seal_due().unwrap();
    assert_eq!(
        due,
        Due {
            hour: before,
            covers: Some(at)
        }
    );
    assert!(!bench.rollups.sealed_through(due));
    let of_h = Due {
        hour: H,
        covers: Some(at),
    };
    assert!(!bench.rollups.sealed_through(of_h));
    assert_eq!(early(&mut bench, H + 6 * MINUTE), Ok(Closed::Done));
    assert!(bench.rollups.sealed_through(due));
    assert!(bench.rollups.sealed_through(of_h));
    assert_eq!(bench.rollups.seal_due(), None);
    let sealed: Vec<Seal> = seals(root.path())
        .into_iter()
        .filter(|seal| seal.hour >= before)
        .collect();
    assert_eq!(sealed.len(), 2);
    assert_eq!((sealed[0].hour, sealed[0].early), (before, false));
    assert_eq!((sealed[1].hour, sealed[1].early), (H, true));
    assert_eq!(sealed[1].covers, Some(at));
    assert_eq!((sealed[0].devices, sealed[1].devices), (1, 1));
    drop(bench);
    let (mut bench, _) = Bench::start(root.path(), H + 7 * MINUTE, OPEN_HOUR, 400);
    assert_eq!(bench.rollups.seal_due(), None);
    assert!(bench.rollups.sealed_through(of_h));
    bench.flush(H + HOUR_MS + MINUTE);
    counted_once(root.path());
    let after: Vec<(i64, bool, u64)> = seals(root.path())
        .iter()
        .filter(|seal| seal.hour >= before)
        .map(|seal| (seal.hour, seal.early, seal.counters.queries))
        .collect();
    assert_eq!(after, [(before, false, 1), (H, true, 1), (H, false, 0)]);
}

/// A start after an early seal, with questions of its hour after it in the log: each question
/// counts once. Break: count into the open hour at the start every frame up to the last seal.
#[test]
fn a_start_after_an_early_seal_counts_each_question_once() {
    let root = tempfile::tempdir().unwrap();
    let _recorder = Recorder::attach(root.path());
    let mut bench = Bench::fresh(root.path(), H + MINUTE);
    bench.rows(
        vec![row(0, H + 2 * MINUTE, Some("a.example"), 1)],
        OneIn::EVERY,
    );
    assert_eq!(early(&mut bench, H + 3 * MINUTE), Ok(Closed::Done));
    bench.rows(
        vec![row(0, H + 4 * MINUTE, Some("b.example"), 2)],
        OneIn::EVERY,
    );
    bench.flush(H + 5 * MINUTE);
    drop(bench);
    let (mut bench, _) = Bench::start(root.path(), H + 6 * MINUTE, OPEN_HOUR, 400);
    assert_eq!(bench.rollups.early_parts(), crate::frame::UNKNOWN_PARTS);
    assert_eq!(bench.rollups.seal_due().map(|due| due.hour), Some(H));
    bench.flush(H + HOUR_MS + MINUTE);
    counted_once(root.path());
}

/// A purge takes the keys of its column out of the open and the next hour and out of the hourly
/// lists in memory, and keeps every count. A purge of the clients also takes the devices, and
/// the next seal of each hour says so. Break: keep the devices of the hour at a purge of the
/// clients.
#[test]
fn a_purge_takes_the_keys_out_of_the_hours_and_the_lists() {
    let root = tempfile::tempdir().unwrap();
    let _recorder = Recorder::attach(root.path());
    let before = H - HOUR_MS;
    let mut bench = Bench::fresh(root.path(), before + MINUTE);
    bench.rows(
        vec![row(0, before + 2 * MINUTE, Some("z.example"), 9)],
        OneIn::EVERY,
    );
    bench.flush(H + MINUTE);
    bench.rows(
        vec![
            row(0, H + 2 * MINUTE, Some("a.example"), 1),
            row(0, H + 3 * MINUTE, Some("b.example"), 2),
        ],
        OneIn::EVERY,
    );
    bench.rows_raw(
        vec![row(0, H + HOUR_MS + 1, Some("c.example"), 3)],
        OneIn::EVERY,
    );
    assert!(!bench.rollups.hourly.is_empty());
    bench.rollups.purge(&[Column::Name]).unwrap();
    for hour in [bench.rollups.counting.open(), bench.rollups.counting.next()] {
        let lists = hour.lists();
        assert!(lists.names.entries.is_empty() && !lists.names.whole);
        assert!(!lists.clients.entries.is_empty());
        assert!(hour.holds_devices());
    }
    assert_eq!(bench.rollups.counting.open().lists().names.other, 2);
    for (_, lists) in bench.rollups.hourly.values() {
        assert!(lists.names.entries.is_empty());
        assert!(!lists.clients.entries.is_empty());
    }
    assert!(bench.rollups.purged_hours.is_empty(), "a purge of names");
    bench.rollups.purge(&[Column::Client]).unwrap();
    for hour in [bench.rollups.counting.open(), bench.rollups.counting.next()] {
        assert!(hour.lists().clients.entries.is_empty());
        assert!(!hour.holds_devices());
    }
    for (_, lists) in bench.rollups.hourly.values() {
        assert!(lists.clients.entries.is_empty());
    }
    let figures = bench.rollups.counting.open_mut().figures();
    assert_eq!(figures.counters.queries, 2);
    assert_eq!(figures.devices, 2);
    assert!(figures.devices_estimated);
    bench.rollups.purged(&bench.log.tree);
    bench.flush(H + 2 * HOUR_MS + MINUTE);
    let sealed: Vec<Seal> = seals(root.path())
        .into_iter()
        .filter(|seal| seal.hour >= before)
        .collect();
    let purged: Vec<(i64, bool)> = sealed.iter().map(|seal| (seal.hour, seal.purged)).collect();
    assert_eq!(purged, [(before, false), (H, true), (H + HOUR_MS, true)]);
    assert_eq!(sealed[1].devices, 2);
    counted_once(root.path());
}

/// Read the month file of `at` and rewrite it with the keys of `columns` out, under a hold that
/// keeps a backup out, as the job does.
fn rewrite(bench: &mut Bench, at: i64, columns: &[Column]) -> Rewritten {
    let tree = &bench.log.tree;
    let out = tree.backups_out().unwrap().unwrap();
    bench
        .rollups
        .rewrite_month(tree, &out, month_of(at), columns)
        .unwrap()
}

/// A run across two days, with a name and a client in each, closed past both days.
fn two_days(root: &Path) -> Bench {
    let mut bench = Bench::fresh(root, H + MINUTE);
    bench.rows(
        vec![row(0, H + 2 * MINUTE, Some("a.example"), 1)],
        OneIn::EVERY,
    );
    bench.flush(H + DAY_MS + MINUTE);
    bench.rows(
        vec![row(0, H + DAY_MS + 2 * MINUTE, Some("b.example"), 2)],
        OneIn::EVERY,
    );
    bench.flush(H + 2 * DAY_MS + MINUTE);
    bench
}

/// The rewrite of a month file with two days of lists and a frame that does not read: the new
/// file holds each other frame at its number, the lists with no name, and one mark of the month
/// in place of the marks of its days. A second purge writes the same file, two starts read it,
/// and each crash image of the rewrite holds the old file or the new one. Break: keep the marks
/// of the days of a month that a damaged frame marks whole.
#[test]
fn a_rewrite_keeps_each_frame_at_its_number_and_marks_a_damaged_month() {
    let root = tempfile::tempdir().unwrap();
    let recorder = Recorder::attach(root.path());
    let mut bench = two_days(root.path());
    assert_eq!(daily_keys(root.path(), H).len(), 2);
    let path = root.path().join(month_file(H));
    // A late question of the first day marks it, then a frame between two seals goes bad.
    bench.rows_raw(
        vec![row(0, H + 30 * MINUTE, Some("late.example"), 4)],
        OneIn::EVERY,
    );
    bench.flush(H + 2 * DAY_MS + HOUR_MS + MINUTE);
    let old_frames = frames_of(root.path(), H);
    assert!(old_frames.iter().any(|(_, what)| *what == What::Day(DAY)));
    let mut bytes = std::fs::read(&path).unwrap();
    let mut unpacked = Vec::new();
    let Ok(frame::Read::Valid { header, .. }) =
        frame::read(&bytes, 0, Before::default(), &mut unpacked)
    else {
        panic!("the first frame reads");
    };
    let first = header.frame_len();
    let bad = old_frames[1].0;
    let mut unpacked = Vec::new();
    let Ok(frame::Read::Valid { header, .. }) =
        frame::read(&bytes, first, Before::default(), &mut unpacked)
    else {
        panic!("the second frame reads");
    };
    bytes[first + header.frame_len() - 1] ^= 0xff;
    // Through the layer, so that the crash images know the damaged file.
    let store = tree(root.path());
    let mut damage = store
        .rewrite(&month_path(month_of(H).0, month_of(H).1))
        .unwrap();
    damage.write(&bytes).unwrap();
    damage
        .finish(&store.backups_out().unwrap().unwrap())
        .unwrap();
    let damaged = read_month(&tree(root.path()), month_of(H).0, month_of(H).1)
        .unwrap()
        .unwrap();
    assert!(damaged.damaged && !damaged.torn);
    let old = std::fs::read(&path).unwrap();
    let from = recorder.mark();
    bench.rollups.purge(&[Column::Name]).unwrap();
    assert_eq!(rewrite(&mut bench, H, &[Column::Name]), Rewritten::Done);
    let new = std::fs::read(&path).unwrap();
    let frames = frames_of(root.path(), H);
    let marks: Vec<&What> = frames
        .iter()
        .map(|(_, what)| what)
        .filter(|what| matches!(what, What::Day(_) | What::Month))
        .collect();
    assert_eq!(marks, [&What::Month]);
    let kept: Vec<u32> = old_frames
        .iter()
        .filter(|(number, what)| *number != bad && !matches!(what, What::Day(_)))
        .map(|(number, _)| *number)
        .collect();
    let numbers: Vec<u32> = frames
        .iter()
        .filter(|(_, what)| *what != What::Month)
        .map(|(number, _)| *number)
        .collect();
    assert_eq!(numbers, kept);
    for (_, names, clients) in daily_keys(root.path(), H) {
        assert!(names.is_empty());
        assert!(!clients.is_empty());
    }
    let read = read_month(&tree(root.path()), month_of(H).0, month_of(H).1)
        .unwrap()
        .unwrap();
    assert!(read.month_marked && !read.damaged && !read.torn);
    assert_eq!(
        read.seals.iter().map(|(n, _)| *n).collect::<Vec<_>>(),
        damaged.seals.iter().map(|(n, _)| *n).collect::<Vec<_>>()
    );
    // A second purge writes the same bytes.
    assert_eq!(rewrite(&mut bench, H, &[Column::Name]), Rewritten::Done);
    assert_eq!(std::fs::read(&path).unwrap(), new);
    let images_from = recorder.mark();
    bench.rollups.purged(&bench.log.tree);
    drop(bench);
    for _ in 0..2 {
        let (bench, _) = Bench::try_start(
            root.path(),
            H + 2 * DAY_MS + HOUR_MS + 2 * MINUTE,
            OPEN_HOUR,
            400,
        )
        .unwrap();
        drop(bench);
        assert_eq!(std::fs::read(&path).unwrap(), new);
    }
    let mut images = 0;
    recorder.each_image(from, &mut |image: &Image| {
        if image.cut > images_from {
            return;
        }
        images += 1;
        let copy = tempfile::tempdir().unwrap();
        image.write_to(copy.path()).unwrap();
        let held = std::fs::read(copy.path().join(month_file(H))).unwrap();
        assert!(
            held == old || held == new,
            "a crash image holds a third file"
        );
    });
    assert!(images > 0);
}

/// The daily lists of a day whose syncs failed twice wait in memory, and a purge then takes the
/// keys out of that frame as well as out of the file: neither holds a name. Break: leave the frame
/// in doubt as it was.
#[test]
fn a_purge_takes_the_keys_out_of_a_frame_in_doubt() {
    let root = tempfile::tempdir().unwrap();
    let recorder = Recorder::attach(root.path());
    let late = DAY + 22 * HOUR_MS;
    let mut bench = Bench::fresh(root.path(), late + MINUTE);
    bench.rows(
        vec![row(0, late + 2 * MINUTE, Some("a.example"), 1)],
        OneIn::EVERY,
    );
    bench.flush(late + HOUR_MS + MINUTE);
    let path = month_file(late);
    recorder.pass(Step::SyncData, &path);
    recorder.fail(Step::SyncData, &path, Errno::IO);
    recorder.fail(Step::SyncData, &path, Errno::IO);
    bench.flush(DAY + DAY_MS + MINUTE);
    let month = month_of(late);
    assert!(bench.rollups.doubt.contains_key(&month));
    bench.rollups.purge(&[Column::Name]).unwrap();
    assert_eq!(rewrite(&mut bench, late, &[Column::Name]), Rewritten::Done);
    let doubt = bench.rollups.doubt.get(&month).unwrap().clone();
    let mut unpacked = Vec::new();
    let Ok(frame::Read::Valid {
        body: Body::DailyLists(daily),
        ..
    }) = frame::read(&doubt, 0, Before::default(), &mut unpacked)
    else {
        panic!("the frame in doubt is the daily lists");
    };
    assert!(daily.lists.names.entries.is_empty());
    assert!(!daily.lists.clients.entries.is_empty());
    for (_, names, _) in daily_keys(root.path(), late) {
        assert!(names.is_empty());
    }
    bench.rollups.purged(&bench.log.tree);
    bench.flush(DAY + DAY_MS + HOUR_MS + MINUTE);
    let daily = daily_keys(root.path(), late);
    assert_eq!(daily.len(), 1, "{daily:?}");
    assert!(daily[0].1.is_empty());
    counted_once(root.path());
}

/// A late question after a rewrite: its mark and its correction go into the new file, as the
/// rollups closed the old one. Break: keep the file of the rollups open across the rewrite.
#[test]
fn a_mark_after_a_rewrite_goes_into_the_new_file() {
    let root = tempfile::tempdir().unwrap();
    let _recorder = Recorder::attach(root.path());
    let mut bench = two_days(root.path());
    bench.rollups.purge(&[Column::Name]).unwrap();
    assert_eq!(rewrite(&mut bench, H, &[Column::Name]), Rewritten::Done);
    bench.rollups.purged(&bench.log.tree);
    bench.rows_raw(
        vec![row(0, H + 30 * MINUTE, Some("late.example"), 4)],
        OneIn::EVERY,
    );
    bench.flush(H + 2 * DAY_MS + HOUR_MS + MINUTE);
    let frames = frames_of(root.path(), H);
    assert!(
        frames.iter().any(|(_, what)| *what == What::Day(DAY)),
        "{frames:?}"
    );
    assert!(
        daily_keys(root.path(), H)
            .iter()
            .all(|(_, names, _)| names.is_empty())
    );
    counted_once(root.path());
}

/// While a purge runs, no daily lists are written: the day stays owed until the purge ends, and
/// its lists then hold no name. Break: write the daily lists at a close during a purge.
#[test]
fn no_daily_lists_are_written_while_a_purge_runs() {
    let root = tempfile::tempdir().unwrap();
    let _recorder = Recorder::attach(root.path());
    let mut bench = Bench::fresh(root.path(), H + MINUTE);
    bench.rows(
        vec![row(0, H + 2 * MINUTE, Some("a.example"), 1)],
        OneIn::EVERY,
    );
    bench.flush(H + HOUR_MS + MINUTE);
    bench.rollups.purge(&[Column::Name]).unwrap();
    bench.flush(DAY + DAY_MS + MINUTE);
    assert!(daily_keys(root.path(), H).is_empty());
    assert!(bench.rollups.owed.contains_key(&DAY));
    bench.rollups.purged(&bench.log.tree);
    let daily = daily_keys(root.path(), H);
    assert_eq!(daily.len(), 1);
    assert!(daily[0].1.is_empty() && !daily[0].2.is_empty());
}

/// A day takes eight early seals, counted by the day of the hour, the last of them at 23:30, and
/// a start counts them from the month files: the ninth is refused. The next day takes its own.
/// Break: count the early seals of a day from this run alone.
#[test]
fn a_day_takes_eight_early_seals_across_a_start() {
    let root = tempfile::tempdir().unwrap();
    let _recorder = Recorder::attach(root.path());
    let late = DAY + 23 * HOUR_MS;
    let mut bench = Bench::fresh(root.path(), H + MINUTE);
    for n in 0..i64::from(EARLY_SEALS_A_DAY) {
        let hour = if n == 7 { late } else { H + n * HOUR_MS };
        let at = hour + 30 * MINUTE;
        bench.flush(at - MINUTE);
        bench.rows(vec![row(0, at, Some("a.example"), 1)], OneIn::EVERY);
        assert_eq!(early(&mut bench, at), Ok(Closed::Done), "seal {n}");
    }
    assert_eq!(bench.rollups.share_left(late), 0);
    drop(bench);
    let (mut bench, _) = Bench::start(root.path(), late + 40 * MINUTE, OPEN_HOUR, 400);
    assert_eq!(bench.rollups.share_left(late), 0);
    bench.rows(
        vec![row(0, late + 41 * MINUTE, Some("b.example"), 2)],
        OneIn::EVERY,
    );
    assert_eq!(early(&mut bench, late + 42 * MINUTE), Err(NoShare));
    let next = DAY + DAY_MS;
    assert_eq!(bench.rollups.share_left(next), EARLY_SEALS_A_DAY);
    bench.flush(next + MINUTE);
    bench.rows(
        vec![row(0, next + 2 * MINUTE, Some("c.example"), 3)],
        OneIn::EVERY,
    );
    assert_eq!(early(&mut bench, next + 3 * MINUTE), Ok(Closed::Done));
    assert_eq!(bench.rollups.share_left(next), EARLY_SEALS_A_DAY - 1);
    let early_seals = seals(root.path()).iter().filter(|seal| seal.early).count();
    assert_eq!(early_seals, usize::from(EARLY_SEALS_A_DAY) + 1);
    counted_once(root.path());
}

/// The hour that still needs a seal: none on a store with no question, none after an early seal,
/// and the open hour again after a question. Break: answer the open hour whatever it counted.
#[test]
fn an_hour_needs_a_seal_only_after_a_question() {
    let root = tempfile::tempdir().unwrap();
    let _recorder = Recorder::attach(root.path());
    let mut bench = Bench::fresh(root.path(), H + MINUTE);
    assert_eq!(bench.rollups.seal_due(), None);
    let at = bench.rows(
        vec![row(0, H + 2 * MINUTE, Some("a.example"), 1)],
        OneIn::EVERY,
    );
    assert_eq!(
        bench.rollups.seal_due(),
        Some(Due {
            hour: H,
            covers: Some(at)
        })
    );
    assert_eq!(early(&mut bench, H + 3 * MINUTE), Ok(Closed::Done));
    assert_eq!(bench.rollups.seal_due(), None);
    let next = bench.rows(
        vec![row(0, H + 4 * MINUTE, Some("b.example"), 2)],
        OneIn::EVERY,
    );
    let due = bench.rollups.seal_due().unwrap();
    assert_eq!(due.covers, Some(next));
    assert!(!bench.rollups.sealed_through(due));
    bench.flush(H + HOUR_MS + MINUTE);
    assert!(bench.rollups.sealed_through(due));
    assert_eq!(bench.rollups.seal_due(), None);
}

/// A file of the rollups that holds a valid frame past the end that they know: nothing is
/// written, memory keeps its keys and the purge state, and the file opens again at its new end.
/// The retry then writes the file with the frames that were added, and the appends after it go
/// into the new file. A torn tail past the known end is part of the read and ends the rewrite at
/// once. Break: rewrite a file that grew under an open file of the rollups.
#[test]
fn a_file_that_grew_is_rewritten_at_the_retry_and_a_torn_tail_ends() {
    let root = tempfile::tempdir().unwrap();
    let _recorder = Recorder::attach(root.path());
    let mut bench = Bench::fresh(root.path(), H + MINUTE);
    bench.rows(
        vec![row(0, H + 2 * MINUTE, Some("a.example"), 1)],
        OneIn::EVERY,
    );
    bench.flush(H + HOUR_MS + MINUTE);
    let month = month_of(H);
    assert!(bench.rollups.months.contains_key(&month));
    // Another writer appends a mark and a seal.
    let tree = tree(root.path());
    let read = read_month(&tree, month.0, month.1).unwrap().unwrap();
    let mut other = MonthFile::open(&tree, month.0, month.1, Some(&read)).unwrap();
    other.append(&Body::Mark(Mark::Day(DAY))).unwrap();
    let mut added = seals(root.path()).pop().unwrap();
    added.hour = H - 5 * HOUR_MS;
    added.covers = None;
    added.lists = None;
    other.append(&Body::Seal(Box::new(added.clone()))).unwrap();
    other.sync().unwrap();
    let grown = other.written_end();
    drop(other);
    bench.rollups.purge(&[Column::Name]).unwrap();
    let hours = bench.rollups.purged_hours.clone();
    let old = std::fs::read(root.path().join(month_file(H))).unwrap();
    assert_eq!(rewrite(&mut bench, H, &[Column::Name]), Rewritten::Grew);
    assert_eq!(std::fs::read(root.path().join(month_file(H))).unwrap(), old);
    assert!(bench.rollups.purging);
    assert_eq!(bench.rollups.purged_hours, hours);
    assert_eq!(
        bench.rollups.months.get(&month).map(MonthFile::written_end),
        Some(grown),
        "the file opens again at its new end"
    );
    assert_eq!(rewrite(&mut bench, H, &[Column::Name]), Rewritten::Done);
    let frames = frames_of(root.path(), H);
    assert!(frames.iter().any(|(_, what)| *what == What::Day(DAY)));
    assert!(
        frames
            .iter()
            .any(|(_, what)| *what == What::Seal(added.hour, false))
    );
    bench.rollups.purged(&bench.log.tree);
    bench.rows(
        vec![row(0, H + HOUR_MS + 2 * MINUTE, Some("b.example"), 2)],
        OneIn::EVERY,
    );
    bench.flush(H + 2 * HOUR_MS + MINUTE);
    let frames = frames_of(root.path(), H);
    assert!(
        frames
            .iter()
            .any(|(_, what)| *what == What::Seal(H + HOUR_MS, false)),
        "{frames:?}"
    );
    // A torn tail past the end that the rollups know.
    let path = root.path().join(month_file(H));
    let mut bytes = std::fs::read(&path).unwrap();
    let frame = frame::write(999, &Body::Mark(Mark::Day(DAY + DAY_MS))).unwrap();
    bytes.extend_from_slice(&frame[..frame.len() / 2]);
    std::fs::write(&path, &bytes).unwrap();
    bench.rollups.purge(&[Column::Name]).unwrap();
    assert_eq!(rewrite(&mut bench, H, &[Column::Name]), Rewritten::Done);
    let read = read_month(&tree, month.0, month.1).unwrap().unwrap();
    assert!(!read.torn && read.month_marked);
    bench.rollups.purged(&bench.log.tree);
}

/// A purge while a seal waits for its commit waits too: the seal goes again as it is, with the
/// flags of before, and the purge comes after the close that ends it. The next seal of each hour
/// that the purge of the clients took keys from then says so. Break: purge while a seal waits.
#[test]
fn a_purge_waits_for_a_seal_that_waits() {
    let root = tempfile::tempdir().unwrap();
    let recorder = Recorder::attach(root.path());
    let mut bench = Bench::fresh(root.path(), H + MINUTE);
    bench.rows(
        vec![row(0, H + 2 * MINUTE, Some("a.example"), 1)],
        OneIn::EVERY,
    );
    recorder.fail(Step::Write, &month_file(H), Errno::NOSPC);
    let closed = bench.flush(H + HOUR_MS + MINUTE);
    assert!(matches!(closed, Closed::Waits(_)), "{closed:?}");
    assert!(bench.rollups.pending.is_some());
    assert_eq!(
        bench.rollups.purge(&[Column::Client]),
        Err(super::redact::SealWaits)
    );
    assert!(!bench.rollups.purging);
    assert!(bench.rollups.purged_hours.is_empty());
    assert!(
        !bench
            .rollups
            .counting
            .open()
            .lists()
            .clients
            .entries
            .is_empty()
    );
    assert_eq!(bench.close(H + HOUR_MS + 2 * MINUTE), Closed::Done);
    bench.rows(
        vec![row(0, H + HOUR_MS + 3 * MINUTE, Some("b.example"), 2)],
        OneIn::EVERY,
    );
    bench.rollups.purge(&[Column::Client]).unwrap();
    bench.rollups.purged(&bench.log.tree);
    bench.flush(H + 2 * HOUR_MS + MINUTE);
    let flags: Vec<(i64, bool)> = seals(root.path())
        .iter()
        .filter(|seal| seal.hour >= H)
        .map(|seal| (seal.hour, seal.purged))
        .collect();
    assert_eq!(flags, [(H, false), (H + HOUR_MS, true)]);
    counted_once(root.path());
}

/// The hour of the second day of the tests of a late question: 10:00 of the day after [`DAY`].
const H2: i64 = H + DAY_MS;

/// A run from [`H`] through the start of [`H2`], with a question in `H2` and a late question of
/// [`H`] after it, whose mark the next seal writes first. The next write of the month file
/// fails.
fn late_mark_fails(root: &Path, recorder: &Recorder) -> Bench {
    let mut bench = Bench::fresh(root, H + MINUTE);
    bench.flush(H2 + MINUTE);
    bench.rows(
        vec![row(0, H2 + 2 * MINUTE, Some("a.example"), 1)],
        OneIn::EVERY,
    );
    bench.rows_raw(
        vec![row(0, H + 30 * MINUTE, Some("late.example"), 4)],
        OneIn::EVERY,
    );
    recorder.fail(Step::Write, &month_file(H2), Errno::NOSPC);
    bench
}

/// The names of the daily lists of the day of `at`.
fn daily_names(root: &Path, at: i64) -> Vec<Box<str>> {
    let day = super::day_of(at);
    daily_keys(root, at)
        .into_iter()
        .filter(|(of, _, _)| *of == day)
        .flat_map(|(_, names, _)| names)
        .collect()
}

/// A purge while the close of an hour waits for the mark before its seal takes the keys out of
/// the lists that the close holds: the daily lists of its day hold no name. Break: leave the
/// lists of a close that waits as they are.
#[test]
fn a_purge_takes_the_keys_out_of_the_lists_of_a_close_that_waits() {
    let root = tempfile::tempdir().unwrap();
    let recorder = Recorder::attach(root.path());
    let mut bench = late_mark_fails(root.path(), &recorder);
    let closed = bench.flush(H2 + HOUR_MS + MINUTE);
    assert!(matches!(closed, Closed::Waits(_)), "{closed:?}");
    assert!(bench.rollups.pending.is_none() && bench.rollups.lists.is_some());
    bench.rollups.purge(&[Column::Name]).unwrap();
    bench.rollups.purged(&bench.log.tree);
    assert_eq!(bench.close(H2 + HOUR_MS + 2 * MINUTE), Closed::Done);
    bench.flush(H2 + DAY_MS + MINUTE);
    assert_eq!(daily_names(root.path(), H2), Vec::<Box<str>>::new());
    assert!(!daily_keys(root.path(), H2).is_empty());
    counted_once(root.path());
}

/// An early seal whose mark failed writes nothing, and its hour counts on. Its next seal writes
/// the hourly lists again, so they hold the names counted after the first try. Break: keep the
/// lists of the first try for the next seal of the hour.
#[test]
fn an_early_seal_whose_mark_failed_writes_its_lists_again() {
    let root = tempfile::tempdir().unwrap();
    let recorder = Recorder::attach(root.path());
    let mut bench = late_mark_fails(root.path(), &recorder);
    let closed = early(&mut bench, H2 + 3 * MINUTE).unwrap();
    assert!(matches!(closed, Closed::Waits(_)), "{closed:?}");
    assert!(bench.rollups.pending.is_none());
    assert_eq!(bench.close(H2 + 4 * MINUTE), Closed::Done);
    bench.rows(
        vec![row(0, H2 + 5 * MINUTE, Some("b.example"), 2)],
        OneIn::EVERY,
    );
    assert_eq!(early(&mut bench, H2 + 6 * MINUTE), Ok(Closed::Done));
    bench.flush(H2 + DAY_MS + MINUTE);
    let mut names = daily_names(root.path(), H2);
    names.sort();
    assert_eq!(names, ["a.example".into(), "b.example".into()]);
    counted_once(root.path());
}

/// An hour with an early seal and no question after it, then a close through three hours: the
/// hour ends with a seal of its own, and the empty hours after it take a run. Break: let a run of
/// empty hours start at an hour with early parts.
#[test]
fn an_hour_with_an_early_part_ends_with_a_seal_of_its_own() {
    let root = tempfile::tempdir().unwrap();
    let _recorder = Recorder::attach(root.path());
    let mut bench = Bench::fresh(root.path(), H + MINUTE);
    bench.rows(
        vec![row(0, H + 2 * MINUTE, Some("a.example"), 1)],
        OneIn::EVERY,
    );
    assert_eq!(early(&mut bench, H + 3 * MINUTE), Ok(Closed::Done));
    bench.flush(H + 3 * HOUR_MS + MINUTE);
    let sealed: Vec<(i64, u32, bool, u8)> = seals(root.path())
        .iter()
        .filter(|seal| seal.hour >= H)
        .map(|seal| (seal.hour, seal.hours, seal.early, seal.early_parts))
        .collect();
    assert_eq!(
        sealed,
        [
            (H, 1, true, 0),
            (H, 1, false, 1),
            (H + HOUR_MS, 2, false, 0)
        ]
    );
    counted_once(root.path());
}

/// When the names of the day of [`daily_of_a_day`] are purged.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Purged {
    Never,
    /// While the hour of the names is open, before its seal.
    Open,
    /// After the seal of the hour and before the close of the day, so the close writes the daily
    /// lists from the purged hourly lists.
    Sealed,
}

/// The daily lists of a day, as a day with names and clients in one hour closes, with the names
/// purged as `purged` says.
fn daily_of_a_day(root: &Path, purged: Purged) -> (Bench, super::month::DailyRead) {
    let mut bench = Bench::fresh(root, H + MINUTE);
    bench.rows(
        vec![
            row(0, H + 2 * MINUTE, Some("a.example"), 1),
            row(0, H + 3 * MINUTE, Some("b.example"), 2),
        ],
        OneIn::EVERY,
    );
    if purged == Purged::Open {
        bench.flush(H + 4 * MINUTE);
        bench.rollups.purge(&[Column::Name]).unwrap();
    }
    bench.flush(H + HOUR_MS + MINUTE);
    if purged == Purged::Sealed {
        bench.rollups.purge(&[Column::Name]).unwrap();
    }
    bench.flush(DAY + DAY_MS + MINUTE);
    if purged != Purged::Never {
        bench.rollups.purged(&bench.log.tree);
    }
    let found = Months::read(&tree(root)).unwrap();
    let daily = found
        .files
        .into_iter()
        .flat_map(|file| file.daily)
        .find(|daily| daily.day == DAY)
        .unwrap();
    (bench, daily)
}

/// A purge of the names of an hour with no blocked question, once while the hour is open and once
/// after its seal: the two daily lists frames of the day are the same, and the empty list of the
/// blocked names stays whole in both, so `top_blocked` of the day says the same. Break: let the
/// purge of an empty list of a seal mark it as not whole.
#[test]
fn a_purge_before_or_after_the_seal_gives_the_same_daily_lists() {
    let root = tempfile::tempdir().unwrap();
    let _recorder = Recorder::attach(root.path());
    let (_bench, open) = daily_of_a_day(root.path(), Purged::Open);
    let other = tempfile::tempdir().unwrap();
    let _other_recorder = Recorder::attach(other.path());
    let (_other, sealed) = daily_of_a_day(other.path(), Purged::Sealed);
    assert!(open.lists.blocked.whole && open.lists.blocked.entries.is_empty());
    assert!(!open.lists.names.whole);
    assert_eq!(
        (open.missing, open.named, &open.lists),
        (sealed.missing, sealed.named, &sealed.lists)
    );
}

/// The rewrite of the daily lists of a day takes the masks of the purged column with its keys:
/// the frame says what the close of the day says from the purged hourly lists, so the hours that
/// named a key do not depend on when the day closed. Break: keep the masks as they were.
#[test]
fn a_rewrite_of_the_daily_lists_clears_the_masks_of_the_purged_column() {
    let root = tempfile::tempdir().unwrap();
    let _recorder = Recorder::attach(root.path());
    let (mut bench, before) = daily_of_a_day(root.path(), Purged::Never);
    let slot = 1 << 10;
    assert_eq!(before.named, [slot, slot, 0]);
    bench.rollups.purge(&[Column::Name]).unwrap();
    assert_eq!(rewrite(&mut bench, H, &[Column::Name]), Rewritten::Done);
    bench.rollups.purged(&bench.log.tree);
    let found = Months::read(&tree(root.path())).unwrap();
    let after = found
        .files
        .into_iter()
        .flat_map(|file| file.daily)
        .find(|daily| daily.day == DAY)
        .unwrap();
    let other = tempfile::tempdir().unwrap();
    let _other_recorder = Recorder::attach(other.path());
    let (_other, closed) = daily_of_a_day(other.path(), Purged::Sealed);
    assert_eq!(after.named, [0, slot, 0]);
    assert_eq!(
        (after.missing, after.named, &after.lists),
        (closed.missing, closed.named, &closed.lists)
    );
}

/// A file that grew and holds a torn tail past the frame that another writer added: the file of
/// the rollups opens again under the hold of the rewrite, as the lock cannot be taken twice, and
/// the retry writes the file. Break: let the open after `Grew` take the lock itself.
#[test]
fn a_file_that_grew_with_a_torn_tail_opens_again_under_the_hold() {
    let root = tempfile::tempdir().unwrap();
    let _recorder = Recorder::attach(root.path());
    let (mut bench, _) = Bench::try_start_with(
        root.path(),
        H + MINUTE,
        OPEN_HOUR,
        400,
        super::bench::once(),
    )
    .unwrap();
    bench.rows(
        vec![row(0, H + 2 * MINUTE, Some("a.example"), 1)],
        OneIn::EVERY,
    );
    bench.flush(H + HOUR_MS + MINUTE);
    let month = month_of(H);
    let other = tree(root.path());
    let read = read_month(&other, month.0, month.1).unwrap().unwrap();
    let mut file = MonthFile::open(&other, month.0, month.1, Some(&read)).unwrap();
    file.append(&Body::Mark(Mark::Day(DAY))).unwrap();
    file.sync().unwrap();
    drop(file);
    let path = root.path().join(month_file(H));
    let mut bytes = std::fs::read(&path).unwrap();
    let torn = frame::write(999, &Body::Mark(Mark::Day(DAY + DAY_MS))).unwrap();
    bytes.extend_from_slice(&torn[..torn.len() / 2]);
    std::fs::write(&path, &bytes).unwrap();
    bench.rollups.purge(&[Column::Name]).unwrap();
    {
        let tree = &bench.log.tree;
        let out = tree.backups_out().unwrap().unwrap();
        assert!(
            tree.backups_out().unwrap().is_none(),
            "the lock is taken once"
        );
        let rewritten = bench
            .rollups
            .rewrite_month(tree, &out, month, &[Column::Name])
            .unwrap();
        assert_eq!(rewritten, Rewritten::Grew);
        assert!(
            bench.rollups.months.contains_key(&month),
            "the file opens again"
        );
    }
    assert_eq!(rewrite(&mut bench, H, &[Column::Name]), Rewritten::Done);
    let read = read_month(&bench.log.tree, month.0, month.1)
        .unwrap()
        .unwrap();
    // The repair of the torn tail marks the whole month, in place of the mark of the day.
    assert!(!read.torn && read.month_marked);
    assert!(read.day_not_exact(DAY));
    bench.rollups.purged(&bench.log.tree);
}

/// The daily lists of a day whose syncs failed twice wait in memory with the file closed.
fn daily_in_doubt(root: &Path, recorder: &Recorder) -> (Bench, (i32, u8)) {
    let late = DAY + 22 * HOUR_MS;
    let mut bench = Bench::fresh(root, late + MINUTE);
    bench.rows(
        vec![row(0, late + 2 * MINUTE, Some("a.example"), 1)],
        OneIn::EVERY,
    );
    bench.flush(late + HOUR_MS + MINUTE);
    let path = month_file(late);
    recorder.pass(Step::SyncData, &path);
    recorder.fail(Step::SyncData, &path, Errno::IO);
    recorder.fail(Step::SyncData, &path, Errno::IO);
    bench.flush(DAY + DAY_MS + MINUTE);
    let month = month_of(late);
    assert!(bench.rollups.doubt.contains_key(&month));
    assert!(!bench.rollups.months.contains_key(&month));
    (bench, month)
}

/// Whether the daily lists frame `bytes` names a key of the names.
fn names_a_key(bytes: &[u8]) -> bool {
    let mut unpacked = Vec::new();
    let Ok(frame::Read::Valid {
        body: Body::DailyLists(daily),
        ..
    }) = frame::read(bytes, 0, Before::default(), &mut unpacked)
    else {
        panic!("a daily lists frame");
    };
    !daily.lists.names.entries.is_empty()
}

/// A month file that went, with a frame of it in doubt: the rewrite finds no file, and the frame
/// in memory loses the keys still. Break: leave the frames in memory as they are where the file
/// is gone.
#[test]
fn a_rewrite_of_a_gone_file_purges_its_frame_in_doubt() {
    let root = tempfile::tempdir().unwrap();
    let recorder = Recorder::attach(root.path());
    let (mut bench, month) = daily_in_doubt(root.path(), &recorder);
    assert!(names_a_key(&bench.rollups.doubt[&month]));
    std::fs::remove_file(root.path().join(month_file(DAY))).unwrap();
    bench.rollups.purge(&[Column::Name]).unwrap();
    assert_eq!(rewrite(&mut bench, DAY, &[Column::Name]), Rewritten::Gone);
    assert!(!names_a_key(&bench.rollups.doubt[&month]));
}

/// A frame in doubt that the open of the file found in it waits as settled for the append that
/// takes it: the rewrite takes the keys out of that frame too. Break: leave the settled frame as
/// it is.
#[test]
fn a_rewrite_purges_a_settled_frame() {
    let root = tempfile::tempdir().unwrap();
    let recorder = Recorder::attach(root.path());
    let (mut bench, month) = daily_in_doubt(root.path(), &recorder);
    bench
        .rollups
        .open_under(&bench.log.tree, month, None)
        .unwrap();
    let (_, settled) = bench.rollups.settled[&month].clone();
    assert!(names_a_key(&settled));
    bench.rollups.purge(&[Column::Name]).unwrap();
    assert_eq!(rewrite(&mut bench, DAY, &[Column::Name]), Rewritten::Done);
    let (_, settled) = bench.rollups.settled[&month].clone();
    assert!(!names_a_key(&settled));
    bench.rollups.purged(&bench.log.tree);
    bench.flush(DAY + DAY_MS + HOUR_MS + MINUTE);
    let daily = daily_keys(root.path(), DAY);
    assert_eq!(daily.len(), 1, "{daily:?}");
    assert!(daily[0].1.is_empty());
}

/// An open file whose sync fails before the read closes, with its last frame in doubt, and the
/// read of the disk then rules: the rewrite ends. Break: give the error of the sync.
#[test]
fn a_sync_that_fails_before_the_rewrite_closes_the_file() {
    let root = tempfile::tempdir().unwrap();
    let recorder = Recorder::attach(root.path());
    let mut bench = Bench::fresh(root.path(), H + MINUTE);
    bench.rows(
        vec![row(0, H + 2 * MINUTE, Some("a.example"), 1)],
        OneIn::EVERY,
    );
    bench.flush(H + HOUR_MS + MINUTE);
    let month = month_of(H);
    let file = bench.rollups.months.get_mut(&month).unwrap();
    file.append(&Body::Mark(Mark::Day(DAY))).unwrap();
    let path = month_file(H);
    recorder.fail(Step::SyncData, &path, Errno::IO);
    recorder.fail(Step::SyncData, &path, Errno::IO);
    bench.rollups.purge(&[Column::Name]).unwrap();
    assert_eq!(rewrite(&mut bench, H, &[Column::Name]), Rewritten::Done);
    assert!(!bench.rollups.months.contains_key(&month));
    assert!(bench.rollups.doubt.contains_key(&month));
    let read = read_month(&bench.log.tree, month.0, month.1)
        .unwrap()
        .unwrap();
    assert!(!read.torn && !read.damaged);
    bench.rollups.purged(&bench.log.tree);
    bench.flush(H + 2 * HOUR_MS + MINUTE);
    counted_once(root.path());
}

/// The keys of the names of the hourly lists of `hour` that the rollups hold in memory.
fn hourly_names(bench: &Bench, hour: i64) -> Vec<Box<str>> {
    bench
        .rollups
        .hourly
        .values()
        .filter(|(at, _)| *at == hour)
        .flat_map(|(_, lists)| lists.names.entries.iter().map(|(key, _, _)| key.clone()))
        .collect()
}

/// A run with a question of `a.example` in segment 1, sealed for a job, and one of `c.example`
/// of the same hour in segment 2, cut before any close. The start after the end of the hour,
/// with `purge`, closes the hour.
fn start_after_a_seal(root: &Path, purge: Option<(&[Column], Option<u64>)>) -> Bench {
    let mut bench = Bench::fresh(root, H + MINUTE);
    bench.rows(
        vec![row(0, H + 2 * MINUTE, Some("a.example"), 1)],
        OneIn::EVERY,
    );
    bench.log.seal_for_redaction();
    bench.rows(
        vec![row(0, H + 3 * MINUTE, Some("c.example"), 2)],
        OneIn::EVERY,
    );
    Log::sync(&mut bench.log).unwrap();
    drop(bench);
    let keep_out: std::sync::Arc<dyn KeepBackupsOut> =
        std::sync::Arc::new(|| Ok(Some(Box::new(()) as Hold)));
    let at = (H + 2 * HOUR_MS + MINUTE, OPEN_HOUR, 400);
    let (bench, closed) = Bench::try_start_purging(root, at, keep_out, purge).unwrap();
    assert_eq!(closed, Closed::Done);
    bench
}

/// The purge of a start: a job with `purge` of the names and its boundary at segment 1. The
/// start closes the hour with no key of a frame up to the boundary, and a frame past the
/// boundary keeps its keys. With no boundary, every frame is up to the line. With no job, both
/// keys stay. No daily lists are written while the purge runs. Break: purge only after the
/// start, as a turn of the job would.
#[test]
fn the_start_of_a_job_with_purge_closes_no_key_up_to_its_boundary() {
    let root = tempfile::tempdir().unwrap();
    let _recorder = Recorder::attach(root.path());
    let bench = start_after_a_seal(root.path(), None);
    assert_eq!(
        hourly_names(&bench, H),
        ["a.example".into(), "c.example".into()] as [Box<str>; 2]
    );
    assert!(!bench.rollups.purging);
    let root = tempfile::tempdir().unwrap();
    let _recorder = Recorder::attach(root.path());
    let bench = start_after_a_seal(root.path(), Some((&[Column::Name], Some(1))));
    assert_eq!(
        hourly_names(&bench, H),
        ["c.example".into()] as [Box<str>; 1]
    );
    assert!(bench.rollups.purging, "no daily lists until the job ends");
    counted_once(root.path());
    let root = tempfile::tempdir().unwrap();
    let _recorder = Recorder::attach(root.path());
    let bench = start_after_a_seal(root.path(), Some((&[Column::Name], None)));
    assert!(hourly_names(&bench, H).is_empty());
    counted_once(root.path());
}

/// The purge of a start where a seal covers a frame past the boundary: segment 1 holds a question
/// of `a.example` in the hour H and is sealed for a job, and segment 2 holds one of `n.example` in
/// H+1. The seal of H covers the frame of segment 2, so the start counts that frame again only
/// for its open hour. The job has `purge` of the names, and its boundary at segment 1. The
/// purge comes before the frame past the boundary counts, so H+1 keeps `n.example`. Break: the
/// frames that a seal covers count before the purge of the boundary.
#[test]
fn a_frame_past_the_boundary_that_a_seal_covers_keeps_its_keys_at_a_start() {
    let root = tempfile::tempdir().unwrap();
    let _recorder = Recorder::attach(root.path());
    let mut bench = Bench::fresh(root.path(), H + MINUTE);
    bench.rows(
        vec![row(0, H + 2 * MINUTE, Some("a.example"), 1)],
        OneIn::EVERY,
    );
    bench.log.seal_for_redaction();
    bench.rows_raw(
        vec![row(0, H + HOUR_MS + 2 * MINUTE, Some("n.example"), 2)],
        OneIn::EVERY,
    );
    assert_eq!(bench.flush(H + HOUR_MS + 3 * MINUTE), Closed::Done);
    let covers = seals(root.path())
        .iter()
        .filter(|seal| seal.hour == H)
        .find_map(|seal| seal.covers);
    assert_eq!(covers.map(|position| position.segment), Some(2));
    drop(bench);
    let keep_out: std::sync::Arc<dyn KeepBackupsOut> =
        std::sync::Arc::new(|| Ok(Some(Box::new(()) as Hold)));
    let at = (H + HOUR_MS + 4 * MINUTE, OPEN_HOUR, 400);
    let purge: Option<(&[Column], Option<u64>)> = Some((&[Column::Name], Some(1)));
    let (mut bench, closed) = Bench::try_start_purging(root.path(), at, keep_out, purge).unwrap();
    assert_eq!(closed, Closed::Done);
    assert_eq!(bench.flush(H + 2 * HOUR_MS + MINUTE), Closed::Done);
    assert_eq!(
        hourly_names(&bench, H + HOUR_MS),
        ["n.example".into()] as [Box<str>; 1]
    );
}

/// A start of a job with `purge` of the names and its boundary at segment 1, which holds a
/// question of `a.example` in H, one of `b.example` in H+1 and one of `c.example` in H+2. The
/// frame of H+2 splits the replay: the close of H before it fails its month write once, so the
/// replay waits at that frame, and goes on from it in the run of `close_to` at the next close.
/// That run purges too: H+2 closes with no key of the names. Break: the run of the replay from
/// `close_to` does not purge.
#[test]
fn a_start_whose_close_waits_purges_in_the_run_from_its_wait() {
    let root = tempfile::tempdir().unwrap();
    let recorder = Recorder::attach(root.path());
    let mut bench = Bench::fresh(root.path(), H + MINUTE);
    bench.rows_raw(
        vec![row(0, H + 2 * MINUTE, Some("a.example"), 1)],
        OneIn::EVERY,
    );
    bench.rows_raw(
        vec![row(0, H + HOUR_MS + 2 * MINUTE, Some("b.example"), 2)],
        OneIn::EVERY,
    );
    bench.rows_raw(
        vec![row(0, H + 2 * HOUR_MS + 2 * MINUTE, Some("c.example"), 3)],
        OneIn::EVERY,
    );
    bench.log.seal_for_redaction();
    Log::sync(&mut bench.log).unwrap();
    drop(bench);
    let month = month_file(H);
    recorder.fail(Step::Write, &month, Errno::NOSPC);
    let keep_out: std::sync::Arc<dyn KeepBackupsOut> =
        std::sync::Arc::new(|| Ok(Some(Box::new(()) as Hold)));
    let at = (H + 3 * HOUR_MS + MINUTE, OPEN_HOUR, 400);
    let purge: Option<(&[Column], Option<u64>)> = Some((&[Column::Name], Some(1)));
    let (mut bench, closed) = Bench::try_start_purging(root.path(), at, keep_out, purge).unwrap();
    // The start ran the replay, which waited at the frame of H+2, then its close went on from
    // there.
    assert_eq!(closed, Closed::Done);
    assert!(
        recorder.lines(0).contains(&format!("write {month} failed")),
        "the month write did not fail"
    );
    assert_eq!(bench.flush(H + 3 * HOUR_MS + 2 * MINUTE), Closed::Done);
    for hour in [H, H + HOUR_MS, H + 2 * HOUR_MS] {
        assert!(hourly_names(&bench, hour).is_empty(), "{hour}");
    }
    counted_once(root.path());
}

/// A run with a question of `a.example` on [`DAY`], the close of that day while a purge of the
/// names runs, and a question of `b.example` the next day: the day of [`H`] owes its lists.
fn owed_under_a_purge(root: &Path) -> Bench {
    let mut bench = Bench::fresh(root, H + MINUTE);
    bench.rows(
        vec![row(0, H + 2 * MINUTE, Some("a.example"), 1)],
        OneIn::EVERY,
    );
    bench.flush(H + HOUR_MS + MINUTE);
    bench.rollups.purge(&[Column::Name]).unwrap();
    bench.flush(DAY + DAY_MS + MINUTE);
    bench.rows(
        vec![row(0, DAY + DAY_MS + 2 * MINUTE, Some("b.example"), 2)],
        OneIn::EVERY,
    );
    assert!(bench.rollups.owed.contains_key(&DAY));
    assert!(daily_keys(root, H).is_empty());
    bench
}

/// The end of a purge while a seal waits for its commit: nothing is written, the purge stays,
/// and the day stays owed. Once the seal is on the disk, the end of the purge writes the day.
/// Break: no look at a seal that waits in `purged_under`.
#[test]
fn the_end_of_a_purge_waits_for_a_seal_that_waits() {
    let root = tempfile::tempdir().unwrap();
    let recorder = Recorder::attach(root.path());
    let mut bench = owed_under_a_purge(root.path());
    recorder.fail(Step::Write, &month_file(H), Errno::NOSPC);
    let closed = bench.flush(DAY + DAY_MS + HOUR_MS + MINUTE);
    assert!(matches!(closed, Closed::Waits(_)), "{closed:?}");
    assert!(bench.rollups.pending.is_some());
    assert!(bench.rollups.replay.is_none());
    let owing = bench.rollups.purged_under(&bench.log.tree, None);
    assert!(matches!(owing, Owing::Waits), "{owing:?}");
    assert!(bench.rollups.purging());
    assert!(bench.rollups.owed.contains_key(&DAY));
    assert!(daily_keys(root.path(), H).is_empty());
    assert_eq!(
        bench.close(DAY + DAY_MS + HOUR_MS + 2 * MINUTE),
        Closed::Done
    );
    let owing = bench.rollups.purged_under(&bench.log.tree, None);
    assert!(matches!(owing, Owing::Written), "{owing:?}");
    let daily = daily_keys(root.path(), H);
    assert_eq!(daily.len(), 1, "{daily:?}");
    assert!(daily[0].1.is_empty());
}

/// The end of a purge while frames of a start wait for their count, with no seal that waits: a
/// backup held `rollups.lock` at the first seal of the replay, so the replay waits before any
/// seal was tried. Nothing is written, and the purge stays. Break: no look at the replay in
/// `purged_under`.
#[test]
fn the_end_of_a_purge_waits_for_the_frames_of_a_start() {
    let root = tempfile::tempdir().unwrap();
    let _recorder = Recorder::attach(root.path());
    let mut bench = Bench::fresh(root.path(), H + MINUTE);
    bench.rows_raw(
        vec![row(0, H + 2 * MINUTE, Some("a.example"), 1)],
        OneIn::EVERY,
    );
    bench.rows_raw(
        vec![row(0, H + DAY_MS + 2 * MINUTE, Some("b.example"), 2)],
        OneIn::EVERY,
    );
    bench.log.seal_for_redaction();
    Log::sync(&mut bench.log).unwrap();
    drop(bench);
    let telemetry = root.path().join("telemetry");
    crate::backup::make_lock(&telemetry).unwrap();
    let cut = crate::backup::hold_cut(&telemetry).unwrap().unwrap();
    let keep_out: std::sync::Arc<dyn KeepBackupsOut> =
        std::sync::Arc::new(|| Ok(Some(Box::new(()) as Hold)));
    let at = (H + DAY_MS + HOUR_MS + MINUTE, OPEN_HOUR, 400);
    let purge: Option<(&[Column], Option<u64>)> = Some((&[Column::Name], Some(1)));
    let (mut bench, closed) = Bench::try_start_purging(root.path(), at, keep_out, purge).unwrap();
    assert!(matches!(closed, Closed::Waits(_)), "{closed:?}");
    assert!(bench.rollups.replay.is_some());
    assert!(bench.rollups.pending.is_none());
    let owing = bench.rollups.purged_under(&bench.log.tree, None);
    assert!(matches!(owing, Owing::Waits), "{owing:?}");
    assert!(bench.rollups.purging());
    drop(cut);
    crate::backup::testing::await_free(&telemetry.join("rollups.lock"));
    assert_eq!(bench.close(H + DAY_MS + HOUR_MS + 2 * MINUTE), Closed::Done);
    assert!(bench.rollups.replay.is_none());
    let owing = bench.rollups.purged_under(&bench.log.tree, None);
    assert!(matches!(owing, Owing::Written), "{owing:?}");
    let daily = daily_keys(root.path(), H);
    assert_eq!(daily.len(), 1, "{daily:?}");
    assert!(daily[0].1.is_empty(), "{daily:?}");
}

/// What a pass over the owed days gives: written, a backup that holds `rollups.lock`, a lock
/// that does not open, and a write that fails. A close waits for the backup and for the lock as
/// before, and not for a failed write. Break: the close does not wait for a backup.
#[test]
fn a_pass_over_the_owed_days_gives_what_it_came_to() {
    let root = tempfile::tempdir().unwrap();
    let recorder = Recorder::attach(root.path());
    let mut bench = owed_under_a_purge(root.path());
    assert!(matches!(
        bench.rollups.write_owed(&bench.log.tree, None),
        Owing::Purging
    ));
    bench.rollups.purging = false;
    let telemetry = root.path().join("telemetry");
    crate::backup::make_lock(&telemetry).unwrap();
    let cut = crate::backup::hold_cut(&telemetry).unwrap().unwrap();
    let owing = bench.rollups.write_owed(&bench.log.tree, None);
    assert!(matches!(owing, Owing::Backup), "{owing:?}");
    assert!(owing.stalls());
    assert!(matches!(
        bench.close(DAY + DAY_MS + HOUR_MS + MINUTE),
        Closed::Waits(_)
    ));
    drop(cut);
    crate::backup::testing::await_free(&telemetry.join("rollups.lock"));
    recorder.fail(Step::Write, &month_file(H), Errno::NOSPC);
    let owing = bench.rollups.write_owed(&bench.log.tree, None);
    assert!(
        matches!(&owing, Owing::Left(super::close::Left::Write(error)) if error.no_space()),
        "{owing:?}"
    );
    assert!(!owing.stalls());
    let lock = telemetry.join("rollups.lock");
    std::fs::remove_file(&lock).unwrap();
    std::fs::create_dir(&lock).unwrap();
    let owing = bench.rollups.write_owed(&bench.log.tree, None);
    assert!(
        matches!(owing, Owing::Left(super::close::Left::Lock(_))),
        "{owing:?}"
    );
    assert!(owing.stalls());
    std::fs::remove_dir(&lock).unwrap();
    let owing = bench.rollups.write_owed(&bench.log.tree, None);
    assert!(matches!(owing, Owing::Written), "{owing:?}");
    assert!(!bench.rollups.owed.contains_key(&DAY));
    assert!(matches!(
        bench.rollups.write_owed(&bench.log.tree, None),
        Owing::Written
    ));
}

/// A pass whose hourly lists do not read gives the read as its reason, and the close does not
/// wait for it. Break: a failed read gives `Written`.
#[test]
fn a_pass_whose_hourly_lists_do_not_read_gives_the_read() {
    if rustix::process::geteuid().is_root() {
        return;
    }
    use std::os::unix::fs::PermissionsExt;
    let root = tempfile::tempdir().unwrap();
    let _recorder = Recorder::attach(root.path());
    let mut bench = owed_under_a_purge(root.path());
    bench.rollups.purging = false;
    bench.rollups.hourly.clear();
    let telemetry = root.path().join("telemetry");
    let segments = super::bench::segment_paths(&telemetry);
    for path in &segments {
        std::fs::set_permissions(telemetry.join(path), std::fs::Permissions::from_mode(0o000))
            .unwrap();
    }
    let owing = bench.rollups.write_owed(&bench.log.tree, None);
    for path in &segments {
        std::fs::set_permissions(telemetry.join(path), std::fs::Permissions::from_mode(0o600))
            .unwrap();
    }
    assert!(
        matches!(owing, Owing::Left(super::close::Left::Read(_))),
        "{owing:?}"
    );
    assert!(!owing.stalls());
    assert!(bench.rollups.owed.contains_key(&DAY));
}

/// Append to the month file of `at` under `root` candidates every 32 bytes whose lengths reach the
/// end of the file and whose CRC fails: each costs the look ahead its whole length, so the scan
/// runs out of its budget.
pub(super) fn past_budget(path: &Path) {
    let template = frame::write(900, &Body::Mark(Mark::Day(DAY))).unwrap();
    let candidates: usize = 40_000;
    let mut tail = Vec::new();
    for n in 0..candidates {
        let mut header = template[..32].to_vec();
        let left = ((candidates - n) * 32).saturating_sub(frame::HEADER_BYTES) as u32;
        header[8..12].copy_from_slice(&(frame::HEADER_BYTES as u32).to_le_bytes());
        header[12..16].copy_from_slice(&left.min(frame::MAX_BODY as u32).to_le_bytes());
        header[16..20].copy_from_slice(&0u32.to_le_bytes());
        tail.extend_from_slice(&header);
    }
    let mut bytes = std::fs::read(path).unwrap();
    bytes.extend_from_slice(&tail);
    std::fs::write(path, bytes).unwrap();
}

/// A frame of a later version, number `number`: version 2, with its CRC written again.
fn later_mark(number: u32) -> Vec<u8> {
    let mut bytes = frame::write(number, &Body::Mark(Mark::Day(DAY))).unwrap();
    bytes[6] = 2;
    let crc = frame::crc_for(&bytes).unwrap();
    bytes[frame::CRC_AT..frame::CRC_AT + 4].copy_from_slice(&crc.to_le_bytes());
    bytes
}

/// A rewrite by the rollups and a rewrite alone give a file of a later version as `Later` and a
/// file past the budget of its scan as `Damaged`, and write neither. A rewrite alone gives a gone
/// file as `Gone`, and writes a file of today with no key. Break: a file past the budget gives
/// `Later`.
#[test]
fn a_rewrite_names_a_later_and_a_damaged_month_file() {
    let root = tempfile::tempdir().unwrap();
    let _recorder = Recorder::attach(root.path());
    let mut bench = two_days(root.path());
    let path = root.path().join(month_file(H));
    let whole = std::fs::read(&path).unwrap();
    let out = bench.log.tree.backups_out().unwrap().unwrap();
    let month = month_of(H);
    assert_eq!(
        super::redact::rewrite_alone(&bench.log.tree, &out, (1999, 1), &[Column::Name], None)
            .unwrap(),
        Rewritten::Gone
    );
    let mut later = whole.clone();
    later.extend_from_slice(&later_mark(800));
    std::fs::write(&path, &later).unwrap();
    for rewritten in [
        bench
            .rollups
            .rewrite_month(&bench.log.tree, &out, month, &[Column::Name])
            .unwrap(),
        super::redact::rewrite_alone(&bench.log.tree, &out, month, &[Column::Name], None).unwrap(),
    ] {
        assert_eq!(rewritten, Rewritten::Later);
        assert_eq!(std::fs::read(&path).unwrap(), later);
    }
    std::fs::write(&path, &whole).unwrap();
    past_budget(&path);
    let damaged = std::fs::read(&path).unwrap();
    for rewritten in [
        bench
            .rollups
            .rewrite_month(&bench.log.tree, &out, month, &[Column::Name])
            .unwrap(),
        super::redact::rewrite_alone(&bench.log.tree, &out, month, &[Column::Name], None).unwrap(),
    ] {
        assert_eq!(rewritten, Rewritten::Damaged);
        assert_eq!(std::fs::read(&path).unwrap(), damaged);
    }
    std::fs::write(&path, &whole).unwrap();
    assert_eq!(
        super::redact::rewrite_alone(&bench.log.tree, &out, month, &[Column::Name], None).unwrap(),
        Rewritten::Done
    );
    let daily = daily_keys(root.path(), H);
    assert!(!daily.is_empty());
    assert!(
        daily.iter().all(|(_, names, _)| names.is_empty()),
        "{daily:?}"
    );
}

/// Put an empty debt of daily lists for `day` into the rollups of `bench`.
fn owe(bench: &mut Bench, day: i64) {
    bench
        .rollups
        .owed
        .insert(day, super::close::Owed::default());
}

/// What the daily lists owe, from the days in the range that a pass writes, and whether a purge or
/// the hold of the current job holds them. Breaks: (a) the count takes the day of the open hour;
/// (b) `held` reads the purge alone; (c) the count starts at the least owed day, not at the first
/// day of the stats.
#[test]
fn the_owed_lists_count_the_past_days_of_the_stats_and_say_what_holds_them() {
    let root = tempfile::tempdir().unwrap();
    let mut bench = Bench::fresh(root.path(), H + MINUTE);
    assert_eq!(bench.rollups.owed_lists(), None);
    // The day of the open hour does not count: it is not past.
    owe(&mut bench, DAY);
    assert_eq!(bench.rollups.owed_lists(), None);
    let first = bench.rollups.first_day();
    // A debt of a day before the days of the stats goes at the next pass with no lists.
    owe(&mut bench, first - DAY_MS);
    assert_eq!(bench.rollups.owed_lists(), None);
    owe(&mut bench, DAY - 2 * DAY_MS);
    owe(&mut bench, DAY - DAY_MS);
    let owed = super::redact::ListsOwed {
        days: 2,
        first_day: DAY - 2 * DAY_MS,
        held: false,
    };
    assert_eq!(bench.rollups.owed_lists(), Some(owed));
    assert!(!bench.rollups.holds_lists());
    bench.rollups.purging = true;
    let held = super::redact::ListsOwed { held: true, ..owed };
    assert_eq!(bench.rollups.owed_lists(), Some(held));
    bench.rollups.purging = false;
    bench.rollups.hold.current = true;
    assert!(bench.rollups.holds_lists());
    assert_eq!(bench.rollups.owed_lists(), Some(held));
    bench.rollups.hold.current = false;
    assert_eq!(bench.rollups.owed_lists(), Some(owed));
}
