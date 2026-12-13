//! The delete of a month file: the month leaves memory before its file goes, also where the delete
//! fails, and its `.new` goes with it.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use rustix::io::Errno;

use super::bench::Bench;
use super::close::Owed;
use super::hour::OPEN_HOUR;
use super::hour_tests::row;
use super::lists::OwnedLists;
use super::month::{Months, month_days, months};
use super::{DAY_MS, HOUR_MS};
use crate::OneIn;
use crate::durable::Step;
use crate::durable::hooks::Recorder;
use crate::frame::Position;

const MINUTE: i64 = 60_000;
const OCTOBER: (i32, u8) = (2026, 10);
const NOVEMBER: (i32, u8) = (2026, 11);
const DECEMBER: (i32, u8) = (2026, 12);

/// A run with one day of the stats whose month files are October, with the daily lists of 31
/// October, November and December, at 00:30 on 2 December. Its clock then.
fn three_months(root: &std::path::Path) -> (Bench, i64) {
    let november = month_days(2026, 11).0;
    let (mut bench, _) = Bench::start(root, november - HOUR_MS + 10 * MINUTE, OPEN_HOUR, 1);
    bench.rows(
        vec![row(
            0,
            november - HOUR_MS + 20 * MINUTE,
            Some("a.example"),
            1,
        )],
        OneIn::EVERY,
    );
    bench.flush(november + 30 * MINUTE);
    let now = month_days(2026, 12).0 + DAY_MS + 30 * MINUTE;
    bench.rows(
        vec![row(0, now - 5 * MINUTE, Some("a.example"), 1)],
        OneIn::EVERY,
    );
    bench.flush(now);
    (bench, now)
}

/// The unlink of October fails: October is no longer in memory, though its file stays, and the
/// prune stops there. The next prune deletes October and November, and keeps December. Break:
/// forget the month after its delete passes.
#[test]
fn a_month_whose_delete_failed_is_forgotten_and_deleted_again() {
    let root = tempfile::tempdir().unwrap();
    let recorder = Recorder::attach(root.path());
    let (mut bench, now) = three_months(root.path());
    let tree = &bench.log.tree;
    assert_eq!(months(tree).unwrap(), [OCTOBER, NOVEMBER, DECEMBER]);
    assert!(
        bench.rollups.months.contains_key(&OCTOBER),
        "the daily lists of October"
    );
    let out = tree.backups_out().unwrap().unwrap();
    recorder.fail(Step::Unlink, "telemetry/rollups/2026-10.rollup", Errno::IO);
    let (gone, failed) = bench.rollups.prune_months(tree, &out, now);
    assert_eq!(gone, []);
    assert!(failed.is_some());
    assert_eq!(months(tree).unwrap(), [OCTOBER, NOVEMBER, DECEMBER]);
    assert!(!bench.rollups.months.contains_key(&OCTOBER));
    assert!(
        bench.rollups.months.contains_key(&NOVEMBER),
        "the prune stopped at October"
    );

    let (gone, failed) = bench.rollups.prune_months(tree, &out, now);
    assert!(failed.is_none());
    assert_eq!(gone, [OCTOBER, NOVEMBER]);
    assert_eq!(months(tree).unwrap(), [DECEMBER]);
    assert!(!bench.rollups.months.contains_key(&NOVEMBER));
}

/// A pruned month takes its `.new` with it, where a rewrite left one. The `.new` of a month that
/// stays, stays. Break: delete the month file alone.
#[test]
fn a_pruned_month_takes_its_new_with_it() {
    let root = tempfile::tempdir().unwrap();
    let _recorder = Recorder::attach(root.path());
    let (mut bench, now) = three_months(root.path());
    let tree = &bench.log.tree;
    let rollups = root.path().join("telemetry/rollups");
    std::fs::write(rollups.join("2026-10.rollup.new"), b"client keys").unwrap();
    std::fs::write(rollups.join("2026-12.rollup.new"), b"kept").unwrap();
    let out = tree.backups_out().unwrap().unwrap();
    let (gone, failed) = bench.rollups.prune_months(tree, &out, now);
    assert!(failed.is_none());
    assert_eq!(gone, [OCTOBER, NOVEMBER]);
    let mut names: Vec<String> = std::fs::read_dir(&rollups)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    assert_eq!(names, ["2026-12.rollup", "2026-12.rollup.new"]);
}

/// The delete goes through the held root, also after another process renamed the root aside
/// and put a directory with an empty `rollups/` at its name. A failed unlink of October counts as
/// no delete, as the held root still shows the file. The next prune deletes October, its `.new`
/// and November in the held root, and the directory at the name stays empty. Break: look for the
/// `.new` or for the file that stays by the path of the root.
#[test]
fn a_delete_after_the_root_moves_goes_through_the_held_root() {
    let root = tempfile::tempdir().unwrap();
    let recorder = Recorder::attach(root.path());
    let (mut bench, now) = three_months(root.path());
    let (telemetry, aside) = (root.path().join("telemetry"), root.path().join("aside"));
    std::fs::write(telemetry.join("rollups/2026-10.rollup.new"), b"client keys").unwrap();
    std::fs::rename(&telemetry, &aside).unwrap();
    std::fs::create_dir_all(telemetry.join("rollups")).unwrap();
    let tree = &bench.log.tree;
    let out = tree.backups_out().unwrap().unwrap();
    recorder.fail(Step::Unlink, "telemetry/rollups/2026-10.rollup", Errno::IO);
    let (gone, failed) = bench.rollups.prune_months(tree, &out, now);
    assert!(failed.is_some());
    assert_eq!(gone, []);
    let (gone, failed) = bench.rollups.prune_months(tree, &out, now);
    assert!(failed.is_none());
    assert_eq!(gone, [OCTOBER, NOVEMBER]);
    let names = |folder: &std::path::Path| {
        let mut names: Vec<String> = std::fs::read_dir(folder)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        names
    };
    assert_eq!(names(&aside.join("rollups")), ["2026-12.rollup"]);
    assert!(names(&telemetry.join("rollups")).is_empty());
}

/// The forget of a month takes from memory each thing of that month alone: its file, the debts of
/// its days, the hourly lists of its hours, the marks of its late days, and the hourly lists of a
/// close that waits in it. The things of the other months stay, and so does the share of the
/// corrections of a day. Break: keep any one of them.
#[test]
fn the_forget_of_a_month_takes_each_thing_of_that_month_alone() {
    let root = tempfile::tempdir().unwrap();
    let _recorder = Recorder::attach(root.path());
    let (mut bench, _) = three_months(root.path());
    let october = month_days(2026, 10).0 + 3 * DAY_MS;
    let december = month_days(2026, 12).0;
    let rollups = &mut bench.rollups;
    rollups.stats_days = 400;
    rollups.counting = super::count::Counting::new(rollups.counting.open().start(), OPEN_HOUR, 400);
    rollups
        .counting
        .dropped([(october + HOUR_MS, 1), (december + HOUR_MS, 1)]);
    assert_eq!(rollups.counting.late_days().len(), 2);
    rollups.owed.insert(october, Owed::default());
    rollups.owed.insert(december, Owed::default());
    let at = |frame| Position { segment: 1, frame };
    rollups
        .hourly
        .insert(at(1), (october + HOUR_MS, OwnedLists::default()));
    rollups
        .hourly
        .insert(at(2), (december + HOUR_MS, OwnedLists::default()));
    rollups.lists = Some((october + 2 * HOUR_MS, None, OwnedLists::default()));
    rollups.share = (october, 77);
    assert!(rollups.months.contains_key(&OCTOBER));

    rollups.forget_month(OCTOBER);
    assert!(!rollups.months.contains_key(&OCTOBER));
    assert!(rollups.months.contains_key(&DECEMBER));
    assert_eq!(rollups.owed.keys().copied().collect::<Vec<_>>(), [december]);
    assert_eq!(rollups.hourly.keys().copied().collect::<Vec<_>>(), [at(2)]);
    assert_eq!(
        rollups
            .counting
            .late_days()
            .iter()
            .copied()
            .collect::<Vec<_>>(),
        [december]
    );
    assert!(rollups.lists.is_none());
    assert_eq!(rollups.share, (october, 77));

    rollups.lists = Some((december + 2 * HOUR_MS, None, OwnedLists::default()));
    rollups.forget_month(NOVEMBER);
    assert!(rollups.lists.is_some(), "the lists of another month");
}

/// A question three days ahead of the clock on 30 October counts into a correction in the seal of
/// October, the month of the clock. Its day, 2 November, takes a mark in the file of November. The
/// clock goes on into that day, a start comes, and the prune by age deletes October with the seal
/// of the correction. 2 November still reads as not exact, and 1 November as exact. Break: no
/// mark of a day after the day of the open hour.
#[test]
fn a_later_day_keeps_its_mark_after_the_prune_of_the_seal_that_corrected_it() {
    let root = tempfile::tempdir().unwrap();
    let _recorder = Recorder::attach(root.path());
    let november = month_days(2026, 11).0;
    let open = november - 2 * DAY_MS + 10 * HOUR_MS;
    let later = november + DAY_MS + 3 * HOUR_MS;
    let (mut bench, _) = Bench::start(root.path(), open, OPEN_HOUR, 1);
    let group = |hour: i64, queries: u64| crate::frame::CountGroup {
        hour,
        counters: crate::frame::Counters {
            queries,
            ..crate::frame::Counters::default()
        },
    };
    bench.counts_raw(vec![group(open, 1), group(later, 5)]);
    bench.flush(open + HOUR_MS + 1);
    let read = Months::read(&bench.log.tree).unwrap();
    let october = read
        .files
        .iter()
        .find(|file| (file.year, file.month) == OCTOBER)
        .unwrap();
    assert!(
        october
            .seals
            .iter()
            .any(|(_, seal)| seal.corrections.iter().any(|one| one.hour == later)),
        "the correction is in the seal of October"
    );
    drop(bench);

    let now = november + DAY_MS + 12 * HOUR_MS;
    let (mut bench, _) = Bench::start(root.path(), now, OPEN_HOUR, 1);
    let tree = &bench.log.tree;
    let out = tree.backups_out().unwrap().unwrap();
    let (gone, failed) = bench.rollups.prune_months(tree, &out, now);
    assert!(failed.is_none());
    assert_eq!(gone, [OCTOBER]);
    let read = Months::read(tree).unwrap();
    assert!(
        read.files
            .iter()
            .all(|file| (file.year, file.month) != OCTOBER)
    );
    assert!(read.day_not_exact(november + DAY_MS));
    assert!(!read.day_not_exact(november));
}
