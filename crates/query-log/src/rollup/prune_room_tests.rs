//! The month files in memory mode, on the bench: what the holds of the purges keep, the prune by
//! room and what it protects, the month mark of a file that the prune deleted and that is made
//! again, the cutoff of the old months, and the stray `.new` files at a start.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use rustix::io::Errno;

use super::bench::Bench;
use super::close::{BACKUP_HOLDS, Closed};
use super::hour::OPEN_HOUR;
use super::hour_tests::row;
use super::month::{MonthError, month_days, month_of, month_path, months};
use super::room::{Hold, Measure, MonthRoom};
use super::{DAY_MS, HOUR_MS};
use crate::OneIn;
use crate::durable::Step;
use crate::durable::hooks::Recorder;
use crate::frame::{self, Before, Body, Mark};
use crate::segment::Damaged;

const MINUTE: i64 = 60_000;
const GIB: u64 = 1 << 30;
const PAGE: u64 = 4096;
const OCTOBER: (i32, u8) = (2026, 10);
const NOVEMBER: (i32, u8) = (2026, 11);
const DECEMBER: (i32, u8) = (2026, 12);

/// 10:00 on the day `day` of the month `month` of 2026.
fn at(month: u8, day: i64) -> i64 {
    month_days(2026, month).0 + (day - 1) * DAY_MS + 10 * HOUR_MS
}

/// A name of its own for `hour` and `n`, with 60 random letters, so that the daily lists that
/// hold it pack to many octets.
fn name(hour: i64, n: u64) -> &'static str {
    let letters: String = (0..60)
        .map(|_| char::from(b'a' + rand::random::<u8>() % 26))
        .collect();
    Box::leak(format!("n{n}-{hour}.{letters}.example").into_boxed_str())
}

/// Rows of `names` names in each of `hours` hours from `from`, each hour closed at the next: the
/// seals go into the month file of the clock.
fn fill(bench: &mut Bench, from: i64, hours: i64, names: u64) {
    for hour in 0..hours {
        let at = from + hour * HOUR_MS + MINUTE;
        bench.log.now = at;
        let rows = (0..names)
            .map(|n| row(0, at, Some(name(from / HOUR_MS + hour, n)), 1))
            .collect();
        bench.rows(rows, OneIn::EVERY);
        assert_eq!(bench.flush(at + HOUR_MS), Closed::Done);
    }
}

/// The account of the bench.
fn room_of(bench: &Bench) -> Arc<MonthRoom> {
    bench.rollups.room.clone().unwrap()
}

/// A measure of the month files of the bench.
fn measure(bench: &Bench) -> Measure {
    room_of(bench).measure(&bench.log.tree).unwrap()
}

/// The bench takes a half of `half` octets from now on.
fn set_half(bench: &mut Bench, half: u64) {
    let room = Arc::new(MonthRoom::new(half, bench.log.tree.block_size().unwrap()));
    bench.rollups.room = Some(Arc::clone(&room));
    bench.log.room = Some(room);
}

/// The half where an append of one small frame into `target`, of a page at most, fits only once
/// the file of `gone`, of more than a page, is deleted: U less the blocks of that file, with R over
/// the other files, one page, and J as the holds of the bench keep it at `now`.
fn tight(bench: &mut Bench, target: (i32, u8), gone: (i32, u8), now: i64) -> u64 {
    bench.rollups.set_hold(bench.log.hold, now);
    assert!(!bench.rollups.protected(Some(target)).contains(&gone));
    half_without(bench, target, gone, now)
}

/// The half of [`tight`], also where the file of `gone` is protected, so that no prune can
/// make the room.
fn half_without(bench: &mut Bench, target: (i32, u8), gone: (i32, u8), now: i64) -> u64 {
    let room = room_of(bench);
    bench.rollups.set_hold(bench.log.hold, now);
    let measure = measure(bench);
    let blocks = measure.files[&gone].blocks;
    assert!(blocks > PAGE, "{blocks}");
    let lens: Vec<u64> = measure
        .files
        .iter()
        .filter(|(month, _)| **month != gone)
        .map(|(month, sizes)| match *month == target {
            true => sizes.len + PAGE,
            false => sizes.len,
        })
        .collect();
    let reserve = room.reserve(&lens, true);
    let protected = bench.rollups.protected(Some(target));
    let held = bench
        .rollups
        .held(&room, &measure, &protected, reserve, false);
    measure.used - blocks + reserve + PAGE + held
}

/// What each frame of the month file of `month` under `root` is, up to the first that does not
/// read.
fn kinds(root: &Path, month: (i32, u8)) -> Vec<&'static str> {
    let path = root.join("telemetry").join(month_path(month.0, month.1));
    let bytes = std::fs::read(path).unwrap();
    let mut found = Vec::new();
    let mut place = 0;
    while place < bytes.len() {
        let mut unpacked = Vec::new();
        let Ok(frame::Read::Valid { header, body }) =
            frame::read(&bytes, place, Before::default(), &mut unpacked)
        else {
            break;
        };
        found.push(match body {
            Body::Seal(_) => "seal",
            Body::DailyLists(_) => "daily",
            Body::Mark(Mark::Month { .. }) => "month mark",
            Body::Mark(_) => "mark",
            _ => "other",
        });
        place += header.frame_len();
    }
    found
}

/// The days of the daily lists in the month file of `month` under `root`, where it stands.
fn daily_days(root: &Path, month: (i32, u8)) -> Vec<i64> {
    let path = root.join("telemetry").join(month_path(month.0, month.1));
    let Ok(bytes) = std::fs::read(path) else {
        return Vec::new();
    };
    let mut days = Vec::new();
    let mut place = 0;
    while place < bytes.len() {
        let mut unpacked = Vec::new();
        let Ok(frame::Read::Valid { header, body }) =
            frame::read(&bytes, place, Before::default(), &mut unpacked)
        else {
            break;
        };
        if let Body::DailyLists(daily) = body {
            days.push(daily.day);
        }
        place += header.frame_len();
    }
    days
}

/// The holds at 408 days of the stats. A queued purge keeps K and Kr, inside the window of the
/// job before it or not. Outside its window the current job keeps K less what its tries spent and
/// what its last try grew since it began, and Kr. Inside its window, its first try keeps Kr and a
/// later try keeps nothing. Kr is 1,978,368 octets, about 1.9 MiB. Break: keep the K of the
/// current job inside its window, release the K of a queued purge inside the window, or drop Kr.
#[test]
fn the_holds_keep_k_and_kr_by_the_window_of_the_current_job() {
    let room = MonthRoom::new(64 << 20, PAGE);
    let (k, kr) = (room.hold(64, 408), room.recovery(408));
    assert_eq!(kr, 1_978_368);
    assert_eq!(kr, 5 * 40_960 + 433 * 4096);
    let none = MonthRoom::hold_of(k, kr, None, false);
    assert!(!none.stands());
    assert_eq!(none.keeps(7), 0);
    let queued = MonthRoom::hold_of(k, kr, None, true);
    assert!(queued.stands() && !queued.current);
    assert_eq!(queued.keeps(7), k + kr);
    let fresh = MonthRoom::hold_of(k, kr, Some((false, 0, None)), false);
    assert!(fresh.stands());
    assert_eq!(fresh.keeps(7), k + kr);
    let spent = MonthRoom::hold_of(k, kr, Some((false, 100_000, Some(1 << 20))), false);
    assert_eq!(spent.keeps(1 << 20), k - 100_000 + kr);
    assert_eq!(spent.keeps((1 << 20) + 200_000), k - 300_000 + kr);
    assert_eq!(spent.keeps(u64::MAX), kr, "the whole K grew: Kr stays");
    let past = MonthRoom::hold_of(k, kr, Some((false, k + 1, None)), false);
    assert_eq!(past.keeps(0), kr);
    let first = MonthRoom::hold_of(k, kr, Some((true, 0, Some(5))), false);
    assert!(first.inside);
    assert_eq!(first.keeps(u64::MAX), kr);
    let later = MonthRoom::hold_of(k, kr, Some((true, 1, Some(5))), false);
    assert_eq!(later.keeps(u64::MAX), 0);
    let behind = MonthRoom::hold_of(k, kr, Some((true, 1, None)), true);
    assert_eq!(behind.keeps(0), k + kr);
    let both = MonthRoom::hold_of(k, kr, Some((true, 0, None)), true);
    assert_eq!(both.keeps(0), k + 2 * kr);
}

/// A day ends while a hold of a purge stands. The hold of a queued purge alone holds no daily
/// lists: they are written at the close. The hold of the current job holds them owed, and they are
/// written once it ends. Break: hold the daily lists while any hold stands.
#[test]
fn a_queued_purge_alone_holds_no_daily_lists() {
    for current in [false, true] {
        let root = crate::flow::testing::scratch();
        let _recorder = Recorder::attach(root.path());
        let start = at(12, 3);
        let (mut bench, _) = Bench::in_memory(root.path(), start, 30, GIB);
        fill(&mut bench, start, 1, 1);
        let room = room_of(&bench);
        let (k, kr) = (room.hold(64, 30), room.recovery(30));
        bench.log.hold = match current {
            true => MonthRoom::hold_of(k, kr, Some((false, 0, None)), false),
            false => MonthRoom::hold_of(k, kr, None, true),
        };
        let day = start - 10 * HOUR_MS;
        assert_eq!(bench.flush(day + DAY_MS + MINUTE), Closed::Done);
        assert_eq!(
            daily_days(root.path(), DECEMBER).contains(&day),
            !current,
            "current: {current}"
        );
        assert_eq!(bench.rollups.owed.contains_key(&day), current);
        bench.log.hold = Hold::default();
        assert_eq!(bench.flush(day + DAY_MS + 2 * MINUTE), Closed::Done);
        assert!(daily_days(root.path(), DECEMBER).contains(&day));
    }
}

/// The room refuses a seal, and a backup holds the lock while the prune by room could delete
/// November: the seal waits for the backup with no failed step, and November stays. Once the
/// backup ends, the prune deletes November and the seal lands. Break: a prune that a backup holds
/// out ends the step with no room.
#[test]
fn a_backup_that_holds_the_lock_keeps_a_prune_by_room_waiting() {
    let root = crate::flow::testing::scratch();
    let _recorder = Recorder::attach(root.path());
    let held = Arc::new(AtomicBool::new(false));
    let start = at(11, 21);
    let (mut bench, _) = Bench::try_start_in(
        root.path(),
        (start, OPEN_HOUR, 30),
        crate::flow::testing::switch(Arc::clone(&held)),
        (None, &Damaged::new()),
        Some(GIB),
    )
    .unwrap();
    fill(&mut bench, start, 12, 2);
    let december = at(12, 3);
    fill(&mut bench, december, 1, 1);
    assert_eq!(months(&bench.log.tree).unwrap(), [NOVEMBER, DECEMBER]);
    let now = december + HOUR_MS + MINUTE;
    let half = tight(&mut bench, DECEMBER, NOVEMBER, now);
    set_half(&mut bench, half);
    held.store(true, Ordering::Release);
    bench.log.now = now;
    bench.rows(vec![row(0, now, Some("a.example"), 1)], OneIn::EVERY);
    let closed = bench.flush(now + HOUR_MS);
    assert!(matches!(closed, Closed::Waits(_)), "{closed:?}");
    assert!(bench.rollups.waits_for_backup());
    assert!(
        matches!(&bench.rollups.waits_on, Some(MonthError::Kept(_, why)) if *why == BACKUP_HOLDS),
        "{:?}",
        bench.rollups.waits_on
    );
    assert!(!bench.rollups.full());
    assert_eq!(months(&bench.log.tree).unwrap(), [NOVEMBER, DECEMBER]);
    let seals = kinds(root.path(), DECEMBER).len();
    held.store(false, Ordering::Release);
    assert_eq!(bench.flush(now + HOUR_MS + MINUTE), Closed::Done);
    assert_eq!(months(&bench.log.tree).unwrap(), [DECEMBER]);
    assert_eq!(bench.rollups.kept_from(), Some(DECEMBER));
    assert!(kinds(root.path(), DECEMBER).len() > seals);
}

/// October holds a seal, and November holds the seals of sixteen hours and the daily lists of 2
/// November, with many names. The clock steps back to October, and two early seals of an hour of
/// November go into the file of October, which then holds the newest seal. The room refuses the
/// second seal, and the prune passes over October and deletes November. The bench comes back
/// with room again, after a restart where `restart` is true.
fn november_pruned(root: &Path, restart: bool) -> Bench {
    let start = at(10, 20);
    let (mut bench, _) = Bench::in_memory(root, start, 30, GIB);
    fill(&mut bench, start, 1, 1);
    let november = at(11, 2);
    fill(&mut bench, november, 16, 40);
    let open = november + 16 * HOUR_MS;
    let back = at(10, 25);
    for (n, half) in [(0, None), (1, Some(()))] {
        bench.log.now = open + (5 + n) * MINUTE;
        bench.rows(
            vec![row(0, open + (5 + n) * MINUTE, Some("b.example"), 1)],
            OneIn::EVERY,
        );
        if half.is_some() {
            let half = tight(&mut bench, OCTOBER, NOVEMBER, back + n * MINUTE);
            set_half(&mut bench, half);
        }
        crate::rollup::Log::sync(&mut bench.log).unwrap();
        bench.log.now = back + n * MINUTE;
        let closed = bench
            .rollups
            .close_early(&mut bench.log, back + n * MINUTE)
            .unwrap();
        assert_eq!(closed, Closed::Done);
        bench.log.take_runs(&mut bench.rollups);
    }
    assert_eq!(months(&bench.log.tree).unwrap(), [OCTOBER]);
    assert_eq!(bench.rollups.kept_from(), Some(OCTOBER));
    match restart {
        false => {
            set_half(&mut bench, GIB);
            bench
        }
        true => {
            drop(bench);
            Bench::in_memory(root, back + 2 * MINUTE, 30, GIB).0
        }
    }
}

/// November goes for room while the file of October holds the newest seal, which is of an
/// hour of November. The clock then moves to 21 November, and the close makes the file of
/// November again: its first frame is the mark of its whole month, in the run and after a
/// restart. The file of October, which holds the newest seal, is never deleted. Break: the mark
/// rule of a later month file alone.
#[test]
fn a_month_deleted_by_room_and_made_again_takes_its_month_mark() {
    for restart in [false, true] {
        let root = crate::flow::testing::scratch();
        let _recorder = Recorder::attach(root.path());
        let mut bench = november_pruned(root.path(), restart);
        assert_eq!(bench.flush(at(11, 21) + MINUTE), Closed::Done);
        assert_eq!(months(&bench.log.tree).unwrap(), [OCTOBER, NOVEMBER]);
        let kinds = kinds(root.path(), NOVEMBER);
        assert_eq!(
            kinds.first(),
            Some(&"month mark"),
            "restart {restart}: {kinds:?}"
        );
        assert_eq!(
            kinds.iter().filter(|kind| **kind == "month mark").count(),
            1
        );
    }
}

/// The write of the month mark of a November made again fails after the create, as a cut
/// there leaves it: the file stands with no valid frame, and the close waits. The next close
/// finds that file, and its first frame is the mark of its whole month. Break: the mark only where
/// the open created the file.
#[test]
fn a_made_month_whose_mark_did_not_fit_takes_it_at_the_next_open() {
    let root = crate::flow::testing::scratch();
    let recorder = Recorder::attach(root.path());
    let mut bench = november_pruned(root.path(), false);
    let path = format!("telemetry/{}", month_path(NOVEMBER.0, NOVEMBER.1));
    recorder.fail(Step::Write, &path, Errno::NOSPC);
    let closed = bench.flush(at(11, 21) + MINUTE);
    assert!(matches!(closed, Closed::Waits(_)), "{closed:?}");
    assert!(root.path().join(&path).exists());
    assert!(kinds(root.path(), NOVEMBER).is_empty());
    assert_eq!(bench.flush(at(11, 21) + 2 * MINUTE), Closed::Done);
    let kinds = kinds(root.path(), NOVEMBER);
    assert_eq!(kinds.first(), Some(&"month mark"), "{kinds:?}");
}

/// A new store in memory at 23:30 on the last day of October, with no month file. The close
/// after midnight puts the seals into the file of November, and the daily lists of 31 October
/// into a file of October: no prune ran, so no month is cut off. Break: the cutoff of each month
/// before the oldest file kept.
#[test]
fn a_new_store_at_the_end_of_a_month_writes_the_daily_lists_of_that_day() {
    let root = crate::flow::testing::scratch();
    let _recorder = Recorder::attach(root.path());
    let last = month_days(2026, 11).0 - DAY_MS;
    let start = last + 23 * HOUR_MS + 30 * MINUTE;
    let (mut bench, _) = Bench::in_memory(root.path(), start, 30, GIB);
    bench.rows(
        vec![row(0, start + MINUTE, Some("a.example"), 1)],
        OneIn::EVERY,
    );
    assert_eq!(bench.flush(start + HOUR_MS), Closed::Done);
    assert_eq!(daily_days(root.path(), OCTOBER), [last]);
    assert!(kinds(root.path(), NOVEMBER).contains(&"seal"));
}

/// The file of October went for room in an earlier run, after the store was new at the end of
/// October. After a restart nothing is cut off: the start writes the daily lists of 31 October,
/// which make the file again, with the mark of its whole month first. Break: the cutoff of
/// each month before the oldest file kept.
#[test]
fn a_month_that_went_for_room_in_an_earlier_run_takes_its_lists_after_a_restart() {
    let root = crate::flow::testing::scratch();
    let _recorder = Recorder::attach(root.path());
    let last = month_days(2026, 11).0 - DAY_MS;
    let start = last + 23 * HOUR_MS + 30 * MINUTE;
    let (mut bench, _) = Bench::in_memory(root.path(), start, 30, GIB);
    bench.rows(
        vec![row(0, start + MINUTE, Some("a.example"), 1)],
        OneIn::EVERY,
    );
    assert_eq!(bench.flush(start + HOUR_MS), Closed::Done);
    drop(bench);
    let october = root
        .path()
        .join("telemetry")
        .join(month_path(OCTOBER.0, OCTOBER.1));
    std::fs::remove_file(&october).unwrap();
    let (bench, _) = Bench::in_memory(root.path(), start + 2 * HOUR_MS, 30, GIB);
    assert_eq!(months(&bench.log.tree).unwrap(), [OCTOBER, NOVEMBER]);
    assert!(!bench.rollups.cut_off(&bench.log.tree, OCTOBER));
    assert_eq!(bench.rollups.lists_dropped(), 0);
    assert_eq!(daily_days(root.path(), OCTOBER), [last]);
    assert_eq!(kinds(root.path(), OCTOBER), ["month mark", "daily"]);
}

/// A hold of a queued purge stands, and the file of September holds only the marks that a
/// close put there. It is not protected: the prune by room takes it, and the file of the step-3
/// seal, December, stays. Break: protect each file of a mark.
#[test]
fn a_prune_by_room_takes_the_file_of_a_step_three_mark() {
    let root = crate::flow::testing::scratch();
    let _recorder = Recorder::attach(root.path());
    let start = at(12, 3);
    let (mut bench, _) = Bench::in_memory(root.path(), start, 120, GIB);
    fill(&mut bench, start, 12, 2);
    let september = (2026, 9);
    let tree = bench.log.tree.share();
    let mut file = super::month::MonthFile::open(&tree, september.0, september.1, None).unwrap();
    for day in 0..400 {
        file.append(&Body::Mark(Mark::Day(month_days(2026, 9).0 + day * DAY_MS)))
            .unwrap();
    }
    file.sync().unwrap();
    drop(file);
    let room = room_of(&bench);
    let (k, kr) = (room.hold(64, 120), room.recovery(120));
    bench.log.hold = MonthRoom::hold_of(k, kr, None, true);
    let now = start + 12 * HOUR_MS + MINUTE;
    let half = tight(&mut bench, DECEMBER, september, now);
    set_half(&mut bench, half);
    bench.log.now = now;
    bench.rows(vec![row(0, now, Some("a.example"), 1)], OneIn::EVERY);
    assert_eq!(bench.flush(now + HOUR_MS), Closed::Done);
    assert_eq!(months(&bench.log.tree).unwrap(), [DECEMBER]);
    assert_eq!(month_of(now), DECEMBER);
}

/// October is kept and November is pruned in the run. The daily lists of a day of
/// October still land in its file: a month with a file is never cut off. The daily lists of a
/// day of November, which has no file now, drop under `lists_dropped`. Break: the cutoff by the
/// newest pruned month alone.
#[test]
fn a_late_list_of_a_kept_month_before_a_pruned_one_is_written() {
    let root = crate::flow::testing::scratch();
    let _recorder = Recorder::attach(root.path());
    let mut bench = november_pruned(root.path(), false);
    assert_eq!(bench.rollups.pruned_through, Some(NOVEMBER));
    let october = at(10, 20) - 10 * HOUR_MS;
    assert!(bench.rollups.cut_off(&bench.log.tree, NOVEMBER));
    assert!(!bench.rollups.cut_off(&bench.log.tree, OCTOBER));
    assert!(daily_days(root.path(), OCTOBER).contains(&october));
    let dropped = bench.rollups.lists_dropped();
    bench.rollups.owed.entry(october + DAY_MS).or_default();
    bench
        .rollups
        .owed
        .entry(at(11, 1) - 10 * HOUR_MS)
        .or_default();
    let tree = bench.log.tree.share();
    let owing = bench.rollups.write_owed(&tree, None);
    assert!(matches!(owing, super::close::Owing::Written), "{owing:?}");
    assert!(daily_days(root.path(), OCTOBER).contains(&(october + DAY_MS)));
    assert_eq!(bench.rollups.lists_dropped(), dropped + 1);
    assert_eq!(months(&tree).unwrap(), [OCTOBER]);
}

/// A stray `.new` of the month files goes at a start in memory mode, before the start reads
/// the files. Where a backup holds the lock, it stays, and the account charges it at its blocks.
/// Break: no delete of the strays at the start.
#[test]
fn a_stray_new_is_deleted_at_the_start() {
    for backup in [false, true] {
        let root = crate::flow::testing::scratch();
        let _recorder = Recorder::attach(root.path());
        let start = at(12, 3);
        let (mut bench, _) = Bench::in_memory(root.path(), start, 30, GIB);
        fill(&mut bench, start, 1, 1);
        drop(bench);
        let stray = root
            .path()
            .join("telemetry")
            .join(format!("{}.new", month_path(2026, 11)));
        std::fs::write(&stray, vec![7_u8; 3 * PAGE as usize]).unwrap();
        let held = Arc::new(AtomicBool::new(backup));
        let (bench, _) = Bench::try_start_in(
            root.path(),
            (start + 2 * HOUR_MS, OPEN_HOUR, 30),
            crate::flow::testing::switch(held),
            (None, &Damaged::new()),
            Some(GIB),
        )
        .unwrap();
        assert_eq!(stray.exists(), backup);
        let measure = measure(&bench);
        assert_eq!(measure.news.len(), usize::from(backup));
        if backup {
            assert!(measure.news.values().all(|adds| *adds >= 3 * PAGE));
        }
    }
}

/// The file of the step-3 seal is past the floor of the reserve, so R* grows with what
/// the holds keep. Outside the window, J is K, Kr and the growth of R* by both. Inside the first
/// try, the current job keeps Kr and the growth of R* by Kr alone. A later try keeps nothing. A
/// queued purge keeps its K, its Kr and their growth inside the window too. Break: keep the growth
/// of R* by the K of the current job inside its window.
#[test]
fn the_window_releases_the_forecast_of_the_current_job() {
    let root = crate::flow::testing::scratch();
    let _recorder = Recorder::attach(root.path());
    let start = at(12, 3);
    let (mut bench, _) = Bench::in_memory(root.path(), start, 408, GIB);
    let room = MonthRoom::new(GIB, PAGE);
    let (k, kr) = (room.hold(64, 408), room.recovery(408));
    let big = 9 << 20;
    let measure = Measure {
        used: 20 << 20,
        files: std::collections::BTreeMap::from([(
            DECEMBER,
            super::room::Sizes {
                len: big,
                blocks: big,
            },
        )]),
        news: std::collections::BTreeMap::new(),
    };
    let protected = std::collections::BTreeSet::from([DECEMBER]);
    let after = room.reserve(&[big + PAGE], true);
    let star = |grow: u64| room.protected_reserve(&measure.files, &protected, Some(DECEMBER), grow);
    assert!(star(kr) > after, "the growth counts");
    let cases = [
        (Some((false, 0, None)), false, k + kr + star(k + kr) - after),
        (Some((true, 0, None)), false, kr + star(kr) - after),
        (Some((true, 1, None)), false, 0),
        (Some((true, 1, None)), true, k + kr + star(k + kr) - after),
        (
            Some((true, 0, None)),
            true,
            k + 2 * kr + star(k + 2 * kr) - after,
        ),
    ];
    for (current, queued, expected) in cases {
        bench
            .rollups
            .set_hold(MonthRoom::hold_of(k, kr, current, queued), start + HOUR_MS);
        let held = bench
            .rollups
            .held(&room, &measure, &protected, after, false);
        assert_eq!(held, expected, "{current:?} {queued}");
    }
}

/// The retry of a seal that waits, outside the window of the current job, takes W off what that
/// job still keeps of K alone: where its tries spent K, the retry takes nothing, so it never fits
/// into the hold of a queued purge. Where the job keeps less than W of K, it takes that less.
/// Break: the retry takes W off J always.
#[test]
fn the_retry_of_a_seal_takes_w_from_what_the_current_job_keeps_alone() {
    let root = crate::flow::testing::scratch();
    let _recorder = Recorder::attach(root.path());
    let start = at(12, 3);
    let (mut bench, _) = Bench::in_memory(root.path(), start, 408, GIB);
    let room = MonthRoom::new(GIB, PAGE);
    let (k, kr, w) = (room.hold(64, 408), room.recovery(408), room.seal());
    let measure = Measure {
        used: 1 << 20,
        files: std::collections::BTreeMap::new(),
        news: std::collections::BTreeMap::new(),
    };
    let protected = std::collections::BTreeSet::from([DECEMBER]);
    let after = room.reserve(&[PAGE], true);
    for (spent, takes) in [(0, w), (k - w / 2, w / 2), (k, 0), (k + w, 0)] {
        bench.rollups.set_hold(
            MonthRoom::hold_of(k, kr, Some((false, spent, None)), true),
            start + HOUR_MS,
        );
        let held = |retry| {
            bench
                .rollups
                .held(&room, &measure, &protected, after, retry)
        };
        let (plain, retry) = (held(false), held(true));
        assert!(plain >= 2 * kr + k, "spent {spent}: the queued hold stands");
        assert_eq!(plain - retry, takes, "spent {spent}");
    }
}

/// After a restart, the month file of now ends in a torn tail, and U is past H with November,
/// whose daily lists no check protects. The next seal opens December, and the room refuses its
/// repair: the prune by room deletes November with December kept, the repair goes again, and the
/// seal lands. Break: a repair that the room refuses ends the close with no prune.
#[test]
fn a_torn_month_whose_repair_finds_no_room_prunes_and_takes_its_seal() {
    let root = crate::flow::testing::scratch();
    let _recorder = Recorder::attach(root.path());
    let december = at(12, 3);
    let (mut bench, _) = Bench::in_memory(root.path(), december, 30, GIB);
    fill(&mut bench, december, 1, 1);
    drop(bench);
    let telemetry = root.path().join("telemetry");
    let lists = crate::flow::testing::lists_month(NOVEMBER, 800);
    std::fs::write(telemetry.join(month_path(2026, 11)), lists).unwrap();
    let file = telemetry.join(month_path(2026, 12));
    let mark = frame::write(
        99,
        &Body::Mark(Mark::Month {
            year: 2026,
            month: 12,
        }),
    )
    .unwrap();
    let mut bytes = std::fs::read(&file).unwrap();
    bytes.extend_from_slice(&mark[..mark.len() / 2]);
    std::fs::write(&file, bytes).unwrap();
    let now = december + HOUR_MS + MINUTE;
    let (mut bench, _) = Bench::in_memory(root.path(), now, 30, GIB);
    let read = |bench: &Bench| {
        super::month::read_month(&bench.log.tree, 2026, 12)
            .unwrap()
            .unwrap()
    };
    assert!(read(&bench).torn);
    let room = room_of(&bench);
    let measure = measure(&bench);
    let november = measure.files[&NOVEMBER].blocks;
    let lens: Vec<u64> = measure
        .files
        .iter()
        .filter(|(month, _)| **month != NOVEMBER)
        .map(|(_, sizes)| sizes.len + PAGE)
        .collect();
    let half = measure.used - november + room.reserve(&lens, true) + 16 * PAGE;
    let own = measure.files[&DECEMBER];
    let repair = measure.used - own.blocks + room.rewrite_charge(own.len);
    assert!(repair > half, "the repair needs the prune: {repair} {half}");
    set_half(&mut bench, half);
    bench.log.now = now;
    bench.rows(vec![row(0, now, Some("a.example"), 1)], OneIn::EVERY);
    assert_eq!(bench.flush(now + HOUR_MS), Closed::Done);
    assert_eq!(months(&bench.log.tree).unwrap(), [DECEMBER]);
    let read = read(&bench);
    assert!(!read.torn);
    let hour = now - now.rem_euclid(HOUR_MS);
    assert!(read.seals.iter().any(|(_, seal)| seal.hour == hour));
}

/// Plant the month file of `month` under the tree of `bench` with `marks` marks of its days, as
/// the closes put them there.
fn plant_marks(bench: &Bench, month: (i32, u8), marks: i64) {
    let tree = bench.log.tree.share();
    let mut file = super::month::MonthFile::open(&tree, month.0, month.1, None).unwrap();
    let first = month_days(month.0, month.1).0;
    for mark in 0..marks {
        let day = first + mark.rem_euclid(28) * DAY_MS;
        file.append(&Body::Mark(Mark::Day(day))).unwrap();
    }
    file.sync().unwrap();
}

/// Two month files that the prune by room can take, September and October, beside the seals
/// in December. The room refuses the append of the next seal until one of them goes. The prune
/// takes September, the oldest by name, whole, and then stops, as the check fits: October stays
/// byte for byte, and the seal lands. Breaks: the prune takes the newest file by name first, or
/// every file that it can take in one step.
#[test]
fn a_full_half_loses_the_oldest_month_whole_and_one_file_at_a_time() {
    let root = crate::flow::testing::scratch();
    let _recorder = Recorder::attach(root.path());
    let start = at(12, 3);
    let (mut bench, _) = Bench::in_memory(root.path(), start, 120, GIB);
    fill(&mut bench, start, 12, 2);
    let september = (2026, 9);
    plant_marks(&bench, september, 400);
    plant_marks(&bench, OCTOBER, 600);
    let telemetry = root.path().join("telemetry");
    let october = std::fs::read(telemetry.join(month_path(OCTOBER.0, OCTOBER.1))).unwrap();
    assert_eq!(
        months(&bench.log.tree).unwrap(),
        [september, OCTOBER, DECEMBER]
    );
    let now = start + 12 * HOUR_MS + MINUTE;
    let half = tight(&mut bench, DECEMBER, september, now);
    set_half(&mut bench, half);
    let seals = kinds(root.path(), DECEMBER).len();
    bench.log.now = now;
    bench.rows(vec![row(0, now, Some("a.example"), 1)], OneIn::EVERY);
    assert_eq!(bench.flush(now + HOUR_MS), Closed::Done);
    assert_eq!(months(&bench.log.tree).unwrap(), [OCTOBER, DECEMBER]);
    assert!(
        !telemetry
            .join(month_path(september.0, september.1))
            .exists()
    );
    assert_eq!(
        std::fs::read(telemetry.join(month_path(OCTOBER.0, OCTOBER.1))).unwrap(),
        october
    );
    assert_eq!(bench.rollups.kept_from(), Some(OCTOBER));
    assert!(kinds(root.path(), DECEMBER).len() > seals);
}

/// A step of the clock back: October holds the seals of twelve hours and November the seals of
/// sixteen hours, and the clock steps back to October, where an early seal of an hour of November
/// goes into the file of October. So the file of October holds the newest seal in the order of the
/// log, and November is the later name. After a start, the clock goes on to 3 November, and the
/// room refuses the append of the seal of the hours before it into November unless October goes. The start takes
/// the file of the newest seal by the order of the log, so October stays with every seal, and the
/// seal waits. Break: the start takes the file of the newest seal by the last name of the month
/// files.
#[test]
fn after_a_start_the_file_of_the_newest_seal_is_the_last_of_the_log_not_the_last_name() {
    let root = crate::flow::testing::scratch();
    let _recorder = Recorder::attach(root.path());
    let start = at(10, 20);
    let (mut bench, _) = Bench::in_memory(root.path(), start, 30, GIB);
    fill(&mut bench, start, 12, 20);
    let november = at(11, 2);
    fill(&mut bench, november, 16, 40);
    let open = november + 16 * HOUR_MS;
    let back = at(10, 25);
    bench.log.now = open + 5 * MINUTE;
    bench.rows(
        vec![row(0, open + 5 * MINUTE, Some("b.example"), 1)],
        OneIn::EVERY,
    );
    crate::rollup::Log::sync(&mut bench.log).unwrap();
    bench.log.now = back;
    let closed = bench.rollups.close_early(&mut bench.log, back).unwrap();
    assert_eq!(closed, Closed::Done);
    bench.log.take_runs(&mut bench.rollups);
    assert_eq!(months(&bench.log.tree).unwrap(), [OCTOBER, NOVEMBER]);
    assert_eq!(bench.rollups.last_sealed_file(), Some(OCTOBER));
    drop(bench);

    let (mut bench, _) = Bench::in_memory(root.path(), back + MINUTE, 30, GIB);
    assert_eq!(bench.rollups.last_sealed_file(), Some(OCTOBER));
    let seals = |root: &Path| {
        kinds(root, OCTOBER)
            .into_iter()
            .filter(|kind| *kind == "seal")
            .count()
    };
    let before = seals(root.path());
    let now = at(11, 3);
    let half = half_without(&mut bench, NOVEMBER, OCTOBER, now);
    set_half(&mut bench, half);
    let closed = bench.flush(now);
    assert!(matches!(closed, Closed::Waits(_)), "{closed:?}");
    assert!(
        matches!(bench.rollups.waits_on, Some(MonthError::NoRoom { .. })),
        "{:?}",
        bench.rollups.waits_on
    );
    assert_eq!(months(&bench.log.tree).unwrap(), [OCTOBER, NOVEMBER]);
    assert_eq!(seals(root.path()), before);
}

/// A bench in memory under `root` whose November holds the seals of twelve hours and whose
/// December holds the newest seal, of 3 December, with a row of the open hour after it, synced.
fn november_then_december(root: &Path) -> Bench {
    let start = at(11, 20);
    let (mut bench, _) = Bench::in_memory(root, start, 30, GIB);
    fill(&mut bench, start, 12, 20);
    let december = at(12, 3);
    fill(&mut bench, december, 1, 1);
    assert_eq!(months(&bench.log.tree).unwrap(), [NOVEMBER, DECEMBER]);
    assert_eq!(bench.rollups.last_sealed_file(), Some(DECEMBER));
    let open = december + HOUR_MS;
    bench.log.now = open + 5 * MINUTE;
    bench.rows(
        vec![row(0, open + 5 * MINUTE, Some("b.example"), 1)],
        OneIn::EVERY,
    );
    crate::rollup::Log::sync(&mut bench.log).unwrap();
    bench
}

/// The seals of the month file of `month` under `root`.
fn seals_in(root: &Path, month: (i32, u8)) -> usize {
    kinds(root, month)
        .into_iter()
        .filter(|kind| *kind == "seal")
        .count()
}

/// November holds the seals of twelve hours and December the newest seal. The clock steps back
/// by a month, to 25 November, and an early seal of the open hour goes into the file of the
/// clock, November, which is not the file of the newest seal. The room refuses that append
/// unless November goes, and no other file can go: the seal waits, and November stays with each
/// of its seals. Then the half grows, and at the next close the seal lands in November, which
/// then holds the newest seal. Break: no protection of the target of an append.
#[test]
fn after_a_step_back_by_a_month_the_file_that_takes_the_appends_stays() {
    let root = crate::flow::testing::scratch();
    let _recorder = Recorder::attach(root.path());
    let mut bench = november_then_december(root.path());
    let before = seals_in(root.path(), NOVEMBER);
    let back = at(11, 25);
    let half = half_without(&mut bench, NOVEMBER, NOVEMBER, back);
    set_half(&mut bench, half);
    bench.log.now = back;
    let closed = bench.rollups.close_early(&mut bench.log, back);
    assert!(
        matches!(closed, Ok(Closed::Waits(_))),
        "{closed:?}, {:?}",
        months(&bench.log.tree)
    );
    assert!(
        matches!(bench.rollups.waits_on, Some(MonthError::NoRoom { .. })),
        "{:?}",
        bench.rollups.waits_on
    );
    assert_eq!(months(&bench.log.tree).unwrap(), [NOVEMBER, DECEMBER]);
    assert_eq!(seals_in(root.path(), NOVEMBER), before);
    set_half(&mut bench, GIB);
    assert_eq!(bench.close(back + MINUTE), Closed::Done);
    assert_eq!(months(&bench.log.tree).unwrap(), [NOVEMBER, DECEMBER]);
    assert_eq!(seals_in(root.path(), NOVEMBER), before + 1);
    assert_eq!(bench.rollups.last_sealed_file(), Some(NOVEMBER));
}

/// November holds the seals of twelve hours and December the newest seal, and the clock is at
/// 25 November. No seal waits, so the file of the step-3 seal is the month of the clock,
/// November. A hold of a queued purge stands. An append into December fits only once November
/// goes, and only the rule of the hold keeps November: it is neither the target nor the file of
/// the newest seal. November stays, and the check refuses with no room. Break: no protection of
/// the file of the step-3 seal while a hold stands.
#[test]
fn while_a_hold_stands_the_file_of_the_step_three_seal_stays() {
    let root = crate::flow::testing::scratch();
    let _recorder = Recorder::attach(root.path());
    let mut bench = november_then_december(root.path());
    let room = room_of(&bench);
    let (k, kr) = (room.hold(64, 30), room.recovery(30));
    bench.log.hold = MonthRoom::hold_of(k, kr, None, true);
    let now = at(11, 25);
    let half = half_without(&mut bench, DECEMBER, NOVEMBER, now);
    set_half(&mut bench, half);
    bench.rollups.set_hold(bench.log.hold, now);
    assert_eq!(bench.rollups.step3(), NOVEMBER);
    let before = seals_in(root.path(), NOVEMBER);
    let tree = bench.log.tree.share();
    let fits = bench.rollups.fits_append(&tree, None, DECEMBER, 100, false);
    assert!(matches!(fits, Err(MonthError::NoRoom { .. })), "{fits:?}");
    assert_eq!(months(&tree).unwrap(), [NOVEMBER, DECEMBER]);
    assert_eq!(seals_in(root.path(), NOVEMBER), before);
}
