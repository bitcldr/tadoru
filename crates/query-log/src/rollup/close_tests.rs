//! The close of an hour and the start of the rollups, on the bench: the order of the close, the
//! seal that waits, the cuts that a start finishes, the daily lists with their empty and missing
//! hours, the late questions with their marks and their share, and the devices across a start.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use rustix::io::Errno;

use super::bench::{Bench, in_the_log, in_the_seals, questions, same};
use super::close::Closed;
use super::hour::OPEN_HOUR;
use super::hour_tests::{DAY, row};
use super::month::{Months, month_path};
use super::room::mark_days;
use super::{DAY_CORRECTION_BYTES, DAY_MS, HOUR_MS, TRY_DAYS};
use crate::OneIn;
use crate::durable::Step;
use crate::durable::Tree;
use crate::durable::hooks::Recorder;
use crate::frame::{self, Body, CountGroup, Counters, Seal};
use crate::keep_out::{Hold, KeepBackupsOut};

fn months(root: &tempfile::TempDir) -> Months {
    let keep_out: std::sync::Arc<dyn KeepBackupsOut> =
        std::sync::Arc::new(|| Ok(Some(Box::new(()) as Hold)));
    let tree = Tree::make(root.path(), "telemetry", keep_out).unwrap();
    Months::read(&tree).unwrap()
}

fn seals(root: &tempfile::TempDir) -> Vec<Seal> {
    months(root).seals().into_iter().cloned().collect()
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

/// The path of the month file of `at`, below the base of the recorder.
fn month_file(at: i64) -> String {
    let (year, month) = super::month_of(at);
    format!("telemetry/{}", month_path(year, month))
}

/// The first start seals the hours of its day before it as one run of empty hours. An hour then
/// closes with its lists in the log, synced, and its seal after them, which names them and
/// covers the last frame that it counted. Break: write the seal before the lists.
#[test]
fn an_hour_closes_with_its_lists_and_then_its_seal() {
    let root = tempfile::tempdir().unwrap();
    let recorder = Recorder::attach(root.path());
    let open = DAY + 10 * HOUR_MS;
    let mut bench = Bench::fresh(root.path(), open + 5);
    let first = seals(&root);
    assert_eq!(first.len(), 1);
    assert_eq!(
        (first[0].hour, first[0].hours, first[0].covers),
        (DAY, 10, None)
    );
    let rows = (0..5)
        .map(|n| row(0, open + n, Some("a.example"), 1))
        .collect();
    let covers = bench.rows(rows, OneIn::EVERY);
    bench.flush(open + 30 * 60_000);
    let mark = recorder.mark();
    assert_eq!(bench.flush(open + HOUR_MS + 30_000), Closed::Done);
    // The flush syncs the log, the lists go into it and sync, and the seal comes after them.
    let lines = recorder.lines(mark);
    let is = |line: &String, step: &str, part: &str| line.starts_with(step) && line.contains(part);
    let writes: Vec<usize> = (0..lines.len())
        .filter(|n| is(&lines[*n], "write", "/log/"))
        .collect();
    let log_synced = lines
        .iter()
        .rposition(|line| is(line, "fdatasync", "/log/"))
        .expect("a sync of the log");
    let sealed = lines
        .iter()
        .position(|line| is(line, "write", ".rollup"))
        .expect("the write of the seal");
    assert!(writes.len() == 1 && writes[0] < log_synced, "{lines:#?}");
    assert!(log_synced < sealed, "{lines:#?}");
    assert!(
        lines[sealed..]
            .iter()
            .any(|line| is(line, "fdatasync", ".rollup")),
        "{lines:#?}"
    );
    let seal = seals(&root).pop().unwrap();
    assert_eq!((seal.hour, seal.hours, seal.counters.queries), (open, 1, 5));
    assert_eq!(seal.covers, Some(covers));
    assert_eq!(seal.devices, 1);
    let lists = seal.lists.expect("the lists of the hour");
    assert!(lists > covers);
    assert!(same(&in_the_log(root.path()), &in_the_seals(root.path())));
}

/// A seal that finds no room waits, with its lists written once: the next try writes the seal
/// that names them, and the hour counts once. Break: write the lists again at each try, and plan
/// the seal that waits again.
#[test]
fn a_seal_that_finds_no_room_waits_and_names_its_lists_at_the_next_try() {
    let root = tempfile::tempdir().unwrap();
    let recorder = Recorder::attach(root.path());
    let open = DAY + 10 * HOUR_MS;
    let mut bench = Bench::fresh(root.path(), open);
    bench.rows(vec![row(0, open + 1, Some("a.example"), 1)], OneIn::EVERY);
    recorder.fail(Step::Write, &month_file(open), Errno::NOSPC);
    let closed = bench.flush(open + HOUR_MS + 1);
    assert!(matches!(closed, Closed::Waits(_)), "{closed:?}");
    assert!(bench.rollups.full());
    assert_eq!(seals(&root).len(), 1, "only the run of the first start");
    let lists = bench
        .rollups
        .lists
        .as_ref()
        .and_then(|(_, at, _)| *at)
        .unwrap();
    assert_eq!(bench.close(open + HOUR_MS + 60_001), Closed::Done);
    assert!(!bench.rollups.full());
    let seal = seals(&root).pop().unwrap();
    assert_eq!((seal.hour, seal.lists), (open, Some(lists)));
    assert!(same(&in_the_log(root.path()), &in_the_seals(root.path())));
}

/// A cut between the lists and the seal: the start counts the frames of the hour again from the
/// seal before, and its close writes new lists and the seal. Break: start the counting at the
/// lists that no seal names.
#[test]
fn a_cut_between_the_lists_and_the_seal_finishes_at_the_start() {
    let root = tempfile::tempdir().unwrap();
    let recorder = Recorder::attach(root.path());
    let open = DAY + 10 * HOUR_MS;
    let mut bench = Bench::fresh(root.path(), open);
    bench.rows(
        (0..3u8)
            .map(|n| row(0, open + i64::from(n), Some("a.example"), n))
            .collect(),
        OneIn::EVERY,
    );
    bench.counts(vec![group(open, 4)]);
    recorder.fail(Step::Write, &month_file(open), Errno::NOSPC);
    assert!(matches!(bench.flush(open + HOUR_MS + 1), Closed::Waits(_)));
    drop(bench);
    let (bench, closed) = Bench::start(root.path(), open + HOUR_MS + 120_000, OPEN_HOUR, 400);
    assert_eq!(closed, Closed::Done);
    let seal = seals(&root).pop().unwrap();
    assert_eq!(
        (seal.hour, seal.counters.queries, seal.devices),
        (open, 7, 3)
    );
    assert!(seal.lists.is_some());
    assert_eq!(bench.rollups.counting().open().start(), open + HOUR_MS);
    assert!(same(&in_the_log(root.path()), &in_the_seals(root.path())));
}

/// The questions of the next hour that come before the seal of an hour count in the next hour,
/// and a start after that seal counts them again into it from the frames before the seal. Break:
/// start the counting at the last seal alone.
#[test]
fn a_start_counts_the_next_hour_that_the_last_seal_left() {
    let root = tempfile::tempdir().unwrap();
    let _recorder = Recorder::attach(root.path());
    let open = DAY + 10 * HOUR_MS;
    let mut bench = Bench::fresh(root.path(), open);
    bench.rows(
        vec![
            row(0, open + 1, Some("a.example"), 1),
            // A question of 11:00 that the frame of 10:59 holds.
            row(0, open + HOUR_MS + 1, Some("b.example"), 2),
        ],
        OneIn::EVERY,
    );
    bench.flush(open + HOUR_MS + 2);
    assert_eq!(bench.rollups.counting().open().counters().queries, 1);
    drop(bench);
    let (bench, _) = Bench::start(root.path(), open + HOUR_MS + 3, OPEN_HOUR, 400);
    let counting = bench.rollups.counting();
    assert_eq!(counting.open().start(), open + HOUR_MS);
    assert_eq!(
        counting.open().counters().queries,
        1,
        "{:?}",
        counting.open().counters()
    );
    assert_eq!(
        counting.open().lists().names.entries,
        vec![("b.example".into(), 1, 0)]
    );
    assert!(counting.corrections().is_empty());
    drop(bench);
    let (_bench, _) = Bench::start(root.path(), open + 3 * HOUR_MS, OPEN_HOUR, 400);
    assert!(same(&in_the_log(root.path()), &in_the_seals(root.path())));
}

/// A store first started at noon has its hours before noon empty, and a server down for a day
/// has that day empty: the daily lists of each name no missing hour. An hour whose lists the log
/// no longer holds is missing. Break: give the hours of a run of empty hours as missing.
#[test]
fn the_daily_lists_say_which_hours_are_empty_and_which_are_missing() {
    let root = tempfile::tempdir().unwrap();
    let _recorder = Recorder::attach(root.path());
    let noon = DAY + 12 * HOUR_MS;
    let mut bench = Bench::fresh(root.path(), noon);
    bench.rows(vec![row(0, noon + 1, Some("a.example"), 1)], OneIn::of(3));
    bench.flush(noon + HOUR_MS + 1);
    bench.rows(
        vec![row(0, noon + HOUR_MS + 2, Some("b.example"), 1)],
        OneIn::EVERY,
    );
    bench.flush(DAY + DAY_MS + HOUR_MS);
    let found = months(&root);
    let daily: Vec<_> = found
        .files
        .iter()
        .flat_map(|file| file.daily.iter())
        .collect();
    assert_eq!(daily.len(), 1);
    assert_eq!((daily[0].day, daily[0].missing), (DAY, 0));
    assert_eq!(
        daily[0].lists.names.entries,
        vec![("a.example".into(), 3, 0), ("b.example".into(), 1, 0)]
    );
    assert!(!daily[0].lists.names.whole, "a sampled row");
    drop(bench);
    // Down for a day: the start seals the hours in between as empty, and writes the lists of the
    // day that it found past.
    let later = DAY + 2 * DAY_MS + 5 * HOUR_MS;
    let (bench, _) = Bench::start(root.path(), later, OPEN_HOUR, 400);
    let found = months(&root);
    let next: Vec<_> = found
        .files
        .iter()
        .flat_map(|file| file.daily.iter())
        .filter(|daily| daily.day == DAY + DAY_MS)
        .collect();
    assert_eq!(next.len(), 1);
    assert_eq!(next[0].missing, 0);
    assert!(next[0].lists.names.entries.is_empty() && next[0].lists.names.whole);
    drop(bench);
    // A day whose lists of 14:00 went with their segment misses that hour.
    let root = tempfile::tempdir().unwrap();
    let _recorder = Recorder::attach(root.path());
    let mut bench = Bench::fresh(root.path(), noon);
    bench.rows(vec![row(0, noon + 1, Some("a.example"), 1)], OneIn::EVERY);
    bench.flush(noon + HOUR_MS + 1);
    let seal = seals(&root).pop().unwrap();
    assert_eq!(seal.hour, noon);
    drop(bench);
    // The lists of noon are only in the log: delete its segments, as retention would.
    std::fs::remove_dir_all(root.path().join("telemetry/log")).unwrap();
    let (_bench, _) = Bench::start(root.path(), DAY + DAY_MS + HOUR_MS, OPEN_HOUR, 400);
    let daily: Vec<_> = months(&root)
        .files
        .into_iter()
        .flat_map(|file| file.daily)
        .collect();
    assert_eq!(daily.len(), 1);
    // The start meets a hole, as segment 1 went with no floor: the hours from 13:00 through the
    // hour of the clock are dark, with no seal, and the lists miss them too.
    let dark = (13..24).fold(0, |mask, hour| mask | 1 << hour);
    assert_eq!(daily[0].missing, 1 << 12 | dark);
}

/// A cut between the last seal of a day and its daily lists: the start writes the lists.
/// Break: owe only the days that this run sealed.
#[test]
fn a_cut_between_the_last_seal_of_a_day_and_its_daily_lists_finishes_at_the_start() {
    let root = tempfile::tempdir().unwrap();
    let _recorder = Recorder::attach(root.path());
    let open = DAY + 22 * HOUR_MS;
    let mut bench = Bench::fresh(root.path(), open);
    bench.rows(vec![row(0, open + 1, Some("a.example"), 1)], OneIn::EVERY);
    bench.flush(open + 2 * HOUR_MS + 1);
    drop(bench);
    // Cut the file back to the end of the last seal, before the daily lists.
    let path = root.path().join(month_file(DAY));
    let bytes = std::fs::read(&path).unwrap();
    let found = months(&root);
    let file = &found.files[0];
    assert_eq!(file.daily.len(), 1);
    let last_seal = file.seals.iter().map(|(number, _)| *number).max().unwrap();
    assert!(file.daily[0].number > last_seal);
    let mut end = 0;
    let mut at = 0;
    while at < bytes.len() {
        let mut unpacked = Vec::new();
        let Ok(frame::Read::Valid { header, .. }) =
            frame::read(&bytes, at, frame::Before::default(), &mut unpacked)
        else {
            break;
        };
        at += header.frame_len();
        if header.number == last_seal {
            end = at;
        }
    }
    std::fs::write(&path, &bytes[..end]).unwrap();
    assert!(months(&root).files[0].daily.is_empty());
    let (_bench, _) = Bench::start(root.path(), open + 2 * HOUR_MS + 5, OPEN_HOUR, 400);
    let daily: Vec<_> = months(&root)
        .files
        .into_iter()
        .flat_map(|file| file.daily)
        .collect();
    assert_eq!(daily.len(), 1);
    assert_eq!(
        daily[0].lists.names.entries,
        vec![("a.example".into(), 1, 0)]
    );
}

/// A late question across a month counts once, in a correction of the seal of December, and
/// its day of November takes a mark in the month file of November. The delete of the month file
/// of December, with the correction, keeps that day not exact after a start. Break: put the mark
/// into the month file of the seal.
#[test]
fn a_late_question_across_a_month_counts_once_and_marks_its_day() {
    let root = tempfile::tempdir().unwrap();
    let _recorder = Recorder::attach(root.path());
    // 2026-12-01 00:00.
    let december = DAY - 2 * DAY_MS;
    let mut bench = Bench::fresh(root.path(), december);
    bench.rows(
        vec![
            row(0, december + 1, Some("a.example"), 1),
            // A step of the clock back: 2026-11-30 23:30.
            row(0, december - 30 * 60_000, Some("b.example"), 2),
        ],
        OneIn::EVERY,
    );
    bench.flush(december + HOUR_MS + 1);
    let seal = seals(&root).pop().unwrap();
    assert_eq!(seal.corrections.len(), 1);
    assert_eq!(seal.corrections[0].hour, december - HOUR_MS);
    let found = months(&root);
    assert!(found.day_not_exact(december - DAY_MS));
    assert!(!found.day_not_exact(december));
    assert!(same(&in_the_log(root.path()), &in_the_seals(root.path())));
    assert_eq!(questions(&in_the_seals(root.path())), 2);
    drop(bench);
    std::fs::remove_file(root.path().join(month_file(december))).unwrap();
    let (_bench, _) = Bench::start(root.path(), december + 2 * HOUR_MS, OPEN_HOUR, 400);
    assert!(months(&root).day_not_exact(december - DAY_MS));
}

/// A step of the clock back brings a late question of a device that the sealed hour holds: it
/// adds no device, only a correction of the counters, with its band, and a mark of the day. One
/// device across a start counts once in its hour. Break: count a late question into the open hour.
#[test]
fn a_late_question_adds_no_device_and_a_device_across_a_start_counts_once() {
    let root = tempfile::tempdir().unwrap();
    let _recorder = Recorder::attach(root.path());
    let open = DAY + 10 * HOUR_MS;
    let mut bench = Bench::fresh(root.path(), open);
    bench.rows(vec![row(0, open + 1, Some("a.example"), 1)], OneIn::EVERY);
    bench.flush(open + 2);
    drop(bench);
    let (mut bench, _) = Bench::start(root.path(), open + 3, OPEN_HOUR, 400);
    bench.rows(vec![row(0, open + 4, Some("a.example"), 1)], OneIn::EVERY);
    bench.flush(open + HOUR_MS + 1);
    let seal = seals(&root).pop().unwrap();
    assert_eq!(
        (seal.hour, seal.counters.queries, seal.devices),
        (open, 2, 1)
    );
    assert!(!seal.devices_estimated && !seal.times_estimated);
    // The clock steps back to 10:30, and the same device asks again.
    bench.rows(
        vec![row(0, open + 30 * 60_000, Some("a.example"), 1)],
        OneIn::EVERY,
    );
    bench.flush(open + 2 * HOUR_MS + 1);
    let found = months(&root);
    let last = found.seals().pop().unwrap();
    assert_eq!(last.hour, open + HOUR_MS);
    assert_eq!(last.corrections.len(), 1);
    let correction = &last.corrections[0];
    assert_eq!((correction.hour, correction.counters.queries), (open, 1));
    assert_eq!(correction.counters.bands.iter().sum::<u64>(), 1);
    assert!(found.day_not_exact(DAY));
    let sealed: Vec<&Seal> = found
        .seals()
        .into_iter()
        .filter(|seal| seal.hour == open)
        .collect();
    assert_eq!(sealed.len(), 1);
    assert_eq!(sealed[0].devices, 1);
}

/// A seal that a crash made the writer write twice counts once. Break: no dedup of the seals.
#[test]
fn a_seal_written_twice_counts_once() {
    let root = tempfile::tempdir().unwrap();
    let _recorder = Recorder::attach(root.path());
    let open = DAY + 10 * HOUR_MS;
    let mut bench = Bench::fresh(root.path(), open);
    bench.rows(vec![row(0, open + 1, Some("a.example"), 1)], OneIn::EVERY);
    bench.flush(open + HOUR_MS + 1);
    let seal = seals(&root).pop().unwrap();
    let file = bench.rollups.months.values_mut().next().unwrap();
    file.append(&Body::Seal(Box::new(seal))).unwrap();
    file.sync().unwrap();
    assert!(same(&in_the_log(root.path()), &in_the_seals(root.path())));
}

/// Many starts in one day, each with late questions, keep the corrections of the seals of the
/// day within their share: the rest drops under `late_dropped`, and every question is in a seal
/// or dropped. Break: start each run with an empty share.
#[test]
fn many_starts_in_a_day_keep_the_share_of_corrections() {
    let root = tempfile::tempdir().unwrap();
    let _recorder = Recorder::attach(root.path());
    let mut now = DAY + HOUR_MS;
    let mut dropped = 0;
    let (mut bench, _) = Bench::start(root.path(), now, OPEN_HOUR, 400);
    for start in 0..20 {
        // Questions of many hours of the days before, each its own correction, the hours rising
        // as a counts frame holds them.
        let groups = (0..300)
            .rev()
            .map(|n: i64| {
                let mut group = group(DAY - (1 + n + start * 300) * HOUR_MS, 1 + (n % 13) as u64);
                group.counters.types = vec![(u16::try_from(n % 200).unwrap(), 1)];
                group
            })
            .collect();
        bench.counts(groups);
        // The next hour: the flush seals this one, with its corrections.
        now += HOUR_MS;
        bench.flush(now);
        dropped += bench.rollups.late_dropped();
        drop(bench);
        now += 60_000;
        (bench, _) = Bench::start(root.path(), now, OPEN_HOUR, 400);
    }
    bench.flush(now + 2 * HOUR_MS);
    dropped += bench.rollups.late_dropped();
    let bytes: usize = seals(&root)
        .iter()
        .filter(|seal| super::day_of(seal.hour) == DAY)
        .map(super::month::corrections_len)
        .sum();
    assert!(bytes <= DAY_CORRECTION_BYTES, "{bytes}");
    assert!(dropped > 0);
    let logged = questions(&in_the_log(root.path()));
    let sealed = questions(&in_the_seals(root.path()));
    assert_eq!(logged, sealed + dropped);
}

/// The days of all the marks in the month files under `root`.
fn marked_days(root: &tempfile::TempDir) -> Vec<i64> {
    let mut days: Vec<i64> = months(root)
        .files
        .iter()
        .flat_map(|file| file.marked_days.iter().copied())
        .collect();
    days.sort_unstable();
    days
}

/// A day up to 7 days after the day of the open hour takes a mark, as the corrections of a day
/// before, within the days of the stats, do. A day 8 days ahead takes none. Every correction goes
/// in the seal, and nothing drops. A later close marks no day past the range either. With every
/// correction taken, a question 6 days ahead drops under `late_dropped` as it is counted and marks
/// its day, and one 9 days ahead drops and marks nothing. Every question is in a seal or dropped.
/// Break: no upper bound on the days that `prepare` or a dropped question marks, or a bound of 6
/// days.
#[test]
fn a_later_day_takes_a_mark_up_to_seven_days_ahead() {
    let root = tempfile::tempdir().unwrap();
    let _recorder = Recorder::attach(root.path());
    let open = DAY + 10 * HOUR_MS;
    let mut bench = Bench::fresh(root.path(), open);
    let before = DAY - DAY_MS;
    let (seven, eight) = (DAY + 7 * DAY_MS, DAY + 8 * DAY_MS);
    bench.counts_raw(vec![
        group(before + 3 * HOUR_MS, 2),
        group(open, 1),
        group(seven + 3 * HOUR_MS, 5),
        group(eight + 3 * HOUR_MS, 4),
    ]);
    bench.flush(open + HOUR_MS + 1);
    assert_eq!(bench.rollups.late_dropped(), 0);
    let sealed = seals(&root);
    let seal = sealed.iter().find(|seal| seal.hour == open).unwrap();
    let corrected: Vec<i64> = seal.corrections.iter().map(|one| one.hour).collect();
    assert_eq!(
        corrected,
        [
            before + 3 * HOUR_MS,
            seven + 3 * HOUR_MS,
            eight + 3 * HOUR_MS
        ]
    );
    assert_eq!(marked_days(&root), [before, seven]);

    bench.counts_raw(vec![group(open + HOUR_MS, 1)]);
    bench.flush(open + 2 * HOUR_MS + 1);
    assert_eq!(marked_days(&root), [before, seven]);

    // With every correction taken, a question of a later day drops as it is counted.
    let now = open + 2 * HOUR_MS;
    let hours: Vec<i64> = (0..super::MAX_CORRECTIONS as i64)
        .rev()
        .map(|n| now - (n + 2) * HOUR_MS)
        .collect();
    for chunk in hours.chunks(64) {
        bench.counts_raw(chunk.iter().map(|hour| group(*hour, 1)).collect());
    }
    assert_eq!(bench.rollups.late_dropped(), 0);
    let six = DAY + 6 * DAY_MS;
    bench.counts_raw(vec![
        group(now, 1),
        group(six + 5 * HOUR_MS, 3),
        group(DAY + 9 * DAY_MS + 5 * HOUR_MS, 2),
    ]);
    assert_eq!(bench.rollups.late_dropped(), 5);
    bench.flush(now + HOUR_MS + 1);
    let days = marked_days(&root);
    assert!(days.contains(&six), "{days:?}");
    assert!(days.iter().all(|day| *day <= seven), "{days:?}");
    let logged = questions(&in_the_log(root.path()));
    let sealed = questions(&in_the_seals(root.path()));
    assert_eq!(logged, sealed + bench.rollups.late_dropped());
}

/// One try of the window of a purge moves the open hour by [`TRY_DAYS`] days at most. In the first
/// case a backlog of five days drains in one try, with the clock past its end. In the second, the
/// clock steps a day forward at each flush of the try. Before each close, every day of the mark
/// range takes a correction. The marks of the try then take D days, no more, and the open hour
/// stays on the day of its start or the next one. Once the try ends, the close goes on to the
/// hour of the clock, and every question is in a seal or dropped. Break: no bound on a close in a
/// try, or a bound of two days.
#[test]
fn one_try_moves_the_open_hour_by_one_day_at_most() {
    for step in [false, true] {
        let root = tempfile::tempdir().unwrap();
        let _recorder = Recorder::attach(root.path());
        let open = DAY + 10 * HOUR_MS;
        let end = open + 4 * DAY_MS + HOUR_MS + 1;
        let (mut bench, _) = Bench::start(root.path(), open, OPEN_HOUR, 1);
        bench.rollups.counting_mut().begin_try();
        for k in 0..=4 {
            let (first, last) = bench.rollups.counting().mark_range();
            let days = (0..)
                .map(|n| first + n * DAY_MS)
                .take_while(|day| *day <= last);
            bench.counts_raw(days.map(|day| group(day + 3 * HOUR_MS, 1)).collect());
            match step {
                false => {
                    bench.log.now = end;
                    bench.counts(vec![group(open + k * DAY_MS + 2 * HOUR_MS, 1)]);
                }
                true => {
                    bench.flush(open + k * DAY_MS + HOUR_MS + 1);
                }
            }
        }
        let moved = super::day_of(bench.rollups.counting().open().start()) - DAY;
        let marked = marked_days(&root);
        assert!(
            moved <= i64::from(TRY_DAYS) * DAY_MS,
            "step {step}: moved {} days",
            moved / DAY_MS
        );
        assert_eq!(marked.len() as u64, mark_days(1), "step {step}: {marked:?}");

        bench.rollups.counting_mut().end_try();
        bench.flush(end + 2 * HOUR_MS);
        assert_eq!(
            bench.rollups.counting().open().start(),
            super::hour_of(end + 2 * HOUR_MS)
        );
        let logged = questions(&in_the_log(root.path()));
        let sealed = questions(&in_the_seals(root.path()));
        assert_eq!(logged, sealed + bench.rollups.late_dropped(), "step {step}");
    }
}
