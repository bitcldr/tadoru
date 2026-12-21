//! Step 4 of a redaction for the month files: a job that purges writes each month file again
//! after its segments, with the rollups on or off, by rising month past the cursor, and the cursor
//! moves only after the rename.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicUsize, Ordering};
use std::time::Duration;

use super::damaged_tests::owed_starts;
use super::fault_tests::{
    attach_again, frames_under, hour_of, job_file, later_frame, step_until_job, synced,
};
use super::rewrite_tests::{sealed, stalled, tries_of};
use super::split_tests::settled;
use super::step_one_tests::later_segment;
use super::tries_tests::moded;
use super::{JOB_FILE, job_bytes};
use crate::Column;
use crate::durable::Tree;
use crate::flow::clock::Manual;
use crate::flow::testing::{HOUR, NOW, PATIENCE, Run, free, send, step_shown, taken};
use crate::frame::{self, Body, Boundary, Cursor, Job, Mark, Phase, Request};
use crate::keep_out::KeepBackupsOut;
use crate::rollup::{month_of, month_path, parse_month, read_month};

/// The milliseconds of a UTC day.
pub(super) const DAY_MS: i64 = 24 * HOUR;

/// The start of the UTC day of [`NOW`].
pub(super) const DAY1: i64 = NOW - NOW.rem_euclid(DAY_MS);

/// The number of the month file of `month` in the cursor of a job.
pub(super) fn number_of((year, month): (i32, u8)) -> u64 {
    u64::try_from(i64::from(year) * 12 + i64::from(month) - 1).unwrap()
}

/// The months of the month files of `run`, rising.
pub(super) fn month_files(run: &Run) -> Vec<(i32, u8)> {
    let mut found: Vec<(i32, u8)> = std::fs::read_dir(run.telemetry().join("rollups"))
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|entry| parse_month(&entry.file_name().to_string_lossy()))
        .collect();
    found.sort_unstable();
    found
}

/// Whether step 4 of `job` passed each month file of `run`.
pub(super) fn months_done(run: &Run, job: &Job) -> bool {
    job.cursor
        .filter(|cursor| cursor.phase == Phase::Months)
        .is_some_and(|cursor| {
            month_files(run)
                .into_iter()
                .all(|month| number_of(month) <= cursor.number)
        })
}

/// The keys of the names in the daily lists of each month file under `telemetry`, by a raw walk.
pub(super) fn daily_name_keys(telemetry: &Path) -> Vec<String> {
    let mut keys = Vec::new();
    frames_under(&telemetry.join("rollups"), &mut |_, body| {
        if let Body::DailyLists(daily) = body {
            keys.extend(daily.lists.names.entries.iter().map(|e| e.key.to_owned()));
            keys.extend(daily.lists.blocked.entries.iter().map(|e| e.key.to_owned()));
        }
    });
    keys
}

/// The days of the daily lists of each month file under `telemetry`, by a raw walk.
pub(super) fn daily_days(telemetry: &Path) -> Vec<i64> {
    let mut days = Vec::new();
    frames_under(&telemetry.join("rollups"), &mut |_, body| {
        if let Body::DailyLists(daily) = body {
            days.push(daily.day);
        }
    });
    days
}

/// The hour, the hours and the early flag of each seal of each month file under `telemetry`.
pub(super) fn seal_keys(telemetry: &Path) -> Vec<(i64, u32, bool)> {
    let mut keys = Vec::new();
    frames_under(&telemetry.join("rollups"), &mut |_, body| {
        if let Body::Seal(seal) = body {
            keys.push((seal.hour, seal.hours, seal.early));
        }
    });
    keys.sort_unstable();
    keys
}

/// A run with rows of names on the day of [`NOW`], the close of that day, which writes its daily
/// lists with the names into the month file, and rows on the next day.
pub(super) fn with_daily(keep_out: Arc<dyn KeepBackupsOut>) -> Run {
    let mut run = Run::new();
    run.start(keep_out);
    run.until_started();
    send(&run, 0, 10, NOW);
    taken(&run);
    synced(&run);
    step_shown(&run, Duration::from_secs(15 * 3_600));
    run.step_until(
        "the daily lists of the day",
        Duration::from_secs(120),
        |_| daily_days(&run.telemetry()).contains(&DAY1),
    );
    send(&run, 10, 5, NOW + 15 * HOUR);
    taken(&run);
    synced(&run);
    assert!(!daily_name_keys(&run.telemetry()).is_empty());
    run
}

/// Ask the purge of the names, and step until step 4 passed each month file.
pub(super) fn purge_names(run: &Run) -> Job {
    let at = run.flow().shared().clock.wall_ms();
    run.flow()
        .redact(Column::Name, true, "admin", at, PATIENCE)
        .unwrap();
    step_until_job(run, "the end of step 4", |job| months_done(run, job))
}

/// The path of the month file of [`NOW`] under `run`.
fn month_of_now(run: &Run) -> std::path::PathBuf {
    let (year, month) = month_of(NOW);
    run.telemetry().join(month_path(year, month))
}

/// With the rollups on, step 4 writes each month file again: no daily lists frame holds a name,
/// and each seal stays. The cursor passes the month of [`NOW`]. Break: the month phase is left
/// out.
#[test]
fn each_month_file_holds_no_key_after_step_4() {
    let run = with_daily(free());
    let seals = seal_keys(&run.telemetry());
    let job = purge_names(&run);
    let keys = daily_name_keys(&run.telemetry());
    assert!(keys.is_empty(), "{keys:?}");
    let after = seal_keys(&run.telemetry());
    assert!(
        seals.iter().all(|seal| after.contains(seal)),
        "{seals:?} {after:?}"
    );
    assert_eq!(job.cursor.unwrap().number, number_of(month_of(NOW)));
    assert!(stalled(&run).is_none(), "{:?}", stalled(&run));
}

/// With the rollups off, as a month file of a later version holds them off, step 4 writes the
/// month file of today again alone: it holds no key. The cursor passes the file of a later
/// version, which keeps its bytes for step 5, and the rollups stay off. Break: with the rollups
/// off, the cursor passes a month file without its rewrite.
#[test]
fn with_the_rollups_off_the_month_file_of_today_holds_no_key() {
    let mut run = with_daily(free());
    let seals = seal_keys(&run.telemetry());
    assert!(run.stop());
    let later = run.telemetry().join(month_path(2026, 10));
    std::fs::write(&later, later_frame(0, NOW)).unwrap();
    let kept = std::fs::read(&later).unwrap();
    attach_again(&mut run);
    run.start(free());
    run.until_started();
    assert!(run.flow().health().rollups_stopped.is_some());
    let job = purge_names(&run);
    let keys = daily_name_keys(&run.telemetry());
    assert!(keys.is_empty(), "{keys:?}");
    assert_eq!(seal_keys(&run.telemetry()), seals);
    assert_eq!(std::fs::read(&later).unwrap(), kept);
    let cursor = job.cursor.unwrap();
    assert_eq!(cursor.number, number_of(month_of(NOW)));
    assert!(cursor.number > number_of((2026, 10)));
    assert!(run.flow().health().rollups_stopped.is_some());
    assert!(stalled(&run).is_none(), "{:?}", stalled(&run));
}

/// The rollups are off for the whole job: step 1 deletes the segment of a later version that
/// held them off, and each start of the rollups that it owes fails. Step 4 still writes the
/// month file of today again alone: it holds no key and keeps each seal. The 60th failed start
/// ends the tries, and the rollups stay off, with the reason in the health. Break: with the
/// rollups off, the cursor passes a month file without its rewrite.
#[test]
fn with_each_owed_start_failing_the_month_file_of_today_holds_no_key() {
    let mut run = with_daily(free());
    later_segment(&mut run);
    super::damaged_tests::FAILED_STARTS
        .lock()
        .unwrap()
        .push(run.telemetry());
    run.start(free());
    run.until_started();
    assert!(run.flow().health().rollups_stopped.is_some());
    let seals = seal_keys(&run.telemetry());
    assert!(!daily_name_keys(&run.telemetry()).is_empty());
    let job = purge_names(&run);
    assert_eq!(job.cursor.unwrap().number, number_of(month_of(NOW)));
    let keys = daily_name_keys(&run.telemetry());
    assert!(keys.is_empty(), "{keys:?}");
    assert_eq!(seal_keys(&run.telemetry()), seals);
    run.step_until("the last owed start", Duration::from_secs(300), |_| {
        owed_starts(&run) >= 60
    });
    run.step(Duration::from_secs(60));
    assert_eq!(owed_starts(&run), 60);
    let why = run.flow().health().rollups_stopped.unwrap();
    assert!(
        why.contains("the start of the rollups after a redaction failed"),
        "{why}"
    );
    assert!(stalled(&run).is_none(), "{:?}", stalled(&run));
}

/// Each crash image of the month phase, then a start on it: the start goes on to the end of step
/// 4, the month file holds no key, and each seal of before the job stays. Break: the cursor moves
/// before the rename of the month file.
#[test]
fn a_cut_at_each_step_of_a_month_file_goes_on_from_the_job_file() {
    let run = with_daily(free());
    let seals = seal_keys(&run.telemetry());
    let from = Arc::new(AtomicUsize::new(usize::MAX));
    run.flow().shared().redaction_hooks.before_month.set({
        let (recorder, from) = (Arc::clone(&run.recorder), Arc::clone(&from));
        move || from.store(recorder.mark(), Ordering::Release)
    });
    purge_names(&run);
    let wall = run.flow().shared().clock.wall_ms();
    let from = from.load(Ordering::Acquire);
    assert_ne!(from, usize::MAX);
    let mut images = 0;
    let mut seen = std::collections::BTreeSet::new();
    run.recorder.each_image(from, &mut |image| {
        let Some(bytes) = image.file(&format!("telemetry/{JOB_FILE}")) else {
            return;
        };
        let super::Found::Job(job) = super::job_of(bytes) else {
            return;
        };
        // A cut whose job file and month files are those of an image seen before gives the same
        // step 4. A start trusts no `.new`, so the bytes of one tell no two cuts apart.
        let job_path = format!("telemetry/{JOB_FILE}");
        let key: Vec<_> = image
            .tree()
            .iter()
            .filter(|(path, _)| {
                (path.starts_with("telemetry/rollups/") && !path.ends_with(".new"))
                    || **path == job_path
            })
            .map(|(path, entry)| (path.clone(), entry.clone()))
            .collect();
        if !seen.insert(key) {
            return;
        }
        images += 1;
        let mut cut = Run::new();
        cut.clock = Manual::at(wall);
        image.write_to(cut.root.path()).unwrap();
        attach_again(&mut cut);
        cut.start(free());
        cut.until_started();
        let at_cut = job;
        let job = step_until_job(&cut, "the end of step 4", |job| months_done(&cut, job));
        let said = format!(
            "{}: the job at the cut {at_cut:?}, at the end {job:?}",
            image.describe()
        );
        let keys = daily_name_keys(&cut.telemetry());
        assert!(keys.is_empty(), "{said}: {keys:?}");
        let after = seal_keys(&cut.telemetry());
        assert!(
            seals.iter().all(|seal| after.contains(seal)),
            "{said}: {after:?}"
        );
    });
    assert!(images > 1, "{images}");
}

/// The month file of [`NOW`] is gone at its turn, after the open of the turn: it counts as done,
/// and the job goes on with no stall. Break: a gone month file stalls the job.
#[test]
fn a_month_file_gone_at_its_turn_counts_as_done() {
    let run = with_daily(free());
    let path = month_of_now(&run);
    run.flow()
        .shared()
        .redaction_hooks
        .before_month
        .set(move || std::fs::remove_file(path).unwrap());
    let job = purge_names(&run);
    assert_eq!(job.cursor.unwrap().number, number_of(month_of(NOW)));
    assert!(stalled(&run).is_none(), "{:?}", stalled(&run));
}

/// A backup takes the lock just after the month phase read the month file of [`NOW`] under the
/// hold of the job. While it holds the lock, an hour closes and a late question of the first day
/// takes a mark. The rewrite came before the backup in the same turn, so once the backup ends,
/// the file holds that seal and that mark, and no key. Break: the read in one turn and the rename
/// in the next, so the hold drops between them.
#[test]
fn a_backup_after_the_read_of_a_month_file_loses_no_seal_and_no_mark() {
    let mode = Arc::new(AtomicU8::new(0));
    let run = with_daily(moded(Arc::clone(&mode)));
    let held = Arc::new(AtomicBool::new(false));
    run.flow().shared().redaction_hooks.before_month.set({
        let (mode, held) = (Arc::clone(&mode), Arc::clone(&held));
        move || {
            mode.store(1, Ordering::Release);
            held.store(true, Ordering::Release);
        }
    });
    let marks = |telemetry: &Path| {
        let mut found = 0;
        frames_under(&telemetry.join("rollups"), &mut |_, body| {
            if matches!(body, Body::Mark(Mark::Day(day)) if *day == DAY1) {
                found += 1;
            }
        });
        found
    };
    let marks_before = marks(&run.telemetry());
    let job = purge_names(&run);
    assert!(held.load(Ordering::Acquire));
    // The early seal of step 3.8 covers part of the hour: the seal that ends it is not yet there.
    let hour = hour_of(run.flow().shared().clock.wall_ms());
    let ended = |telemetry: &Path| {
        seal_keys(telemetry)
            .iter()
            .any(|(at, hours, early)| !early && *at <= hour && hour < at + i64::from(*hours) * HOUR)
    };
    assert!(!ended(&run.telemetry()));
    send(&run, 100, 3, DAY1 + 10 * HOUR + 5_000);
    taken(&run);
    // The late rows show before the clock passes the end of the hour, so the close of the hour
    // counts them and takes the mark of their day. Else the mark waits for the close after it.
    step_shown(&run, Duration::from_secs(3_700));
    settled(&run);
    // A plain seal and mark need no hold of prune.lock, so they come while the backup holds it.
    assert!(ended(&run.telemetry()));
    assert!(marks(&run.telemetry()) > marks_before);
    mode.store(0, Ordering::Release);
    // Once the backup ends, the file still holds both.
    run.step(Duration::from_secs(5));
    settled(&run);
    assert!(ended(&run.telemetry()));
    assert!(marks(&run.telemetry()) > marks_before);
    assert_eq!(job.cursor.unwrap().number, number_of(month_of(NOW)));
    let keys = daily_name_keys(&run.telemetry());
    assert!(keys.is_empty(), "{keys:?}");
    assert!(stalled(&run).is_none(), "{:?}", stalled(&run));
}

/// The rewrite of a month file that grew past what the rollups wrote, at each of its tries: the
/// cursor stays, each try comes at the next tick, and the 10th stalls the job with its reason in
/// the health, the ticket still pending. Break: `Grew` never stalls.
#[test]
fn a_month_file_that_grows_at_each_try_stalls_the_job_at_10() {
    let run = with_daily(free());
    let tree = Tree::make(run.root.path(), "telemetry", free()).unwrap();
    let (year, month) = month_of(NOW);
    let path = month_of_now(&run);
    run.flow()
        .shared()
        .redaction_hooks
        .before_month
        .every(move || {
            let next = read_month(&tree, year, month).unwrap().unwrap().next_number;
            let frame = frame::write(next, &Body::Mark(Mark::Day(DAY1))).unwrap();
            let mut bytes = std::fs::read(&path).unwrap();
            bytes.extend_from_slice(&frame);
            std::fs::write(&path, bytes).unwrap();
        });
    let at = run.flow().shared().clock.wall_ms();
    let ticket = run
        .flow()
        .redact(Column::Name, true, "admin", at, PATIENCE)
        .unwrap();
    let grew = format!("the rewrite of a file that grew of month file {year}-{month:02}");
    step_until_job(&run, "the first try of the rewrite", |_| {
        tries_of(&run, &grew) > 0
    });
    let mut ticks = 0;
    let began = std::time::Instant::now();
    while stalled(&run).is_none() {
        assert!(began.elapsed() < PATIENCE, "no stall within {PATIENCE:?}");
        let tries = tries_of(&run, &grew);
        run.step(Duration::from_millis(100));
        ticks += 1;
        // The writer gets real time to act on the tick, so that a loaded machine does not let
        // the clock run ahead of its turns.
        let settle = std::time::Instant::now();
        while settle.elapsed() < Duration::from_millis(200)
            && stalled(&run).is_none()
            && tries_of(&run, &grew) == tries
        {
            std::thread::sleep(Duration::from_millis(2));
        }
    }
    assert_eq!(tries_of(&run, &grew), 10);
    let why = stalled(&run).unwrap();
    assert!(why.contains(&grew), "{why}");
    // Nine more tries a second apart take nine seconds of the clock, 90 ticks.
    assert!(ticks < 60, "{ticks} ticks");
    let job = job_file(&run).unwrap();
    assert!(
        job.cursor
            .is_none_or(|cursor| cursor.phase == Phase::Segments),
        "{job:?}"
    );
    assert!(run.flow().shared().lock().redaction.pending.holds(ticket));
}

/// A job file whose cursor is in the month files with the number 0, as a cut leaves it past the
/// segments, and a store with numbered segments up to the boundary: the start writes no segment
/// again, and each keeps its bytes and its file. Break: the walk of the segments takes the number
/// of the cursor in any phase.
#[test]
fn a_start_with_the_cursor_in_the_months_writes_no_segment_again() {
    let mut run = with_daily(free());
    let segments = sealed(&run);
    assert!(!segments.is_empty());
    let through = *segments.keys().max().unwrap();
    let files: Vec<(String, u64, Vec<u8>)> = segments
        .values()
        .map(|(path, _, _)| {
            let full = run.telemetry().join(path);
            let ino = std::fs::metadata(&full).unwrap().ino();
            (path.clone(), ino, std::fs::read(&full).unwrap())
        })
        .collect();
    assert!(run.stop());
    let job = Job {
        id: 7,
        started_at: NOW,
        requests: vec![Request {
            who: "admin".to_owned(),
            at: NOW,
            number: 0,
            column: Column::Name,
            purge: true,
        }],
        deleted: Vec::new(),
        boundary: Some(Boundary {
            line: run.ids_on_disk().into_iter().max().unwrap(),
            due: None,
            segment: through,
        }),
        cursor: Some(Cursor {
            phase: Phase::Months,
            number: 0,
            name_rows: 0,
            client_rows: 0,
        }),
        in_work: None,
        starts: 0,
        next: None,
        room: None,
        split: Vec::new(),
        gone: Vec::new(),
    };
    std::fs::write(run.telemetry().join(JOB_FILE), job_bytes(&job).unwrap()).unwrap();
    attach_again(&mut run);
    let checked = Arc::new(AtomicBool::new(false));
    run.start(free());
    run.flow().shared().redaction_hooks.before_check.set({
        let checked = Arc::clone(&checked);
        move || checked.store(true, Ordering::Release)
    });
    run.until_started();
    step_until_job(&run, "the end of step 4", |job| months_done(&run, job));
    assert!(
        !checked.load(Ordering::Acquire),
        "a segment was written again"
    );
    for (path, ino, bytes) in &files {
        let full = run.telemetry().join(path);
        assert_eq!(std::fs::metadata(&full).unwrap().ino(), *ino, "{path}");
        assert_eq!(&std::fs::read(&full).unwrap(), bytes, "{path}");
    }
    let keys = daily_name_keys(&run.telemetry());
    assert!(keys.is_empty(), "{keys:?}");
}
