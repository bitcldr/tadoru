//! The rule of tries of a redaction after its seal: the boundary, with the open of the next
//! segment, and the close of step 3.8. Each operation counts its own failed tries, and only its
//! own success clears the count. The job stalls at 60 tries in a row, or at once for an error
//! that no try clears. A backup that holds the lock is no failure, also for the repair of a month
//! file in the close.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU8, AtomicUsize, Ordering};
use std::time::Duration;

use rustix::io::Errno;

use super::fault_tests::{after_step_2, failures, fired, job_file, step_until_job, synced};
use super::step_one_tests::{as_root, later_segment, unreadable_month};
use crate::durable::{Step, Tree};
use crate::flow::testing::{HOUR, NOW, PATIENCE, Run, free, send, taken, until};
use crate::keep_out::{Hold, KeepBackupsOut};
use crate::{Column, StoreError};

/// The path of the job file in work, below the base of the recorder.
const JOB_NEW: &str = "telemetry/redaction.pending.new";

/// The path of the second segment of the day of [`NOW`], below the base of the recorder.
const SECOND: &str = "telemetry/log/2026/12/03/002.seg";

/// The tries of an operation at which the job stalls.
const TRIES: usize = 60;

/// The boundary, as the tries name it.
const BOUNDARY: &str = "the write of the boundary";

/// The numbers of the sealed segments of the store of `run`.
fn sealed_numbers(run: &Run) -> Vec<u64> {
    let tree = Tree::make(run.root.path(), "telemetry", free()).unwrap();
    crate::segment::survey(&tree)
        .unwrap()
        .iter()
        .filter(|known| known.shape == crate::segment::Shape::Sealed)
        .filter_map(|known| known.number)
        .collect()
}

/// Set the mode of the folder at `path` to `mode`, and give the mode that it had.
fn set_mode(path: &std::path::Path, mode: u32) -> u32 {
    use std::os::unix::fs::PermissionsExt;
    let was = std::fs::metadata(path).unwrap().permissions().mode() & 0o7777;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
    was
}

/// A run with 20 rows synced and a request of the names whose job waits in its step 2, with
/// the epoch that holds it there. `keep_out` is the lock of the run.
fn held_in_step_2(keep_out: Arc<dyn KeepBackupsOut>) -> (Run, u64) {
    let mut run = Run::new();
    run.start(keep_out);
    run.until_started();
    send(&run, 0, 20, NOW);
    taken(&run);
    synced(&run);
    let epoch = run.flow().shared().enter_epoch();
    run.flow()
        .redact(Column::Name, false, "admin", NOW, PATIENCE)
        .unwrap();
    until("step 2", || after_step_2(&run));
    (run, epoch)
}

/// Step the clock by a tenth of a second until `holds`.
fn tick_until(run: &Run, what: &str, holds: impl Fn() -> bool) {
    let began = std::time::Instant::now();
    while !holds() {
        assert!(
            began.elapsed() < PATIENCE,
            "{what}: not within {PATIENCE:?}"
        );
        run.step(Duration::from_millis(100));
        std::thread::sleep(Duration::from_millis(2));
    }
}

/// Step the clock by `by`, and wait until the writer ended its whole turn at the new time.
fn step_turn(run: &Run, by: Duration) {
    run.step(by);
    let now = run.clock.mono();
    until("the turn of the writer at the step", || {
        run.clock.writer_waits() >= now
    });
}

/// [`tick_until`] in turn with the writer: each tenth of a second ends its turn before the look,
/// so the look sees a try at the tick of its second, and the clock never runs past it.
fn turns_until(run: &Run, what: &str, holds: impl Fn() -> bool) {
    let began = std::time::Instant::now();
    while !holds() {
        assert!(
            began.elapsed() < PATIENCE,
            "{what}: not within {PATIENCE:?}"
        );
        step_turn(run, Duration::from_millis(100));
    }
}

/// Why the job stalled, where it did.
fn stalled(run: &Run) -> Option<String> {
    run.flow().health().redaction_stopped
}

/// The failed tries of the operation `what` that the job counted so far.
fn tries_of(run: &Run, what: &str) -> usize {
    run.flow()
        .shared()
        .redaction_hooks
        .tries
        .lock()
        .unwrap()
        .iter()
        .filter(|of| of.as_str() == what)
        .count()
}

/// The boundary write fails 60 times. The tries come a second apart, never at each tick, and the
/// 60th stalls the job with the reason in the health. No try comes after it, and the lock is
/// free. A request then goes to the next job, and a start goes on from step 1 and seals a
/// segment of its own. Breaks: never stall, try at each tick, clear "after step 2" at the stall,
/// and a start adopts the newest sealed segment as the boundary.
#[test]
fn the_boundary_write_stalls_after_60_tries_a_second_apart() {
    let keep_out = crate::rollup::bench::once();
    let (mut run, epoch) = held_in_step_2(Arc::clone(&keep_out));
    for _ in 0..TRIES {
        run.recorder.fail(Step::Write, JOB_NEW, Errno::NOSPC);
    }
    run.flow().shared().leave_epoch(epoch);
    // Each step ends the turn of the writer before the look: a busy writer that fell behind
    // the ticks let the clock pass the second of the next try, which then came in the 900 ms.
    turns_until(&run, "the first failed try", || {
        failures(&run, Step::Write, JOB_NEW) == 1
    });
    for tried in 1..TRIES {
        step_turn(&run, Duration::from_millis(900));
        assert_eq!(
            failures(&run, Step::Write, JOB_NEW),
            tried,
            "a try before its second"
        );
        assert!(stalled(&run).is_none(), "a stall at {tried} tries");
        turns_until(&run, "the next try", || {
            failures(&run, Step::Write, JOB_NEW) == tried + 1
        });
    }
    until("the stall", || stalled(&run).is_some());
    let why = stalled(&run).unwrap();
    assert!(
        why.contains("the write of the boundary") && why.contains("60 tries"),
        "{why}"
    );
    run.step(Duration::from_secs(5));
    assert!(
        job_file(&run).unwrap().boundary.is_none(),
        "a try after the stall"
    );
    assert!(after_step_2(&run));
    until("the lock is free", || {
        keep_out.try_hold().is_ok_and(|hold| hold.is_some())
    });
    run.flow()
        .redact(Column::Name, false, "other", NOW, PATIENCE)
        .unwrap();
    let job = job_file(&run).unwrap();
    assert!(
        job.next
            .as_ref()
            .is_some_and(|next| next.requests.len() == 1),
        "{job:?}"
    );
    assert_eq!(run.flow().snapshot().segment(), Some(2));
    assert!(run.stop());
    run.start(free());
    run.until_started();
    let job = step_until_job(&run, "the boundary of the start", |job| {
        job.boundary.is_some()
    });
    // The start seals the segment that it goes on with: it adopts none that the first run sealed.
    let boundary = job.boundary.unwrap();
    assert!(boundary.segment >= 2, "{boundary:?}");
    assert!(sealed_numbers(&run).contains(&boundary.segment));
}

/// The open of the next segment fails after the seal, at each try: it counts as a try of the
/// boundary, so the job stalls at 60 tries. Segment 1 is the one sealed segment of the run.
/// Breaks: the open does not count, and a failed open is lasting.
#[test]
fn a_failed_open_after_the_seal_stalls_the_job() {
    let (run, epoch) = held_in_step_2(free());
    for _ in 0..400 {
        run.recorder.fail(Step::Create, SECOND, Errno::IO);
    }
    run.flow().shared().leave_epoch(epoch);
    run.step_until("the stall", Duration::from_secs(120), |_| {
        stalled(&run).is_some()
    });
    let why = stalled(&run).unwrap();
    assert!(why.contains("the open of the next segment"), "{why}");
    assert_eq!(tries_of(&run, BOUNDARY), TRIES);
    assert!(job_file(&run).unwrap().boundary.is_none());
    assert!(!run.telemetry().join("log/2026/12/03/002.seg").exists());
    assert_eq!(sealed_numbers(&run), [1]);
}

/// The open of the next segment fails once after the seal, then meets a day folder that other
/// users can write: the job stalls at that try. The folder is then repaired, and the job stays
/// stalled with no boundary. Break: an untrusted folder at the open counts one try.
#[test]
fn an_untrusted_folder_at_the_open_stalls_the_job_at_once() {
    let (run, epoch) = held_in_step_2(free());
    // The open in the seal fails, and so does the first open of the job: one try counts.
    run.recorder.fail(Step::Create, SECOND, Errno::IO);
    run.recorder.fail(Step::Create, SECOND, Errno::IO);
    run.flow().shared().leave_epoch(epoch);
    tick_until(&run, "the first failed try", || {
        tries_of(&run, BOUNDARY) == 1
    });
    let day = run.telemetry().join("log/2026/12/03");
    let was = set_mode(&day, 0o777);
    tick_until(&run, "the second try", || tries_of(&run, BOUNDARY) == 2);
    set_mode(&day, was);
    for _ in 0..50 {
        run.step(Duration::from_millis(100));
        std::thread::sleep(Duration::from_millis(5));
    }
    let why = stalled(&run).expect("the job goes on after the repair");
    assert!(
        why.contains("the open of the next segment") && why.contains("after 2 tries"),
        "{why}"
    );
    assert_eq!(tries_of(&run, BOUNDARY), 2);
    assert!(job_file(&run).unwrap().boundary.is_none());
    assert!(!run.telemetry().join("log/2026/12/03/002.seg").exists());
}

/// The open of the next segment after the seal fails with a head that no try can write: the
/// writes stop at once, with no try counted, and the lock is free. Break: such a fault counts as
/// a try.
#[test]
fn a_stop_from_the_open_after_the_seal_stops_the_writes() {
    let keep_out = crate::rollup::bench::once();
    let (run, epoch) = held_in_step_2(Arc::clone(&keep_out));
    // The open in the seal fails, then the head of the open of the job fails twice.
    run.recorder.fail(Step::Create, SECOND, Errno::IO);
    run.recorder.fail(Step::Write, SECOND, Errno::IO);
    run.recorder.fail(Step::Write, SECOND, Errno::IO);
    run.flow().shared().leave_epoch(epoch);
    run.step_until("the stop of the writes", Duration::from_secs(10), |flow| {
        flow.health().writes_stopped.is_some()
    });
    assert_eq!(tries_of(&run, "the write of the boundary"), 0);
    until("the lock is free", || {
        keep_out.try_hold().is_ok_and(|hold| hold.is_some())
    });
}

/// The boundary write fails 30 times, a request then writes the job file, and 30 more fail: the
/// job stalls at 60. Break: a write of the job file by a request resets the count.
#[test]
fn a_request_between_failed_boundary_writes_resets_no_count() {
    let (run, epoch) = held_in_step_2(free());
    for _ in 0..30 {
        run.recorder.fail(Step::Write, JOB_NEW, Errno::NOSPC);
    }
    run.flow().shared().leave_epoch(epoch);
    run.step_until("30 failed tries", Duration::from_secs(60), |_| {
        failures(&run, Step::Write, JOB_NEW) == 30
    });
    run.flow()
        .redact(Column::Name, false, "other", NOW, PATIENCE)
        .unwrap();
    assert!(job_file(&run).unwrap().next.is_some());
    for _ in 0..30 {
        run.recorder.fail(Step::Write, JOB_NEW, Errno::NOSPC);
    }
    run.step_until("the stall", Duration::from_secs(60), |_| {
        stalled(&run).is_some()
    });
    assert_eq!(failures(&run, Step::Write, JOB_NEW), 60);
    assert!(job_file(&run).unwrap().boundary.is_none());
}

/// Step 3 goes back at each try before its seal, as the bound of the log is 0 bytes, so the job
/// file never fits. Between the tries the intake runs: rows that come meanwhile are taken,
/// and no segment is sealed. Break: step 3 goes back with the intake paused.
#[test]
fn step_3_that_goes_back_lets_the_intake_go() {
    let (run, epoch) = held_in_step_2(free());
    let account = Arc::clone(run.account.as_ref().unwrap());
    // A room of 16 KiB fits the job file and the trailer of 20 rows, so step 3 could seal. A
    // bound at the usage of now could fit them later too, once a charge of a file in work goes.
    account.set_policy(crate::retention::Policy {
        limit: 0,
        target: 0,
        max_segments: crate::retention::MAX_SEGMENTS,
    });
    let shared = Arc::clone(run.flow().shared());
    shared.leave_epoch(epoch);
    tick_until(&run, "the pause", || shared.lock().pause.asked);
    for _ in 0..10 {
        run.step(Duration::from_millis(100));
        std::thread::sleep(Duration::from_millis(5));
    }
    send(&run, 20, 3, NOW + 2_000);
    tick_until(&run, "the intake took the rows", || {
        shared.queued.load(Ordering::Acquire) == 0
            && shared.handled.load(Ordering::Acquire) == shared.sent.load(Ordering::Acquire)
    });
    assert!(job_file(&run).unwrap().boundary.is_none());
    assert!(stalled(&run).is_none());
    assert_eq!(sealed_numbers(&run), [] as [u64; 0]);
    assert_eq!(run.flow().snapshot().segment(), Some(1));
}

/// The day folder can be written by other users when step 3 seals, so the open of the next
/// segment in the seal meets an error that no try clears. The folder is repaired right after the
/// seal, before any other open: the job stalls at once from that first error, and stays stalled
/// with no boundary. Break: the seal drops the kind of the error of its open, and the boundary
/// opens again.
#[test]
fn an_untrusted_folder_at_the_open_in_the_seal_stalls_the_job_at_once() {
    let (run, epoch) = held_in_step_2(free());
    let day = run.telemetry().join("log/2026/12/03");
    let was = Arc::new(std::sync::Mutex::new(None));
    let hooks = &run.flow().shared().redaction_hooks;
    hooks.in_step_three.set({
        let (day, was) = (day.clone(), Arc::clone(&was));
        move || *was.lock().unwrap() = Some(set_mode(&day, 0o777))
    });
    hooks.after_seal.set({
        let (day, was) = (day.clone(), Arc::clone(&was));
        move || {
            if let Some(mode) = *was.lock().unwrap() {
                set_mode(&day, mode);
            }
        }
    });
    run.flow().shared().leave_epoch(epoch);
    tick_until(&run, "the stall", || stalled(&run).is_some());
    let why = stalled(&run).unwrap();
    assert!(
        why.contains("the open of the next segment") && why.contains("after 1 tries"),
        "{why}"
    );
    for _ in 0..50 {
        run.step(Duration::from_millis(100));
        std::thread::sleep(Duration::from_millis(5));
    }
    assert!(stalled(&run).is_some());
    assert_eq!(tries_of(&run, BOUNDARY), 1);
    assert!(job_file(&run).unwrap().boundary.is_none());
    assert!(!run.telemetry().join("log/2026/12/03/002.seg").exists());
    assert_eq!(sealed_numbers(&run), [1]);
}

/// The path of the month file of [`NOW`], below the base of the recorder.
fn month_of_now() -> String {
    let (year, month) = crate::rollup::month_of(NOW);
    format!("telemetry/{}", crate::rollup::month_path(year, month))
}

/// Step the clock a minute, and wait until the writer ended its whole turn at the new time. A
/// pause of a fixed length let a busy writer fall behind the clock: a try of a minute then came
/// after the look of the test, or not at all, and a count of tries in minutes fell short.
fn minute(run: &Run) {
    run.step(Duration::from_secs(60));
    let now = run.clock.mono();
    until("the turn of the writer at the minute", || {
        run.clock.writer_waits() >= now
    });
}

/// Step the clock a minute at a time until `holds`, for `most` minutes. `each` runs before each
/// look.
fn minutes_until(
    run: &Run,
    what: &str,
    most: u32,
    mut each: impl FnMut(),
    holds: impl Fn() -> bool,
) {
    for _ in 0..most {
        each();
        if holds() {
            return;
        }
        minute(run);
    }
    assert!(holds(), "{what}: not within {most} minutes");
}

/// Step the clock a minute at a time, `count` times.
fn minutes(run: &Run, count: u32) {
    for _ in 0..count {
        minute(run);
    }
}

/// The write of the month file of [`NOW`] fails while `more` says so: one fault stands at each
/// look, so each try of the seal fails. `before` is the count of the faults on that file that the
/// test put in before: a new fault goes in only once each fault so far fired, in whichever order
/// the job and the test run.
fn month_fails<'a>(run: &'a Run, before: usize, more: impl Fn() -> bool + 'a) -> impl FnMut() + 'a {
    let month = month_of_now();
    let mut injected = before;
    move || {
        if failures(run, Step::Write, &month) == injected && more() {
            run.recorder.fail(Step::Write, &month, Errno::NOSPC);
            injected += 1;
        }
    }
}

/// The close of the hour of the boundary, as the tries name it.
const CLOSE: &str = "the close of the hour of the boundary";

/// The boundary write fails 30 times, then works. The seal of the close of step 3.8 then waits
/// for 40 tries of the job, and then works: no stall, and the hour is sealed. Break: one counter
/// for all operations, which no success resets.
#[test]
fn two_operations_count_their_tries_apart() {
    two_operations(false);
}

/// [`two_operations_count_their_tries_apart`], where the fault of the early seal fires before the
/// first look of the helper that puts in the faults of the close. Break: the helper counts the
/// faults that fired against its own faults alone.
#[test]
fn two_operations_count_their_tries_apart_when_the_early_fault_fires_first() {
    two_operations(true);
}

/// The test of two operations, with the fault of the early seal fired before the helper starts
/// where `early_first`.
fn two_operations(early_first: bool) {
    let (run, epoch) = held_in_step_2(free());
    for _ in 0..30 {
        run.recorder.fail(Step::Write, JOB_NEW, Errno::NOSPC);
    }
    let month = month_of_now();
    // The early seal fails first, so the close waits once the boundary is written.
    run.recorder.fail(Step::Write, &month, Errno::NOSPC);
    run.flow().shared().leave_epoch(epoch);
    let job = step_until_job(&run, "the boundary", |job| job.boundary.is_some());
    assert_eq!(failures(&run, Step::Write, JOB_NEW), 30);
    let due = job.boundary.unwrap().due.unwrap();
    // The fault of the early seal can fire before or after the first look of the helper.
    if early_first {
        minutes_until(
            &run,
            "the early fault",
            10,
            || {},
            || failures(&run, Step::Write, &month) == 1,
        );
    }
    let each = month_fails(&run, 1, || tries_of(&run, CLOSE) < 40);
    minutes_until(&run, "40 tries of the close", 200, each, || {
        tries_of(&run, CLOSE) >= 40
    });
    minutes_until(
        &run,
        "the seal of the hour",
        10,
        || {},
        || super::fault_tests::seal_of(&run.telemetry(), due.hour),
    );
    assert!(stalled(&run).is_none(), "{:?}", stalled(&run));
}

/// The seal of the close of step 3.8 waits at each try: the job stalls at 60 tries, one at each
/// time the seal goes again, with the reason in the health. Break: step 3.8 looks later with no
/// count.
#[test]
fn a_close_whose_seal_waits_at_each_try_stalls_the_job() {
    let (run, epoch) = held_in_step_2(free());
    let month = month_of_now();
    run.recorder.fail(Step::Write, &month, Errno::NOSPC);
    run.flow().shared().leave_epoch(epoch);
    step_until_job(&run, "the boundary", |job| job.boundary.is_some());
    let each = month_fails(&run, 1, || true);
    minutes_until(&run, "the stall", 200, each, || stalled(&run).is_some());
    let why = stalled(&run).unwrap();
    assert!(why.contains(CLOSE) && why.contains("60 tries"), "{why}");
    assert_eq!(tries_of(&run, CLOSE), TRIES);
}

/// Put eight early seals into the month file of [`NOW`], one in each of the first eight hours
/// of its day, each before the seal that ends its hour: the day has no early seal left.
fn share_used(run: &Run) {
    let tree = crate::durable::Tree::make(run.root.path(), "telemetry", free()).unwrap();
    let day = NOW.div_euclid(24 * HOUR) * 24 * HOUR;
    let (year, month) = crate::rollup::month_of(NOW);
    let found = crate::rollup::read_month(&tree, year, month).unwrap();
    let mut file = crate::rollup::MonthFile::open(&tree, year, month, found.as_ref()).unwrap();
    for n in 0..i64::from(crate::rollup::EARLY_SEALS_A_DAY) {
        for early in [true, false] {
            let seal = crate::frame::Seal {
                hour: day + n * HOUR,
                hours: 1,
                counters: crate::frame::Counters::default(),
                devices: 0,
                percentiles: None,
                devices_estimated: false,
                times_estimated: false,
                early,
                purged: false,
                sampling: crate::frame::Sampling::default(),
                origin: None,
                early_parts: u8::from(!early),
                lists: None,
                covers: None,
                corrections: Vec::new(),
            };
            file.append(&crate::frame::Body::Seal(Box::new(seal)))
                .unwrap();
        }
    }
    file.sync().unwrap();
}

/// The early seal of the close of step 3.8 fails once, then meets a folder of the month files
/// that other users can write: the job stalls at that try. The folder is then repaired, and the
/// job stays stalled, also once the writer seals the hour. Break: an untrusted folder at the close
/// counts one try.
#[test]
fn an_untrusted_folder_at_the_close_stalls_the_job_at_once() {
    let (run, epoch) = held_in_step_2(free());
    let month = month_of_now();
    run.recorder.fail(Step::Write, &month, Errno::NOSPC);
    run.flow().shared().leave_epoch(epoch);
    let job = step_until_job(&run, "the boundary", |job| job.boundary.is_some());
    let due = job.boundary.unwrap().due.unwrap();
    tick_until(&run, "the first failed try", || tries_of(&run, CLOSE) == 1);
    let folder = run.telemetry().join(crate::rollup::MONTH_FOLDER);
    let was = set_mode(&folder, 0o777);
    minutes_until(
        &run,
        "the second try",
        5,
        || {},
        || tries_of(&run, CLOSE) == 2,
    );
    set_mode(&folder, was);
    minutes(&run, 5);
    let why = stalled(&run).expect("the job goes on after the repair");
    assert!(
        why.contains(CLOSE) && why.contains("after 2 tries"),
        "{why}"
    );
    assert_eq!(tries_of(&run, CLOSE), 2);
    minutes_until(
        &run,
        "the seal of the hour by the writer",
        5,
        || {},
        || super::fault_tests::seal_of(&run.telemetry(), due.hour),
    );
    minutes(&run, 2);
    assert!(stalled(&run).is_some());
    assert_eq!(tries_of(&run, CLOSE), 2);
}

/// The day of the job has no early seal left. The job seals in the hour after [`NOW`], with one
/// question of that hour below its line. Its close of step 3.8 waits for the end of that hour
/// with no count. The ordinary close of the hour then waits at each try past its end: the job
/// stalls at 60 tries. Break: the check of the share comes before the count.
#[test]
fn a_close_with_no_share_that_waits_past_its_hour_stalls_the_job() {
    let mut run = Run::new();
    share_used(&run);
    super::fault_tests::attach_again(&mut run);
    run.start(free());
    run.until_started();
    send(&run, 0, 20, NOW);
    taken(&run);
    synced(&run);
    let shared = Arc::clone(run.flow().shared());
    let epoch = shared.enter_epoch();
    run.flow()
        .redact(Column::Name, false, "admin", NOW, PATIENCE)
        .unwrap();
    until("step 2", || after_step_2(&run));
    run.step(Duration::from_secs(3_600));
    run.step_until("the close of the hour", Duration::from_secs(120), |_| {
        super::fault_tests::seal_of(&run.telemetry(), NOW)
    });
    // One question of the next hour is in the hand of the intake when the job asks its pause.
    let go = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let release = super::fault_tests::Release(Arc::clone(&go));
    shared.in_take.set({
        let go = Arc::clone(&go);
        move || {
            let deadline = std::time::Instant::now() + PATIENCE;
            while !go.load(Ordering::Acquire) && std::time::Instant::now() < deadline {
                std::thread::sleep(Duration::from_millis(2));
            }
        }
    });
    send(&run, 20, 1, NOW + HOUR + 1_000);
    shared.leave_epoch(epoch);
    tick_until(&run, "the pause", || shared.lock().pause.asked);
    drop(release);
    let job = step_until_job(&run, "the boundary", |job| job.boundary.is_some());
    assert_eq!(
        job.boundary.unwrap().due.map(|due| due.hour),
        Some(NOW + HOUR)
    );
    run.step(Duration::from_secs(600));
    std::thread::sleep(Duration::from_millis(50));
    assert_eq!(
        tries_of(&run, CLOSE),
        0,
        "a count before the end of the hour"
    );
    assert!(stalled(&run).is_none());
    let each = month_fails(&run, 0, || true);
    minutes_until(&run, "the stall", 200, each, || stalled(&run).is_some());
    assert_eq!(tries_of(&run, CLOSE), TRIES);
}

/// A lock whose mode is free, held by a backup, or failed, as `mode` says: 0, 1 or 2.
pub(super) fn moded(mode: Arc<AtomicU8>) -> Arc<dyn KeepBackupsOut> {
    Arc::new(move || match mode.load(Ordering::Acquire) {
        0 => Ok(Some(Box::new(()) as Hold)),
        1 => Ok(None),
        _ => Err(StoreError::Unopenable {
            path: PathBuf::from("prune.lock"),
            problem: "does not open, as a test makes it".to_owned(),
        }),
    })
}

/// After the seal, the boundary write fails once. A backup then holds the lock for two minutes:
/// no try counts, and no stall comes. The lock then fails at each try: the job stalls at 60.
/// Breaks: a lock that fails counts as busy, and busy counts.
#[test]
fn a_lock_that_fails_stalls_the_job_and_a_backup_does_not() {
    let mode = Arc::new(AtomicU8::new(0));
    let (run, epoch) = held_in_step_2(moded(Arc::clone(&mode)));
    run.recorder.fail(Step::Write, JOB_NEW, Errno::NOSPC);
    run.flow().shared().leave_epoch(epoch);
    tick_until(&run, "the failed boundary write", || {
        fired(&run, Step::Write, JOB_NEW)
    });
    mode.store(1, Ordering::Release);
    run.step(Duration::from_secs(120));
    std::thread::sleep(Duration::from_millis(50));
    assert!(stalled(&run).is_none(), "{:?}", stalled(&run));
    assert_eq!(tries_of(&run, "the write of the boundary"), 1);
    assert!(job_file(&run).unwrap().boundary.is_none());
    mode.store(2, Ordering::Release);
    run.step_until("the stall", Duration::from_secs(90), |_| {
        stalled(&run).is_some()
    });
    let why = stalled(&run).unwrap();
    assert!(why.contains("the hold of the backups"), "{why}");
}

/// A lock that a backup holds while `held` says so, which counts the takes that found it held.
fn behind(held: Arc<AtomicU8>, looks: Arc<AtomicUsize>) -> Arc<dyn KeepBackupsOut> {
    Arc::new(move || match held.load(Ordering::Acquire) {
        0 => Ok(Some(Box::new(()) as Hold)),
        _ => {
            looks.fetch_add(1, Ordering::AcqRel);
            Ok(None)
        }
    })
}

/// A month file with a torn tail that no start opened. After the boundary, a backup holds the
/// lock for 70 minutes, so the early seal of step 3.8 cannot repair the file, past 60 tries of the
/// close. No try counts and no stall comes. Once the backup ends, the file is repaired, the hour
/// of the boundary is sealed, and the job goes on. Break: a seal that waits for a backup counts a
/// try.
#[test]
fn a_month_repair_behind_a_backup_counts_no_try() {
    let mut run = Run::new();
    run.start(free());
    run.until_started();
    send(&run, 0, 5, NOW + 1_000);
    run.step(Duration::from_secs(3_600));
    run.step_until("the seal of the hour", Duration::from_secs(600), |_| {
        super::fault_tests::seal_of(&run.telemetry(), NOW)
    });
    assert!(run.stop());
    let path = run.root.path().join(month_of_now());
    let mut bytes = std::fs::read(&path).unwrap();
    let gap = crate::frame::Gap {
        from_at: NOW,
        to_at: NOW + 1_000,
        rows: Some(1),
        cause: crate::frame::GapCause::Dropped,
    };
    let next = crate::frame::write(900, &crate::frame::Body::Gap(gap)).unwrap();
    bytes.extend_from_slice(&next[..next.len() / 2]);
    std::fs::write(&path, &bytes).unwrap();
    let held = Arc::new(AtomicU8::new(0));
    let looks = Arc::new(AtomicUsize::new(0));
    run.start(behind(Arc::clone(&held), Arc::clone(&looks)));
    run.until_started();
    send(&run, 10, 3, NOW + HOUR + 1_000);
    taken(&run);
    run.flow().shared().redaction_hooks.after_boundary.set({
        let held = Arc::clone(&held);
        move || held.store(1, Ordering::Release)
    });
    run.flow()
        .redact(Column::Name, false, "admin", NOW, PATIENCE)
        .unwrap();
    let job = step_until_job(&run, "the boundary", |job| job.boundary.is_some());
    let due = job.boundary.unwrap().due.unwrap();
    for minute in 0..70 {
        minutes(&run, 1);
        assert!(stalled(&run).is_none(), "a stall at {minute} minutes");
    }
    assert!(looks.load(Ordering::Acquire) > TRIES, "{looks:?}");
    assert_eq!(tries_of(&run, CLOSE), 0);
    assert_eq!(
        std::fs::read(&path).unwrap(),
        bytes,
        "a repair under a backup"
    );
    held.store(0, Ordering::Release);
    minutes_until(
        &run,
        "the seal of the hour of the boundary",
        5,
        || {},
        || super::fault_tests::seal_of(&run.telemetry(), due.hour),
    );
    assert_ne!(std::fs::read(&path).unwrap(), bytes, "no repair");
    assert!(stalled(&run).is_none(), "{:?}", stalled(&run));
    assert_eq!(tries_of(&run, CLOSE), 0);
    let health = run.flow().health();
    assert_eq!(
        (health.writes_stopped, health.rollups_stopped),
        (None, None)
    );
}

/// The job stalls at its boundary while it owes a start of the rollups, which step 1 owes after
/// it deleted a segment of a later version. The month files read again after the stall: the
/// stalled job never starts the rollups, so no purge takes frames past the line. Break: the
/// owed start runs in a stalled job.
#[test]
fn a_stalled_job_never_runs_the_owed_start() {
    if as_root() {
        return;
    }
    let mut run = Run::started();
    later_segment(&mut run);
    run.start(free());
    run.until_started();
    let month = unreadable_month(&run);
    let shared = Arc::clone(run.flow().shared());
    let epoch = shared.enter_epoch();
    run.flow()
        .redact(Column::Name, true, "admin", NOW, PATIENCE)
        .unwrap();
    run.step_until("step 2", Duration::from_secs(10), |_| after_step_2(&run));
    for _ in 0..TRIES {
        run.recorder.fail(Step::Write, JOB_NEW, Errno::NOSPC);
    }
    shared.leave_epoch(epoch);
    run.step_until("the stall", Duration::from_secs(120), |_| {
        stalled(&run).is_some()
    });
    let starts = shared.redaction_hooks.owed_starts.lock().unwrap().len();
    std::fs::remove_file(&month).unwrap();
    run.step(Duration::from_secs(10));
    std::thread::sleep(Duration::from_millis(100));
    assert!(run.flow().health().rollups_stopped.is_some());
    assert_eq!(
        shared.redaction_hooks.owed_starts.lock().unwrap().len(),
        starts
    );
}

/// The sync of the folder fails after the rename of the boundary, at its second try: the root
/// stops, and the job stalls at that first error of the sync, with its reason. A start on each crash image after it goes on
/// from the job file of that image: past step 2 where the boundary is on the disk, else from
/// step 1, which seals again. Break: a sync of a folder that failed counts as a try.
#[test]
fn a_failed_sync_of_the_folder_stalls_the_job_at_once() {
    let (run, epoch) = held_in_step_2(free());
    // The first boundary write fails, so the folder sync of the next try is the one of the
    // boundary: the seal syncs the folder of the store too.
    run.recorder.fail(Step::Write, JOB_NEW, Errno::NOSPC);
    run.flow().shared().leave_epoch(epoch);
    tick_until(&run, "the failed boundary write", || {
        fired(&run, Step::Write, JOB_NEW)
    });
    let from = run.recorder.mark();
    run.recorder.fail(Step::Sync, "telemetry", Errno::IO);
    for _ in 0..100 {
        if stalled(&run).is_some() {
            break;
        }
        run.step(Duration::from_millis(100));
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(stalled(&run).is_some(), "{:#?}", run.recorder.lines(from));
    assert!(fired(&run, Step::Sync, "telemetry"));
    let why = stalled(&run).unwrap();
    assert!(
        why.contains("after 2 tries") && why.contains("fsync of"),
        "{why}"
    );
    assert!(!why.contains("until a restart"), "{why}");
    let mut seen = std::collections::BTreeSet::new();
    let mut boundaries = std::collections::BTreeSet::new();
    run.recorder.each_image(from, &mut |image| {
        let job = image
            .file(&format!("telemetry/{}", super::JOB_FILE))
            .map(<[u8]>::to_vec);
        if !seen.insert(job.clone()) {
            return;
        }
        let Some(bytes) = job else {
            return;
        };
        let super::Found::Job(job) = super::job_of(&bytes) else {
            panic!("a job file that does not read in {}", image.describe());
        };
        boundaries.insert(job.boundary.is_some());
        let mut again = Run::new();
        image.write_to(again.root.path()).unwrap();
        super::fault_tests::attach_again(&mut again);
        again.start(free());
        again.until_started();
        match job.boundary {
            Some(boundary) => {
                assert!(after_step_2(&again));
                let on_disk = job_file(&again).unwrap();
                assert_eq!(on_disk.boundary, Some(boundary));
            }
            None => {
                step_until_job(&again, "the boundary of the start", |job| {
                    job.boundary.is_some()
                });
            }
        }
    });
    assert_eq!(boundaries.len(), 2, "{boundaries:?}");
}

/// A request whose write of the job file fails gets its refusal, and leaves memory as it was:
/// no ticket of it in the pending tickets, also for a request to the next job. The same request
/// then writes, and gets its ticket. Breaks: memory takes the request before its write, and a
/// request adds to the next job before its write.
#[test]
fn a_request_whose_write_fails_leaves_no_trace() {
    let (run, epoch) = held_in_step_2(free());
    let before = run.flow().shared().lock().redaction.pending.clone();
    run.recorder.fail(Step::Write, JOB_NEW, Errno::NOSPC);
    let refused = run
        .flow()
        .redact(Column::Name, false, "other", NOW, PATIENCE);
    assert!(refused.is_err(), "{refused:?}");
    assert_eq!(run.flow().shared().lock().redaction.pending, before);
    assert!(job_file(&run).unwrap().next.is_none());
    let ticket = run
        .flow()
        .redact(Column::Name, false, "other", NOW, PATIENCE)
        .unwrap();
    let job = job_file(&run).unwrap();
    assert_eq!(job.next.map(|next| next.id), Some(ticket.job));
    run.flow().shared().leave_epoch(epoch);
}

/// A request gets its ticket. The disk then fills past the room that a new request asks, and the
/// same request comes again: it gets the same ticket, as the match comes before the check of the
/// room. Break: the match comes after the check of the room.
#[test]
fn a_request_again_on_a_full_disk_gets_its_ticket() {
    let (run, epoch) = held_in_step_2(free());
    let first = run
        .flow()
        .redact(Column::Name, false, "other", NOW, PATIENCE)
        .unwrap();
    let account = Arc::clone(run.account.as_ref().unwrap());
    account.set_policy(super::fault_tests::tight(&run));
    let again = run
        .flow()
        .redact(Column::Name, false, "other", NOW, PATIENCE)
        .unwrap();
    assert_eq!(again, first);
    let refused = run
        .flow()
        .redact(Column::Name, false, "third", NOW, PATIENCE);
    assert!(refused.is_err(), "{refused:?}");
    run.flow().shared().leave_epoch(epoch);
}
