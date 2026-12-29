//! The faults of a redaction, up to its step 3.8: no room for the seal, a failed boundary write, a
//! request whose caller gives up at the hold or past "written", the wakes that a job waits for,
//! a cut in step 1, the files that no build can clear, the purge of a start after a cut, the count
//! of the starts, a job file that cannot be read, and the `Debug` of the reads and the stats.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use rustix::io::Errno;

use super::{Found, JOB_FILE, RedactError, job_of};
use crate::durable::{Step, Tree};
use crate::flow::clock::{Clock, Manual};
use crate::flow::shared::Shared;
use crate::flow::testing::{HOUR, NOW, PATIENCE, Run, free, send, shown, step_shown, taken, until};
use crate::frame::{self, Before, Body, DELETED_BYTES, Job};
use crate::retention::{MAX_SEGMENTS, Policy};
use crate::segment::{Shape, survey};
use crate::testing::facts;
use crate::{Column, Privacy, QueryRow, Source};

/// The path of the job file below the base of the recorder, and of its file in work.
const JOB_NEW: &str = "telemetry/redaction.pending.new";

/// Attach a new recorder to `run`, so that it knows by its path each folder that the test made
/// since [`Run::new`].
pub(super) fn attach_again(run: &mut Run) {
    run.recorder = crate::durable::hooks::Recorder::attach(run.root.path());
}

/// The faults of `step` on `path` that fired in `run`.
pub(super) fn failures(run: &Run, step: Step, path: &str) -> usize {
    let failed = format!("{step} {path} failed");
    run.recorder
        .lines(0)
        .iter()
        .filter(|line| **line == failed)
        .count()
}

/// Whether a fault of `step` on `path` fired in `run`.
pub(super) fn fired(run: &Run, step: Step, path: &str) -> bool {
    failures(run, step, path) > 0
}

/// The job that the job file of `run` holds, where it holds one that reads.
pub(super) fn job_file(run: &Run) -> Option<Job> {
    let bytes = std::fs::read(run.telemetry().join(JOB_FILE)).ok()?;
    match job_of(&bytes) {
        Found::Job(job) => Some(*job),
        Found::None | Found::Unreadable => None,
    }
}

/// Wait until the job file of `run` holds a job for which `holds`, stepping the clock by a tick
/// of the job each time, so that a job that waits on its tick goes on.
pub(super) fn step_until_job(run: &Run, what: &str, holds: impl Fn(&Job) -> bool) -> Job {
    let began = Instant::now();
    loop {
        if let Some(job) = job_file(run).filter(|job| holds(job)) {
            return job;
        }
        assert!(
            began.elapsed() < PATIENCE,
            "{what}: not within {PATIENCE:?}"
        );
        run.step(Duration::from_millis(100));
        std::thread::sleep(Duration::from_millis(5));
    }
}

/// Wait, with no step of the clock, until the job file of `run` holds a job for which `holds`.
pub(super) fn until_job_now(run: &Run, what: &str, holds: impl Fn(&Job) -> bool) {
    until(what, || job_file(run).is_some_and(|job| holds(&job)));
}

/// Whether the job of `run` is past its step 2.
pub(super) fn after_step_2(run: &Run) -> bool {
    run.flow().shared().lock().redaction.after_step_2
}

/// A row at `at` whose name holds 180 random letters, so that the trailer of its segment takes
/// many bytes.
pub(super) fn spread_row(at: i64, n: u64) -> QueryRow {
    let letters: String = (0..180)
        .map(|_| char::from(b'a' + rand::random::<u8>() % 26))
        .collect();
    let mut facts = facts(at, 1, 0, Source::Cache);
    facts.name = Some(crate::testing::name(&format!("n{n}.{letters}.example.")));
    QueryRow::new(facts, Privacy::STORE_ALL)
}

/// Send `count` spread rows at `at`, then wait until each is synced.
pub(super) fn spread_synced(run: &Run, count: u64, at: i64) {
    let feed = run.flow().feed();
    for n in 0..count {
        feed.record_stamped(spread_row(at, n));
    }
    taken(run);
    synced(run);
}

/// Step the clock until every row that the intake took is synced.
pub(super) fn synced(run: &Run) {
    // The rows show before the flush, so one flush takes them all, and the clock goes on by the same
    // time in each run.
    step_shown(run, crate::flow::FLUSH_EVERY);
    // The intake holds the rows it took until its tick, out of the state: only `pending` counts
    // them, so a look before that tick finds the state empty with no row on the disk.
    run.flush_until("every row synced", |flow| {
        if flow.shared().pending() != 0 {
            return false;
        }
        let state = flow.shared().lock();
        state.chunks.is_empty()
            && state.in_flight.is_none()
            && state.fresh_rows == 0
            && state.unnumbered.is_empty()
    });
}

/// A policy whose bound leaves 16 KiB past what the log of `run` holds now: room for the job
/// file, and none for the trailer of a segment of spread rows.
pub(super) fn tight(run: &Run) -> Policy {
    let used = run.account.as_ref().unwrap().usage().bytes;
    let limit = used + (16 << 10);
    Policy {
        limit,
        target: limit,
        max_segments: MAX_SEGMENTS,
    }
}

/// The policy of a run with room.
pub(super) fn roomy(run: &Run) -> Policy {
    Policy::of(run.log_bytes, run.size_bound)
}

/// Arm a hook that notes each pause of the job, and give its flag.
fn paused_once(run: &Run) -> Arc<AtomicBool> {
    let seen = Arc::new(AtomicBool::new(false));
    let shared = Arc::clone(run.flow().shared());
    let flag = Arc::clone(&seen);
    run.flow()
        .shared()
        .redaction_hooks
        .before_wait
        .every(move || {
            if shared.lock().pause.asked {
                flag.store(true, Ordering::Release);
            }
        });
    seen
}

/// Step the clock by ticks of the job until `seen`, then for 20 ticks more, and check `each`
/// after each tick.
fn ticks_after(run: &Run, seen: &AtomicBool, mut each: impl FnMut()) {
    let began = Instant::now();
    while !seen.load(Ordering::Acquire) {
        assert!(began.elapsed() < PATIENCE, "a pause of the job");
        run.step(Duration::from_millis(100));
        std::thread::sleep(Duration::from_millis(5));
        each();
    }
    for _ in 0..20 {
        run.step(Duration::from_millis(100));
        std::thread::sleep(Duration::from_millis(10));
        each();
    }
}

/// Whether the segment `number` of the store of `run` is sealed on the disk.
fn sealed(run: &Run, number: u64) -> bool {
    let tree = Tree::make(run.root.path(), "telemetry", free()).unwrap();
    survey(&tree)
        .unwrap()
        .iter()
        .any(|known| known.number == Some(number) && known.shape == Shape::Sealed)
}

/// No room for the seal of step 3.6, on the first segment of a run: the job goes back to 3.1
/// with no boundary, and the segment stays open. Once room comes back, the boundary names the
/// sealed segment, and the open one is later. Break: take the seal as done where the segment
/// is still open.
#[test]
fn no_room_for_the_seal_of_step_3_sends_the_job_back() {
    let run = Run::started();
    spread_synced(&run, 600, NOW);
    let open = run.flow().snapshot().segment();
    assert_eq!(open, Some(1));
    // The request needs room of its own, so the bound comes after it, with the job held in its
    // step 2.
    let shared = Arc::clone(run.flow().shared());
    let epoch = shared.enter_epoch();
    run.flow()
        .redact(Column::Name, false, "admin", NOW, PATIENCE)
        .unwrap();
    until("step 2", || after_step_2(&run));
    let account = Arc::clone(run.account.as_ref().unwrap());
    account.set_policy(tight(&run));
    let seen = paused_once(&run);
    shared.leave_epoch(epoch);
    ticks_after(&run, &seen, || {
        let job = job_file(&run).unwrap();
        assert!(job.boundary.is_none(), "a boundary with no seal: {job:?}");
        assert_eq!(run.flow().snapshot().segment(), open);
    });
    run.flow().shared().redaction_hooks.before_wait.clear();
    assert!(!sealed(&run, 1));
    account.set_policy(roomy(&run));
    let job = step_until_job(&run, "the boundary", |job| job.boundary.is_some());
    let boundary = job.boundary.unwrap();
    assert_eq!(boundary.segment, 1);
    assert!(sealed(&run, 1));
    assert!(run.flow().snapshot().segment() > Some(1));
}

/// The boundary write fails once after the seal: the job keeps "sealed, boundary pending", and
/// writes the same boundary at the next tick. It seals exactly one segment in the run. Break: a
/// failure after the seal runs step 3 again from 3.1.
#[test]
fn a_failed_boundary_write_keeps_the_one_seal() {
    let run = Run::started();
    let shared = Arc::clone(run.flow().shared());
    send(&run, 0, 20, NOW);
    taken(&run);
    synced(&run);
    let epoch = shared.enter_epoch();
    run.flow()
        .redact(Column::Name, false, "admin", NOW, PATIENCE)
        .unwrap();
    until("step 2", || after_step_2(&run));
    run.recorder.fail(Step::Write, JOB_NEW, Errno::NOSPC);
    shared.leave_epoch(epoch);
    let job = step_until_job(&run, "the boundary", |job| job.boundary.is_some());
    let boundary = job.boundary.unwrap();
    assert_eq!(boundary.segment, 1);
    assert_eq!(run.flow().snapshot().segment(), Some(2));
    assert!(sealed(&run, 1) && !sealed(&run, 2));
    assert!(run.ids_on_disk().iter().all(|id| *id <= boundary.line));
}

/// A request whose limit ends between the take of the hold and its choice, with its caller
/// gone: `Busy`, with no job in memory and no job file. Never both a refusal and a write.
/// Break: the turn writes a request whose caller gave up.
#[test]
fn a_caller_that_gives_up_after_the_hold_gets_busy_and_nothing_is_written() {
    let run = Run::started();
    let shared = Arc::clone(run.flow().shared());
    let clock = Arc::clone(&run.clock);
    shared.redaction_hooks.after_hold.set({
        let shared = Arc::clone(&shared);
        move || {
            clock.step(Duration::from_secs(2));
            let deadline = Instant::now() + PATIENCE;
            while !shared.lock().redaction.asks.is_empty() && Instant::now() < deadline {
                std::thread::sleep(Duration::from_millis(2));
            }
        }
    });
    let asked = super::ask(
        &shared,
        (Column::Name, false),
        ("admin", NOW),
        Duration::from_secs(1),
    );
    assert_eq!(asked, Err(RedactError::Busy));
    run.step(Duration::from_secs(1));
    std::thread::sleep(Duration::from_millis(50));
    assert!(!run.telemetry().join(JOB_FILE).exists());
    assert!(shared.lock().redaction.pending.job.is_none());
}

/// A request whose limit ends after it is "written" and before its write: the caller does not wait
/// for the write past its limit, and gets `Unsettled` with the ticket that the write gives. The
/// write still ends, and the job file holds that ticket. Break: let a written request wait for its
/// write with no bound, and the caller gets its ticket only after the write.
#[test]
fn a_written_request_past_its_limit_is_unsettled_with_its_ticket() {
    let run = Run::started();
    let shared = Arc::clone(run.flow().shared());
    let clock = Arc::clone(&run.clock);
    let (wrote, written) = std::sync::mpsc::channel::<()>();
    shared.redaction_hooks.before_write.set(move || {
        clock.step(Duration::from_secs(2));
        // The write goes on only once the caller has its answer, or after a bound of the test.
        let _ = written.recv_timeout(PATIENCE);
    });
    let asked = super::ask(
        &shared,
        (Column::Name, false),
        ("admin", NOW),
        Duration::from_secs(1),
    );
    let Err(RedactError::Unsettled(ticket)) = asked else {
        panic!("{asked:?}");
    };
    drop(wrote);
    let deadline = Instant::now() + PATIENCE;
    while job_file(&run).is_none_or(|job| job.id != ticket.job()) {
        assert!(Instant::now() < deadline, "the write did not end");
        std::thread::sleep(Duration::from_millis(5));
    }
}

/// A stop of the writes while the writer writes a request that it took: the job file can hold
/// it, so its caller gets `Unsettled` with its ticket, not a refusal that says that nothing was
/// written. Break: answer a written request that a stop leaves as `Stopped`.
#[test]
fn a_stop_while_a_request_is_written_leaves_it_unsettled_with_its_ticket() {
    let run = Run::started();
    let shared = Arc::clone(run.flow().shared());
    let stopping = Arc::clone(&shared);
    shared.redaction_hooks.before_write.set(move || {
        let _ = stopping
            .stopped
            .set(String::from("the writes stop, as a test asked"));
        stopping.turned.notify_all();
        // The write goes on once the caller has its answer, or after a bound of the test.
        let deadline = Instant::now() + PATIENCE;
        while !stopping.lock().redaction.asks.is_empty() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(2));
        }
    });
    let asked = super::ask(
        &shared,
        (Column::Name, false),
        ("admin", NOW),
        Duration::from_secs(60),
    );
    assert!(matches!(asked, Err(RedactError::Unsettled(_))), "{asked:?}");
}

/// A request whose deadline passed while its caller did not look yet, as after a backup that lets
/// go of the tree just past it: the writer reads the deadline under the lock that would set it
/// written, gives it up, and writes nothing for it. Break: let the writer take a request past its
/// deadline while it still waits, and the job file holds it.
#[test]
fn the_writer_writes_nothing_for_a_request_past_its_deadline() {
    let run = Run::started();
    let shared = Arc::clone(run.flow().shared());
    // A request with no caller that looks: its deadline is now.
    let token = {
        let mut state = shared.lock();
        let token = state.redaction.next_token;
        state.redaction.next_token = token.wrapping_add(1);
        state.redaction.asks.push(super::Ask {
            token,
            who: String::from("admin"),
            at: NOW,
            column: Column::Name,
            purge: false,
            state: super::Asked::Waiting,
            deadline: run.clock.mono(),
        });
        token
    };
    shared.turned.notify_all();
    until("the writer looks at the request", || {
        shared
            .lock()
            .redaction
            .asks
            .iter()
            .any(|ask| ask.token == token && ask.state != super::Asked::Waiting)
    });
    let state = shared
        .lock()
        .redaction
        .asks
        .iter()
        .find(|ask| ask.token == token)
        .map(|ask| ask.state.clone());
    assert_eq!(state, Some(super::Asked::GaveUp));
    assert!(
        job_file(&run).is_none(),
        "a request past its deadline was written"
    );
}

/// A change that a job waits for comes between the look of the writer and its wait: the old
/// epoch reaches 0, then the ack of the pause. The job goes on to its boundary with no step of
/// the clock. Breaks: the drain of the epoch, or the ack, waits for the tick of the job.
#[test]
fn the_job_goes_on_with_no_tick_after_a_change_between_its_look_and_its_wait() {
    let run = Run::started();
    let shared = Arc::clone(run.flow().shared());
    send(&run, 0, 5, NOW);
    taken(&run);
    synced(&run);
    let epoch = shared.enter_epoch();
    run.flow()
        .redact(Column::Name, false, "admin", NOW, PATIENCE)
        .unwrap();
    until("step 2", || after_step_2(&run));
    shared.redaction_hooks.before_wait.set({
        let shared = Arc::clone(&shared);
        move || shared.leave_epoch(epoch)
    });
    until("the boundary with no tick", || {
        job_file(&run).is_some_and(|job| job.boundary.is_some())
    });
}

/// A send that finds that the epoch changed between its two reads takes its count back, and the
/// job that waits for the old epoch wakes at once. Break: the count goes back with no wake.
#[test]
fn a_send_that_retries_its_epoch_wakes_the_job() {
    let shared = Arc::new(Shared::new(Clock::Manual(Manual::at(NOW))));
    let old = shared.bump_epoch() + 1;
    shared.redaction_hooks.in_enter.set({
        let shared = Arc::clone(&shared);
        move || {
            shared.bump_epoch();
        }
    });
    let ready = Arc::new(AtomicBool::new(false));
    let waiter = std::thread::spawn({
        let (shared, ready) = (Arc::clone(&shared), Arc::clone(&ready));
        move || {
            let mut state = shared.lock();
            ready.store(true, Ordering::Release);
            let began = Instant::now();
            // One wait: only the wake of the retry ends it before its limit.
            state = shared.wait(state, Duration::from_secs(20));
            drop(state);
            began.elapsed()
        }
    });
    until("the waiter", || ready.load(Ordering::Acquire));
    // The waiter waits once this lock is free.
    drop(shared.lock());
    let epoch = shared.enter_epoch();
    assert_eq!(epoch, old + 1);
    assert!(shared.epoch_drained(old));
    assert!(waiter.join().unwrap() < Duration::from_secs(10));
    shared.leave_epoch(epoch);
}

/// A cut after step 1 wrote its names, with more than 254 files: the next try and the next start
/// find the names listed, and the count of the names left out is not added again. The list
/// stays in its bounds. Break: add the count left out to the one that the job holds.
#[test]
fn a_cut_in_step_1_with_more_than_254_files_counts_the_rest_once() {
    let mut run = Run::new();
    // The files are there before the start, so the recorder knows their folder by its path.
    let aside = run.telemetry().join("set-aside");
    std::fs::create_dir_all(&aside).unwrap();
    for n in 0..300 {
        std::fs::write(aside.join(format!("f{n:03}")), b"raw rows").unwrap();
    }
    attach_again(&mut run);
    run.start(free());
    run.until_started();
    // The first delete fails, after the names are written, and no file goes. The clock does
    // not move, so the job waits for its tick.
    let first = "telemetry/set-aside/f000";
    run.recorder.fail(Step::Unlink, first, Errno::IO);
    run.flow()
        .redact(Column::Name, false, "admin", NOW, PATIENCE)
        .unwrap();
    until_job_now(&run, "the names", |job| !job.deleted.is_empty());
    until("the failed delete", || fired(&run, Step::Unlink, first));
    let job = job_file(&run).unwrap();
    assert_eq!(job.deleted.len(), 255);
    assert_eq!(job.deleted.last().map(String::as_str), Some("+46"));
    assert_eq!(std::fs::read_dir(&aside).unwrap().count(), 300);
    // A cut, then a start: step 1 goes again from its names, and its first delete fails again.
    assert!(run.stop());
    run.recorder.fail(Step::Unlink, first, Errno::IO);
    run.start(free());
    run.until_started();
    until_job_now(&run, "the names of the start", |job| job.starts == 1);
    until("the failed delete of the start", || {
        failures(&run, Step::Unlink, first) == 2
    });
    assert_eq!(std::fs::read_dir(&aside).unwrap().count(), 300);
    let job = job_file(&run).unwrap();
    assert_eq!(job.deleted.len(), 255);
    assert_eq!(job.deleted.last().map(String::as_str), Some("+46"));
    // The next try of the run: the same names again, and each file goes.
    let job = step_until_job(&run, "the deletes", |_| {
        std::fs::read_dir(&aside).map_or(0, Iterator::count) == 0
    });
    assert_eq!(job.deleted.len(), 255);
    assert_eq!(job.deleted.last().map(String::as_str), Some("+46"));
    let bytes: usize = job.deleted.iter().map(String::len).sum();
    assert!(bytes <= DELETED_BYTES);
}

/// A value that only a raw walk of the bytes finds.
pub(super) const RAW_VALUE: &[u8] = b"value-of-a-raw-row-7f3a";

/// Whether a file under `root` holds [`RAW_VALUE`] in its raw bytes.
pub(super) fn raw_value_under(root: &Path) -> Vec<String> {
    let mut found = Vec::new();
    let mut walk = vec![root.to_path_buf()];
    while let Some(folder) = walk.pop() {
        let Ok(entries) = std::fs::read_dir(&folder) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                walk.push(path);
            } else if let Ok(bytes) = std::fs::read(&path)
                && bytes
                    .windows(RAW_VALUE.len())
                    .any(|window| window == RAW_VALUE)
            {
                found.push(path.display().to_string());
            }
        }
    }
    found
}

/// A frame of a later version, number `number`: version 2, with its CRC written again.
pub(super) fn later_frame(number: u32, at: i64) -> Vec<u8> {
    let gap = Body::Gap(frame::Gap {
        from_at: at,
        to_at: at + 1_000,
        rows: Some(3),
        cause: frame::GapCause::Dropped,
    });
    let mut bytes = frame::write(number, &gap).unwrap();
    bytes[6] = 2;
    let crc = frame::crc_for(&bytes).unwrap();
    bytes[frame::CRC_AT..frame::CRC_AT + 4].copy_from_slice(&crc.to_le_bytes());
    bytes
}

/// Step 1 deletes the files that no build can clear: a segment of a later version, a segment
/// with no head and so no number, which the start sets aside, and a file whose name is not
/// UTF-8. Each holds a raw value, and no file holds it after step 1. The rollups were off for
/// the segment of a later version, and run again. The start of the run read the rows of that
/// segment before its frame of a later version, and its head holds the bound from the data: the
/// hour of the seals, which the rows do not pass. Breaks: leave the segments that no build can
/// clear, and a start that takes no bound from the data.
#[test]
fn step_1_deletes_the_segments_that_no_build_clears() {
    use std::os::unix::ffi::OsStrExt;
    let mut run = Run::started();
    send(&run, 0, 5, NOW);
    taken(&run);
    synced(&run);
    assert!(run.stop());
    let log = run.telemetry().join("log/2026/12/03");
    // A frame of a later version, then the value.
    let later = later_frame(9, NOW);
    let mut first = std::fs::read(log.join("001.seg")).unwrap();
    first.extend_from_slice(&later);
    first.extend_from_slice(RAW_VALUE);
    std::fs::write(log.join("001.seg"), &first).unwrap();
    // A segment whose head does not read, longer than any head, so not a cut write.
    let mut no_head = vec![0x5a; 4096];
    no_head.extend_from_slice(RAW_VALUE);
    std::fs::write(log.join("007.seg"), &no_head).unwrap();
    let aside = run.telemetry().join("set-aside");
    std::fs::create_dir_all(&aside).unwrap();
    let name = std::ffi::OsStr::from_bytes(b"raw-\xff\xfe");
    std::fs::write(aside.join(name), RAW_VALUE).unwrap();
    run.start(free());
    run.until_started();
    assert!(run.flow().health().rollups_stopped.is_some());
    let tree = Tree::make(run.root.path(), "telemetry", free()).unwrap();
    // The newest segment, which the start opened past the file with no head.
    let second = survey(&tree)
        .unwrap()
        .into_iter()
        .filter(|known| known.number.is_some())
        .max_by_key(|known| known.number)
        .and_then(|known| known.bound);
    let bound = frame::HeadBound::Open {
        hour: hour_of(NOW),
        policy: false,
    };
    assert_eq!(second, Some(bound), "the head of the start");
    assert_eq!(raw_value_under(&run.telemetry()).len(), 3);
    run.flow()
        .redact(Column::Name, false, "admin", NOW, PATIENCE)
        .unwrap();
    let job = step_until_job(&run, "step 1", |job| job.deleted.len() >= 3);
    assert!(
        job.deleted
            .iter()
            .any(|name| name.starts_with("set-aside/raw-")),
        "{:?}",
        job.deleted
    );
    until("the deletes", || {
        raw_value_under(&run.telemetry()).is_empty()
    });
    run.until("the rollups run again", |flow| {
        flow.health().rollups_stopped.is_none()
    });
    // Step 1 deleted a segment whose input no seal holds, so the start of the rollups meets a
    // hole. The head of the start bounds it, with no clock: the hour of the seals and the hour
    // after it are dark. The rollups count again from the hour after them: the close of that hour
    // writes its seal, and the dark hours have none.
    let dark = run.flow().health().uncounted.expect("a dark range");
    assert_eq!(dark.through, hour_of(NOW) + HOUR);
    assert_eq!(dark.bound, crate::segment::DarkBound::Head);
    run.step(Duration::from_secs(2 * 3_600));
    send(&run, 10, 3, NOW + 2 * HOUR + 1_000);
    taken(&run);
    step_shown(&run, Duration::from_secs(3_600));
    run.step_until("a seal of the hour", Duration::from_secs(600), |_| {
        seal_of(&run.telemetry(), hour_of(NOW) + 2 * HOUR)
    });
    assert!(!seal_of(&run.telemetry(), hour_of(NOW)));
    assert!(!seal_of(&run.telemetry(), hour_of(NOW) + HOUR));
}

/// The start of the hour of `at`.
pub(super) const fn hour_of(at: i64) -> i64 {
    at - at.rem_euclid(HOUR)
}

/// Each frame of each file under `folder`, by the path of its file.
pub(super) fn frames_under(folder: &Path, visit: &mut dyn FnMut(&Path, &Body<'_>)) {
    let mut walk = vec![folder.to_path_buf()];
    while let Some(folder) = walk.pop() {
        let Ok(entries) = std::fs::read_dir(&folder) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                walk.push(path);
                continue;
            }
            let Ok(bytes) = std::fs::read(&path) else {
                continue;
            };
            let mut at = 0;
            let mut unpacked = Vec::new();
            while let Ok(frame::Read::Valid { header, body }) =
                frame::read(&bytes, at, Before::default(), &mut unpacked)
            {
                visit(&path, &body);
                at += header.frame_len();
            }
        }
    }
}

/// Whether a month file under `telemetry` holds a seal of the hour `hour`.
pub(super) fn seal_of(telemetry: &Path, hour: i64) -> bool {
    let mut found = false;
    frames_under(&telemetry.join("rollups"), &mut |_, body| {
        if let Body::Seal(seal) = body
            && seal.hour <= hour
            && hour < seal.hour + i64::from(seal.hours) * HOUR
        {
            found = true;
        }
    });
    found
}

/// The keys of the names in the hourly lists of each segment past the segment `past`, and in the
/// daily lists of each month file, under `telemetry`.
pub(super) fn name_keys_past(telemetry: &Path, past: u64) -> Vec<String> {
    let mut keys = Vec::new();
    let mut segments = Vec::new();
    frames_under(&telemetry.join("log"), &mut |path, body| match body {
        Body::Head(head) => segments.push((path.to_path_buf(), head.segment)),
        Body::HourlyLists(lists) => {
            let number = segments
                .iter()
                .rev()
                .find(|(of, _)| of == path)
                .map(|(_, number)| *number);
            if number.is_none_or(|number| number > past) {
                keys.extend(lists.lists.names.entries.iter().map(|e| e.key.to_owned()));
                keys.extend(lists.lists.blocked.entries.iter().map(|e| e.key.to_owned()));
            }
        }
        _ => {}
    });
    frames_under(&telemetry.join("rollups"), &mut |_, body| {
        if let Body::DailyLists(daily) = body {
            keys.extend(daily.lists.names.entries.iter().map(|e| e.key.to_owned()));
            keys.extend(daily.lists.blocked.entries.iter().map(|e| e.key.to_owned()));
        }
    });
    keys
}

/// A job with `purge` of the names is cut after its boundary write and before the close of step
/// 3.8, by a panic of the writer. The month write of the next start fails once when `fail_once`.
/// The start comes after the end of the hour, and closes it: no segment past the boundary and no
/// month file holds a key of the names.
fn a_start_after_a_cut_closes_the_hour_with_no_key(fail_once: bool) {
    let mut run = Run::new();
    run.start(free());
    run.until_started();
    let shared = Arc::clone(run.flow().shared());
    send(&run, 0, 20, NOW);
    taken(&run);
    shown(&run, 20);
    synced(&run);
    shared
        .redaction_hooks
        .after_boundary
        .set(|| panic!("a cut after the boundary write"));
    run.flow()
        .redact(Column::Name, true, "admin", NOW, PATIENCE)
        .unwrap();
    let job = step_until_job(&run, "the boundary", |job| job.boundary.is_some());
    run.until("the writes stop", |flow| {
        flow.health().writes_stopped.is_some()
    });
    let boundary = job.boundary.unwrap();
    assert_eq!(boundary.due.map(|due| due.hour), Some(hour_of(NOW)));
    assert!(!seal_of(&run.telemetry(), hour_of(NOW)));
    assert!(run.stop());
    // The start comes past the end of the hour of the job.
    run.clock.step(Duration::from_secs(3_600));
    if fail_once {
        let (year, month) = crate::rollup::month_of(NOW);
        let file = format!("telemetry/{}", crate::rollup::month_path(year, month));
        run.recorder.fail(Step::Write, &file, Errno::NOSPC);
    }
    run.start(free());
    run.until_started();
    run.step_until("the seal of the hour", Duration::from_secs(60), |_| {
        seal_of(&run.telemetry(), hour_of(NOW))
    });
    if fail_once {
        let (year, month) = crate::rollup::month_of(NOW);
        let file = format!("telemetry/{}", crate::rollup::month_path(year, month));
        assert!(
            fired(&run, Step::Write, &file),
            "the month write did not fail"
        );
    }
    let keys = name_keys_past(&run.telemetry(), boundary.segment);
    assert!(keys.is_empty(), "{keys:?}");
}

/// Break: the purge of the start runs after the start of the rollups.
#[test]
fn a_start_after_a_cut_closes_the_hour_of_the_job_with_no_key() {
    a_start_after_a_cut_closes_the_hour_with_no_key(false);
}

/// Break: the run of the replay from its close that waited does not purge.
#[test]
fn a_start_whose_close_waits_closes_the_hour_of_the_job_with_no_key() {
    a_start_after_a_cut_closes_the_hour_with_no_key(true);
}

/// A cut before the boundary, then a start that finds no room for its seal: the job file counts
/// the start from step 1, before the seal, though no seal comes. Once room comes back, the
/// boundary comes, and the count stays. Break: the count of starts is written after the seal.
#[test]
fn the_count_of_starts_is_in_the_file_before_the_seal() {
    let mut run = Run::new();
    run.start(free());
    run.until_started();
    spread_synced(&run, 600, NOW);
    let shared = Arc::clone(run.flow().shared());
    let epoch = shared.enter_epoch();
    run.flow()
        .redact(Column::Name, false, "admin", NOW, PATIENCE)
        .unwrap();
    until("step 2", || after_step_2(&run));
    assert_eq!(job_file(&run).unwrap().starts, 0);
    let tight = tight(&run);
    assert!(run.stop());
    shared.leave_epoch(epoch);
    // A delete of step 1 fails once, so the job waits in step 1 for its tick until the bound is
    // on. The start needs room of its own, so the bound comes after it.
    let aside = run.telemetry().join("set-aside");
    std::fs::create_dir_all(&aside).unwrap();
    std::fs::write(aside.join("hold"), b"raw rows").unwrap();
    attach_again(&mut run);
    run.recorder
        .fail(Step::Unlink, "telemetry/set-aside/hold", Errno::IO);
    run.start(free());
    run.until_started();
    until_job_now(&run, "step 1 of the start", |job| job.starts == 1);
    until("the failed delete", || {
        fired(&run, Step::Unlink, "telemetry/set-aside/hold")
    });
    run.account.as_ref().unwrap().set_policy(tight);
    let open = run.flow().snapshot().segment();
    let seen = paused_once(&run);
    ticks_after(&run, &seen, || {
        assert!(job_file(&run).unwrap().boundary.is_none());
        assert_eq!(run.flow().snapshot().segment(), open);
    });
    run.flow().shared().redaction_hooks.before_wait.clear();
    let job = job_file(&run).unwrap();
    assert_eq!((job.starts, job.boundary), (1, None));
    let roomy = roomy(&run);
    run.account.as_ref().unwrap().set_policy(roomy);
    let job = step_until_job(&run, "the boundary", |job| job.boundary.is_some());
    assert_eq!(job.starts, 1);
    assert_eq!(
        job.boundary.map(|boundary| Some(boundary.segment)),
        Some(open)
    );
}

/// A job file that is a folder cannot be read by any later try: the start stops the writes, and
/// says why. Break: read it again for ever.
#[test]
fn a_job_file_that_is_a_folder_stops_the_writes() {
    let mut run = Run::new();
    std::fs::create_dir_all(run.telemetry().join(JOB_FILE)).unwrap();
    run.start(free());
    run.until("the writes stop", |flow| {
        flow.health().writes_stopped.is_some()
    });
    let why = run.flow().health().writes_stopped.unwrap();
    assert!(why.contains("job file"), "{why}");
}

/// The `Debug` of the reads, of what the flow published, of a page, of the stats and of a view
/// holds no name and no client of a row. Break: `Page` derives `Debug` again.
#[test]
fn the_debug_of_the_reads_and_the_stats_holds_no_row() {
    use crate::cursor::Cursor;
    use crate::reads::testing::{Asked, DAY, TestLog, read};
    let mut log = TestLog::new(crate::index::INDEX_CACHE);
    log.open_at(DAY);
    log.wait(&[DAY + 1_000, DAY + 2_000, DAY + 3_000], &[7, 8]);
    log.flush();
    log.wait(&[DAY + 4_000], &[9]);
    log.publish();
    let order = crate::cursor::Order {
        sort: crate::cursor::Sort::Time,
        direction: crate::cursor::Direction::Descending,
    };
    let page = read(
        &log.reads,
        &log.snapshots,
        Asked::every(order, Cursor::Newest, 100),
    )
    .unwrap();
    assert_eq!(page.rows.len(), 4);
    let published = Arc::clone(&log.snapshots.lock().unwrap());
    let root = tempfile::tempdir().unwrap();
    let mut bench = crate::rollup::bench::Bench::fresh(root.path(), DAY + 10 * HOUR);
    bench.rows(
        vec![crate::reads::testing::row(1, DAY + 10 * HOUR + 1, 7)],
        crate::OneIn::of(1),
    );
    let view = crate::stats::View::of(&mut bench.rollups).unwrap();
    let stats =
        crate::stats::Stats::new(Tree::make(root.path(), "telemetry", free()).unwrap(), 400);
    let shown = format!("{:?} {published:?} {page:?} {stats:?} {view:?}", log.reads);
    for value in ["example", "10.0.0."] {
        assert!(!shown.contains(value), "{value} in {shown}");
    }
    stats.publish(view);
    let shown = format!("{stats:?}");
    assert!(!shown.contains("example"), "{shown}");
}

/// The writer panics while the job holds `prune.lock`, with the intake held in the take of an
/// item so that the pause waits for its ack. The writes stop, and the lock, which one process
/// takes once, can be taken again. Break: the hold of the job outlives the panic.
#[test]
fn a_panic_of_the_writer_while_the_job_holds_the_lock_lets_it_go() {
    let keep_out = crate::rollup::bench::once();
    let mut run = Run::new();
    run.start(Arc::clone(&keep_out));
    run.until_started();
    let shared = Arc::clone(run.flow().shared());
    let epoch = shared.enter_epoch();
    run.flow()
        .redact(Column::Name, false, "admin", NOW, PATIENCE)
        .unwrap();
    until("step 2", || after_step_2(&run));
    let go = Arc::new(AtomicBool::new(false));
    let release = Release(Arc::clone(&go));
    shared.in_take.set({
        let go = Arc::clone(&go);
        move || {
            let deadline = Instant::now() + PATIENCE;
            while !go.load(Ordering::Acquire) && Instant::now() < deadline {
                std::thread::sleep(Duration::from_millis(2));
            }
        }
    });
    send(&run, 0, 1, NOW);
    shared.leave_epoch(epoch);
    until("the pause", || shared.lock().pause.asked);
    assert!(
        keep_out.try_hold().unwrap().is_none(),
        "the job holds the lock"
    );
    shared
        .redaction_hooks
        .before_wait
        .set(|| panic!("the writer panics while the job holds the lock"));
    run.step(Duration::from_millis(200));
    run.until("the writes stop", |flow| {
        flow.health().writes_stopped.is_some()
    });
    drop(release);
    until("the lock is free", || {
        keep_out.try_hold().is_ok_and(|hold| hold.is_some())
    });
}

/// Lets a hook that holds a thread of the flow go when it drops, also where the test fails first.
pub(super) struct Release(pub(super) Arc<AtomicBool>);

impl Drop for Release {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Release);
    }
}
