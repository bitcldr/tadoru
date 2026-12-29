//! Step 4 of a redaction for the segments: each segment up to the boundary is written again
//! once, by rising number past the cursor, under the rule of tries, and a start goes on from the
//! file in work of the job file.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::BTreeMap;
use std::os::unix::fs::MetadataExt;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::time::Duration;

use rustix::io::Errno;

use super::fault_tests::{
    attach_again, failures, frames_under, job_file, spread_synced, step_until_job,
};
use crate::durable::{Step, Tree};
use crate::flow::testing::{NOW, PATIENCE, Run, free, switch, until};
use crate::frame::{Body, Job};
use crate::keep_out::KeepBackupsOut;
use crate::segment::{Shape, survey};
use crate::{Column, frame};

/// The flushes of the first run, of [`BATCH`] spread rows each: enough for a few segments of
/// 4 KiB, as a segment seals by its size between two frames.
const FLUSHES: u32 = 8;

/// The spread rows of each flush.
pub(super) const BATCH: u64 = 15;

/// The rows of the first run, each with a name and at or below the line of the job.
const SENT: u64 = FLUSHES as u64 * BATCH;

/// Send `flushes` flushes of spread rows at `at`, each synced before the next.
pub(super) fn flushes(run: &Run, flushes: u32, at: i64) {
    for _ in 0..flushes {
        spread_synced(run, BATCH, at);
    }
}

/// The tries of an operation at which the job stalls.
const TRIES: usize = 60;

/// The sealed segments of the store of `run`: the number, the path below the store, the rows and
/// the rows with a field of the name, by the survey of the files.
pub(super) fn sealed(run: &Run) -> BTreeMap<u64, (String, u64, u64)> {
    let tree = Tree::make(run.root.path(), "telemetry", free()).unwrap();
    survey(&tree)
        .unwrap()
        .into_iter()
        .filter(|known| known.shape == Shape::Sealed)
        .filter_map(|known| {
            let number = known.number?;
            Some((number, (known.place.path(), known.rows, known.with_name)))
        })
        .collect()
}

/// The inode of the segment at `path` below the store, where it stands.
fn inode(run: &Run, path: &str) -> Option<u64> {
    std::fs::metadata(run.telemetry().join(path))
        .ok()
        .map(|meta| meta.ino())
}

/// Each `.new` below the folder of the log of `run`.
pub(super) fn news(run: &Run) -> Vec<String> {
    let mut found = Vec::new();
    let mut walk = vec![run.telemetry().join("log")];
    while let Some(folder) = walk.pop() {
        for entry in std::fs::read_dir(&folder).into_iter().flatten().flatten() {
            let path = entry.path();
            if path.is_dir() {
                walk.push(path);
            } else if path.to_string_lossy().ends_with(".new") {
                found.push(path.display().to_string());
            }
        }
    }
    found
}

/// The rows with an id at or below `line` that hold a field of the name, in each segment up to the
/// number `through`, by a raw walk of their frames.
pub(super) fn named_rows(run: &Run, through: u64, line: u64) -> u64 {
    let mut heads: Vec<(std::path::PathBuf, u64)> = Vec::new();
    let mut named = 0;
    frames_under(&run.telemetry().join("log"), &mut |path, body| match body {
        Body::Head(head) => heads.push((path.to_path_buf(), head.segment)),
        Body::Rows(rows) => {
            let number = heads
                .iter()
                .rev()
                .find(|(of, _)| of == path)
                .map(|(_, number)| *number);
            if number.is_some_and(|number| number <= through) {
                named += rows
                    .iter()
                    .filter(|row| row.id <= line)
                    .filter(|row| row.name.is_some() || row.upstream.is_some())
                    .count() as u64;
            }
        }
        _ => {}
    });
    named
}

/// A run with small segments and a few of them sealed, with every row synced.
pub(super) fn with_segments(keep_out: Arc<dyn KeepBackupsOut>) -> Run {
    let run = with_flushes(keep_out, FLUSHES);
    assert!(sealed(&run).len() >= 3, "{:?}", sealed(&run));
    run
}

/// A run with small segments, after `count` flushes, with every row synced.
pub(super) fn with_flushes(keep_out: Arc<dyn KeepBackupsOut>, count: u32) -> Run {
    let mut run = Run::new();
    run.size_bound = 4 << 10;
    run.start(keep_out);
    run.until_started();
    flushes(&run, count, NOW);
    run
}

/// Whether step 4 of `job` passed the last segment up to its boundary: its cursor is at that
/// segment, or in the month files that a purge writes after the segments.
pub(super) fn cleared(job: &Job) -> bool {
    job.in_work.is_none()
        && job
            .boundary
            .zip(job.cursor)
            .is_some_and(|(boundary, cursor)| {
                cursor.phase == crate::frame::Phase::Months || cursor.number == boundary.segment
            })
}

/// Ask the clear of the names, and step until step 4 ends for the segments.
fn clear_names(run: &Run) -> Job {
    run.flow()
        .redact(Column::Name, false, "admin", NOW, PATIENCE)
        .unwrap();
    step_until_job(run, "the end of step 4", cleared)
}

/// Why the job stalled, where it did.
pub(super) fn stalled(run: &Run) -> Option<String> {
    run.flow().health().redaction_stopped
}

/// The failed tries of the operation `what` that the job counted so far.
pub(super) fn tries_of(run: &Run, what: &str) -> usize {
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

/// Step the clock by a tenth of a second until `holds`.
pub(super) fn tick_until(run: &Run, what: &str, holds: impl Fn() -> bool) {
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

/// Step 4 writes each segment up to the boundary again: no row at or below the line holds a
/// name, each segment keeps its rows, its trailer counts no row with a name, each entry of its
/// trailer is the entry of its frame with the bloom of its rows, and the cursor counts each row
/// once. Breaks: the old index entry is kept, and the bloom is built from the old frame.
#[test]
fn step_4_writes_each_segment_up_to_the_boundary_again() {
    let run = with_segments(free());
    let before = sealed(&run);
    let job = clear_names(&run);
    let boundary = job.boundary.unwrap();
    let after = sealed(&run);
    assert_eq!(named_rows(&run, boundary.segment, boundary.line), 0);
    for (number, (path, rows, _)) in &before {
        let (_, kept, with_name) = &after[number];
        assert_eq!(kept, rows, "{path}");
        assert_eq!(*with_name, 0, "{path}: its trailer counts a name");
        assert_trailer_of_frames(&run, path);
    }
    let total = SENT;
    let cursor = job.cursor.unwrap();
    assert_eq!(cursor.name_rows, total);
    assert_eq!(cursor.client_rows, 0);
    assert!(news(&run).is_empty(), "{:?}", news(&run));
    assert!(stalled(&run).is_none());
}

/// A long job: a backup holds the lock between two files, rows come and flush meanwhile, and the
/// hour ends. Then a stop, and the start goes on from the cursor. Each segment up to the boundary
/// is clear, and each segment past it keeps its file and its names. Break: a segment past the
/// boundary is written again.
#[test]
fn a_long_job_with_flushes_and_a_cut_writes_no_segment_past_the_boundary() {
    let held = Arc::new(AtomicBool::new(false));
    let mut run = with_segments(switch(Arc::clone(&held)));
    run.flow().shared().redaction_hooks.before_check.set({
        let held = Arc::clone(&held);
        move || held.store(true, Ordering::Release)
    });
    run.flow()
        .redact(Column::Name, false, "admin", NOW, PATIENCE)
        .unwrap();
    let job = step_until_job(&run, "the first file", |job| job.cursor.is_some());
    let boundary = job.boundary.unwrap();
    flushes(&run, FLUSHES, NOW + 1_000);
    run.step(Duration::from_secs(3_600));
    let past: Vec<(String, Option<u64>)> = sealed(&run)
        .into_iter()
        .filter(|(number, _)| *number > boundary.segment)
        .map(|(_, (path, _, _))| {
            let ino = inode(&run, &path);
            (path, ino)
        })
        .collect();
    assert!(!past.is_empty(), "no segment sealed past the boundary");
    assert!(run.stop());
    held.store(false, Ordering::Release);
    run.start(free());
    run.until_started();
    step_until_job(&run, "the end of step 4", cleared);
    // The job has more turns, and none of them goes past the boundary.
    for _ in 0..20 {
        run.step(Duration::from_millis(100));
        std::thread::sleep(Duration::from_millis(5));
    }
    let job = job_file(&run).unwrap();
    assert!(cleared(&job), "{job:?}");
    assert_eq!(job.boundary, Some(boundary));
    assert_eq!(named_rows(&run, boundary.segment, boundary.line), 0);
    for (path, ino) in &past {
        assert_eq!(inode(&run, path), *ino, "{path} was written again");
    }
    let named: u64 = sealed(&run)
        .into_iter()
        .filter(|(number, _)| *number > boundary.segment)
        .map(|(_, (_, _, with_name))| with_name)
        .sum();
    assert!(named > 0);
}

/// A segment that is gone between two files counts as done, with 0 rows: the job ends with no
/// stall, and the cursor counts the rows of the other files. Break: a gone segment stalls the job.
#[test]
fn a_segment_gone_between_two_files_counts_as_done() {
    let held = Arc::new(AtomicBool::new(false));
    let run = with_segments(switch(Arc::clone(&held)));
    let before = sealed(&run);
    run.flow().shared().redaction_hooks.before_check.set({
        let held = Arc::clone(&held);
        move || held.store(true, Ordering::Release)
    });
    run.flow()
        .redact(Column::Name, false, "admin", NOW, PATIENCE)
        .unwrap();
    let job = step_until_job(&run, "the first file", |job| job.cursor.is_some());
    let first = job.cursor.unwrap().number;
    let (gone, (path, rows, _)) = before
        .iter()
        .find(|(number, known)| **number > first && known.1 > 0)
        .map(|(number, known)| (*number, known.clone()))
        .unwrap();
    std::fs::remove_file(run.telemetry().join(&path)).unwrap();
    held.store(false, Ordering::Release);
    let job = step_until_job(&run, "the end of step 4", cleared);
    assert!(stalled(&run).is_none(), "{:?}", stalled(&run));
    let total = SENT;
    assert_eq!(
        job.cursor.unwrap().name_rows,
        total - rows,
        "segment {gone}"
    );
}

/// After the `.new` of a segment, a new file takes its path: the `.new` goes, the new file stays
/// as it is, and the segment counts as done with the counts of the job file, as after a cut.
/// Break: the rename with no check of the path.
#[test]
fn a_new_file_at_the_path_before_the_rename_keeps_its_bytes() {
    let run = with_segments(free());
    let before = sealed(&run);
    let (first, (path, _, _)) = before
        .iter()
        .find(|(_, known)| known.1 > 0)
        .map(|(n, k)| (*n, k.clone()))
        .unwrap();
    let full = run.telemetry().join(&path);
    let other = b"a file that took the path".to_vec();
    run.flow().shared().redaction_hooks.before_check.set({
        let (full, other) = (full.clone(), other.clone());
        move || {
            std::fs::remove_file(&full).unwrap();
            std::fs::write(&full, &other).unwrap();
        }
    });
    let job = clear_names(&run);
    assert_eq!(std::fs::read(&full).unwrap(), other, "segment {first}");
    assert!(news(&run).is_empty(), "{:?}", news(&run));
    assert_eq!(job.cursor.unwrap().name_rows, SENT);
    assert!(stalled(&run).is_none());
}

/// A cut while a file is in work, after its `.new`, and the file is gone before the start. The
/// start counts it as done with the counts of the job file, and a segment gone before its turn
/// counts 0. Break: a gone file counts 0 where the job named it in work.
#[test]
fn a_file_in_work_gone_before_the_start_counts_the_counts_of_the_job() {
    let mut run = with_segments(free());
    let before = sealed(&run);
    run.flow()
        .shared()
        .redaction_hooks
        .before_check
        .set(|| panic!("a cut while a file is in work"));
    run.flow()
        .redact(Column::Name, false, "admin", NOW, PATIENCE)
        .unwrap();
    let job = step_until_job(&run, "the file in work", |job| job.in_work.is_some());
    run.until("the writes stop", |flow| {
        flow.health().writes_stopped.is_some()
    });
    assert!(run.stop());
    let in_work = job.in_work.unwrap();
    let (path, rows, _) = before[&in_work.number].clone();
    assert_eq!(in_work.name_rows, rows);
    std::fs::remove_file(run.telemetry().join(&path)).unwrap();
    let (later, (later_path, later_rows, _)) = before
        .iter()
        .find(|(number, known)| **number > in_work.number && known.1 > 0)
        .map(|(n, k)| (*n, k.clone()))
        .unwrap();
    std::fs::remove_file(run.telemetry().join(&later_path)).unwrap();
    attach_again(&mut run);
    run.start(free());
    run.until_started();
    let job = step_until_job(&run, "the end of step 4", cleared);
    let total = SENT;
    assert_eq!(
        job.cursor.unwrap().name_rows,
        total - later_rows,
        "segment {later}"
    );
    assert!(news(&run).is_empty(), "{:?}", news(&run));
}

/// The clock steps back by a day at each file of step 4, and the segments were opened across a
/// step back, so their places do not rise with their numbers. The cursor goes by number: each
/// segment up to the boundary is written once, and none is passed over. Break: the walk takes the
/// segments by their place.
#[test]
fn a_step_back_of_the_clock_in_step_4_writes_each_segment_once() {
    let mut run = Run::new();
    run.size_bound = 4 << 10;
    run.start(free());
    run.until_started();
    flushes(&run, FLUSHES / 2, NOW);
    run.clock.step_wall(-2 * 86_400_000);
    flushes(&run, FLUSHES / 2, NOW - 2 * 86_400_000);
    let before = sealed(&run);
    assert!(before.len() >= 3, "{before:?}");
    let mark = run.recorder.mark();
    run.flow().shared().redaction_hooks.before_check.every({
        let clock = Arc::clone(&run.clock);
        move || clock.step_wall(-86_400_000)
    });
    let job = clear_names(&run);
    run.flow().shared().redaction_hooks.before_check.clear();
    let boundary = job.boundary.unwrap();
    assert_eq!(named_rows(&run, boundary.segment, boundary.line), 0);
    let renames = run.recorder.lines(mark);
    for (number, (path, _, _)) in before.iter().filter(|(n, _)| **n <= boundary.segment) {
        let new = format!("{path}.new");
        let written = renames
            .iter()
            .filter(|line| line.starts_with("rename") && line.contains(&new))
            .count();
        assert_eq!(written, 1, "segment {number}: {renames:?}");
    }
}

/// A start from step 4 with a `.new` and a file in work, under a lock that one process takes
/// once. The start of the log deletes the `.new` under a hold that it gives back, the job takes
/// the one hold, and the job ends. Break: the start keeps a hold of its own past its first turn.
#[test]
fn a_start_from_step_4_with_a_new_takes_one_hold() {
    let (mut run, _, in_work) = cut_in_work(b"a cut .new");
    run.start(crate::rollup::bench::once());
    run.until_started();
    let job = step_until_job(&run, "the end of step 4", cleared);
    assert!(stalled(&run).is_none(), "{:?}", stalled(&run));
    assert!(news(&run).is_empty(), "{:?}", news(&run));
    let total = SENT;
    assert_eq!(job.cursor.unwrap().name_rows, total);
    assert_eq!(tries_of(&run, &format!("the hold of segment {in_work}")), 0);
    let boundary = job.boundary.unwrap();
    assert_eq!(named_rows(&run, boundary.segment, boundary.line), 0);
}

/// A run whose writer panics after the `.new` of the first file of step 4, stopped, with a `.new`
/// of `bytes` put back at the path of the file in work: the run, its sealed segments before the
/// job, and the number of the file in work.
fn cut_in_work(bytes: &[u8]) -> (Run, BTreeMap<u64, (String, u64, u64)>, u64) {
    let mut run = with_segments(free());
    let before = sealed(&run);
    run.flow()
        .shared()
        .redaction_hooks
        .before_check
        .set(|| panic!("a cut after the .new"));
    run.flow()
        .redact(Column::Name, false, "admin", NOW, PATIENCE)
        .unwrap();
    let job = step_until_job(&run, "the file in work", |job| job.in_work.is_some());
    run.until("the writes stop", |flow| {
        flow.health().writes_stopped.is_some()
    });
    assert!(run.stop());
    // The writes after the panic read the log again, as a start does, so a `.new` of the file in
    // work is put back as a cut leaves it.
    let in_work = job.in_work.unwrap().number;
    let (path, _, _) = before[&in_work].clone();
    std::fs::write(run.telemetry().join(format!("{path}.new")), bytes).unwrap();
    attach_again(&mut run);
    (run, before, in_work)
}

/// A start from step 4 while a backup holds the lock at the first take, the one of the start of
/// the log: it leaves the `.new` of the file in work, and the first write of the `.new` in step 4
/// cuts it. Each segment up to the boundary is sealed with its rows. The job is due as soon as
/// the start ends, so a take after the start waits until the test looked for the `.new`: step 4
/// writes the `.new` only under its hold. Then the bound of the log is what the log holds with
/// that `.new`: room for one copy and not for two. The job deletes the `.new` under its hold
/// before its check of room, so the account drops its charge, and the copy fits. Breaks: the
/// start deletes the `.new` under a backup, the write of a `.new` keeps the bytes of a `.new`
/// that stands, and the job keeps the `.new` before its check.
#[test]
fn a_start_from_step_4_under_a_backup_cuts_the_new() {
    let cut = vec![0x5a; 64 << 10];
    let (mut run, before, in_work) = cut_in_work(&cut);
    let gate = Arc::new(Gate::default());
    run.start(Arc::new({
        let gate = Arc::clone(&gate);
        let takes = std::sync::atomic::AtomicUsize::new(0);
        move || {
            gate.pass();
            let busy = takes.fetch_add(1, Ordering::AcqRel) == 0;
            Ok((!busy).then(|| Box::new(()) as crate::keep_out::Hold))
        }
    }));
    gate.know(run.flow().shared());
    run.until_started();
    // Room for one copy of the `.new` beside the one that the cut left, and not for two: the need
    // of a copy by the charge of its blocks, less half of the `.new` that stands.
    let account = Arc::clone(run.account.as_ref().unwrap());
    let (path, _, _) = &before[&in_work];
    let len = std::fs::metadata(run.telemetry().join(path)).unwrap().len();
    let stale = account.charge_of(&format!("{path}.new")).unwrap();
    let used = account.usage().bytes;
    let limit = used + account.write_charge(0, 0, len) - stale / 2;
    account.set_policy(crate::retention::Policy {
        limit,
        target: limit,
        ..account.policy()
    });
    let left = news(&run);
    let kept = left
        .iter()
        .map(|path| std::fs::read(path).ok())
        .collect::<Vec<_>>();
    gate.open();
    assert_eq!(left.len(), 1, "the start deleted the .new");
    let began = std::time::Instant::now();
    while !job_file(&run).is_some_and(|job| cleared(&job)) {
        assert!(
            began.elapsed() < PATIENCE,
            "the end of step 4: {:?} {:?} {:?} {:?}",
            job_file(&run),
            run.flow().health(),
            account.usage(),
            news(&run)
        );
        run.step(Duration::from_millis(100));
        std::thread::sleep(Duration::from_millis(2));
    }
    assert!(
        kept[0].as_ref() == Some(&cut),
        "the .new is not the one that the cut left"
    );
    let job = step_until_job(&run, "the end of step 4", cleared);
    assert!(stalled(&run).is_none(), "{:?}", stalled(&run));
    assert!(news(&run).is_empty(), "{:?}", news(&run));
    assert_eq!(run.flow().health().redaction_waits, None);
    let after = sealed(&run);
    for (number, (path, rows, _)) in &before {
        assert_eq!(
            after.get(number).map(|known| known.1),
            Some(*rows),
            "{path}"
        );
        assert_trailer_of_frames(&run, path);
    }
    assert_eq!(job.cursor.unwrap().name_rows, SENT);
    let boundary = job.boundary.unwrap();
    assert_eq!(named_rows(&run, boundary.segment, boundary.line), 0);
}

/// What holds a take of the hold after the start of the log until the test looked at the disk: the
/// flow, once the test knows it, and whether the test looked. The hold of the flow is weak, as the
/// tree of the flow holds the gate.
#[derive(Default)]
pub(super) struct Gate {
    state: std::sync::Mutex<(Option<std::sync::Weak<crate::flow::shared::Shared>>, bool)>,
    turned: std::sync::Condvar,
}

impl Gate {
    /// Give the gate the flow whose start it waits for.
    pub(super) fn know(&self, shared: &Arc<crate::flow::shared::Shared>) {
        self.state.lock().unwrap().0 = Some(Arc::downgrade(shared));
        self.turned.notify_all();
    }

    /// Let each take after the start pass.
    pub(super) fn open(&self) {
        self.state.lock().unwrap().1 = true;
        self.turned.notify_all();
    }

    /// Wait until the test knows the flow. A take in the start passes then, and a take after the
    /// start waits until the test looked.
    pub(super) fn pass(&self) {
        let state = self.state.lock().unwrap();
        let (state, _) = self
            .turned
            .wait_timeout_while(state, PATIENCE, |(flow, _)| flow.is_none())
            .unwrap();
        let started = state
            .0
            .as_ref()
            .and_then(std::sync::Weak::upgrade)
            .is_some_and(|flow| !flow.starting.load(Ordering::Acquire));
        if started {
            let (state, _) = self
                .turned
                .wait_timeout_while(state, PATIENCE, |(_, looked)| !*looked)
                .unwrap();
            assert!(state.1, "the test did not look within {PATIENCE:?}");
        }
    }
}

/// Each entry of the trailer of the segment at `path` is the entry of its frame as a seal builds
/// it: its place, its counts, its bounds and the bloom of the names of its rows.
fn assert_trailer_of_frames(run: &Run, path: &str) {
    let bytes = std::fs::read(run.telemetry().join(path)).unwrap();
    let (mut built, mut listed) = (Vec::new(), Vec::new());
    let mut at = 0;
    let mut unpacked = Vec::new();
    while let Ok(frame::Read::Valid { header, body }) =
        frame::read(&bytes, at, frame::Before::default(), &mut unpacked)
    {
        match &body {
            Body::TrailerPart(part) => listed.extend(part.entries.iter().cloned()),
            _ => built.push(crate::segment::entry(at as u64, &header, &body)),
        }
        at += header.frame_len();
    }
    assert!(!listed.is_empty(), "{path}: no trailer");
    assert_eq!(listed, built, "{path}");
}

/// The hold of a segment, the check of its path and the delete of its `.new`, as the tries name
/// them.
fn write_of(write: &str, number: u64) -> String {
    format!("the {write} of segment {number}")
}

/// The hold of a segment fails 30 times, then is taken, and the `.new` then fails once. The hold
/// then fails 40 more times: no stall, as the take reset its count, and the job ends. Break: no
/// reset at a take.
#[test]
fn a_take_of_the_hold_resets_its_count() {
    let mode = Arc::new(AtomicU8::new(0));
    let run = with_segments(super::tries_tests::moded(Arc::clone(&mode)));
    let before = sealed(&run);
    run.flow()
        .redact(Column::Name, false, "admin", NOW, PATIENCE)
        .unwrap();
    step_until_job(&run, "the boundary", |job| job.boundary.is_some());
    mode.store(2, Ordering::Release);
    let first_failed = || {
        let tries = run
            .flow()
            .shared()
            .redaction_hooks
            .tries
            .lock()
            .unwrap()
            .clone();
        tries
            .into_iter()
            .find(|of| of.starts_with("the hold of segment "))
    };
    tick_until(&run, "a failed take", || first_failed().is_some());
    let hold = first_failed().unwrap();
    let number: u64 = hold.rsplit(' ').next().unwrap().parse().unwrap();
    tick_until(&run, "30 failed takes", || tries_of(&run, &hold) == 30);
    let new = format!("telemetry/{}.new", before[&number].0);
    run.recorder.fail(Step::Write, &new, Errno::IO);
    mode.store(0, Ordering::Release);
    let new_try = write_of("write of the .new", number);
    tick_until(&run, "the failed .new", || tries_of(&run, &new_try) == 1);
    mode.store(2, Ordering::Release);
    tick_until(&run, "40 more failed takes", || tries_of(&run, &hold) == 70);
    assert!(stalled(&run).is_none(), "{:?}", stalled(&run));
    mode.store(0, Ordering::Release);
    step_until_job(&run, "the end of step 4", cleared);
    assert!(stalled(&run).is_none(), "{:?}", stalled(&run));
}

/// The check of the path of a segment fails 59 times. The next check works and finds another file
/// at the path, and the delete of the `.new` then fails once: no stall, as the check that worked
/// reset its count, and the job ends. Break: the check and the delete share one count.
#[test]
fn a_check_that_finds_another_file_resets_its_count() {
    use std::os::unix::fs::PermissionsExt;
    let run = with_segments(free());
    let (number, (path, _, _)) = sealed(&run).into_iter().next().unwrap();
    let full = run.telemetry().join(&path);
    let mode = std::fs::metadata(&full).unwrap().permissions().mode() & 0o7777;
    let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    run.flow().shared().redaction_hooks.before_check.every({
        let (calls, full, recorder) = (Arc::clone(&calls), full.clone(), Arc::clone(&run.recorder));
        let new = format!("telemetry/{path}.new");
        move || match calls.fetch_add(1, Ordering::AcqRel) + 1 {
            // The check cannot open the file: a try that counts.
            ..60 => {
                std::fs::set_permissions(&full, std::fs::Permissions::from_mode(0o000)).unwrap()
            }
            60 => {
                let bytes = std::fs::read(&full).unwrap();
                std::fs::remove_file(&full).unwrap();
                std::fs::write(&full, bytes).unwrap();
                recorder.fail(Step::Unlink, &new, Errno::IO);
            }
            _ => {}
        }
    });
    run.flow()
        .redact(Column::Name, false, "admin", NOW, PATIENCE)
        .unwrap();
    let check = write_of("check of the path", number);
    for failed in 1..60 {
        tick_until(&run, "a failed check", || tries_of(&run, &check) == failed);
        std::fs::set_permissions(&full, std::fs::Permissions::from_mode(mode)).unwrap();
    }
    let delete = write_of("delete of the .new", number);
    tick_until(&run, "the failed delete", || tries_of(&run, &delete) == 1);
    let job = step_until_job(&run, "the end of step 4", cleared);
    run.flow().shared().redaction_hooks.before_check.clear();
    assert!(stalled(&run).is_none(), "{:?}", stalled(&run));
    assert_eq!(tries_of(&run, &check), 59);
    assert_eq!(job.cursor.unwrap().name_rows, SENT);
}

/// The day folder of the log can be written by other users at step 4: the job stalls at the
/// first try. Break: a folder that the layer does not trust counts as a try.
#[test]
fn an_untrusted_folder_of_the_log_at_step_4_stalls_at_once() {
    use std::os::unix::fs::PermissionsExt;
    let run = with_segments(free());
    let day = run.telemetry().join("log/2026/12/03");
    let was = std::fs::metadata(&day).unwrap().permissions().mode() & 0o7777;
    run.flow().shared().redaction_hooks.after_boundary.set({
        let day = day.clone();
        move || std::fs::set_permissions(&day, std::fs::Permissions::from_mode(0o777)).unwrap()
    });
    run.flow()
        .redact(Column::Name, false, "admin", NOW, PATIENCE)
        .unwrap();
    tick_until(&run, "the stall", || stalled(&run).is_some());
    std::fs::set_permissions(&day, std::fs::Permissions::from_mode(was)).unwrap();
    let why = stalled(&run).unwrap();
    assert!(
        why.contains("of segment 1") && why.contains("after 1 tries"),
        "{why}"
    );
    let job = job_file(&run).unwrap();
    assert!(job.cursor.is_none(), "{job:?}");
}

/// The path of the `.new` of the first segment, below the base of the recorder.
pub(super) fn first_new(run: &Run) -> String {
    let (_, (path, _, _)) = sealed(run).into_iter().next().unwrap();
    format!("telemetry/{path}.new")
}

/// The write of the `.new` of a segment, as the tries name it.
pub(super) const NEW_1: &str = "the write of the .new of segment 1";

/// The write of the `.new` fails 60 times: the job stalls. The read works at each try, and the
/// file in work is written once. Break: the success of the read resets the count of the `.new`.
#[test]
fn a_new_that_fails_60_times_stalls_the_job() {
    let run = with_segments(free());
    let new = first_new(&run);
    for _ in 0..TRIES {
        run.recorder.fail(Step::Write, &new, Errno::IO);
    }
    run.flow()
        .redact(Column::Name, false, "admin", NOW, PATIENCE)
        .unwrap();
    run.step_until("the stall", Duration::from_secs(120), |_| {
        stalled(&run).is_some()
    });
    let why = stalled(&run).unwrap();
    assert!(why.contains(NEW_1) && why.contains("60 tries"), "{why}");
    assert_eq!(tries_of(&run, NEW_1), TRIES);
    let job = job_file(&run).unwrap();
    assert!(job.cursor.is_none() && job.in_work.is_some(), "{job:?}");
}

/// The `.new` fails 30 times, then works, and the write of the cursor then fails once. At the
/// next turns the same `.new` fails 40 more times: no stall, and the job ends. Break: a success
/// does not reset its own count.
#[test]
fn a_success_resets_the_count_of_its_own_write() {
    let run = with_segments(free());
    let new = first_new(&run);
    for _ in 0..30 {
        run.recorder.fail(Step::Write, &new, Errno::IO);
    }
    run.flow()
        .redact(Column::Name, false, "admin", NOW, PATIENCE)
        .unwrap();
    tick_until(&run, "30 failed tries", || tries_of(&run, NEW_1) == 30);
    run.recorder
        .fail(Step::Write, "telemetry/redaction.pending.new", Errno::NOSPC);
    let cursor = "the write of the cursor of segment 1";
    tick_until(&run, "the failed cursor", || tries_of(&run, cursor) == 1);
    for _ in 0..40 {
        run.recorder.fail(Step::Write, &new, Errno::IO);
    }
    run.step_until("40 more tries", Duration::from_secs(120), |_| {
        tries_of(&run, NEW_1) == 70
    });
    let job = step_until_job(&run, "the end of step 4", cleared);
    assert!(stalled(&run).is_none(), "{:?}", stalled(&run));
    assert!(job.cursor.is_some());
}

/// The sync of the `.new` of a segment fails once: one try counts, with no rename and no move of
/// the cursor, and the next try works. Break: a failed sync of a `.new` stalls at once.
#[test]
fn a_failed_sync_of_a_new_counts_one_try() {
    let run = with_segments(free());
    let new = first_new(&run);
    let (_, (path, _, _)) = sealed(&run).into_iter().next().unwrap();
    let ino = inode(&run, &path);
    run.recorder.fail(Step::Sync, &new, Errno::IO);
    run.flow()
        .redact(Column::Name, false, "admin", NOW, PATIENCE)
        .unwrap();
    let rename = "the rename of segment 1";
    tick_until(&run, "the failed sync", || tries_of(&run, rename) == 1);
    assert_eq!(failures(&run, Step::Sync, &new), 1);
    assert_eq!(inode(&run, &path), ino, "a rename after the failed sync");
    assert!(job_file(&run).unwrap().cursor.is_none());
    let job = step_until_job(&run, "the end of step 4", cleared);
    assert!(stalled(&run).is_none(), "{:?}", stalled(&run));
    assert_ne!(inode(&run, &path), ino);
    assert!(job.cursor.is_some());
}

/// The record of a step 4.
struct Step4 {
    /// The segments of before the job.
    before: BTreeMap<u64, (String, u64, u64)>,
    size_bound: u64,
    boundary: crate::frame::Boundary,
    images: Vec<crate::durable::images::Image>,
}

/// The images of step 4, from the boundary to the end. Images with the same job file and the same files
/// of the log are one.
fn cuts_in_step_4() -> Step4 {
    // Two to four files up to the boundary, and the images from the write of the boundary on, so
    // that the images stay few. How the rows of three flushes fall into segments depends on the
    // frames that the writer makes of them, but each row is up to the boundary all the same.
    let run = with_flushes(free(), 3);
    let before = sealed(&run);
    assert!((1..=3).contains(&before.len()), "{before:?}");
    let from = Arc::new(std::sync::atomic::AtomicUsize::new(usize::MAX));
    run.flow().shared().redaction_hooks.after_boundary.set({
        let (recorder, from) = (Arc::clone(&run.recorder), Arc::clone(&from));
        move || from.store(recorder.mark(), Ordering::Release)
    });
    let job = clear_names(&run);
    let from = from.load(Ordering::Acquire);
    assert_ne!(from, usize::MAX);
    let boundary = job.boundary.unwrap();
    let mut images = Vec::new();
    let mut seen = std::collections::BTreeSet::new();
    run.recorder.each_image(from, &mut |image| {
        let Some(bytes) = image.file(&format!("telemetry/{}", super::JOB_FILE)) else {
            return;
        };
        let super::Found::Job(job) = super::job_of(bytes) else {
            return;
        };
        // A cut whose job file and files of the log are those of an image seen before gives the
        // same step 4.
        let key: Vec<_> = image
            .tree()
            .iter()
            .filter(|(path, _)| {
                path.starts_with("telemetry/log/")
                    || path.ends_with(super::JOB_FILE)
                    || path.ends_with(&format!("{}.new", super::JOB_FILE))
            })
            .map(|(path, entry)| (path.clone(), entry.clone()))
            .collect();
        if job.boundary.is_some() && seen.insert(key) {
            images.push(image.clone());
        }
    });
    until("no stall", || stalled(&run).is_none());
    Step4 {
        before,
        size_bound: run.size_bound,
        boundary,
        images,
    }
}

/// A start on `image` of [`cuts_in_step_4`], to the end of its step 4.
fn goes_on_from_the_job_file(cuts: &Step4, image: &crate::durable::images::Image) {
    let mut cut = Run::new();
    cut.size_bound = cuts.size_bound;
    image.write_to(cut.root.path()).unwrap();
    attach_again(&mut cut);
    cut.start(free());
    cut.until_started();
    let bytes = image
        .file(&format!("telemetry/{}", super::JOB_FILE))
        .unwrap();
    let super::Found::Job(at_cut) = super::job_of(bytes) else {
        panic!("no job in {}", image.describe());
    };
    let job = step_until_job(&cut, "the end of step 4", cleared);
    let said = format!(
        "{}: the job at the cut {at_cut:?}, at the end {job:?}, the segments {:?}",
        image.describe(),
        sealed(&cut)
    );
    assert_eq!(job.cursor.unwrap().name_rows, 3 * BATCH, "{said}");
    assert_eq!(
        named_rows(&cut, cuts.boundary.segment, cuts.boundary.line),
        0,
        "{said}"
    );
    let after = sealed(&cut);
    for (number, (path, rows, _)) in &cuts.before {
        assert_eq!(
            after.get(number).map(|known| known.1),
            Some(*rows),
            "{said}: {path}"
        );
    }
    assert!(news(&cut).is_empty(), "{said}");
}

crate::shares::shares! {
    /// Each crash image of step 4, from the boundary to the end, then a start on it: the start goes
    /// on to the end of step 4, each segment up to the boundary is clear and whole, no `.new` is
    /// left, and the cursor counts each row once. Break: the start renames the `.new` it finds.
    a_cut_at_each_step_of_step_4_goes_on_from_the_job_file: Step4 = cuts_in_step_4(), goes_on_from_the_job_file;
    share_1 share_2 share_3 share_4 share_5 share_6
}
