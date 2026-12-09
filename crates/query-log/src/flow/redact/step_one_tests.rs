//! Step 1 of a redaction on the files that no op names by a path: names with bytes past the
//! set of the layer, a path past its bound, a folder whose name is not UTF-8, and a listed name
//! past its bound. Then the stops of step 1: a folder that the layer does not trust, and a delete
//! that fails in each try. Then the start of the rollups that step 1 owes across a failed try, the
//! charge of a file that step 1 deletes, and a job file that no try reads.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use rustix::fs::{AtFlags, Mode, OFlags};
use rustix::io::Errno;

use super::JOB_FILE;

/// The path of the job file in work, below the base of the recorder.
const JOB_NEW: &str = "telemetry/redaction.pending.new";
use super::fault_tests::{
    RAW_VALUE, after_step_2, attach_again, failures, fired, job_file, later_frame, raw_value_under,
    step_until_job, synced,
};
use crate::Column;
use crate::durable::Step;
use crate::flow::testing::{NOW, PATIENCE, Run, free, send, taken};

/// The folder of the segments of the day of [`NOW`], below the root of the tree.
const DAY_FOLDER: &str = "log/2026/12/03";

/// The parts of the folder chain of [`long_chain`], each of 240 bytes.
const LONG_PARTS: usize = 18;

/// Make a chain of [`LONG_PARTS`] folders below `at` by `mkdirat`, as no full path of it passes
/// `PATH_MAX`, and a file `leaf` with [`RAW_VALUE`] in the last. The last folder, opened.
fn long_chain(at: &Path) -> rustix::fd::OwnedFd {
    let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC;
    let mut folder = rustix::fs::open(at, flags, Mode::empty()).unwrap();
    let part = "l".repeat(240);
    for _ in 0..LONG_PARTS {
        rustix::fs::mkdirat(&folder, part.as_str(), Mode::from_raw_mode(0o700)).unwrap();
        folder = rustix::fs::openat(&folder, part.as_str(), flags, Mode::empty()).unwrap();
    }
    let leaf = rustix::fs::openat(
        &folder,
        "leaf",
        OFlags::WRONLY | OFlags::CREATE | OFlags::CLOEXEC,
        Mode::from_raw_mode(0o600),
    )
    .unwrap();
    rustix::io::write(&leaf, RAW_VALUE).unwrap();
    folder
}

/// Ask for a redaction of the names in `run`.
pub(super) fn redact(run: &Run) {
    run.flow()
        .redact(Column::Name, false, "admin", NOW, PATIENCE)
        .unwrap();
}

/// Step 1 deletes each file that the read of `set-aside/` lists, though no op names it by a
/// path: a name with a space, one past ASCII, one with `~`, a path past 255 bytes, a file in a
/// folder whose name is not UTF-8, and a file whose path is past the bound of a listed name. The
/// job then goes past step 2, and no file holds the raw value. The list names each lossy, and
/// counts the long one as left out. Break: leave the files that `parts` refuses.
#[test]
fn step_1_deletes_each_file_that_no_op_names_by_a_path() {
    let mut run = Run::started();
    assert!(run.stop());
    let aside = run.telemetry().join("set-aside");
    std::fs::create_dir_all(&aside).unwrap();
    for name in ["a b", "café", "x~"] {
        std::fs::write(aside.join(name), RAW_VALUE).unwrap();
    }
    let deep = aside.join("d".repeat(200));
    std::fs::create_dir_all(&deep).unwrap();
    std::fs::write(deep.join("e".repeat(100)), RAW_VALUE).unwrap();
    let odd = aside.join(std::ffi::OsStr::from_bytes(b"raw-\xff"));
    std::fs::create_dir(&odd).unwrap();
    std::fs::write(odd.join("inner"), RAW_VALUE).unwrap();
    let long = long_chain(&aside);
    run.start(free());
    run.until_started();
    // The walk of the test reads no path past `PATH_MAX`, so the long one is looked at by its
    // folder.
    assert_eq!(raw_value_under(&run.telemetry()).len(), 5);
    assert!(rustix::fs::statat(&long, "leaf", AtFlags::SYMLINK_NOFOLLOW).is_ok());
    redact(&run);
    let job = step_until_job(&run, "step 1", |job| !job.deleted.is_empty());
    run.step_until("step 2", Duration::from_secs(10), |_| after_step_2(&run));
    let left = raw_value_under(&run.telemetry());
    assert!(left.is_empty(), "{left:?}");
    assert_eq!(
        rustix::fs::statat(&long, "leaf", AtFlags::SYMLINK_NOFOLLOW).err(),
        Some(Errno::NOENT)
    );
    let named = [
        "set-aside/a b".to_owned(),
        "set-aside/café".to_owned(),
        "set-aside/x~".to_owned(),
        format!("set-aside/{}/{}", "d".repeat(200), "e".repeat(100)),
        "set-aside/raw-\u{fffd}#7261772dff/inner".to_owned(),
    ];
    for name in &named {
        assert!(job.deleted.contains(name), "{name} in {:?}", job.deleted);
    }
    assert_eq!(job.deleted.last().map(String::as_str), Some("+1"));
    assert_eq!(run.flow().health().redaction_stopped, None);
}

/// A folder of `set-aside/` that any user can write: the list of step 1 refuses it, so the job
/// stops in the run with the reason in the health. It never tries again in the run, never goes
/// past step 2, and the file in the folder stays. Break: try the list again at each tick.
#[test]
fn a_folder_that_the_layer_does_not_trust_stops_step_1_with_its_reason() {
    let mut run = Run::started();
    assert!(run.stop());
    let open = run.telemetry().join("set-aside/open");
    std::fs::create_dir_all(&open).unwrap();
    std::fs::write(open.join("f"), RAW_VALUE).unwrap();
    std::fs::set_permissions(&open, std::fs::Permissions::from_mode(0o777)).unwrap();
    run.start(free());
    run.until_started();
    redact(&run);
    run.step_until("the stop of the job", Duration::from_secs(10), |flow| {
        flow.health().redaction_stopped.is_some()
    });
    let why = run.flow().health().redaction_stopped.unwrap();
    assert!(
        why.contains("step 1") && why.contains("set-aside/open"),
        "{why}"
    );
    for _ in 0..5 {
        run.step(Duration::from_millis(200));
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(!after_step_2(&run));
    assert!(open.join("f").exists());
    assert_eq!(run.flow().health().writes_stopped, None);
}

/// A delete of step 1 that fails in each of its 3 tries: the job stops in the run with the
/// reason in the health, and never goes past the file that it did not delete. Break: go on past
/// a failed delete.
#[test]
fn a_delete_that_fails_in_each_try_stops_the_job_before_step_2() {
    let mut run = Run::new();
    let aside = run.telemetry().join("set-aside");
    std::fs::create_dir_all(&aside).unwrap();
    std::fs::write(aside.join("hold"), RAW_VALUE).unwrap();
    attach_again(&mut run);
    let path = "telemetry/set-aside/hold";
    for _ in 0..3 {
        run.recorder.fail(Step::Unlink, path, Errno::IO);
    }
    run.start(free());
    run.until_started();
    redact(&run);
    run.step_until("the stop of the job", Duration::from_secs(10), |flow| {
        flow.health().redaction_stopped.is_some()
    });
    assert_eq!(failures(&run, Step::Unlink, path), 3);
    let why = run.flow().health().redaction_stopped.unwrap();
    assert!(why.contains("a delete"), "{why}");
    assert!(!after_step_2(&run));
    assert!(aside.join("hold").exists());
    let job = job_file(&run).unwrap();
    assert!(job.deleted.contains(&"set-aside/hold".to_owned()));
}

/// The log of `run` with a segment of a later version, which holds the rollups off at the next
/// start, and the file `set-aside/hold`. A recorder that knows each folder by its path.
pub(super) fn later_segment(run: &mut Run) {
    send(run, 0, 5, NOW);
    taken(run);
    synced(run);
    assert!(run.stop());
    let log = run.telemetry().join(DAY_FOLDER);
    let mut newest: Vec<_> = std::fs::read_dir(&log)
        .unwrap()
        .flatten()
        .map(|entry| entry.path())
        .filter(|path| path.extension().is_some_and(|ext| ext == "seg"))
        .collect();
    newest.sort();
    let newest = newest.pop().unwrap();
    let mut bytes = std::fs::read(&newest).unwrap();
    bytes.extend_from_slice(&later_frame(9, NOW));
    std::fs::write(&newest, &bytes).unwrap();
    let aside = run.telemetry().join("set-aside");
    std::fs::create_dir_all(&aside).unwrap();
    std::fs::write(aside.join("hold"), RAW_VALUE).unwrap();
    attach_again(run);
}

/// Step 1 deletes the segment of a later version, then its delete of `set-aside/hold` fails
/// once. The next try finds no such segment, and the rollups still start again: the job owes
/// their start across its tries. Break: keep the need in a local of one try.
#[test]
fn the_rollups_start_again_after_a_later_delete_of_step_1_fails() {
    let mut run = Run::started();
    later_segment(&mut run);
    let path = "telemetry/set-aside/hold";
    run.recorder.fail(Step::Unlink, path, Errno::IO);
    run.start(free());
    run.until_started();
    assert!(run.flow().health().rollups_stopped.is_some());
    redact(&run);
    let hold = run.telemetry().join("set-aside/hold");
    run.step_until("the rollups run again", Duration::from_secs(10), |flow| {
        flow.health().rollups_stopped.is_none() && !hold.exists()
    });
    assert!(fired(&run, Step::Unlink, path));
}

/// Whether the process runs as root, which reads a file with no right to read it.
pub(super) fn as_root() -> bool {
    rustix::process::geteuid().is_root()
}

/// A month file of `run` that no read can open, made after the start so that the start reads
/// none. Its path.
pub(super) fn unreadable_month(run: &Run) -> std::path::PathBuf {
    let month = run.telemetry().join(crate::rollup::month_path(2026, 11));
    std::fs::create_dir_all(month.parent().unwrap()).unwrap();
    std::fs::write(&month, b"").unwrap();
    std::fs::set_permissions(&month, std::fs::Permissions::from_mode(0o000)).unwrap();
    month
}

/// The read of the month files fails at the start of the rollups that step 1 owes: the job
/// goes on to step 2 and tries the start again at its next turn, and the rollups run once the
/// read works. Break: drop the need after one failed read.
#[test]
fn the_rollups_start_again_after_a_read_of_the_month_files_fails() {
    if as_root() {
        return;
    }
    let mut run = Run::started();
    later_segment(&mut run);
    run.start(free());
    run.until_started();
    assert!(run.flow().health().rollups_stopped.is_some());
    let month = unreadable_month(&run);
    let shared = Arc::clone(run.flow().shared());
    let epoch = shared.enter_epoch();
    redact(&run);
    run.step_until("step 2", Duration::from_secs(10), |_| after_step_2(&run));
    assert!(run.flow().health().rollups_stopped.is_some());
    // The job waits in step 2 for the send of the old epoch, and looks again at each tick.
    run.step(Duration::from_secs(1));
    let why = run.flow().health().rollups_stopped.unwrap();
    assert!(why.contains("month files did not read"), "{why}");
    std::fs::remove_file(&month).unwrap();
    run.step_until("the rollups run again", Duration::from_secs(10), |flow| {
        flow.health().rollups_stopped.is_none()
    });
    shared.leave_epoch(epoch);
}

/// A stray `.new` under `log/` whose name is not UTF-8, which the account charges by its path
/// with the name in hex: step 1 deletes it by its raw bytes, its charge stays while a read holds
/// it, and goes once the hold drops. Break: delete it with no retire of its charge.
#[test]
fn a_delete_of_step_1_takes_the_charge_of_its_file_once_no_read_holds_it() {
    let mut run = Run::started();
    assert!(run.stop());
    let name = b"\xff.new";
    let file = run
        .telemetry()
        .join(DAY_FOLDER)
        .join(std::ffi::OsStr::from_bytes(name));
    std::fs::write(&file, vec![7u8; 64 << 10]).unwrap();
    run.start(free());
    run.until_started();
    let account = Arc::clone(run.account.as_ref().unwrap());
    let hex: String = name.iter().map(|byte| format!("{byte:02x}")).collect();
    let found = format!("{DAY_FOLDER}/\0{hex}");
    let generation = account
        .generation(&found)
        .expect("the account charges the file");
    let hold = account.hold_entry(generation).unwrap();
    let before = account.usage();
    // Step 2 waits for this send, so no seal of step 3 changes the usage.
    let shared = Arc::clone(run.flow().shared());
    let epoch = shared.enter_epoch();
    redact(&run);
    run.step_until("step 2", Duration::from_secs(10), |_| after_step_2(&run));
    assert!(!file.exists());
    let held = account.usage();
    assert_eq!(held.held, 1, "{before:?} {held:?}");
    assert!(held.bytes >= before.bytes, "{before:?} {held:?}");
    drop(hold);
    let after = account.usage();
    assert_eq!(after.held, 0);
    assert!(after.bytes + (64 << 10) <= held.bytes, "{held:?} {after:?}");
    shared.leave_epoch(epoch);
}

/// A job file that is a symbolic link, or a file with no right to read it: no later try reads
/// it, so the start stops the writes with the reason, and never reads it again for ever. Break:
/// take each error of I/O as one that can pass.
#[test]
fn a_job_file_that_no_try_reads_stops_the_writes() {
    for unread in ["link", "no right"] {
        if unread == "no right" && as_root() {
            continue;
        }
        let mut run = Run::new();
        std::fs::create_dir_all(run.telemetry()).unwrap();
        let job = run.telemetry().join(JOB_FILE);
        match unread {
            "link" => std::os::unix::fs::symlink("elsewhere", &job).unwrap(),
            _ => {
                std::fs::write(&job, b"job").unwrap();
                std::fs::set_permissions(&job, std::fs::Permissions::from_mode(0o000)).unwrap();
            }
        }
        run.start(free());
        run.until("the writes stop", |flow| {
            flow.health().writes_stopped.is_some()
        });
        let why = run.flow().health().writes_stopped.unwrap();
        assert!(why.contains("job file"), "{unread}: {why}");
    }
}

/// The write of the job file of step 1 fails in each of its 3 tries: the job stops in the run
/// with the reason in the health, never goes past step 2, and lets the hold go. Break: try the
/// write again for ever.
#[test]
fn a_write_of_the_job_file_that_fails_in_each_try_stops_step_1() {
    let run = Run::started();
    // The request writes the job file first, then step 1 writes it at each try.
    run.recorder.pass(Step::Write, JOB_NEW);
    for _ in 0..3 {
        run.recorder.fail(Step::Write, JOB_NEW, Errno::NOSPC);
    }
    redact(&run);
    run.step_until("the stop of the job", Duration::from_secs(10), |flow| {
        flow.health().redaction_stopped.is_some()
    });
    assert_eq!(failures(&run, Step::Write, JOB_NEW), 3);
    let why = run.flow().health().redaction_stopped.unwrap();
    assert!(why.contains("the write of the job file"), "{why}");
    assert!(!after_step_2(&run));
    assert!(
        job_file(&run).is_some(),
        "the job file of the request stays"
    );
    let keep_out = run.flow().shared();
    assert!(keep_out.lock().redaction.pending.job.is_some());
}

/// The write of the job file of step 1 fails once: the next try writes it, and the job goes past
/// step 2 with no stop.
#[test]
fn a_write_of_the_job_file_that_fails_once_goes_on() {
    let run = Run::started();
    run.recorder.pass(Step::Write, JOB_NEW);
    run.recorder.fail(Step::Write, JOB_NEW, Errno::NOSPC);
    redact(&run);
    run.step_until("step 2", Duration::from_secs(10), |_| after_step_2(&run));
    assert_eq!(failures(&run, Step::Write, JOB_NEW), 1);
    assert_eq!(run.flow().health().redaction_stopped, None);
}
