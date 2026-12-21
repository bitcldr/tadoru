//! Step 5 of a redaction: the files that no build can clear, found again after step 4 and
//! deleted, with their names in the record, and the gate of the tests that holds a job before
//! the step.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::os::unix::ffi::OsStrExt;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use rustix::io::Errno;

use super::fault_tests::{attach_again, fired, job_file, later_frame, step_until_job, synced};
use super::finish_tests::{
    ask, board, capture, dirt, logged, open_gate, part_file, plant, records, stalled_in_step_5,
    until_done, with_rows,
};
use super::months_tests::{daily_name_keys, months_done, with_daily};
use super::rewrite_tests::{cleared, sealed, stalled, tick_until, with_flushes};
use super::{Outcome, Ticket};
use crate::Column;
use crate::durable::Step;
use crate::flow::testing::{NOW, PATIENCE, Run, send, step_shown, taken};
use crate::frame;
use crate::part::hooks;
use crate::rollup::month_path;

/// The names of each record of `run` of the job `job`, on the record of its first request.
fn deleted_of(run: &Run, job: u64) -> Vec<String> {
    records(run)
        .into_iter()
        .find(|record| record.job == job && record.request == 0)
        .and_then(|record| record.deleted)
        .unwrap()
}

/// The count of the files that the names of a record stand for: each name, and the count of
/// the last item `+N`.
fn files_in(deleted: &[String]) -> u64 {
    match deleted.last().and_then(|last| last.strip_prefix('+')) {
        Some(count) => count.parse::<u64>().unwrap() + deleted.len() as u64 - 1,
        None => deleted.len() as u64,
    }
}

/// S-1: the delete of a file of step 5 fails 60 times: the job stalls with the operation and
/// the path in the health, and each failed try logs one line with the path. Break: a failed
/// delete of step 5 tries again with no count.
#[test]
fn a_delete_of_step_5_that_fails_60_times_stalls_the_job() {
    capture();
    let run = with_rows();
    let ticket = ask(&run, "admin");
    let path = stalled_in_step_5(&run, "s1");
    let why = stalled(&run).unwrap();
    assert!(
        why.contains("the delete of a file of step 5")
            && why.contains("60 tries")
            && why.contains(&path),
        "{why}"
    );
    assert_eq!(logged(&[&path, "is tried again"]), 59);
    assert_eq!(logged(&[&path, "stalls in this run"]), 1);
    assert!(run.telemetry().join(&path).exists());
    assert_eq!(board(&run, ticket), Some(Outcome::Pending));
}

/// S-2: two month files of a later version hold the rollups off. A purge leaves them to step 5,
/// which deletes both, and the rollups start again with the purge. After `Done`, the close of
/// the next day and a restart, no daily list holds a name of before the purge, and neither file
/// stands. Breaks: (r4) step 5 skips the daily lists that the purge holds; (r5) step 5 takes only
/// the first month file of a later version.
#[test]
fn step_5_deletes_each_month_file_of_a_later_version() {
    let mut run = with_daily(crate::flow::testing::free());
    let purged = daily_name_keys(&run.telemetry());
    assert!(!purged.is_empty());
    assert!(run.stop());
    let later: Vec<_> = [(2026, 9), (2026, 10)]
        .into_iter()
        .map(|(year, month)| run.telemetry().join(month_path(year, month)))
        .collect();
    for file in &later {
        std::fs::write(file, later_frame(0, NOW)).unwrap();
    }
    attach_again(&mut run);
    run.start(crate::flow::testing::free());
    run.until_started();
    assert!(run.flow().health().rollups_stopped.is_some());
    let at = run.flow().shared().clock.wall_ms();
    let ticket = run
        .flow()
        .redact(Column::Name, true, "admin", at, PATIENCE)
        .unwrap();
    step_until_job(&run, "the end of step 4", |job| months_done(&run, job));
    assert!(later.iter().all(|file| file.exists()));
    open_gate(&run);
    until_done(&run, ticket);
    for file in &later {
        assert!(!file.exists(), "{}", file.display());
    }
    let deleted = deleted_of(&run, ticket.job);
    for (year, month) in [(2026, 9), (2026, 10)] {
        assert!(deleted.contains(&month_path(year, month)), "{deleted:?}");
    }
    run.until("the rollups run again", |flow| {
        flow.health().rollups_stopped.is_none()
    });
    let wall = run.flow().shared().clock.wall_ms();
    send(&run, 100, 5, wall);
    taken(&run);
    synced(&run);
    step_shown(&run, Duration::from_secs(24 * 3_600));
    run.step_until(
        "the daily lists of the next day",
        Duration::from_secs(120),
        |_| {
            daily_name_keys(&run.telemetry())
                .iter()
                .any(|key| key.contains("host-100."))
        },
    );
    let keys = daily_name_keys(&run.telemetry());
    assert!(keys.iter().all(|key| !purged.contains(key)), "{keys:?}");
    assert!(run.stop());
    run.start(crate::flow::testing::free());
    run.until_started();
    let keys = daily_name_keys(&run.telemetry());
    assert!(keys.iter().all(|key| !purged.contains(key)), "{keys:?}");
    assert!(keys.iter().any(|key| key.contains("host-100.")), "{keys:?}");
    for file in &later {
        assert!(!file.exists(), "{}", file.display());
    }
    assert!(
        dirt(&run.telemetry()).is_empty(),
        "{:?}",
        dirt(&run.telemetry())
    );
}

/// R-5: a job with no purge. Step 5 deletes a month file of a later version, and the start of
/// the rollups that the job then owes fails to write the repair of a month file with no valid
/// frame, which leaves its `.new`. After `Done`, and after a restart, a raw walk finds no `.new`.
/// Break: no scan after the start of the rollups.
#[test]
fn a_new_file_of_a_failed_repair_goes_before_the_end() {
    let mut run = with_rows();
    assert!(run.stop());
    let later = run.telemetry().join(month_path(2026, 10));
    std::fs::create_dir_all(later.parent().unwrap()).unwrap();
    std::fs::write(&later, later_frame(0, NOW)).unwrap();
    let broken = month_path(2026, 8);
    std::fs::write(run.telemetry().join(&broken), vec![0x5a; 4096]).unwrap();
    attach_again(&mut run);
    run.start(crate::flow::testing::free());
    run.until_started();
    assert!(run.flow().health().rollups_stopped.is_some());
    let ticket = ask(&run, "admin");
    step_until_job(&run, "the end of step 4", cleared);
    let new = format!("telemetry/{broken}.new");
    run.recorder.fail(Step::Write, &new, Errno::NOSPC);
    open_gate(&run);
    until_done(&run, ticket);
    assert!(!later.exists());
    assert!(fired(&run, Step::Write, &new));
    assert!(
        dirt(&run.telemetry()).is_empty(),
        "{:?}",
        dirt(&run.telemetry())
    );
    assert!(run.stop());
    run.start(crate::flow::testing::free());
    run.until_started();
    // The start sets the month file with no valid frame aside, as it would with no job: only a
    // `.new` would be the job's.
    let news: Vec<_> = dirt(&run.telemetry())
        .into_iter()
        .filter(|path| path.ends_with(".new"))
        .collect();
    assert!(news.is_empty(), "{news:?}");
}

/// 12c-2n: a start resumes the job at step 4, so no step 1 runs, and the `.new` of a segment
/// that a start under a backup leaves stands then. Step 5 deletes it: after `Done`, a raw walk finds no
/// `.new` under `log/` or `rollups/`, and the record names it. Break: step 5 takes no `.new`
/// of the log.
#[test]
fn step_5_deletes_a_new_file_that_a_start_left() {
    let mut run = with_rows();
    let ticket = ask(&run, "admin");
    let job = step_until_job(&run, "the end of step 4", cleared);
    assert!(run.stop());
    let (number, (path, _, _)) = sealed(&run).into_iter().next().unwrap();
    assert!(number <= job.boundary.unwrap().segment);
    attach_again(&mut run);
    run.start(crate::flow::testing::free());
    run.until_started();
    // The start deletes each `.new` under a short hold of its own, before its first turn, and a
    // backup that holds the lock then keeps it: here it comes after the start, as such a `.new`
    // stands for the job.
    let new = format!("{path}.new");
    plant(&run, &new, b"part of a seal");
    open_gate(&run);
    until_done(&run, ticket);
    assert!(
        dirt(&run.telemetry()).is_empty(),
        "{:?}",
        dirt(&run.telemetry())
    );
    let deleted = deleted_of(&run, ticket.job);
    assert!(deleted.contains(&new), "{deleted:?}");
}

/// N-1: a cut after the boundary, then the head of a segment up to the boundary overwritten,
/// then a start, which keeps the segment as one that no build can clear. The job deletes it, the
/// record names it, and after `Done` a raw walk of `log/` finds it nowhere. Break: step 5 takes
/// only `set-aside/` and the `.new` files.
#[test]
fn a_segment_with_no_head_after_a_cut_goes_before_the_end() {
    let mut run = with_flushes(crate::flow::testing::free(), 8);
    let before = sealed(&run);
    run.flow()
        .shared()
        .redaction_hooks
        .after_boundary
        .set(|| panic!("a cut after the boundary write"));
    let ticket = ask(&run, "admin");
    let job = step_until_job(&run, "the boundary", |job| job.boundary.is_some());
    run.until("the writes stop", |flow| {
        flow.health().writes_stopped.is_some()
    });
    assert!(run.stop());
    let boundary = job.boundary.unwrap();
    let (_, (path, _, _)) = before
        .iter()
        .find(|(number, _)| **number <= boundary.segment)
        .map(|(number, known)| (*number, known.clone()))
        .unwrap();
    let full = run.telemetry().join(&path);
    let mut bytes = std::fs::read(&full).unwrap();
    bytes[..frame::HEADER_BYTES].fill(0);
    std::fs::write(&full, bytes).unwrap();
    attach_again(&mut run);
    run.start(crate::flow::testing::free());
    run.until_started();
    open_gate(&run);
    until_done(&run, ticket);
    assert!(!full.exists());
    let deleted = deleted_of(&run, ticket.job);
    assert!(deleted.contains(&path), "{deleted:?}");
    let leaf = path.rsplit('/').next().unwrap().to_owned();
    let mut walk = vec![run.telemetry().join("log")];
    while let Some(folder) = walk.pop() {
        for entry in std::fs::read_dir(&folder).into_iter().flatten().flatten() {
            assert_ne!(entry.file_name().to_string_lossy(), leaf);
            if entry.path().is_dir() {
                walk.push(entry.path());
            }
        }
    }
}

/// 12c-15: a file that a start set aside after step 4, as a segment that turned bad: the start
/// resumes the job at step 4, and step 5 deletes the file, with one warning line that names it.
/// Break: step 5 passes over `set-aside/`.
#[test]
fn step_5_deletes_a_file_that_a_start_set_aside() {
    capture();
    let mut run = with_rows();
    let ticket = ask(&run, "admin");
    step_until_job(&run, "the end of step 4", cleared);
    assert!(run.stop());
    let name = format!("set-aside/bad-{}", rand::random::<u32>());
    std::fs::create_dir_all(run.telemetry().join("set-aside")).unwrap();
    std::fs::write(run.telemetry().join(&name), b"a segment that turned bad").unwrap();
    attach_again(&mut run);
    run.start(crate::flow::testing::free());
    run.until_started();
    open_gate(&run);
    until_done(&run, ticket);
    assert!(!run.telemetry().join(&name).exists());
    assert_eq!(
        logged(&[
            &name,
            "step 5 of a redaction deleted a file that no build can clear"
        ]),
        1
    );
    assert!(deleted_of(&run, ticket.job).contains(&name));
}

/// 12c-17: a job of two requests whose step 5 deletes 300 files, one with a newline and one
/// with bytes that are not UTF-8 in its name. The names are on the record of the first request
/// alone: a JSON array of the names that fit, each lossy with the hex of its bytes where it is
/// not UTF-8, and one count of the rest. Break: the names go on each record.
#[test]
fn the_names_of_300_files_go_on_one_record() {
    let mut run = with_rows();
    let first = ask(&run, "admin");
    let second = run
        .flow()
        .redact(Column::Client, false, "admin", NOW, PATIENCE)
        .unwrap();
    step_until_job(&run, "the end of step 4", cleared);
    assert!(run.stop());
    let aside = run.telemetry().join("set-aside");
    std::fs::create_dir_all(&aside).unwrap();
    std::fs::write(aside.join("a\nb"), b"x").unwrap();
    std::fs::write(aside.join(std::ffi::OsStr::from_bytes(b"\xff\xfe")), b"x").unwrap();
    for n in 0..298 {
        std::fs::write(aside.join(format!("f{n:03}")), b"x").unwrap();
    }
    run.start(crate::flow::testing::free());
    run.until_started();
    open_gate(&run);
    until_done(&run, first);
    let job = if second.job == first.job {
        None
    } else {
        Some(until_done(&run, second))
    };
    let deleted = deleted_of(&run, first.job);
    assert_eq!(files_in(&deleted), 300, "{deleted:?}");
    assert_eq!(deleted.last().unwrap(), "+46");
    assert!(
        deleted.contains(&"set-aside/a\nb".to_owned()),
        "{deleted:?}"
    );
    assert!(
        deleted.contains(&"set-aside/\u{fffd}\u{fffd}#fffe".to_owned()),
        "{deleted:?}"
    );
    for record in records(&run)
        .iter()
        .filter(|record| record.job == first.job)
    {
        assert_eq!(record.deleted.is_some(), record.request == 0, "{record:?}");
    }
    assert_eq!(job.is_some(), second.job != first.job);
    let text: String = rusqlite::Connection::open(part_file(&run))
        .unwrap()
        .query_row(
            "SELECT deleted FROM query_log_redactions WHERE job = ?1 AND request = 0",
            [i64::try_from(first.job).unwrap()],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(serde_json::from_str::<Vec<String>>(&text).unwrap(), deleted);
    assert!(std::fs::read_dir(&aside).unwrap().next().is_none());
}

/// D-3: 280 files with long names at step 1, past the bound of the bytes of the list. A segment
/// of a later version at step 4, past the full list, with a cut after its list that repeats it. Then
/// 30 files at step 5, a cut after the list of that batch, 20 more at the start, and 10 more
/// after a record that failed, which the last scan sends back to step 5 as a second batch. The
/// record counts each file once. Break: one count by max across the steps.
#[test]
fn the_record_counts_each_file_of_each_step_once() {
    let mut run = with_flushes(crate::flow::testing::free(), 8);
    assert!(run.stop());
    let aside = run.telemetry().join("set-aside");
    std::fs::create_dir_all(&aside).unwrap();
    let long = |prefix: &str, n: usize| format!("{prefix}{n:03}-{}", "l".repeat(240));
    for n in 0..280 {
        std::fs::write(aside.join(long("a", n)), b"x").unwrap();
    }
    let (_, (path, _, _)) = sealed(&run)
        .into_iter()
        .filter(|(_, known)| known.1 > 0)
        .nth(1)
        .unwrap();
    super::clear_tests::later_rows(&run.telemetry().join(&path));
    attach_again(&mut run);
    run.start(crate::flow::testing::free());
    run.until_started();
    run.flow()
        .shared()
        .redaction_hooks
        .before_remove
        .set(|| panic!("a cut after the list of step 4"));
    let ticket = ask(&run, "admin");
    run.until("the writes stop", |flow| {
        flow.health().writes_stopped.is_some()
    });
    assert!(run.stop());
    let job = job_file(&run).unwrap();
    assert!(
        job.deleted.iter().any(|item| item.contains("@4:")),
        "{:?}",
        job.deleted.last()
    );
    for n in 0..30 {
        std::fs::write(aside.join(long("b", n)), b"x").unwrap();
    }
    attach_again(&mut run);
    run.start(crate::flow::testing::free());
    run.until_started();
    let job_path = run.telemetry().join(super::JOB_FILE);
    let cut = Arc::new(AtomicBool::new(false));
    run.recorder.after_each(Some(Arc::new({
        let cut = Arc::clone(&cut);
        move || {
            let listed = std::fs::read(&job_path)
                .ok()
                .and_then(|bytes| match super::job_of(&bytes) {
                    super::Found::Job(job) => Some(job),
                    _ => None,
                })
                .is_some_and(|job| job.deleted.iter().any(|item| item.contains("@5:")));
            if listed && !cut.swap(true, Ordering::AcqRel) {
                panic!("a cut after the list of step 5");
            }
        }
    })));
    open_gate(&run);
    run.until("the writes stop", |flow| {
        flow.health().writes_stopped.is_some()
    });
    assert!(run.stop());
    run.recorder.after_each(None);
    for n in 0..20 {
        std::fs::write(aside.join(long("c", n)), b"x").unwrap();
    }
    attach_again(&mut run);
    run.start(crate::flow::testing::free());
    run.until_started();
    let part = part_file(&run);
    let tried = Arc::new(AtomicUsize::new(0));
    hooks::around_record(
        &part,
        {
            let tried = Arc::clone(&tried);
            move || {
                tried.fetch_add(1, Ordering::AcqRel);
            }
        },
        || {},
    );
    hooks::fail_records(&part, 1);
    open_gate(&run);
    tick_until(&run, "the failed record", || {
        tried.load(Ordering::Acquire) == 1
    });
    for n in 0..10 {
        std::fs::write(aside.join(long("d", n)), b"x").unwrap();
    }
    until_done(&run, ticket);
    let deleted = deleted_of(&run, ticket.job);
    let others: Vec<_> = deleted
        .iter()
        .filter(|name| !name.starts_with("set-aside/") || name.len() < 200)
        .collect();
    assert_eq!(files_in(&deleted), 280 + 1 + 30 + 20 + 10, "{others:?}");
    assert_eq!(
        files_in(&deleted),
        280 + 1 + 30 + 20 + 10,
        "{:?}",
        deleted.last()
    );
    assert!(std::fs::read_dir(&aside).unwrap().next().is_none());
    assert!(
        dirt(&run.telemetry()).is_empty(),
        "{:?}",
        dirt(&run.telemetry())
    );
}

/// G-1: the gate is shut after step 4, the job owes nothing, and a backup holds the lock. For
/// ten ticks the writer reaches its wait with no turn due, and takes no hold for the job: the
/// job has no look. Break: step 5 with the gate shut takes the arms of the other steps.
#[test]
fn a_shut_gate_gives_the_job_no_turn() {
    let held = Arc::new(AtomicBool::new(false));
    let mut run = Run::new();
    run.start(crate::flow::testing::switch(Arc::clone(&held)));
    run.until_started();
    send(&run, 0, 10, NOW);
    taken(&run);
    synced(&run);
    let ticket: Ticket = ask(&run, "admin");
    step_until_job(&run, "the end of step 4", cleared);
    run.step(Duration::from_secs(2));
    held.store(true, Ordering::Release);
    let waits = Arc::new(AtomicUsize::new(0));
    run.flow().shared().redaction_hooks.before_wait.every({
        let waits = Arc::clone(&waits);
        move || {
            waits.fetch_add(1, Ordering::AcqRel);
            std::thread::sleep(Duration::from_millis(1));
        }
    });
    for _ in 0..10 {
        let at = waits.load(Ordering::Acquire);
        run.step(Duration::from_millis(100));
        crate::flow::testing::until("the writer waits", || {
            waits.load(Ordering::Acquire) > at + 2
        });
    }
    run.flow().shared().redaction_hooks.before_wait.clear();
    assert_eq!(board(&run, ticket), Some(Outcome::Pending));
    assert!(job_file(&run).is_some());
    held.store(false, Ordering::Release);
}

/// The failed tries of `run` so far, by their operation.
fn tries(run: &Run) -> Vec<String> {
    run.flow()
        .shared()
        .redaction_hooks
        .tries
        .lock()
        .unwrap()
        .clone()
}

/// Thirty seconds of the clock of `run`, a second at a time.
fn idle(run: &Run) {
    for _ in 0..30 {
        run.step(Duration::from_secs(1));
        std::thread::sleep(Duration::from_millis(2));
    }
}

/// A backup holds the lock when step 5, and later step 6, takes the hold of the job. While it
/// holds the lock, step 5 deletes no file, step 6 writes no record, and neither counts a try.
/// Once the backup lets go, the job ends with `Done`, and a walk finds no file of the job left.
/// Breaks: step 5 goes on at a busy lock with no hold; step 6 counts a try at a busy lock.
#[test]
fn a_backup_that_holds_the_lock_in_steps_5_and_6_holds_the_job() {
    let held = Arc::new(AtomicBool::new(false));
    let mut run = Run::new();
    run.start(crate::flow::testing::switch(Arc::clone(&held)));
    run.until_started();
    send(&run, 0, 10, NOW);
    taken(&run);
    synced(&run);
    let ticket: Ticket = ask(&run, "admin");
    step_until_job(&run, "the end of step 4", cleared);
    let path = "set-aside/held-by-a-backup";
    plant(&run, path, b"aside");
    held.store(true, Ordering::Release);
    open_gate(&run);
    idle(&run);
    assert!(
        run.telemetry().join(path).exists(),
        "a delete under a busy lock"
    );
    assert_eq!(tries(&run), Vec::<String>::new());
    let in_finish = Arc::new(AtomicBool::new(false));
    run.flow().shared().redaction_hooks.before_finish.set({
        let (held, in_finish) = (Arc::clone(&held), Arc::clone(&in_finish));
        move || {
            held.store(true, Ordering::Release);
            in_finish.store(true, Ordering::Release);
        }
    });
    held.store(false, Ordering::Release);
    tick_until(&run, "step 6", || in_finish.load(Ordering::Acquire));
    idle(&run);
    assert!(!run.telemetry().join(path).exists());
    assert!(records(&run).is_empty(), "a record under a busy lock");
    assert_eq!(tries(&run), Vec::<String>::new());
    assert_eq!(board(&run, ticket), Some(Outcome::Pending));
    held.store(false, Ordering::Release);
    assert_eq!(
        until_done(&run, ticket),
        super::Cleared { record_lost: false }
    );
    assert!(
        dirt(&run.telemetry()).is_empty(),
        "{:?}",
        dirt(&run.telemetry())
    );
}
