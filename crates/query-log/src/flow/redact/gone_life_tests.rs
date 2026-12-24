//! The life of the record of the files that a job of a redaction deleted: step 6 waits, before its
//! hold, until the rollups make the loss durable, a next job takes the entries that are not
//! settled, and the wait ends at its bound or where the rollups are off.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::time::Duration;

use super::fault_tests::{attach_again, job_file, step_until_job, synced};
use super::finish_tests::{ask, open_gate};
use super::gone_tests::{gone_now, keep_segment_1, later_with, until_deleted};
use super::rewrite_tests::cleared;
use crate::Column;
use crate::flow::testing::{HOUR, NOW, PATIENCE, Run, free, send, taken};

/// Whether step 6 of the job of `flow` waits for the rollups, by the health.
fn waits_at_step_6(flow: &crate::flow::Flow) -> bool {
    flow.health()
        .redaction_waits
        .is_some_and(|why| why.starts_with("step 6 waits"))
}

/// A run whose job deleted a later segment with 5 rows of the hour of NOW, past the end of step 4
/// and at the wait of step 6, on the real `prune.lock` of its root. The ticket of the job.
fn waiting() -> (Run, super::Ticket) {
    let mut run = Run::started();
    keep_segment_1(&mut run);
    let path = later_with(&mut run, 5);
    run.start(crate::backup::testing::keep_out(run.root.path()));
    run.until_started();
    let ticket = ask(&run, "admin");
    until_deleted(&run, &path);
    step_until_job(&run, "the end of step 4", cleared);
    open_gate(&run);
    run.step_until(
        "the wait of step 6",
        Duration::from_secs(30),
        waits_at_step_6,
    );
    (run, ticket)
}

/// Step 6 waits while the entry is not settled: the health says why, the job file
/// stays, a backup can take the lock meanwhile, and rows sent meanwhile reach the log. The job
/// ends once the seal of the hour after the dark range is on the disk, and the reason goes.
/// Breaks: no wait, and the wait after the take of the hold.
#[test]
fn step_6_waits_for_a_seal_past_the_dark_hours() {
    let (run, _) = waiting();
    let lock = crate::backup::testing::prune_lock(run.root.path());
    crate::backup::testing::await_free(&lock.0);
    let out = crate::keep_out::KeepBackupsOut::try_hold(&lock).unwrap();
    assert!(out.is_some(), "a backup gets the lock during the wait");
    drop(out);
    let before = run.ids_on_disk().len();
    send(&run, 20, 3, run.clock.wall_ms());
    taken(&run);
    synced(&run);
    assert!(run.ids_on_disk().len() > before, "the rows of the wait");
    assert!(job_file(&run).is_some() && waits_at_step_6(run.flow()));
    run.step(Duration::from_secs(2 * 3_600));
    run.step_until("the end of the job", Duration::from_secs(600), |_| {
        job_file(&run).is_none()
    });
    assert!(!waits_at_step_6(run.flow()));
}

/// A stop while step 6 waits keeps the record in the job file. The next start gives the same
/// dark range, and the job waits again. Break: drop the record at the start of the wait.
#[test]
fn a_restart_while_step_6_waits_keeps_the_record_and_the_wait() {
    let (mut run, _) = waiting();
    let dark = run.flow().health().uncounted.unwrap();
    let record = gone_now(&run);
    assert!(!record.is_empty());
    assert!(run.stop());
    assert_eq!(gone_now(&run), record);
    attach_again(&mut run);
    run.start(free());
    run.until_started();
    open_gate(&run);
    let again = run.flow().health().uncounted.unwrap();
    assert_eq!((again.from, again.through), (dark.from, dark.through));
    run.step_until(
        "the wait of step 6",
        Duration::from_secs(30),
        waits_at_step_6,
    );
}

/// A next job while step 6 waits: the change-over goes at once and writes only the entries
/// that are not settled. An entry whose segment stands, put into the job file by hand, drops, and
/// so does an entry that the start settled. Each crash image of the change-over holds the entry
/// that is not settled.
/// Breaks: wait also with a next job, and carry each entry.
#[test]
fn a_next_job_takes_the_entries_that_are_not_settled() {
    let (mut run, first) = waiting();
    let record = gone_now(&run);
    assert!(run.stop());
    // Segment 1 stands: its entry is one of a file that the job never deleted. Segment 999 went
    // with questions of 500 days ago, before the days of the stats: a valid seal passes its hour
    // and it adds no mark, so the next start settles it.
    let mut job = job_file(&run).unwrap();
    let hour = NOW - NOW % HOUR;
    crate::frame::Gone::add(
        &mut job.gone,
        crate::frame::Gone::of(1, Some((hour, hour)), false),
    );
    let old = hour - 500 * 24 * HOUR;
    crate::frame::Gone::add(
        &mut job.gone,
        crate::frame::Gone::of(999, Some((old, old)), false),
    );
    assert_eq!(job.gone.len(), record.len() + 2);
    let bytes = super::job_bytes(&job).unwrap();
    super::finish_tests::plant(&run, super::JOB_FILE, &bytes);
    attach_again(&mut run);
    run.start(free());
    run.until_started();
    open_gate(&run);
    run.step_until(
        "the wait of step 6",
        Duration::from_secs(30),
        waits_at_step_6,
    );
    // The images start before the request, as it wakes step 6 before its ticket comes back.
    let from = run.recorder.mark();
    let next = run
        .flow()
        .redact(Column::Client, false, "admin", NOW, PATIENCE)
        .unwrap();
    assert_ne!(next.job, first.job);
    run.step_until("the change-over", Duration::from_secs(10), |_| {
        job_file(&run).is_some_and(|job| job.id == next.job)
    });
    assert_eq!(gone_now(&run), record);
    // Each crash image of the change-over holds the entry that is not settled, in the job file
    // before it or after it. The images hold both: the change-over is between them.
    let path = format!("telemetry/{}", super::JOB_FILE);
    let (mut before, mut after) = (0, 0);
    run.recorder.each_image(from, &mut |image| {
        let bytes = image.file(&path).expect("a job file in each image");
        let super::Found::Job(job) = super::job_of(bytes) else {
            panic!("{}: a job file that does not read", image.describe());
        };
        match job.id == next.job {
            true => after += 1,
            false => before += 1,
        }
        for entry in &record {
            assert!(job.gone.contains(entry), "{}: {job:?}", image.describe());
        }
    });
    assert!(before > 0 && after > 0, "{before} {after}");
}

/// The bound of the wait: each write of the month file of December fails, so no close writes
/// its marks and its seal, and the monotonic clock passes 6 hours while the wall clock steps back 2
/// hours. The job ends, the rollups stop with the reason of the marks, and rows sent after it reach
/// the log. Breaks: a bound by the wall clock, and no stop of the rollups at the bound.
#[test]
fn the_wait_of_step_6_ends_at_its_bound_by_the_monotonic_clock() {
    let (run, _) = waiting();
    let month = format!("telemetry/{}", crate::rollup::month_path(2026, 12));
    for _ in 0..100_000 {
        run.recorder
            .fail(crate::durable::Step::Write, &month, rustix::io::Errno::IO);
    }
    run.clock.step_wall(-2 * HOUR);
    run.step(Duration::from_secs(6 * 3_600 + 120));
    run.step_until("the end of the job", Duration::from_secs(600), |_| {
        job_file(&run).is_none()
    });
    assert!(
        run.flow()
            .health()
            .rollups_stopped
            .is_some_and(|why| why.contains("marks")),
        "{:?}",
        run.flow().health().rollups_stopped
    );
    let before = run.ids_on_disk().len();
    send(&run, 40, 2, run.clock.wall_ms());
    taken(&run);
    synced(&run);
    assert!(run.ids_on_disk().len() > before, "the log goes on");
}

/// The rollups off at step 6, as each owed start fails: the job ends at once, with no wait.
/// Break: wait with the rollups off.
#[test]
fn with_the_rollups_off_step_6_ends_at_once() {
    use super::damaged_tests::FAILED_STARTS;
    let mut run = Run::started();
    keep_segment_1(&mut run);
    let path = later_with(&mut run, 5);
    FAILED_STARTS.lock().unwrap().push(run.telemetry());
    run.start(free());
    run.until_started();
    ask(&run, "admin");
    until_deleted(&run, &path);
    step_until_job(&run, "the end of step 4", cleared);
    open_gate(&run);
    run.step_until("the end of the job", Duration::from_secs(300), |_| {
        job_file(&run).is_none()
    });
    FAILED_STARTS
        .lock()
        .unwrap()
        .retain(|root| *root != run.telemetry());
    assert!(!waits_at_step_6(run.flow()));
}

/// A cut after the seal that settles the entry and before the change-over: the next start finds
/// a valid seal past the hour of the entry, but takes the marks of its day into memory again. So
/// step 6 waits for the next seal of the run, about an hour, and not for the bound of 6 hours.
/// Then the job ends, with the marks on the disk. Break: no seal of the run settles an entry that
/// a start took live.
#[test]
fn a_cut_after_the_settling_seal_does_not_wait_again() {
    let (mut run, _) = waiting();
    run.flow()
        .shared()
        .redaction_hooks
        .before_finish
        .set(|| panic!("a cut after the seal that settles the record"));
    run.step(Duration::from_secs(2 * 3_600));
    run.step_until("the cut", Duration::from_secs(600), |flow| {
        flow.health().writes_stopped.is_some()
    });
    run.stop();
    assert!(
        !gone_now(&run).is_empty(),
        "the record stays in the job file"
    );
    attach_again(&mut run);
    run.start(free());
    run.until_started();
    open_gate(&run);
    run.step(Duration::from_secs(2 * 3_600));
    run.step_until("the end of the job", Duration::from_secs(600), |_| {
        job_file(&run).is_none()
    });
}

/// A run whose job deletes a later segment that holds only 5 questions of two days before the
/// clock, which the first run took as corrections and no seal holds: their day takes a mark. The
/// month files hold seals past that hour, so no close is due at the owed start. The job waits at
/// the gate of its step 5. The ticket of the job.
fn old_corrections() -> (Run, super::Ticket) {
    let mut run = Run::started();
    keep_segment_1(&mut run);
    let path = super::gone_tests::later_at(&mut run, 5, NOW - 48 * HOUR);
    run.start(free());
    run.until_started();
    let ticket = ask(&run, "admin");
    until_deleted(&run, &path);
    step_until_job(&run, "the end of step 4", cleared);
    (run, ticket)
}

/// Whether the day two days before NOW reads as not exact by the month files of `run`.
fn old_day_not_exact(run: &Run) -> bool {
    let tree = crate::durable::Tree::make(run.root.path(), "telemetry", free()).unwrap();
    let months = crate::rollup::Months::read(&tree).unwrap();
    months.day_not_exact(crate::rollup::day_of(NOW - 48 * HOUR))
}

/// A valid seal on the disk passes the hour of the entry at the owed start, but the mark of its
/// day is only in memory: step 6 waits for the next seal of the run, whose close writes the mark
/// first. Once the job ends, a cut finds the day not exact. In each crash image, a seal of the run
/// comes after the mark, and an image with no job file holds the seal and the mark. Break: a start
/// settles an entry where its seals pass its hour, also with a mark that waits.
#[test]
fn an_entry_with_a_mark_waits_for_a_seal_of_the_run() {
    let (mut run, _) = old_corrections();
    assert!(!old_day_not_exact(&run), "no mark before the close");
    let from = run.recorder.mark();
    open_gate(&run);
    run.step_until(
        "the wait of step 6",
        Duration::from_secs(30),
        waits_at_step_6,
    );
    run.step(Duration::from_secs(2 * 3_600));
    run.step_until("the end of the job", Duration::from_secs(600), |_| {
        job_file(&run).is_none()
    });
    assert!(run.stop());
    assert!(old_day_not_exact(&run), "the mark of the day");
    // Each crash image: a seal of the run, of the hour of NOW or later, comes after the mark of
    // the day, and an image with no job file holds that mark.
    let job = format!("telemetry/{}", super::JOB_FILE);
    let month = format!("telemetry/{}", crate::rollup::month_path(2026, 12));
    let day = crate::rollup::day_of(NOW - 48 * HOUR);
    let (mut seen, mut lacking) = (std::collections::BTreeSet::new(), 0);
    run.recorder.each_image(from, &mut |image| {
        let no_job = image.file(&job).is_none();
        let Some(bytes) = image.file(&month) else {
            assert!(
                !no_job,
                "{}: neither the job file nor the month file",
                image.describe()
            );
            return;
        };
        if !seen.insert((bytes.to_vec(), no_job)) {
            return;
        }
        let scratch = tempfile::tempdir().unwrap();
        let at = scratch.path().join(&month);
        std::fs::create_dir_all(at.parent().unwrap()).unwrap();
        std::fs::write(&at, bytes).unwrap();
        let tree = crate::durable::Tree::make(scratch.path(), "telemetry", free()).unwrap();
        let read = crate::rollup::read_month(&tree, 2026, 12).unwrap().unwrap();
        let sealed = read
            .seals
            .iter()
            .any(|(_, seal)| seal.hour >= crate::rollup::hour_of(NOW));
        let marked = read.marked_days.contains(&day);
        assert!(
            !sealed || marked,
            "{}: a seal of the run with no mark",
            image.describe()
        );
        if no_job {
            lacking += 1;
            assert!(
                sealed && marked,
                "{}: no job file before the mark",
                image.describe()
            );
        }
    });
    assert!(lacking > 0);
}

/// The same entry and a next job: the change-over carries the entry, as no seal of the run passed
/// it yet. Break: a start settles an entry where its seals pass its hour, also with a mark that
/// waits.
#[test]
fn the_change_over_carries_an_entry_whose_mark_waits() {
    let (run, first) = old_corrections();
    let record = gone_now(&run);
    assert!(!record.is_empty());
    let next = run
        .flow()
        .redact(Column::Client, false, "admin", NOW, PATIENCE)
        .unwrap();
    assert_ne!(next.job, first.job);
    open_gate(&run);
    run.step_until("the change-over", Duration::from_secs(30), |_| {
        job_file(&run).is_some_and(|job| job.id == next.job)
    });
    assert_eq!(gone_now(&run), record);
}
