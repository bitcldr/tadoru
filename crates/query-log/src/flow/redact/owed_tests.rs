//! The start of the rollups that step 1 of a redaction owes, where it deleted the segment that
//! held them off: a job that stopped still starts them once the month files read, and a start
//! that waited for the boundary keeps the keys of the rows past the line.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::time::Duration;

use rustix::io::Errno;

use super::fault_tests::{after_step_2, fired, job_file, name_keys_past, step_until_job, synced};
use super::step_one_tests::{as_root, later_segment, redact, unreadable_month};
use crate::durable::Step;
use crate::flow::testing::{PATIENCE, Run, free, taken};
use crate::{Privacy, QueryRow, Source};

/// The path of the job file in work, below the base of the recorder.
const JOB_NEW: &str = "telemetry/redaction.pending.new";

/// Step 1 deletes the segment of a later version, then its delete of `set-aside/hold` fails in
/// each try, so the job stops. The month files do not read meanwhile, so the start of the
/// rollups fails too. Once they read, the stopped job still starts the rollups, with no start of
/// the process, and the health gives the reason of their stop until that start worked. Breaks: a
/// stopped job never tries the start again, and clear the reason before the start.
#[test]
fn a_stopped_job_starts_the_rollups_once_the_month_files_read() {
    if as_root() {
        return;
    }
    let mut run = Run::started();
    later_segment(&mut run);
    let path = "telemetry/set-aside/hold";
    for _ in 0..3 {
        run.recorder.fail(Step::Unlink, path, Errno::IO);
    }
    run.start(free());
    run.until_started();
    let month = unreadable_month(&run);
    redact(&run);
    run.step_until("the stop of the job", Duration::from_secs(10), |flow| {
        flow.health().redaction_stopped.is_some()
    });
    run.step(Duration::from_secs(2));
    assert!(run.flow().health().rollups_stopped.is_some());
    std::fs::remove_file(&month).unwrap();
    run.step_until("the rollups run again", Duration::from_secs(10), |flow| {
        flow.health().rollups_stopped.is_none()
    });
    assert!(run.flow().health().redaction_stopped.is_some());
    assert!(!after_step_2(&run));
    let starts = run
        .flow()
        .shared()
        .redaction_hooks
        .owed_starts
        .lock()
        .unwrap()
        .clone();
    assert!(
        !starts.is_empty() && starts.iter().all(|held| *held),
        "{starts:?}"
    );
}

/// A row of a name that only the rows past the line of the job hold.
fn after_row(at: i64, n: u64) -> QueryRow {
    let mut facts = crate::testing::facts(at, 1, 0, Source::Cache);
    facts.name = Some(crate::testing::name(&format!("after{n}.example.")));
    QueryRow::new(facts, Privacy::STORE_ALL)
}

/// A job with `purge` of the names. The owed start of the rollups fails up to the pause, and the
/// write of the boundary fails at its first tries. Rows past the line go into the next segment
/// meanwhile, and the month files then read. The rollups start only once the job file holds the boundary, so their purge stops
/// at it: the hourly lists of the rows past the line keep their names, as after a start of the
/// process. Break: try the owed start between the pause and the boundary write.
#[test]
fn an_owed_start_after_the_boundary_keeps_the_names_past_the_line() {
    if as_root() {
        return;
    }
    let mut run = Run::started();
    later_segment(&mut run);
    run.start(free());
    run.until_started();
    let month = unreadable_month(&run);
    let shared = std::sync::Arc::clone(run.flow().shared());
    let epoch = shared.enter_epoch();
    // With `purge`, so that the start of the rollups purges the frames up to the boundary.
    run.flow()
        .redact(
            crate::Column::Name,
            true,
            "admin",
            crate::flow::testing::NOW,
            PATIENCE,
        )
        .unwrap();
    run.step_until("step 2", Duration::from_secs(10), |_| after_step_2(&run));
    // The next write of the job file is the boundary. Its tries stay below the stall at 60.
    for _ in 0..40 {
        run.recorder.fail(Step::Write, JOB_NEW, Errno::NOSPC);
    }
    shared.leave_epoch(epoch);
    run.step_until("a failed boundary write", Duration::from_secs(10), |_| {
        fired(&run, Step::Write, JOB_NEW)
    });
    assert!(job_file(&run).unwrap().boundary.is_none());
    let at = shared.clock.wall_ms();
    let feed = run.flow().feed();
    for n in 0..3 {
        feed.record(after_row(at, n));
    }
    taken(&run);
    synced(&run);
    assert!(
        job_file(&run).unwrap().boundary.is_none(),
        "the faults ran out"
    );
    std::fs::remove_file(&month).unwrap();
    let job = step_until_job(&run, "the boundary", |job| job.boundary.is_some());
    run.step_until("the rollups run again", Duration::from_secs(10), |flow| {
        flow.health().rollups_stopped.is_none()
    });
    let boundary = job.boundary.unwrap().segment;
    run.step(Duration::from_secs(3_600));
    run.step_until("the lists past the line", Duration::from_secs(600), |_| {
        let keys = name_keys_past(&run.telemetry(), boundary);
        (0..3).all(|n| {
            keys.iter()
                .any(|key| key.starts_with(&format!("after{n}.example")))
        })
    });
}
