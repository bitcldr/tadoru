//! The start of the rollups that step 1 of a redaction owes, where it deleted the segment that
//! held them off: a job that stopped still starts them once the month files read, and a start
//! that waited for the boundary keeps the keys of the rows past the line.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::time::Duration;

use rustix::io::Errno;

use super::fault_tests::{
    after_step_2, fired, hour_of, job_file, name_keys_past, step_until_job, synced,
};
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

/// The hour after the dark hours of the owed start of `run`, which the rule of a hole leaves
/// without a count, once the clock passed it: its close then writes its seal.
fn past_the_dark_hours(run: &Run) -> i64 {
    let dark = run.flow().health().uncounted.expect("a dark range");
    let hour = dark.through + crate::flow::testing::HOUR;
    let now = run.flow().shared().clock.wall_ms();
    let past = hour + crate::flow::testing::HOUR - now;
    run.step(Duration::from_millis(u64::try_from(past).unwrap()));
    hour
}

/// Seal the newest segment of the stopped `run` and start it again, so a later segment takes the
/// frame of a later version and segment 1 stays. Step 1 then deletes no first segment, and the
/// owed start meets no hole.
fn keep_segment_1(run: &mut Run) {
    use crate::segment::{self, Rule, Start};
    assert!(run.stop());
    let tree = crate::durable::Tree::make(run.root.path(), "telemetry", free()).unwrap();
    let begin = Start {
        store: [7; 16],
        now: crate::flow::testing::NOW,
        covered: None,
        size_bound: run.size_bound,
        bound: crate::frame::HeadBound::Unknown,
    };
    segment::start(&tree, &begin)
        .unwrap()
        .open
        .seal(Rule::Size)
        .unwrap();
    run.start(free());
    run.until_started();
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
    // A first segment that stays: a hole would leave the rows past the line dark, with no list.
    keep_segment_1(&mut run);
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
    // The record of the job darkens the hours through the hour of the rows of the deleted
    // segment, so the rows past the line take the hour after it.
    let at = hour_of(shared.clock.wall_ms()) + crate::flow::testing::HOUR + 60_000;
    let feed = run.flow().feed();
    for n in 0..3 {
        feed.record_stamped(after_row(at, n));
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
    run.step(Duration::from_secs(2 * 3_600));
    run.step_until("the lists past the line", Duration::from_secs(600), |_| {
        let keys = name_keys_past(&run.telemetry(), boundary);
        (0..3).all(|n| {
            keys.iter()
                .any(|key| key.starts_with(&format!("after{n}.example")))
        })
    });
}

/// A job with `purge` of the names, on a store whose rollups a segment of a later version holds
/// off, with `set-aside/` full and a month file of October with no valid frame. Step 1 deletes
/// the segment and the files of `set-aside/`, and the start of the rollups that it owes writes
/// the month file again with one mark of its month and no copy. After that start, and after the
/// boundary and the seal of the hour of the job, `set-aside/` is empty, and the month file no
/// longer holds its old bytes. Break: keep a copy in `set-aside/` also in a start with a purge.
#[test]
fn an_owed_start_with_a_purge_keeps_no_copy_of_a_month_file() {
    use super::fault_tests::{attach_again, seal_of};
    use crate::durable::Tree;
    use crate::rollup::{month_path, read_month};
    let mut run = Run::started();
    later_segment(&mut run);
    let aside = run.telemetry().join("set-aside");
    for n in 0..15 {
        std::fs::write(aside.join(format!("other-{n}")), b"other").unwrap();
    }
    // Bytes with no magic of a frame: no frame starts in them, and their tail is no cut.
    let old: Vec<u8> = (0..2048u32).map(|n| 0x80 | (n * 7 % 113) as u8).collect();
    let month = run.telemetry().join(month_path(2026, 10));
    std::fs::create_dir_all(month.parent().unwrap()).unwrap();
    std::fs::write(&month, &old).unwrap();
    attach_again(&mut run);
    run.start(free());
    run.until_started();
    assert!(run.flow().health().rollups_stopped.is_some());
    run.flow()
        .redact(
            crate::Column::Name,
            true,
            "admin",
            crate::flow::testing::NOW,
            PATIENCE,
        )
        .unwrap();
    run.step_until("the rollups run again", Duration::from_secs(10), |flow| {
        flow.health().rollups_stopped.is_none()
    });
    let check = |when: &str| {
        let left: Vec<_> = std::fs::read_dir(&aside)
            .map(|entries| entries.flatten().map(|entry| entry.file_name()).collect())
            .unwrap_or_default();
        assert!(left.is_empty(), "{when}: {left:?}");
        let tree = Tree::make(run.root.path(), "telemetry", free()).unwrap();
        let october = read_month(&tree, 2026, 10).unwrap().unwrap();
        assert!(
            october.month_marked && !october.torn && !october.damaged,
            "{when}"
        );
        assert_ne!(std::fs::read(&month).unwrap(), old, "{when}");
    };
    check("the owed start");
    // The job goes on to its boundary and to the seal of its hour, which writes the month files.
    // Step 1 deleted the rows of the segment of a later version, so the owed start meets a hole
    // and leaves the hour of the clock dark: the seal comes for the hour after it, once the clock
    // passes that hour.
    step_until_job(&run, "the boundary", |job| job.boundary.is_some());
    let hour = past_the_dark_hours(&run);
    run.step_until(
        "the seal of the hour of the job",
        Duration::from_secs(60),
        |_| seal_of(&run.telemetry(), hour),
    );
    assert!(!seal_of(
        &run.telemetry(),
        hour - crate::flow::testing::HOUR
    ));
    check("the seal of the hour of the job");
}

/// A job that clears the names with no purge, on the store of the test above. Step 1 empties
/// `set-aside/`, and the start of the rollups that it owes writes the month file of October
/// again. Right after that write, before step 2, a request of the same asker to clear the names
/// with a purge comes, and it joins the job. After the boundary and the seal of the hour of the
/// job, `set-aside/` is empty: the start kept no copy, as a job was in work. Break: decide the
/// copy by the purge of the job at the start.
#[test]
fn an_owed_start_keeps_no_copy_where_a_purge_joins_the_job_later() {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex};
    use std::thread::JoinHandle;
    use std::time::Instant;

    use super::fault_tests::{attach_again, seal_of};
    use crate::flow::redact::{RedactError, Ticket};
    use crate::flow::testing::NOW;
    use crate::rollup::month_path;
    let mut run = Run::started();
    later_segment(&mut run);
    let aside = run.telemetry().join("set-aside");
    for n in 0..15 {
        std::fs::write(aside.join(format!("other-{n}")), b"other").unwrap();
    }
    // Bytes with no magic of a frame: no frame starts in them, and their tail is no cut.
    let old: Vec<u8> = (0..2048u32).map(|n| 0x80 | (n * 7 % 113) as u8).collect();
    let month = run.telemetry().join(month_path(2026, 10));
    std::fs::create_dir_all(month.parent().unwrap()).unwrap();
    std::fs::write(&month, &old).unwrap();
    attach_again(&mut run);
    run.start(free());
    run.until_started();
    assert!(run.flow().health().rollups_stopped.is_some());
    // Once the owed start wrote the month file again, a request with a purge comes, and the
    // writer goes on only once it waits.
    type Asked = Option<JoinHandle<Result<Ticket, RedactError>>>;
    let later: Arc<Mutex<Asked>> = Arc::default();
    let fired = Arc::new(AtomicBool::new(false));
    {
        let shared = Arc::clone(run.flow().shared());
        let (month, old) = (month.clone(), old.clone());
        let (later, fired) = (Arc::clone(&later), Arc::clone(&fired));
        run.recorder.after_each(Some(Arc::new(move || {
            if fired.load(Ordering::Acquire)
                || !std::fs::read(&month).is_ok_and(|bytes| bytes != old)
                || fired.swap(true, Ordering::AcqRel)
            {
                return;
            }
            let asker = Arc::clone(&shared);
            *later.lock().unwrap() = Some(std::thread::spawn(move || {
                super::ask(
                    &asker,
                    (crate::Column::Name, true),
                    ("admin", NOW),
                    PATIENCE,
                )
            }));
            let deadline = Instant::now() + Duration::from_secs(5);
            while Instant::now() < deadline {
                if shared
                    .state
                    .try_lock()
                    .is_ok_and(|state| state.redaction.waiting())
                {
                    return;
                }
                std::thread::sleep(Duration::from_millis(1));
            }
        })));
    }
    let first = run
        .flow()
        .redact(crate::Column::Name, false, "admin", NOW, PATIENCE)
        .unwrap();
    run.step_until("the rollups run again", Duration::from_secs(10), |flow| {
        flow.health().rollups_stopped.is_none()
    });
    let asked = later.lock().unwrap().take();
    run.recorder.after_each(None);
    let second = asked
        .expect("a request after the owed start")
        .join()
        .unwrap()
        .unwrap();
    assert_eq!(second.job(), first.job(), "the request joined the job");
    step_until_job(&run, "the boundary", |job| job.boundary.is_some());
    // The owed start meets a hole, as in the test above: the seal comes for the hour after the
    // dark hour of the clock.
    let hour = past_the_dark_hours(&run);
    run.step_until(
        "the seal of the hour of the job",
        Duration::from_secs(60),
        |_| seal_of(&run.telemetry(), hour),
    );
    assert!(!seal_of(
        &run.telemetry(),
        hour - crate::flow::testing::HOUR
    ));
    let left: Vec<_> = std::fs::read_dir(&aside)
        .map(|entries| entries.flatten().map(|entry| entry.file_name()).collect())
        .unwrap_or_default();
    assert!(left.is_empty(), "{left:?}");
    assert_ne!(std::fs::read(&month).unwrap(), old);
}
