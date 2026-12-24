//! Step 4 of a redaction on segments that one trailer cannot hold, the cases of the second review:
//! the hold of a split against the prune from the rename of its first part to the move of its
//! cursor alone, a stalled split as one unit for the prune, a read of the job that fails at a
//! start, the room of the rewrite at its peak, a lack of room in a write of a part, the reads of a
//! segment while its parts wait for room, and the health of a job that stalls after a wait.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use super::fault_tests::{attach_again, failures, job_file};
use super::split_more_tests::{idle, split_of};
use super::split_tests::{
    DAY, assert_catalog_is_retention, gaps_and_rows, open_gate, reserved, restart, settled,
    single_rows, started, until_done, until_no_job, until_parts_or_stop, walk,
};
use crate::Column;
use crate::durable::Step;
use crate::flow::FLUSH_EVERY;
use crate::flow::testing::{Run, free, send, taken};
use crate::retention::Policy;
use crate::segment::Place;

/// The path below the root of `run` of the segment 2, which the tests split.
fn source() -> String {
    Place::of_day(DAY, 2).unwrap().path()
}

/// Whether the recorder of `run` saw an unlink of the segment 2.
fn source_unlinked(run: &Run) -> bool {
    let source = source();
    run.recorder
        .lines(0)
        .iter()
        .any(|line| line.starts_with("unlink") && line.contains(source.as_str()))
}

/// The policy of the account of `run`, with its target at `target`.
fn with_target(run: &Run, target: u64) -> Policy {
    Policy {
        target,
        ..run.account.as_ref().unwrap().policy()
    }
}

/// An hour of `run` with 30 rows from `from`, each turn of the writer at its end.
fn busy_hour(run: &Run, from: u64) {
    send(run, from, 30, run.clock.wall_ms());
    taken(run);
    run.step(Duration::from_secs(61));
    settled(run);
    idle(run, 1);
}

/// Five flushes of one row each, from `from`, with the end of the turn of the writer after each. A
/// prune by size comes only after the sync of a flush, and a flush of few rows comes
/// [`FLUSH_EVERY`] after the last one. So each step is longer than that: a prune then comes in each
/// turn, at any time of the last flush before the call.
fn flushes(run: &Run, from: u64) {
    for n in 0..5 {
        send(run, from + n, 1, run.clock.wall_ms());
        taken(run);
        run.step(FLUSH_EVERY + Duration::from_secs(1));
        settled(run);
    }
}

/// Make each write of the job file of `run` fail once the first part of a split is renamed, and
/// step by hours until it is. The flag tells that it was.
fn cursor_fails_after_the_first_part(run: &Run, from: u64) -> Arc<AtomicBool> {
    let fired = Arc::new(AtomicBool::new(false));
    run.flow().shared().redaction_hooks.after_first.set({
        let (recorder, fired) = (Arc::clone(&run.recorder), Arc::clone(&fired));
        move || {
            for _ in 0..10_000 {
                recorder.fail(
                    Step::Write,
                    &format!("telemetry/{}.new", super::JOB_FILE),
                    rustix::io::Errno::IO,
                );
            }
            fired.store(true, Ordering::Release);
        }
    });
    for hour in 0..8u64 {
        if fired.load(Ordering::Acquire) {
            break;
        }
        send(run, from + hour, 1, run.clock.wall_ms());
        taken(run);
        idle(run, 1);
    }
    assert!(
        fired.load(Ordering::Acquire),
        "the first part was not written"
    );
    fired
}

/// The first part is renamed and each write of the cursor fails, then a start whose
/// first read of the job file fails for I/O, with a target of 0: the read before the start tries
/// again, so the split holds before the prune of the start, which takes the segment only after the
/// job wrote its cursor. Break: the read before the start takes a failed read for no job.
#[test]
fn a_failed_read_of_the_job_at_a_start_still_holds_the_split() {
    let mut run = started(&single_rows(2_300));
    let (_, _) = reserved(&run, Column::Name, false);
    cursor_fails_after_the_first_part(&run, 12_000);
    run.step(Duration::from_secs(2));
    settled(&run);
    assert!(job_file(&run).is_some_and(|job| !job.split.is_empty()));
    run.policy = Some(with_target(&run, 0));
    assert!(run.stop());
    attach_again(&mut run);
    let root = run.root.path().to_path_buf();
    super::JOB_READ_FAILS
        .lock()
        .unwrap()
        .push((root.clone(), 1));
    run.start(free());
    let began = std::time::Instant::now();
    while run.flow().health().starting {
        assert!(
            began.elapsed() < crate::flow::testing::PATIENCE,
            "the start"
        );
        run.step(crate::flow::START_AGAIN);
        std::thread::sleep(Duration::from_millis(2));
    }
    let left = {
        let mut fails = super::JOB_READ_FAILS.lock().unwrap();
        let at = fails.iter().position(|(of, _)| *of == root).unwrap();
        fails.remove(at).1
    };
    assert_eq!(left, 0, "the fault of the job file did not fire");
    open_gate(&run);
    until_no_job(&run);
    let lines = run.recorder.lines(0);
    let first_job = lines
        .iter()
        .position(|line| line.starts_with("rename") && line.contains(super::JOB_FILE))
        .unwrap_or(usize::MAX);
    let source = source();
    let first_unlink = lines
        .iter()
        .position(|line| line.starts_with("unlink") && line.contains(source.as_str()))
        .unwrap_or(usize::MAX);
    assert!(
        first_unlink > first_job,
        "the prune of the start took the segment of the split: {:?}",
        &lines[..lines.len().min(40)]
    );
}

/// A target of 0 while the parts wait for the floor of the seals, with traffic: no part
/// is named yet, so the split holds nothing, and the prune takes its segment. The job then finds
/// it gone and ends with no part. Break: the split holds from its reserve.
#[test]
fn a_log_past_its_target_takes_a_segment_whose_parts_wait_for_the_floor() {
    let run = started(&single_rows(2_300));
    let (ticket, _) = reserved(&run, Column::Name, false);
    let parts = Arc::new(AtomicBool::new(false));
    run.flow().shared().redaction_hooks.before_parts.set({
        let parts = Arc::clone(&parts);
        move || parts.store(true, Ordering::Release)
    });
    run.account
        .as_ref()
        .unwrap()
        .set_policy(with_target(&run, 0));
    for hour in 0..8u64 {
        if source_unlinked(&run) && job_file(&run).is_none_or(|job| job.split.is_empty()) {
            break;
        }
        busy_hour(&run, 13_000 + hour * 100);
    }
    assert!(source_unlinked(&run), "the prune kept the segment");
    until_done(&run, ticket);
    assert!(
        !parts.load(Ordering::Acquire),
        "the parts were written before the prune took their segment"
    );
}

/// The count of segment files leaves no slot where the parts need two, so they wait for
/// room, and the count stays as it is. The prune after a sync frees the slots that the split
/// needs: it takes the segment, as nothing holds a split that waits for room, and the job ends.
/// The wait is in the marks of the job, and no part is written: the segment goes first.
/// Break: the split holds from its reserve, so the prune stops at it and the parts wait for room
/// that never comes.
#[test]
fn a_split_that_waits_for_room_lets_the_prune_free_it() {
    let run = started(&single_rows(2 * crate::frame::MAX_ENTRIES + 10));
    let (ticket, _) = reserved(&run, Column::Name, false);
    let account = Arc::clone(run.account.as_ref().unwrap());
    account.set_policy(Policy {
        max_segments: account.usage().segments,
        ..account.policy()
    });
    let wrote = Arc::new(AtomicBool::new(false));
    run.flow().shared().redaction_hooks.before_parts.every({
        let wrote = Arc::clone(&wrote);
        move || wrote.store(true, Ordering::Release)
    });
    for hour in 0..8u64 {
        if job_file(&run).is_none_or(|job| job.split.is_empty()) {
            break;
        }
        busy_hour(&run, 14_100 + hour * 100);
    }
    let marks = run
        .flow()
        .shared()
        .redaction_hooks
        .tries
        .lock()
        .unwrap()
        .clone();
    assert!(
        marks
            .iter()
            .any(|mark| mark.starts_with("the wait for room of segment ")),
        "no wait for room: {marks:?}"
    );
    assert!(
        !wrote.load(Ordering::Acquire),
        "a part was written before the prune"
    );
    assert!(
        job_file(&run).is_none_or(|job| job.split.is_empty()),
        "the parts still wait: {:?}",
        run.flow().health().redaction_waits
    );
    until_done(&run, ticket);
    assert!(source_unlinked(&run), "the prune kept the segment");
}

/// Each write of the cursor fails after the rename of the first part, until the job
/// stalls: a stalled job holds no split, so a prune by a target of 0 takes the segment. Break: the
/// stall keeps the holds of the job.
#[test]
fn a_stalled_job_holds_no_split_against_the_prune() {
    let run = started(&single_rows(2_300));
    let (_, _) = reserved(&run, Column::Name, false);
    cursor_fails_after_the_first_part(&run, 15_000);
    for _ in 0..200 {
        if run.flow().health().redaction_stopped.is_some() {
            break;
        }
        run.step(Duration::from_secs(2));
        settled(&run);
    }
    assert!(
        run.flow().health().redaction_stopped.is_some(),
        "the job did not stall"
    );
    assert!(!source_unlinked(&run), "a prune took the segment before");
    run.account
        .as_ref()
        .unwrap()
        .set_policy(with_target(&run, 0));
    flushes(&run, 15_100);
    assert!(source_unlinked(&run), "the prune kept the segment");
}

/// Each write of the cursor fails after the rename of the first part, until the job stalls. Then a
/// prune by size reaches the segment and stops before the part: the stalled split is one unit, so
/// its part goes with its segment, and no row of the part stands without it. A start then ends the
/// job, each row on the disk once, and the catalog is the one of retention. Break: the stall lets
/// each split go.
#[test]
fn a_stalled_split_goes_to_the_prune_as_one_unit() {
    let mut run = started(&single_rows(2_300));
    let (_, _) = reserved(&run, Column::Name, false);
    cursor_fails_after_the_first_part(&run, 19_000);
    for _ in 0..200 {
        if run.flow().health().redaction_stopped.is_some() {
            break;
        }
        run.step(Duration::from_secs(2));
        settled(&run);
    }
    assert!(
        run.flow().health().redaction_stopped.is_some(),
        "the job did not stall"
    );
    let split = split_of(&run, 2).unwrap();
    let parts: Vec<String> = split
        .slots
        .iter()
        .map(|slot| Place::of_day(split.day, slot.unwrap()).unwrap().path())
        .collect();
    for part in &parts {
        assert!(
            run.telemetry().join(part).exists(),
            "{part} is not on the disk"
        );
    }
    let account = Arc::clone(run.account.as_ref().unwrap());
    let first = account
        .charge_of(&Place::of_day(DAY, 1).unwrap().path())
        .unwrap();
    let source_charge = account.charge_of(&source()).unwrap();
    // The prune takes segment 1, then the segment of the split, and then it is within its target.
    let target = account.usage().bytes - first - source_charge / 2;
    account.set_policy(with_target(&run, target));
    flushes(&run, 19_100);
    assert!(source_unlinked(&run), "the prune kept the segment");
    for part in &parts {
        assert!(
            !run.telemetry().join(part).exists(),
            "{part} stands without its segment"
        );
    }
    restart(&mut run, free());
    until_no_job(&run);
    assert_eq!(run.flow().health().redaction_stopped, None);
    let after = walk(&run, Column::Name, 0);
    assert!(after.ids.values().all(|files| *files == 1), "a row twice");
    for number in split.first..=split.last() {
        assert!(!after.heads.contains_key(&number), "part {number} stands");
    }
    assert_catalog_is_retention(&run);
}

/// A cut after the rename of the first of two parts, then a start with a budget that
/// holds the peak of the rest of the rewrite but not its sum, and a target at the budget, so no
/// prune frees room: the rewrite of the standing part frees its old copy, so the job ends. Break:
/// the check of the room adds the charge of each file of the rewrite.
#[test]
fn a_cut_after_a_part_goes_on_within_the_room_of_its_peak() {
    let mut run = started(&single_rows(2 * crate::frame::MAX_ENTRIES + 10));
    let (_, job) = reserved(&run, Column::Name, false);
    let split = job.split[0].clone();
    assert_eq!(split.count, 2);
    run.flow()
        .shared()
        .redaction_hooks
        .after_part
        .set(|| panic!("a cut after the rename of a part"));
    until_parts_or_stop(&run, 2);
    assert!(run.stop());
    let split = split_of(&run, 2).unwrap();
    let first = Place::of_day(split.day, split.slots[0].unwrap())
        .unwrap()
        .path();
    let account = Arc::clone(run.account.as_ref().unwrap());
    let len = std::fs::metadata(run.telemetry().join(&first))
        .unwrap()
        .len();
    let part = account
        .charge_of(&first)
        .unwrap_or_else(|| account.write_charge(0, 0, len));
    // The rest needs the part again, which frees its old copy, then the small part and the first
    // part beside the segment: about the charge of 1 part. The sum of the three is about 2.
    let budget = account.usage().bytes + part * 8 / 5;
    run.policy = Some(Policy {
        limit: budget,
        target: budget,
        max_segments: account.policy().max_segments,
    });
    attach_again(&mut run);
    run.start(free());
    run.until_started();
    open_gate(&run);
    for _ in 0..8 {
        if job_file(&run).is_none_or(|job| job.split.is_empty()) {
            break;
        }
        idle(&run, 1);
    }
    assert!(
        job_file(&run).is_none_or(|job| job.split.is_empty()),
        "the parts wait: {:?}",
        run.flow().health().redaction_waits
    );
    until_no_job(&run);
    assert_eq!(run.flow().health().redaction_stopped, None);
}

/// The make of the `.new` of the second part fails for lack of room 70 times, past the
/// bound of the tries of an operation: each is a wait for room with its reason in the health, no
/// try counts, and the job ends with no start. Break: a lack of room in a write of a part counts as
/// a failed try.
#[test]
fn seventy_failures_for_room_of_a_part_wait_and_the_job_ends() {
    let run = started(&single_rows(2 * crate::frame::MAX_ENTRIES + 10));
    let (ticket, _) = reserved(&run, Column::Name, false);
    let new = Arc::new(std::sync::Mutex::new(String::new()));
    run.flow().shared().redaction_hooks.before_parts.set({
        let (recorder, root, new) = (
            Arc::clone(&run.recorder),
            run.root.path().to_path_buf(),
            Arc::clone(&new),
        );
        move || {
            let mut new = new.lock().unwrap();
            if !new.is_empty() {
                return;
            }
            let bytes = std::fs::read(root.join("telemetry").join(super::JOB_FILE)).unwrap();
            let super::Found::Job(job) = super::job_of(&bytes) else {
                panic!("no job");
            };
            let split = &job.split[0];
            let place = Place::of_day(split.day, split.slots[1].unwrap()).unwrap();
            *new = format!("telemetry/{}.new", place.path());
            for _ in 0..70 {
                recorder.fail(Step::Create, &new, rustix::io::Errno::NOSPC);
            }
        }
    });
    let mut waited = false;
    for hour in 0..8u64 {
        if job_file(&run).is_none_or(|job| job.split.is_empty()) {
            break;
        }
        for n in 0..10 {
            send(&run, 16_000 + hour * 100 + n, 1, run.clock.wall_ms());
            taken(&run);
            run.step(Duration::from_secs(61));
            settled(&run);
            waited |= run
                .flow()
                .health()
                .redaction_waits
                .is_some_and(|why| why.contains("wait for room"));
        }
        idle(&run, 1);
    }
    until_done(&run, ticket);
    let new = new.lock().unwrap().clone();
    assert_eq!(failures(&run, Step::Create, &new), 70);
    assert!(waited, "the health named no wait for room");
    assert_eq!(run.flow().health().redaction_stopped, None);
    assert_eq!(run.flow().health().redaction_waits, None);
}

/// The bound of the log leaves no room for the parts, and no prune frees any, as the log is at its
/// target: in an idle hour of the wait for room, the job reads the segment once at most, as each
/// look checks the room that the last check needed against the account first. Then the log has
/// room, and the job ends. Break: each look reads and clears the segment before the check of the
/// room.
#[test]
fn a_split_that_waits_for_room_reads_its_segment_once_an_hour_at_most() {
    let run = started(&single_rows(2 * crate::frame::MAX_ENTRIES + 10));
    let (ticket, _) = reserved(&run, Column::Name, false);
    let account = Arc::clone(run.account.as_ref().unwrap());
    let policy = account.policy();
    let used = account.usage().bytes;
    account.set_policy(Policy {
        limit: used,
        target: used,
        ..policy
    });
    let waits_for_room = |run: &Run| {
        run.flow()
            .health()
            .redaction_waits
            .is_some_and(|why| why.contains("wait for room"))
    };
    for hour in 0..8u64 {
        if waits_for_room(&run) {
            break;
        }
        send(&run, 17_000 + hour, 1, run.clock.wall_ms());
        taken(&run);
        idle(&run, 1);
    }
    assert!(waits_for_room(&run), "no wait for room");
    let reads = &run.flow().shared().redaction_hooks.segment_reads;
    reads.store(0, Ordering::Release);
    // Each minute of the hour with the writer at its end, so each look of the job runs.
    for _ in 0..60 {
        run.step(Duration::from_secs(60));
        settled(&run);
    }
    let read = reads.load(Ordering::Acquire);
    assert!(
        read <= 1,
        "{read} reads of the segment in an hour of the wait"
    );
    assert!(waits_for_room(&run), "the wait ended");
    account.set_policy(policy);
    until_done(&run, ticket);
    assert_eq!(run.flow().health().redaction_waits, None);
}

/// The parts wait for the floor, then each make of the `.new` of the first part fails for
/// I/O once they are due, until the job stalls: the health names the stop, and no wait. Break:
/// neither the end of the wait, nor the check of the room, nor the stall clears the wait in the
/// health.
#[test]
fn a_stall_after_a_wait_leaves_no_wait_in_the_health() {
    let run = started(&gaps_and_rows());
    let (_, _) = reserved(&run, Column::Name, false);
    run.step(Duration::from_secs(61));
    settled(&run);
    let waits = run.flow().health().redaction_waits;
    assert!(
        waits.as_deref().is_some_and(|why| why.contains("floor")),
        "{waits:?}"
    );
    let set = Arc::new(AtomicBool::new(false));
    run.flow().shared().redaction_hooks.before_parts.set({
        let (recorder, root, set) = (
            Arc::clone(&run.recorder),
            run.root.path().to_path_buf(),
            Arc::clone(&set),
        );
        move || {
            if set.swap(true, Ordering::AcqRel) {
                return;
            }
            let bytes = std::fs::read(root.join("telemetry").join(super::JOB_FILE)).unwrap();
            let super::Found::Job(job) = super::job_of(&bytes) else {
                panic!("no job");
            };
            let split = &job.split[0];
            let place = Place::of_day(split.day, split.slots[0].unwrap()).unwrap();
            let new = format!("telemetry/{}.new", place.path());
            for _ in 0..10_000 {
                recorder.fail(Step::Create, &new, rustix::io::Errno::IO);
            }
        }
    });
    for hour in 0..8u64 {
        if set.load(Ordering::Acquire) {
            break;
        }
        send(&run, 18_000 + hour, 1, run.clock.wall_ms());
        taken(&run);
        idle(&run, 1);
    }
    for _ in 0..400 {
        if run.flow().health().redaction_stopped.is_some() {
            break;
        }
        run.step(Duration::from_secs(2));
        settled(&run);
    }
    let health = run.flow().health();
    assert!(set.load(Ordering::Acquire), "the parts were not due");
    assert!(health.redaction_stopped.is_some(), "the job did not stall");
    assert_eq!(health.redaction_waits, None);
}
