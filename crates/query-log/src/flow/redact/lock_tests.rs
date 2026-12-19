//! A job of a redaction with a provider of `prune.lock` that one process takes once: the seal of
//! step 3.6 at the most segments, a close in step 3.3 that seals the open segment at the most
//! segments, and a month file with a torn tail that a close in step 3.3 opens. Each path that
//! takes the lock under the job goes through the hold of the job, and the job ends with `Done`
//! and a walk of the log that finds no cleared name.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use super::fault_tests::{
    after_step_2, frames_under, job_file, seal_of, spread_row, step_until_job, synced,
};
use super::finish_tests::{dirt, open_gate, until_done};
use super::{Cleared, Ticket};
use crate::Column;
use crate::flow::testing::{HOUR, NOW, PATIENCE, Run, taken};
use crate::frame::{self, Body};
use crate::retention::Policy;

/// The most segment files of the runs here.
const MOST: u64 = 4;

/// The start of the hour of [`NOW`].
const H: i64 = NOW - NOW.rem_euclid(HOUR);

/// The hour of the job in the runs at the most segments: three hours after H.
const T: i64 = H + 3 * HOUR;

/// A run at the most segments, with a lock that one process takes once: rows of the hour H, then
/// the closes up to [`T`]. The seal of H covers the segments that the rows filled, and the floor
/// of retention takes it once a seal ends two hours after it.
fn at_the_most() -> Run {
    let mut run = Run::new();
    run.size_bound = 16 << 10;
    run.policy = Some(Policy {
        limit: 1 << 30,
        target: 1 << 30,
        max_segments: MOST,
    });
    run.start(crate::rollup::bench::once());
    run.until_started();
    let account = Arc::clone(run.account.as_ref().unwrap());
    let mut next = 0;
    while account.usage().segments < MOST {
        assert!(next < 2_000, "the rows never reach the most segments");
        send(&run, next, 10, H + 1_000);
        next += 10;
    }
    run.step(Duration::from_secs(3 * 3_600));
    run.step_until("the seals up to T", Duration::from_secs(600), |_| {
        seal_of(&run.telemetry(), H) && seal_of(&run.telemetry(), T - HOUR)
    });
    run
}

/// Send `count` spread rows at `at` from the number `from`, and wait until each is synced.
fn send(run: &Run, from: u64, count: u64, at: i64) {
    let feed = run.flow().feed();
    for n in from..from + count {
        feed.record_stamped(spread_row(at, n));
    }
    taken(run);
    synced(run);
}

/// The numbers of the segment files of `run`, read with no op of the durable layer.
fn numbers(run: &Run) -> Vec<u64> {
    let mut numbers: Vec<u64> = crate::rollup::bench::segment_paths(&run.telemetry())
        .iter()
        .filter_map(|path| crate::segment::Place::parse(path))
        .map(|place| u64::from(place.number))
        .collect();
    numbers.sort_unstable();
    numbers
}

/// The most segment files that `run` holds after any op of the disk from now on.
fn most_files(run: &Run) -> Arc<AtomicU64> {
    let most = Arc::new(AtomicU64::new(0));
    let (telemetry, seen) = (run.telemetry(), Arc::clone(&most));
    run.recorder.after_each(Some(Arc::new(move || {
        let files = crate::rollup::bench::segment_paths(&telemetry).len() as u64;
        seen.fetch_max(files, Ordering::AcqRel);
    })));
    most
}

/// Ask for a redaction of the names in `run`.
fn redact(run: &Run) -> Ticket {
    run.flow()
        .redact(Column::Name, false, "admin", NOW, PATIENCE)
        .unwrap()
}

/// Let the job of `ticket` finish, and step until it gives `Done`. Then no job file stands, a
/// walk of the log finds no row with a name and no file of the job, and nothing of the run is
/// lost.
fn ends_clean(run: &Run, ticket: Ticket) {
    open_gate(run);
    assert_eq!(until_done(run, ticket), Cleared { record_lost: false });
    assert!(job_file(run).is_none());
    let mut named = Vec::new();
    frames_under(&run.telemetry().join("log"), &mut |path, body| {
        if let Body::Rows(rows) = body {
            for row in rows.iter().filter(|row| row.name.is_some()) {
                named.push(format!("{}: row {}", path.display(), row.id));
            }
        }
    });
    assert!(named.is_empty(), "{named:?}");
    let dirt = dirt(&run.telemetry());
    assert!(dirt.is_empty(), "{dirt:?}");
    nothing_lost(run);
}

/// Nothing of the run dropped, the writes go on, and the rollups run.
fn nothing_lost(run: &Run) {
    let health = run.flow().health();
    assert_eq!(run.flow().shared().dropped.ever(), 0, "{health:?}");
    assert_eq!(health.writes_stopped, None);
    assert_eq!(health.rollups_stopped, None);
    assert!(numbers(run).len() as u64 <= MOST, "{:?}", numbers(run));
}

/// At the most segments, with a lock that one process takes once: the seal of step 3.6 opens the
/// next segment through the prune of a slot, under the hold of the job, and the hour T, which
/// still needs a seal, closes in that segment. No item drops, and the job ends with `Done` and
/// a clean walk. Break: the prune of a slot takes a hold of its own.
#[test]
fn the_seal_of_step_3_frees_a_slot_under_the_hold_of_the_job() {
    let run = at_the_most();
    // Questions of T up to the most segments again, so that the hour still needs a seal after
    // the boundary, and the seal of step 3 needs a slot.
    let account = Arc::clone(run.account.as_ref().unwrap());
    let mut next = 10_000;
    send(&run, next, 3, T + 1_000);
    while account.usage().segments < MOST {
        assert!(next < 12_000, "the rows never reach the most segments");
        next += 10;
        send(&run, next, 10, T + 1_000);
    }
    let oldest = numbers(&run)[0];
    let most = most_files(&run);
    let ticket = redact(&run);
    let job = step_until_job(&run, "the boundary", |job| job.boundary.is_some());
    let boundary = job.boundary.unwrap();
    run.recorder.after_each(None);
    assert!(most.load(Ordering::Acquire) <= MOST, "{most:?}");
    // The slot came at the seal, before the boundary.
    assert!(numbers(&run)[0] > oldest, "{:?}", numbers(&run));
    assert_eq!(boundary.due.map(|due| due.hour), Some(T));
    run.step_until("the seal of T", Duration::from_secs(60), |_| {
        seal_of(&run.telemetry(), T)
    });
    assert!(numbers(&run)[0] > oldest, "{:?}", numbers(&run));
    assert!(numbers(&run).contains(&(boundary.segment + 1)));
    nothing_lost(&run);
    ends_clean(&run, ticket);
}

/// At the most segments, with the open segment at its bound of size for the hourly lists of its
/// hour, by the hook of the seal before a kind: a close in step 3.3 appends them, which seals
/// that segment, and the prune of a slot runs under the hold of the job. No seal waits, no item
/// drops, and the job ends with `Done` and a clean walk. Break: the prune of a slot takes a hold
/// of its own.
#[test]
fn a_close_of_step_3_that_seals_the_open_segment_frees_a_slot_under_the_hold() {
    let run = at_the_most();
    send(&run, 10_000, 3, T + 1_000);
    let account = Arc::clone(run.account.as_ref().unwrap());
    let mut next = 10_003;
    while account.usage().segments < MOST {
        assert!(next < 12_000, "the rows never reach the most segments");
        send(&run, next, 10, T + 1_000);
        next += 10;
    }
    assert_eq!(account.usage().segments, MOST);
    assert_eq!(run.flow().health().rollups_waits, None);
    let shared = Arc::clone(run.flow().shared());
    let open = Arc::new(AtomicU64::new(0));
    shared.redaction_hooks.in_step_three.set({
        let (shared, open, clock) = (
            Arc::clone(&shared),
            Arc::clone(&open),
            Arc::clone(&run.clock),
        );
        move || {
            let number = shared.snapshot().segment().unwrap_or(0);
            open.store(number, Ordering::Release);
            // The hourly lists of the close do not fit in the open segment: it seals first.
            shared
                .seal_before
                .lock()
                .unwrap()
                .push(crate::frame::Kind::HourlyLists);
            // The end of T, so that its close is due in this step.
            clock.step(Duration::from_secs(3_600));
        }
    });
    let ticket = redact(&run);
    let job = step_until_job(&run, "the boundary", |job| job.boundary.is_some());
    let boundary = job.boundary.unwrap();
    assert!(
        boundary.segment > open.load(Ordering::Acquire),
        "the close of step 3 sealed no segment: {boundary:?}"
    );
    assert!(seal_of(&run.telemetry(), T));
    assert_eq!(run.flow().health().rollups_waits, None, "a seal waits");
    nothing_lost(&run);
    shared.redaction_hooks.in_step_three.clear();
    ends_clean(&run, ticket);
}

/// A month file with a torn tail that no start opened: a close in step 3.3 opens it under the
/// hold of the job, its repair writes under that hold, and the job ends with `Done` and a clean
/// walk. Break: the repair takes a hold of its own.
#[test]
fn a_month_file_that_a_close_of_step_3_repairs_writes_under_the_hold() {
    let mut run = Run::new();
    run.start(crate::rollup::bench::once());
    run.until_started();
    send(&run, 0, 5, H + 1_000);
    run.step(Duration::from_secs(3_600));
    run.step_until("the seal of H", Duration::from_secs(600), |_| {
        seal_of(&run.telemetry(), H)
    });
    assert!(run.stop());
    let (year, month) = crate::rollup::month_of(H);
    let path = run.telemetry().join(crate::rollup::month_path(year, month));
    let mut bytes = std::fs::read(&path).unwrap();
    let next = frame::write(
        900,
        &Body::Gap(frame::Gap {
            from_at: H,
            to_at: H + 1_000,
            rows: Some(1),
            cause: frame::GapCause::Dropped,
        }),
    )
    .unwrap();
    bytes.extend_from_slice(&next[..next.len() / 2]);
    std::fs::write(&path, &bytes).unwrap();
    run.start(crate::rollup::bench::once());
    run.until_started();
    assert_eq!(
        std::fs::read(&path).unwrap(),
        bytes,
        "the start opened the month file"
    );
    send(&run, 10, 3, H + HOUR + 1_000);
    let shared = Arc::clone(run.flow().shared());
    shared.redaction_hooks.in_step_three.set({
        let clock = Arc::clone(&run.clock);
        move || clock.step(Duration::from_secs(3_600))
    });
    let ticket = redact(&run);
    let job = step_until_job(&run, "the boundary", |job| job.boundary.is_some());
    assert!(after_step_2(&run));
    assert!(seal_of(&run.telemetry(), H + HOUR));
    assert_ne!(
        std::fs::read(&path).unwrap(),
        bytes,
        "the month file was not repaired"
    );
    assert!(job_file(&run).is_some_and(|file| file.id == job.id));
    let health = run.flow().health();
    assert_eq!(
        (health.writes_stopped, health.rollups_stopped),
        (None, None)
    );
    ends_clean(&run, ticket);
}
