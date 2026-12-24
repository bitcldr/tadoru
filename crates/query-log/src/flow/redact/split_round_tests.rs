//! Step 4 of a redaction on segments that one trailer cannot hold, the cases of the first review:
//! the deadlines of two splits across a step of the clock back, a split that a failed write of
//! its cursor and a prune leave whole, the bound of a trailer across a second clear, a part that
//! no job owns after a job that did not read, the reads of a segment while its parts wait, a step
//! of the clock back in a run, a write of the reserve that fails, and the stats after a write of
//! the parts with the rollups off.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::BTreeSet;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use super::fault_tests::{attach_again, frames_under, job_file, later_frame, step_until_job};
use super::split_clear_tests::{Frame, segment};
use super::split_more_tests::{idle, split_of};
use super::split_tests::{
    DAY, FIRST_ROWS, gaps_and_rows, long_names, open_gate, reserved, restart, settled, single_rows,
    started, until_done, until_no_job, until_parts, until_parts_or_stop, walk, written_ids,
};
use crate::Column;
use crate::durable::Tree;
use crate::flow::FLUSH_EVERY;
use crate::flow::testing::{HOUR, NOW, PATIENCE, Run, free, send, taken};
use crate::frame::{self, Body, GapCause, Kind};
use crate::segment::Place;

/// The hours of the clock in one.
const HOUR_SECS: u64 = 3_600;

/// Segments 2 and 3, each past the bound of an index by its gaps, before the first start.
fn two_past_bounds(run: &Run) {
    let tree = Tree::make(run.root.path(), "telemetry", free()).unwrap();
    let mut next = 1;
    for number in [2u64, 3] {
        let frames = gaps_and_rows();
        let mut bytes = segment(number, &frames);
        super::split_tests::renumber(&mut bytes, next - 1);
        next += frames
            .iter()
            .map(|frame| match frame {
                Frame::Rows { rows, .. } => *rows,
                _ => 0,
            })
            .sum::<u64>();
        let place = Place::of_day(DAY, u32::try_from(number).unwrap()).unwrap();
        tree.make_folders(&place.folder()).unwrap();
        let file = tree.create(&place.path()).unwrap();
        file.write_at(0, &bytes).unwrap();
        file.sync_data().unwrap();
    }
}

/// Whether the job of `run` names no split any more.
fn splits_done(run: &Run) -> bool {
    job_file(run).is_none_or(|job| job.split.is_empty())
}

/// The number of the first trailer part of the segment file at `path` below the store of `run`.
fn first_trailer_part(run: &Run, path: &str) -> u32 {
    let bytes = std::fs::read(run.telemetry().join(path)).unwrap();
    let mut at = 0;
    while at < bytes.len() {
        let mut unpacked = Vec::new();
        let Ok(frame::Read::Valid { header, .. }) =
            frame::read(&bytes, at, frame::Before::default(), &mut unpacked)
        else {
            break;
        };
        if header.kind == Kind::TrailerPart {
            return header.number;
        }
        at += header.frame_len();
    }
    panic!("{path} holds no trailer part")
}

/// Whether a frame of `run` is a gap of a lost segment.
fn lost_gap(run: &Run) -> bool {
    let mut found = false;
    frames_under(&run.telemetry().join("log"), &mut |_, body| {
        if let Body::Gap(gap) = body {
            found |= gap.cause == GapCause::Lost;
        }
    });
    found
}

/// Two splits of one reserve, then a step of the wall clock back by 3 hours, with no traffic, so
/// the floor never passes the parts: each split takes the bound of its wait at the reserve, so
/// both are written within 6 hours of the monotonic clock. Break: a split takes its bound only at
/// its first look, after the split before it ended.
#[test]
fn two_splits_keep_their_deadlines_across_a_step_of_the_clock_back() {
    let mut run = Run::new();
    two_past_bounds(&run);
    run.start(free());
    run.until_started();
    let (ticket, job) = reserved(&run, Column::Name, false);
    assert_eq!(job.split.len(), 2, "{:?}", job.split);
    // The job file shows the reserve before the writer sets the bounds of its splits, at the end of
    // the same turn. A step of the clock between the two would move the bounds with it.
    settled(&run);
    let began = run.clock.mono();
    run.clock.step_wall(-3 * HOUR);
    for _ in 0..6 {
        if splits_done(&run) {
            break;
        }
        idle(&run, 1);
    }
    // On a slow machine the writer meets both bounds in one step of the clock, and it writes the
    // second split at its next turn.
    run.step_until("both splits", Duration::from_secs(60), |_| {
        splits_done(&run)
    });
    let took = run.clock.mono() - began;
    assert!(took <= Duration::from_secs(6 * HOUR_SECS + 60), "{took:?}");
    until_done(&run, ticket);
}

/// Whether the recorder of `run` saw an unlink of the segment `number` of the first day.
fn unlinked(run: &Run, number: u32) -> bool {
    let path = Place::of_day(DAY, number).unwrap().path();
    run.recorder
        .lines(0)
        .iter()
        .any(|line| line.starts_with("unlink") && line.contains(path.as_str()))
}

/// Step the clock by the time between two flushes in one go, and wait for the end of the turn of
/// the writer: a flush comes with its prune, and an operation of the job that fails is tried once
/// at most, so the count of its tries does not hang on the speed of the machine.
fn one_flush(run: &Run) {
    run.clock.step(FLUSH_EVERY);
    settled(run);
}

/// The write of the cursor after the first part fails, and prunes by size run between the next
/// tries: the split holds its segment and its parts, so each prune takes segment 1 and stops at the
/// segment of the split, and each row of it stays. The job does not stall in that time. A start with
/// the same target takes the segment only after the job wrote its cursor.
/// Break: the job holds no split against the prune.
#[test]
fn a_failed_cursor_write_and_a_prune_leave_a_split_whole() {
    let mut run = started(&single_rows(2_300));
    let before: BTreeSet<u64> = written_ids(&walk(&run, Column::Name, u64::MAX))
        .into_iter()
        .filter(|id| *id > FIRST_ROWS)
        .collect();
    let account = Arc::clone(run.account.as_ref().unwrap());
    let policy = account.policy();
    let low = crate::retention::Policy {
        target: 0,
        ..policy
    };
    let (_, _) = reserved(&run, Column::Name, false);
    let fired = Arc::new(std::sync::atomic::AtomicBool::new(false));
    run.flow().shared().redaction_hooks.after_first.set({
        let (recorder, fired) = (Arc::clone(&run.recorder), Arc::clone(&fired));
        move || {
            // Each write of the job file fails from now on in this run.
            for _ in 0..10_000 {
                recorder.fail(
                    crate::durable::Step::Write,
                    &format!("telemetry/{}.new", super::JOB_FILE),
                    rustix::io::Errno::IO,
                );
            }
            fired.store(true, Ordering::Release);
        }
    });
    // The steps end at the first failed try, so the job is far from its stall.
    for minute in 0..8 * 60u64 {
        if fired.load(Ordering::Acquire) {
            break;
        }
        if minute % 60 == 0 {
            send(&run, 12_000 + minute / 60, 1, run.clock.wall_ms());
            taken(&run);
        }
        one_flush(&run);
    }
    assert!(
        fired.load(Ordering::Acquire),
        "the first part was not written"
    );
    let held = |run: &Run| {
        let ids: BTreeSet<u64> = walk(run, Column::Name, 0).ids.keys().copied().collect();
        before.iter().all(|id| ids.contains(id))
    };
    assert!(!unlinked(&run, 1), "a prune ran before the wait");
    account.set_policy(low);
    // Turns of the writer, each with a prune by size and a try of the cursor that fails.
    for _ in 0..5 {
        one_flush(&run);
    }
    assert!(unlinked(&run, 1), "no prune by size ran in the wait");
    assert_eq!(run.flow().health().redaction_stopped, None);
    assert!(
        job_file(&run).is_some_and(|job| !job.split.is_empty()),
        "the cursor was written"
    );
    assert!(
        held(&run),
        "a prune took a row of the split before its cursor"
    );
    // A start with the same target: its prune comes before any write of the job of the start.
    run.policy = Some(low);
    restart(&mut run, free());
    until_no_job(&run);
    let lines = run.recorder.lines(0);
    let first_job = lines
        .iter()
        .position(|line| line.contains(super::JOB_FILE))
        .unwrap_or(usize::MAX);
    let source = Place::of_day(DAY, 2).unwrap().path();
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

/// A clear of the names splits the segment, then a clear of the clients writes its first part
/// again in one trailer: the first part keeps the first number of its trailer, which is past each
/// frame that moved to a part, and two starts after it find no lost segment. Break: the clear
/// takes the bound of its trailer from the frames that stay alone.
#[test]
fn a_second_clear_keeps_the_bound_of_the_trailer() {
    let mut run = started(&single_rows(2_300));
    let (ticket, _) = reserved(&run, Column::Name, false);
    until_parts(&run, 2, 13_000);
    until_done(&run, ticket);
    let path = Place::of_day(DAY, 2).unwrap().path();
    let first = first_trailer_part(&run, &path);
    assert!(first > 2_300, "{first}");
    let ticket = run
        .flow()
        .redact(
            Column::Client,
            false,
            "admin",
            run.clock.wall_ms(),
            PATIENCE,
        )
        .unwrap();
    until_done(&run, ticket);
    assert_eq!(first_trailer_part(&run, &path), first);
    restart(&mut run, free());
    idle(&run, 1);
    restart(&mut run, free());
    assert!(!lost_gap(&run), "a start wrote a gap of a lost segment");
}

/// A cut after the rename of the part of a segment past the bound of its names, whose clear of
/// the client keeps each name, then a job file that does not read: the start clears both columns
/// from every file, so the segment fits one trailer, and its part, which no job owns, goes before
/// the rewrite. Each row is on the disk once, and the other segments stay. Break: the orphans are
/// looked for only where the segment needs a split.
#[test]
fn a_part_that_no_job_owns_goes_before_a_rewrite_that_fits() {
    let mut run = started(&long_names());
    let (_, job) = reserved(&run, Column::Client, false);
    let split = job.split[0].clone();
    run.flow()
        .shared()
        .redaction_hooks
        .after_part
        .set(|| panic!("a cut after the rename of a part"));
    until_parts_or_stop(&run, 2);
    assert!(run.stop());
    let heads_before: BTreeSet<u64> = walk(&run, Column::Name, 0).heads.keys().copied().collect();
    assert!(
        heads_before.contains(&split.first),
        "the part is on the disk"
    );
    std::fs::write(run.telemetry().join(super::JOB_FILE), b"not a job").unwrap();
    attach_again(&mut run);
    run.start(free());
    run.until_started();
    open_gate(&run);
    until_no_job(&run);
    let after = walk(&run, Column::Name, 0);
    assert!(!after.heads.contains_key(&split.first), "the part stays");
    assert!(after.ids.values().all(|files| *files == 1), "a row twice");
    for number in heads_before.iter().filter(|number| **number != split.first) {
        assert!(after.heads.contains_key(number), "segment {number} went");
    }
}

/// While the parts of a split wait, an idle hour reads the segment once at most: the wait goes by
/// the job and the clocks alone. Break: the turn reads and clears the segment before it looks at
/// the wait.
#[test]
fn a_waiting_split_reads_its_segment_once_an_hour_at_most() {
    let run = started(&gaps_and_rows());
    let (_, _) = reserved(&run, Column::Name, false);
    let reads = &run.flow().shared().redaction_hooks.segment_reads;
    reads.store(0, Ordering::Release);
    // Each minute of the hour with the writer at its end, so each look of the job runs.
    for _ in 0..60 {
        run.step(Duration::from_secs(60));
        settled(&run);
    }
    assert!(split_of(&run, 2).is_some(), "the parts did not wait");
    let read = reads.load(Ordering::Acquire);
    assert!(read <= 1, "{read} reads of the segment in an idle hour");
    let waits = run.flow().health().redaction_waits;
    assert!(
        waits.as_deref().is_some_and(|why| why.contains("floor")),
        "{waits:?}"
    );
}

/// S-8d. The wall clock steps back by 3 hours in the run, an hour after the reserve, with no
/// traffic: the bound of the monotonic clock writes the parts 6 hours after the reserve, within a
/// minute of it, and not before its last two minutes. The test idles four more hours, then looks
/// at the parts each minute of the sixth hour, so a look of the job just after the end of an hour
/// does not read as a seventh hour. Breaks: the deadline goes by the wall clock alone, and the
/// parts come half an hour early.
#[test]
fn a_step_of_the_clock_back_in_a_run_holds_no_wait_past_6_hours() {
    let run = started(&gaps_and_rows());
    let (ticket, _) = reserved(&run, Column::Name, false);
    let began = run.clock.mono();
    idle(&run, 1);
    run.clock.step_wall(-3 * HOUR);
    idle(&run, 4);
    assert!(!splits_done(&run), "the parts came before 5 hours");
    // Each minute of the sixth hour and of the minute after it, with the writer at its end.
    for _ in 0..61 {
        if splits_done(&run) {
            break;
        }
        run.step(Duration::from_secs(60));
        settled(&run);
    }
    let took = run.clock.mono() - began;
    assert!(
        splits_done(&run),
        "the parts wait past 6 hours and a minute: {took:?}"
    );
    assert!(took <= Duration::from_secs(6 * HOUR_SECS + 60), "{took:?}");
    assert!(
        took >= Duration::from_secs(6 * HOUR_SECS - 120),
        "the parts came before their 6 hours: {took:?}"
    );
    until_done(&run, ticket);
}

/// The write of the reserve into the job fails once, after its roll: the next try rolls again, and
/// the job ends with each number on one file and each row once. The test pins that outcome.
#[test]
fn a_failed_write_of_the_reserve_is_tried_again() {
    let run = started(&gaps_and_rows());
    let before = written_ids(&walk(&run, Column::Name, u64::MAX));
    run.flow().shared().redaction_hooks.before_roll.set({
        let recorder = Arc::clone(&run.recorder);
        move || {
            recorder.fail(
                crate::durable::Step::Write,
                &format!("telemetry/{}.new", super::JOB_FILE),
                rustix::io::Errno::IO,
            );
        }
    });
    let ticket = run
        .flow()
        .redact(Column::Name, false, "admin", NOW, PATIENCE)
        .unwrap();
    open_gate(&run);
    step_until_job(&run, "the reserve", |job| !job.split.is_empty());
    until_parts(&run, 2, 15_000);
    until_done(&run, ticket);
    let after = walk(&run, Column::Name, 0);
    assert!(
        after.heads.values().all(|files| *files == 1),
        "{:?}",
        after.heads
    );
    for id in &before {
        assert_eq!(after.ids.get(id), Some(&1), "row {id}");
    }
}

/// With the rollups off, the parts are written at once, before the floor passes them. Step 5
/// deletes the month file of a later version, and the rollups start again. After a start and an
/// hour, the stats of the hour of the rows count at least the questions that the disk holds of it,
/// and at most those plus the rows that moved to the parts. The test pins that bound.
#[test]
fn after_a_write_with_the_rollups_off_the_stats_count_at_most_the_parts_twice() {
    let mut run = Run::new();
    super::split_tests::log_of(&run, &gaps_and_rows());
    let tree = Tree::make(run.root.path(), "telemetry", free()).unwrap();
    tree.make_folders("rollups").unwrap();
    drop(tree);
    std::fs::write(
        run.telemetry().join("rollups/2026-10.rollup"),
        later_frame(0, NOW),
    )
    .unwrap();
    run.start(free());
    run.until_started();
    let (ticket, job) = reserved(&run, Column::Name, false);
    let split = job.split[0].clone();
    until_done(&run, ticket);
    restart(&mut run, free());
    idle(&run, 1);
    let hour = DAY.div_euclid(HOUR) * HOUR;
    let (mut on_disk, mut moved) = (BTreeSet::new(), 0u64);
    let mut heads: Vec<u64> = Vec::new();
    frames_under(&run.telemetry().join("log"), &mut |_, body| match body {
        Body::Head(head) => heads.push(head.segment),
        Body::Rows(rows) => {
            for row in rows
                .iter()
                .filter(|row| (hour..hour + HOUR).contains(&row.at))
            {
                on_disk.insert(row.id);
                if heads
                    .last()
                    .is_some_and(|number| (split.first..=split.last()).contains(number))
                {
                    moved += 1;
                }
            }
        }
        _ => {}
    });
    let stats = run.flow().stats(
        Tree::make(run.root.path(), "telemetry", free()).unwrap(),
        400,
    );
    let found = std::cell::RefCell::new(None);
    crate::flow::testing::until("the stats", || {
        *found.borrow_mut() = stats.hourly(hour, hour, run.clock.wall_ms()).ok();
        found.borrow().is_some()
    });
    let queries: u64 = found
        .into_inner()
        .unwrap()
        .iter()
        .map(|hour| hour.hourly.queries)
        .sum();
    let disk = on_disk.len() as u64;
    assert!(
        queries >= disk && queries <= disk + moved,
        "{queries} {disk} {moved}"
    );
}

/// A segment written as its first part alone is the newest of the log, and the last seal names a
/// frame that moved to a part: a start takes the next frame of the segment from its trailer, so it
/// writes no gap of a lost segment. Break: the start takes the next frame from the index alone.
#[test]
fn a_seal_of_a_frame_that_moved_to_a_part_reads_as_no_loss() {
    let mut run = Run::new();
    let bytes = segment(2, &single_rows(2_100));
    let path = Place::of_day(DAY, 2).unwrap().path();
    let cleared = super::clear::clear_segment(
        &path,
        &bytes,
        (super::split_tests::STORE, 2),
        0,
        &[Column::Name],
        &[],
    )
    .unwrap();
    assert!(!cleared.rest.is_empty());
    let tree = Tree::make(run.root.path(), "telemetry", free()).unwrap();
    tree.make_folders(&Place::of_day(DAY, 2).unwrap().folder())
        .unwrap();
    let file = tree.create(&path).unwrap();
    file.write_at(0, &cleared.bytes).unwrap();
    file.sync_data().unwrap();
    drop(tree);
    let moved = frame::Position {
        segment: 2,
        frame: 2_090,
    };
    run.start_with(free(), Some(moved));
    run.until_started();
    assert!(!lost_gap(&run), "a start wrote a gap of a lost segment");
}
