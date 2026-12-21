//! The writer: the start of a run with its start frame, the flush at each of its rules with its
//! counts frame, the ids that a sync covers, a write and a sync that fail, the stop of writes, the
//! roll of a day, a disk held still under load, many hours of counts, the swap of the rows for their
//! frame, the drain at a stop, and `writes_behind`. Also the count of what no sync covers when the
//! writes stop after a failed sync or a failed seal, the frames that cannot be encoded, and a head
//! that fails while a backup holds its lock.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::BTreeSet;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use rustix::io::Errno;

use super::testing::{
    HOUR, NOW, Run, Seen, all_frames, count, counted, frames, free, once, row, send, shown, switch,
    taken, until,
};
use super::{FLUSH_BYTES, FLUSH_EVERY, FLUSH_ROWS, PENDING_BYTES, QUEUE_DEPTH, TAKE_BOUND};
use crate::durable::Step;
use crate::frame::{CountGroup, GapCause, Kind, Position};
use crate::part::RESERVE;
use crate::testing::facts;
use crate::{Privacy, QueryRow, Source};

const SEGMENT: &str = "telemetry/log/2026/12/03/001.seg";

/// The ids that the snapshot holds as rows that wait.
fn waiting(run: &Run) -> Vec<u64> {
    run.flow()
        .snapshot()
        .waiting()
        .map(super::Held::id)
        .collect()
}

/// A row whose path is `bytes` long.
fn long_row(at: i64, bytes: usize) -> QueryRow {
    let mut facts = facts(at, 1, 0, Source::Forwarded);
    facts.path = Some("p".repeat(bytes));
    QueryRow::new(facts, Privacy::STORE_ALL)
}

#[test]
fn the_start_frame_is_synced_before_the_first_id_and_rows_before_it_wait() {
    let held = Arc::new(AtomicBool::new(true));
    let mut run = Run::new();
    run.start(switch(Arc::clone(&held)));
    // A backup holds the lock that the part needs: the rows wait with no id.
    send(&run, 0, 5, NOW);
    taken(&run);
    run.step(Duration::from_secs(3));
    assert!(run.flow().health().starting);
    assert_eq!(waiting(&run), [] as [u64; 0]);
    assert_eq!(run.flow().shared().dropped.total(), 0);
    let from = run.recorder.mark();
    held.store(false, Ordering::Release);
    run.step_until("the start", Duration::from_secs(5), |flow| {
        !flow.health().starting
    });
    let lines = run.recorder.lines(from);
    let write = lines
        .iter()
        .rposition(|line| line.starts_with(&format!("write {SEGMENT}")))
        .expect("the write of the start frame");
    // The first close of the rollups writes the month file after the start frame.
    let after: Vec<&String> = lines[write + 1..]
        .iter()
        .filter(|line| line.contains(SEGMENT))
        .collect();
    assert_eq!(after, [&format!("fdatasync {SEGMENT}")], "{lines:#?}");
    let start = all_frames(&run)
        .into_iter()
        .find_map(|frame| frame.start)
        .expect("a start frame");
    run.until("the rows take their ids", |flow| {
        flow.snapshot().waiting().count() == 5
    });
    assert_eq!(waiting(&run), (start..start + 5).collect::<Vec<_>>());
    send(&run, 5, 1, NOW);
    taken(&run);
    run.step(Duration::from_secs(1));
    run.until("the next row", |flow| {
        flow.snapshot().waiting().count() == 6
    });
    assert_eq!(waiting(&run), (start..start + 6).collect::<Vec<_>>());
}

/// Break: the writes stop where `segment::start` returns `BackupsHold` while a backup holds the
/// lock, so the rows never reach the disk.
#[test]
fn a_start_that_waits_for_a_backup_keeps_its_rows_and_then_writes_its_gap() {
    let held = Arc::new(AtomicBool::new(true));
    let mut run = Run::new();
    // A seal covers segment 6, and no segment stands: the gap of the loss waits for the lock.
    let covered = Position {
        segment: 6,
        frame: 0,
    };
    run.start_with(switch(Arc::clone(&held)), Some(covered));
    send(&run, 0, 300, NOW);
    taken(&run);
    run.step(Duration::from_secs(10));
    assert!(run.flow().health().starting);
    assert_eq!(run.flow().health().writes_stopped, None);
    assert_eq!(frames(&run.telemetry()), []);
    assert_eq!(run.flow().shared().dropped.total(), 0);
    held.store(false, Ordering::Release);
    run.step_until("the start", Duration::from_secs(5), |flow| {
        !flow.health().starting
    });
    run.step(FLUSH_EVERY);
    run.until("the rows on the disk", |_| run.ids_on_disk().len() == 300);
    let frames = all_frames(&run);
    assert!(
        frames.iter().any(|frame| frame.gap == Some(GapCause::Lost)),
        "{frames:#?}"
    );
    let ids = run.ids_on_disk();
    once(&ids);
    // The segment opened past the one that the seal covers.
    let (_, head) = frames.iter().find_map(|frame| frame.head).unwrap();
    assert_eq!(head, 7);
}

#[test]
fn a_flush_at_60_s_writes_the_rows_and_a_counts_frame_with_one_sync() {
    let run = Run::started();
    let hour = NOW.div_euclid(HOUR) * HOUR;
    send(&run, 0, 10, NOW);
    let feed = run.flow().feed();
    for _ in 0..3 {
        feed.count(count(NOW, 1));
    }
    for _ in 0..2 {
        feed.count(count(NOW - HOUR, 28));
    }
    taken(&run);
    shown(&run, 10);
    let from = run.recorder.mark();
    run.step(FLUSH_EVERY - Duration::from_secs(2));
    assert_eq!(run.ids_on_disk(), [] as [u64; 0], "before its 60 s");
    run.step(Duration::from_secs(1));
    run.until("the flush", |_| run.ids_on_disk().len() == 10);
    run.until("the snapshot", |flow| {
        flow.snapshot().waiting().count() == 0
    });
    let frames = all_frames(&run);
    let counts: Vec<&Seen> = frames.iter().filter(|f| f.kind == Kind::Counts).collect();
    assert_eq!(counts.len(), 1);
    assert_eq!(counts[0].groups, [(hour - HOUR, 2), (hour, 3)]);
    let lines = run.recorder.lines(from);
    let writes: Vec<&String> = lines.iter().filter(|l| l.starts_with("write ")).collect();
    assert_eq!(writes.len(), 2, "{lines:#?}");
    assert_eq!(lines.last().unwrap(), &format!("fdatasync {SEGMENT}"));
    assert_eq!(
        lines.iter().filter(|l| l.starts_with("fdatasync")).count(),
        1
    );
    let ids = run.ids_on_disk();
    let snapshot = run.flow().snapshot();
    assert_eq!(snapshot.synced(), ids.last().copied());
    assert!(snapshot.frames().any(|entry| entry.kind == Kind::Rows));
    // Each synced id reached the ids.
    let state = run.flow().shared().lock();
    assert_eq!(
        state.ids.as_ref().unwrap().last_synced(),
        ids.last().copied()
    );
}

#[test]
fn counts_alone_reach_the_disk_at_60_s() {
    let run = Run::started();
    let feed = run.flow().feed();
    for _ in 0..4 {
        feed.count(count(NOW, 1));
    }
    taken(&run);
    run.step(FLUSH_EVERY);
    run.until("a counts frame", |_| {
        all_frames(&run)
            .iter()
            .any(|frame| frame.kind == Kind::Counts)
    });
    // The bytes of the groups leave what waits once the sync covers them.
    run.until("nothing waits", |flow| flow.shared().pending() == 0);
}

#[test]
fn a_flush_comes_at_4096_rows_before_its_60_s() {
    let run = Run::started();
    send(&run, 0, FLUSH_ROWS as u64, NOW);
    taken(&run);
    run.step_until("a frame of 4096 rows", Duration::from_secs(3), |_| {
        run.ids_on_disk().len() == FLUSH_ROWS
    });
    let rows: Vec<Seen> = all_frames(&run)
        .into_iter()
        .filter(|frame| frame.kind == Kind::Rows)
        .collect();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].ids.len(), FLUSH_ROWS);
}

#[test]
fn a_flush_comes_at_4_mib_of_rows_and_its_frames_stay_within_it() {
    let run = Run::started();
    // Rows whose frame passes 4 MiB before 4,096 rows, while their bytes in memory stay within
    // the bound of the intake.
    let sizes = |len: usize| {
        let held = super::Held::of(&long_row(NOW, len), Privacy::STORE_ALL);
        (held.bytes(), held.encoded_bytes())
    };
    let len = (100..4_000)
        .find(|len| {
            let (bytes, encoded) = sizes(*len);
            FLUSH_ROWS * bytes < TAKE_BOUND - 64_000 && FLUSH_ROWS * encoded > FLUSH_BYTES + 64_000
        })
        .expect("a size of row");
    let encoded = sizes(len).1;
    let feed = run.flow().feed();
    let sent = FLUSH_ROWS as u64;
    for n in 0..sent {
        feed.record_stamped(long_row(NOW + n as i64, len));
    }
    taken(&run);
    // The flush comes before its 60 s and before 4,096 rows, at 4 MiB of rows.
    run.step_until("the first rows", Duration::from_secs(5), |_| {
        !run.ids_on_disk().is_empty()
    });
    run.flush_until("every row", |_| run.ids_on_disk().len() == sent as usize);
    let rows: Vec<Seen> = all_frames(&run)
        .into_iter()
        .filter(|frame| frame.kind == Kind::Rows)
        .collect();
    assert!(rows.len() >= 2, "{}", rows.len());
    let first = rows[0].ids.len();
    assert!(
        first < FLUSH_ROWS && first * encoded <= FLUSH_BYTES,
        "{first}"
    );
    once(&run.ids_on_disk());
}

#[test]
fn a_flush_comes_at_the_bound_of_the_intake_while_the_rest_waits_in_the_queue() {
    let run = Run::started();
    let feed = run.flow().feed();
    let sent = 700u64;
    for n in 0..sent {
        feed.record_stamped(long_row(NOW + n as i64, 8_000));
    }
    // The intake stops at its bound with rows in the queue, and wakes the writer.
    run.step_until("the first long rows", Duration::from_secs(5), |_| {
        !run.ids_on_disk().is_empty()
    });
    run.flush_until("the long rows", |_| {
        run.ids_on_disk().len() == sent as usize
    });
    once(&run.ids_on_disk());
    assert_eq!(run.flow().shared().dropped.ever(), 0);
}

#[test]
fn a_short_write_in_a_flush_goes_again_and_no_row_comes_twice() {
    let run = Run::started();
    send(&run, 0, 20, NOW);
    taken(&run);
    shown(&run, 20);
    run.recorder.short(SEGMENT, 50);
    let from = run.recorder.mark();
    run.step(FLUSH_EVERY);
    run.step_until("the rows after the retry", Duration::from_secs(5), |_| {
        run.ids_on_disk().len() == 20
    });
    let lines = run.recorder.lines(from);
    assert!(
        lines
            .iter()
            .any(|line| line.starts_with(&format!("ftruncate {SEGMENT}")))
    );
    once(&run.ids_on_disk());
    assert_eq!(frames(&run.telemetry()).len(), 1, "one file");
    assert_eq!(run.flow().health().writes_stopped, None);
    run.until("the snapshot", |flow| {
        flow.snapshot().waiting().count() == 0
    });
}

#[test]
fn a_failed_sync_in_a_flush_writes_the_frames_again_from_memory() {
    let run = Run::started();
    send(&run, 0, 20, NOW);
    taken(&run);
    shown(&run, 20);
    run.recorder.fail(Step::SyncData, SEGMENT, Errno::IO);
    let from = run.recorder.mark();
    run.step(FLUSH_EVERY);
    run.until("the snapshot", |flow| {
        flow.snapshot().waiting().count() == 0
    });
    let lines = run.recorder.lines(from);
    let failed = lines
        .iter()
        .position(|line| *line == format!("fdatasync {SEGMENT} failed"))
        .expect("the failed sync");
    assert!(
        lines[failed + 1].starts_with(&format!("ftruncate {SEGMENT}")),
        "{lines:#?}"
    );
    // The cut gave back the blocks past it, so the write again first allocates its range.
    assert!(
        lines[failed + 2].starts_with(&format!("fallocate {SEGMENT}")),
        "{lines:#?}"
    );
    assert!(
        lines[failed + 3].starts_with(&format!("write {SEGMENT}")),
        "{lines:#?}"
    );
    assert_eq!(
        lines[failed + 4],
        format!("fdatasync {SEGMENT}"),
        "{lines:#?}"
    );
    assert_eq!(run.ids_on_disk().len(), 20);
    once(&run.ids_on_disk());
    assert_eq!(frames(&run.telemetry()).len(), 1, "one file");
    assert_eq!(run.flow().health().writes_stopped, None);
}

#[test]
fn a_second_failed_sync_stops_the_writes_and_items_then_drop() {
    let run = Run::started();
    send(&run, 0, 20, NOW);
    taken(&run);
    shown(&run, 20);
    run.recorder.fail(Step::SyncData, SEGMENT, Errno::IO);
    run.recorder.fail(Step::SyncData, SEGMENT, Errno::IO);
    run.step(FLUSH_EVERY);
    run.until("the stop", |flow| flow.health().writes_stopped.is_some());
    let mark = run.recorder.mark();
    let feed = run.flow().feed();
    let sent = 4_000u64;
    for n in 0..sent {
        feed.record_stamped(long_row(NOW + n as i64, 8_000));
        if n % 500 == 0 {
            run.step(Duration::from_secs(1));
        }
    }
    run.step(FLUSH_EVERY);
    let shared = run.flow().shared();
    until("drops", || shared.dropped.total() > 0);
    assert!(
        shared.pending() <= PENDING_BYTES + 20_000,
        "{}",
        shared.pending()
    );
    assert_eq!(run.recorder.lines(mark), [] as [&str; 0], "nothing written");
}

#[test]
fn a_new_utc_day_seals_the_segment_and_the_next_one_takes_the_store() {
    let run = Run::started();
    send(&run, 0, 5, NOW);
    taken(&run);
    shown(&run, 5);
    run.flush_until("the first rows", |_| run.ids_on_disk().len() == 5);
    run.clock.step_wall(14 * HOUR);
    send(&run, 5, 5, NOW + 14 * HOUR);
    taken(&run);
    shown(&run, 5);
    // The roll of the day can flush within a step, which moves the next timed flush past one
    // more step, so the clock steps until the rows are on disk.
    run.flush_until("the next day", |_| run.ids_on_disk().len() == 10);
    let files = frames(&run.telemetry());
    let names: Vec<&str> = files.iter().map(|(name, _)| name.as_str()).collect();
    assert_eq!(names, ["log/2026/12/03/001.seg", "log/2026/12/04/001.seg"]);
    let heads: Vec<([u8; 16], u64)> = files
        .iter()
        .filter_map(|(_, frames)| frames.first().and_then(|frame| frame.head))
        .collect();
    assert_eq!(heads[0].0, heads[1].0, "one store");
    assert_eq!((heads[0].1, heads[1].1), (1, 2));
    assert!(
        files[0]
            .1
            .iter()
            .any(|frame| frame.kind == Kind::TrailerPart)
    );
    assert_eq!(run.flow().snapshot().segment(), Some(2));
}

#[test]
fn a_second_run_gives_ids_past_the_first() {
    let mut run = Run::started();
    send(&run, 0, 5, NOW);
    taken(&run);
    assert!(run.stop());
    let first = run.ids_on_disk();
    assert_eq!(first.len(), 5);
    run.start(free());
    run.until_started();
    send(&run, 5, 5, NOW);
    taken(&run);
    assert!(run.stop());
    let ids = run.ids_on_disk();
    once(&ids);
    assert_eq!(ids.len(), 10);
    assert!(ids[5] > first[4] + RESERVE, "{ids:?}");
    let starts: Vec<u64> = all_frames(&run)
        .iter()
        .filter_map(|frame| frame.start)
        .collect();
    assert_eq!(starts.len(), 2);
    assert_eq!(starts[1], ids[5]);
}

/// The start frames of the runs on the disk, by the first id of each.
fn starts(run: &Run) -> Vec<u64> {
    all_frames(run)
        .iter()
        .filter_map(|frame| frame.start)
        .collect()
}

#[test]
fn a_start_frame_cut_short_goes_again_after_the_start_frame_of_an_earlier_run() {
    // The first run writes its start frame and no row, so the segment that the second run takes up
    // again ends with a start frame.
    let mut run = Run::started();
    assert!(run.stop());
    assert_eq!(starts(&run).len(), 1);
    let from = run.recorder.mark();
    run.recorder.short(SEGMENT, 10);
    run.start(free());
    run.until_started();
    let lines = run.recorder.lines(from);
    assert!(
        lines
            .iter()
            .any(|line| line.starts_with(&format!("ftruncate {SEGMENT}"))),
        "{lines:#?}"
    );
    send(&run, 0, 3, NOW);
    taken(&run);
    assert!(run.stop());
    let starts = starts(&run);
    assert_eq!(starts.len(), 2, "the start frame of the second run");
    let ids = run.ids_on_disk();
    assert_eq!(ids.first(), Some(&starts[1]), "{ids:?}");
}

#[test]
fn a_start_frame_whose_sync_fails_is_written_again_and_synced() {
    // A backup holds the start after the head of the segment is synced, so the sync that fails is
    // the one of the start frame.
    let held = Arc::new(AtomicBool::new(true));
    let mut run = Run::new();
    run.start(switch(Arc::clone(&held)));
    let synced = format!("fdatasync {SEGMENT}");
    run.until("the head on the disk", |_| {
        run.recorder.lines(0).contains(&synced)
    });
    run.recorder.fail(Step::SyncData, SEGMENT, Errno::IO);
    let from = run.recorder.mark();
    held.store(false, Ordering::Release);
    run.step_until("the start", Duration::from_secs(5), |flow| {
        !flow.health().starting
    });
    let lines = run.recorder.lines(from);
    assert!(
        lines.contains(&format!("fdatasync {SEGMENT} failed")),
        "{lines:#?}"
    );
    assert_eq!(run.flow().health().writes_stopped, None);
    send(&run, 0, 3, NOW);
    taken(&run);
    assert!(run.stop());
    let starts = starts(&run);
    assert_eq!(starts.len(), 1);
    assert_eq!(run.ids_on_disk().first(), Some(&starts[0]));
}

#[test]
fn a_disk_held_still_keeps_the_query_path_moving_and_loses_no_kept_row() {
    let run = Run::started();
    let still = run.recorder.hold();
    // Far more rows than `PENDING_BYTES` holds, so the intake stops and the queue fills.
    let threads = 4;
    let each = 20_000u64;
    let done = Arc::new(AtomicUsize::new(0));
    let senders: Vec<_> = (0..threads)
        .map(|thread| {
            let feed = run.flow().feed();
            let done = Arc::clone(&done);
            std::thread::spawn(move || {
                for n in 0..each {
                    let at = NOW + n as i64;
                    match n % 8 {
                        0 => feed.count(count(at, 1)),
                        _ => feed.record_stamped(row(at, thread * each + n)),
                    }
                }
                done.fetch_add(1, Ordering::AcqRel);
            })
        })
        .collect();
    // Every query thread ends while the disk is still held: none waited for it.
    for second in 0..30 {
        run.step(Duration::from_secs(1));
        if second == 0 {
            run.until("rows show within a second", |flow| {
                flow.snapshot().waiting().count() > 0
            });
        }
    }
    until("the query threads end", || {
        done.load(Ordering::Acquire) == threads as usize
    });
    let shared = Arc::clone(run.flow().shared());
    assert!(
        run.recorder.until_waiting(1, Duration::from_secs(30)),
        "the writer waits on the disk"
    );
    let dropped = shared.dropped.total();
    assert!(dropped > 0, "items drop and are counted");
    // The writer is held, so all that waits is what the intake took, within its bound.
    let peak = shared.peak.load(Ordering::Acquire);
    assert!(peak <= TAKE_BOUND + 20_000, "{peak}");
    drop(still);
    for sender in senders {
        sender.join().unwrap();
    }
    taken(&run);
    // The intake can still hold open rows that no snapshot shows, fewer than it publishes at once.
    run.flush_until("every item that waits", |flow| {
        let open = flow.shared().open_rows.load(Ordering::Acquire);
        let state = flow.shared().lock();
        open == 0 && state.chunks.is_empty() && state.counts.is_empty() && state.in_flight.is_none()
    });
    let ids = run.ids_on_disk();
    once(&ids);
    let counted = counted(&all_frames(&run));
    // Each item is on the disk or counted as dropped. The drops of the last turn wait in the window.
    let dropped_now = shared.dropped.total()
        + all_frames(&run)
            .iter()
            .filter_map(|frame| frame.dropped)
            .sum::<u64>();
    assert_eq!(
        ids.len() as u64 + counted + dropped_now,
        threads * each,
        "rows {} counts {counted} dropped {dropped_now}",
        ids.len()
    );
}

#[test]
fn count_groups_of_many_hours_stop_the_intake_at_its_bound() {
    let run = Run::started();
    let still = run.recorder.hold();
    let feed = run.flow().feed();
    let shared = Arc::clone(run.flow().shared());
    let full = || shared.pending() >= TAKE_BOUND - 2 * std::mem::size_of::<CountGroup>();
    let mut sent = 0u64;
    // Sampled questions an hour apart, as the clock steps back, at the pace of the intake until
    // it stops at its bound, and then a full queue more.
    while !full() {
        if sent.is_multiple_of(1_000) {
            run.clock.step_wall(-1_000 * HOUR);
        }
        feed.count(count(NOW - sent as i64 * HOUR, 1));
        sent += 1;
        if shared.queued.load(Ordering::Acquire) >= QUEUE_DEPTH / 2 {
            until("the intake takes", || {
                shared.queued.load(Ordering::Acquire) < QUEUE_DEPTH / 4 || full()
            });
        }
        assert!(sent < 100_000, "the intake never stopped");
    }
    for _ in 0..QUEUE_DEPTH + 100 {
        feed.count(count(NOW - sent as i64 * HOUR, 1));
        sent += 1;
    }
    until("drops", || shared.dropped.total() > 0);
    // The writer is held, so all that waits is what the intake took, within its bound.
    let peak = shared.peak.load(Ordering::Acquire);
    assert!(peak <= TAKE_BOUND + 2_048, "{peak}");
    assert!(shared.queued.load(Ordering::Acquire) <= QUEUE_DEPTH);
    drop(still);
    run.flush_until("every group on the disk", |flow| {
        let state = flow.shared().lock();
        state.counts.is_empty()
            && state.in_flight.is_none()
            && flow.shared().queued.load(Ordering::Acquire) == 0
    });
    let frames = all_frames(&run);
    let counted = counted(&frames);
    assert!(
        frames
            .iter()
            .all(|frame| frame.groups.len() <= crate::frame::MAX_GROUPS)
    );
    let dropped =
        shared.dropped.total() + frames.iter().filter_map(|frame| frame.dropped).sum::<u64>();
    assert_eq!(counted + dropped, sent);
}

#[test]
fn a_row_is_in_one_place_in_every_snapshot_across_the_swaps() {
    // Small segments, so that the swaps cross the seal of a segment by its size.
    let mut run = Run::new();
    run.size_bound = 4 << 10;
    run.start(free());
    run.until_started();
    let flow = run.flow();
    let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
    let reading = Arc::new(AtomicBool::new(true));
    let reader = {
        let (shared, seen, reading) = (
            Arc::clone(flow.shared()),
            Arc::clone(&seen),
            Arc::clone(&reading),
        );
        std::thread::spawn(move || {
            let mut last = shared.snapshot();
            while reading.load(Ordering::Acquire) {
                let snapshot = shared.snapshot();
                // Each snapshot that the intake or the writer published, once.
                if Arc::ptr_eq(&snapshot, &last) {
                    std::thread::yield_now();
                    continue;
                }
                let ids: Vec<u64> = snapshot.waiting().map(super::Held::id).collect();
                let written: Vec<(u64, u64)> = snapshot
                    .frames()
                    .filter(|entry| entry.kind == Kind::Rows)
                    .map(|entry| (entry.first_id, entry.last_id))
                    .collect();
                let place = (snapshot.segment(), written);
                seen.lock().unwrap().push((snapshot.synced(), ids, place));
                last = snapshot;
            }
        })
    };
    for round in 0..20u64 {
        send(&run, round * 700, 700, NOW + round as i64);
        taken(&run);
        run.step(Duration::from_secs(if round % 3 == 0 { 60 } else { 1 }));
    }
    run.flush_until("every row synced", |flow| {
        flow.snapshot().waiting().count() == 0
    });
    reading.store(false, Ordering::Release);
    reader.join().unwrap();
    let seen = seen.lock().unwrap();
    assert!(seen.len() > 10, "{} snapshots", seen.len());
    for (synced, ids, (_, written)) in seen.iter() {
        assert!(ids.windows(2).all(|pair| pair[0] < pair[1]), "rising, once");
        assert!(
            ids.iter().all(|id| Some(*id) > *synced),
            "a row that waits is not synced"
        );
        let framed = |id: &u64| {
            written
                .iter()
                .any(|(first, last)| first <= id && id <= last)
        };
        assert!(!ids.iter().any(framed), "a row that waits is in no frame");
    }
    for pair in seen.windows(2) {
        let ((_, before, (segment, _)), (synced, after, (now, written))) = (&pair[0], &pair[1]);
        let after: BTreeSet<u64> = after.iter().copied().collect();
        for id in before.iter().filter(|id| !after.contains(id)) {
            assert!(Some(*id) <= *synced, "the row {id} went at a swap");
            // A row that left the chunks is in a frame of the same snapshot, while its segment is
            // the one that the snapshot names.
            let framed = written
                .iter()
                .any(|(first, last)| first <= id && id <= last);
            assert!(framed || segment != now, "the row {id} is in no frame");
        }
        assert!(pair[0].0 <= pair[1].0, "the synced id never falls");
    }
    let ids = run.ids_on_disk();
    assert_eq!(once(&ids).len(), 20 * 700);
    let segments = frames(&run.telemetry()).len();
    assert!(segments > 2, "{segments} segments");
}

#[test]
fn writes_behind_shows_while_the_writer_is_held_on_the_disk() {
    let run = Run::started();
    let still = run.recorder.hold();
    send(&run, 0, FLUSH_ROWS as u64, NOW);
    taken(&run);
    run.step(Duration::from_secs(2));
    assert!(
        run.recorder.until_waiting(1, Duration::from_secs(30)),
        "the writer waits on the disk"
    );
    run.step(2 * FLUSH_EVERY - Duration::from_secs(4));
    assert_eq!(run.flow().health().writes_behind, None);
    run.step(Duration::from_secs(4));
    run.until("writes_behind", |flow| {
        flow.health().writes_behind.is_some()
    });
    let age = run.flow().health().writes_behind.unwrap();
    assert!(age > 2 * FLUSH_EVERY, "{age:?}");
    drop(still);
    run.step_until("the rows", Duration::from_secs(10), |flow| {
        flow.health().writes_behind.is_none()
    });
}

#[test]
fn a_start_on_a_later_day_opens_its_segment_with_the_store_of_the_log() {
    let mut run = Run::started();
    send(&run, 0, 3, NOW);
    taken(&run);
    assert!(run.stop());
    // The next start is a day later: the start seals the newest segment and opens a new head,
    // which takes the store of the log, and not the store that the writer offers a new log.
    run.clock.step_wall(24 * HOUR);
    run.start(free());
    run.until_started();
    send(&run, 3, 3, NOW + 24 * HOUR);
    taken(&run);
    assert!(run.stop());
    let files = frames(&run.telemetry());
    let heads: Vec<([u8; 16], u64)> = files
        .iter()
        .filter_map(|(_, frames)| frames.first().and_then(|frame| frame.head))
        .collect();
    assert_eq!(heads.len(), 2, "{files:#?}");
    assert_eq!(heads[0].0, heads[1].0, "one store");
    assert_eq!(once(&run.ids_on_disk()).len(), 6);
}

/// The hours of the groups of each counts frame of `frames`, in their order.
fn count_hours(frames: &[Seen]) -> Vec<Vec<i64>> {
    frames
        .iter()
        .filter(|frame| frame.kind == Kind::Counts)
        .map(|frame| frame.groups.iter().map(|(hour, _)| *hour).collect())
        .collect()
}

#[test]
fn count_groups_kept_after_a_failed_write_merge_by_their_hour() {
    let run = Run::started();
    let hour = NOW.div_euclid(HOUR) * HOUR;
    let feed = run.flow().feed();
    for _ in 0..3 {
        feed.count(count(NOW, 1));
        feed.count(count(NOW - HOUR, 1));
    }
    taken(&run);
    run.recorder.fail(Step::Write, SEGMENT, Errno::IO);
    run.step(FLUSH_EVERY);
    let failed = format!("write {SEGMENT} failed");
    run.until("the failed write", |_| {
        run.recorder.lines(0).contains(&failed)
    });
    // More of the same hour and of an earlier one wait while the writer keeps the groups.
    for _ in 0..2 {
        feed.count(count(NOW, 1));
    }
    for _ in 0..4 {
        feed.count(count(NOW - 2 * HOUR, 1));
    }
    taken(&run);
    run.step_until("the counts on the disk", Duration::from_secs(5), |_| {
        counted(&all_frames(&run)) > 0
    });
    let frames = all_frames(&run);
    for hours in count_hours(&frames) {
        assert!(hours.windows(2).all(|pair| pair[0] < pair[1]), "{hours:?}");
    }
    let groups: Vec<(i64, u64)> = frames
        .iter()
        .flat_map(|frame| frame.groups.iter().copied())
        .collect();
    assert_eq!(
        groups,
        [(hour - 2 * HOUR, 4), (hour - HOUR, 3), (hour, 5)],
        "{frames:#?}"
    );
}

#[test]
fn a_roll_among_the_counts_frames_keeps_their_bytes_until_every_group_is_synced() {
    let mut run = Run::new();
    // Small segments: each counts frame of many hours fills one.
    run.size_bound = 4 << 10;
    run.start(free());
    run.until_started();
    let feed = run.flow().feed();
    let sent = 2_500u64;
    for n in 0..sent {
        feed.count(count(NOW - n as i64 * HOUR, 1));
    }
    taken(&run);
    // The first frame goes to segment 2, and the roll to segment 3 does not open it.
    let third = "telemetry/log/2026/12/03/003.seg";
    run.recorder.fail(Step::Create, third, Errno::IO);
    run.step(FLUSH_EVERY);
    let failed = format!("create {third} failed");
    run.until("the failed open", |_| {
        run.recorder.lines(0).contains(&failed)
    });
    let shared = Arc::clone(run.flow().shared());
    let waiting = (sent as usize - crate::frame::MAX_GROUPS) * std::mem::size_of::<CountGroup>();
    assert!(
        shared.pending() >= waiting,
        "{} of {waiting}",
        shared.pending()
    );
    let on_disk = counted(&all_frames(&run));
    assert!(on_disk > 0 && on_disk < sent, "{on_disk}");
    run.step_until("every group on the disk", Duration::from_secs(10), |_| {
        counted(&all_frames(&run)) == sent
    });
    let hours: Vec<i64> = count_hours(&all_frames(&run)).concat();
    let unique: BTreeSet<i64> = hours.iter().copied().collect();
    assert_eq!(unique.len(), hours.len(), "an hour twice");
    run.until("nothing waits", |flow| flow.shared().pending() == 0);
}

#[test]
fn the_frames_of_a_retry_keep_all_that_waits_within_its_bound_with_rows_that_barely_compress() {
    let run = Run::started();
    let shared = Arc::clone(run.flow().shared());
    let threads = 2u64;
    let each = 4_000u64;
    let done = Arc::new(AtomicUsize::new(0));
    let senders: Vec<_> = (0..threads)
        .map(|thread| {
            let feed = run.flow().feed();
            let done = Arc::clone(&done);
            std::thread::spawn(move || {
                for n in 0..each {
                    // A path of random printable bytes: each one new, and zstd barely shrinks it.
                    let path: String = (0..2_000)
                        .map(|_| char::from(b'!' + rand::random::<u8>() % 94))
                        .collect();
                    let mut facts = facts(NOW + n as i64, 1, 0, Source::Forwarded);
                    facts.path = Some(format!("{thread}-{n}-{path}"));
                    feed.record_stamped(QueryRow::new(facts, Privacy::STORE_ALL));
                }
                done.fetch_add(1, Ordering::AcqRel);
            })
        })
        .collect();
    until("the senders end", || {
        run.step(Duration::from_secs(1));
        std::thread::sleep(Duration::from_millis(20));
        done.load(Ordering::Acquire) == threads as usize
    });
    for sender in senders {
        sender.join().unwrap();
    }
    // The clock goes on: an intake at its bound takes no item until a flush frees its room. The
    // rows that it took and does not show yet are in no chunk, so they must show first too.
    until("the intake took the queue and showed its rows", || {
        run.step(Duration::from_secs(1));
        std::thread::sleep(Duration::from_millis(20));
        shared.queued.load(Ordering::Acquire) == 0
            && shared.handled.load(Ordering::Acquire) == shared.sent.load(Ordering::Acquire)
            && shared.open_rows.load(Ordering::Acquire) == 0
    });
    run.flush_until("every row on the disk", |flow| {
        let state = flow.shared().lock();
        state.chunks.is_empty() && state.in_flight.is_none()
    });
    let peak = shared.peak.load(Ordering::Acquire);
    assert!(peak <= PENDING_BYTES + 16_384, "{peak}");
    let ids = run.ids_on_disk();
    once(&ids);
    assert_eq!(ids.len() as u64 + shared.dropped.ever(), threads * each);
}

#[test]
fn counts_appended_before_a_failed_sync_and_a_short_repair_are_counted_as_dropped() {
    let mut run = Run::started();
    let shared = Arc::clone(run.flow().shared());
    let feed = run.flow().feed();
    for qtype in 1..=6 {
        feed.count(count(NOW, qtype));
    }
    taken(&run);
    // The counts frame goes to the file, its sync fails, and the write of the repair is cut short.
    run.recorder.pass(Step::Write, SEGMENT);
    run.recorder.short(SEGMENT, 10);
    run.recorder.fail(Step::SyncData, SEGMENT, Errno::IO);
    run.step(FLUSH_EVERY);
    run.until("the stop", |flow| flow.health().writes_stopped.is_some());
    assert!(run.stop());
    assert_eq!(counted(&all_frames(&run)), 0);
    assert_eq!(shared.dropped.ever(), 6);
}

/// Break: `lost_frame` leaves the rows of the frame in the chunks, so the end counts them twice.
#[test]
fn rows_of_a_frame_that_cannot_be_encoded_are_counted_once_when_the_writes_then_stop() {
    let mut run = Run::started();
    let shared = Arc::clone(run.flow().shared());
    send(&run, 0, 4, NOW);
    let feed = run.flow().feed();
    for qtype in 1..=3 {
        feed.count(count(NOW, qtype));
    }
    taken(&run);
    shown(&run, 4);
    // The frame of the rows cannot be encoded. The counts frame goes to the file, its sync fails,
    // and the write of the repair is cut short: the writes stop.
    shared.unencodable.lock().unwrap().push(Kind::Rows);
    run.recorder.pass(Step::Write, SEGMENT);
    run.recorder.short(SEGMENT, 10);
    run.recorder.fail(Step::SyncData, SEGMENT, Errno::IO);
    run.step(FLUSH_EVERY);
    run.until("the stop", |flow| flow.health().writes_stopped.is_some());
    assert_eq!(run.flow().snapshot().waiting().count(), 0);
    assert!(run.stop());
    assert_eq!(run.ids_on_disk(), [] as [u64; 0]);
    assert_eq!(counted(&all_frames(&run)), 0);
    assert_eq!(shared.dropped.ever(), 7);
}

#[test]
fn the_rows_that_a_roll_synced_are_not_counted_when_the_seal_then_fails() {
    let mut run = Run::started();
    let shared = Arc::clone(run.flow().shared());
    // Two frames more than 24 hours apart: the second one seals the segment first.
    send(&run, 0, 5, NOW);
    send(&run, 5, 5, NOW - 25 * HOUR);
    taken(&run);
    shown(&run, 10);
    let first = waiting(&run)[4];
    // The frame of the first rows goes to the file, and the first write of the seal fails.
    run.recorder.pass(Step::Write, SEGMENT);
    run.recorder.fail(Step::Write, SEGMENT, Errno::IO);
    run.step(FLUSH_EVERY);
    run.until("the stop", |flow| flow.health().writes_stopped.is_some());
    assert_eq!(run.flow().snapshot().synced(), Some(first));
    assert!(run.stop());
    let ids = run.ids_on_disk();
    assert_eq!(once(&ids).len(), 5);
    assert_eq!(shared.dropped.ever(), 5);
}

#[test]
fn a_counts_frame_and_a_gap_frame_that_cannot_be_encoded_end_in_one_gap_of_their_count() {
    let run = Run::started();
    let shared = Arc::clone(run.flow().shared());
    shared
        .unencodable
        .lock()
        .unwrap()
        .extend([Kind::Counts, Kind::Gap]);
    let feed = run.flow().feed();
    for qtype in 1..=5 {
        feed.count(count(NOW, qtype));
    }
    taken(&run);
    // The counts frame drops at the first flush, and its gap frame goes back at the next one.
    run.flush_until("the gap frame", |_| {
        all_frames(&run).iter().any(|frame| frame.dropped.is_some())
    });
    let frames = all_frames(&run);
    let gaps: Vec<u64> = frames.iter().filter_map(|frame| frame.dropped).collect();
    assert_eq!(gaps, [5]);
    assert_eq!(counted(&frames), 0);
    assert_eq!(shared.dropped.ever(), 5);
    assert!(shared.unencodable.lock().unwrap().is_empty());
}

#[test]
fn a_head_that_fails_while_a_backup_holds_the_lock_stops_the_writes_with_one_file() {
    let held = Arc::new(AtomicBool::new(true));
    let mut run = Run::new();
    run.recorder.fail(Step::Write, SEGMENT, Errno::IO);
    run.recorder.fail(Step::Write, SEGMENT, Errno::IO);
    run.start(switch(Arc::clone(&held)));
    run.step_until("the stop", Duration::from_secs(5), |flow| {
        flow.health().writes_stopped.is_some()
    });
    // The start does not go again with a new file.
    for _ in 0..10 {
        run.step(Duration::from_secs(1));
    }
    let files: Vec<String> = frames(&run.telemetry())
        .into_iter()
        .map(|(name, _)| name)
        .collect();
    assert_eq!(files, ["log/2026/12/03/001.seg"]);
}
