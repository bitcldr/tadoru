//! The stop of the flow: the drain of what waits with no seal, a drain at the bound of the intake
//! after a write that failed, a stop while a backup holds the start, within its limit and past it,
//! a stop after the writes stopped, a send that comes as the drain ends, a queue that never empties,
//! the end of the limit after a write that failed, the gap of rows that drop in the drain, a frame
//! of counts and a frame of rows that wait for room, sends that go on past the limit, and a wait
//! for a backup that ends with the limit on the clock of the system. No item goes with no count,
//! and no item that a sync covered is counted.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use rustix::io::Errno;

use super::clock::Clock;
use super::testing::{
    HOUR, NOW, PATIENCE, Run, STATS_DAYS, all_frames, count, counted, once, own_queue, row, send,
    shown, switch, taken, until,
};
use super::{FLUSH_EVERY, Flow, Held, QUEUE_BYTES, SYNC_GAP, Settings, TAKE_BOUND};
use crate::durable::{Step, Tree};
use crate::frame::{GapCause, Kind};
use crate::keep_out::{Hold, KeepBackupsOut};
use crate::segment::segment_bytes;
use crate::testing::facts;
use crate::{Privacy, QueryRow, Source};

const SEGMENT: &str = "telemetry/log/2026/12/03/001.seg";

/// The start frames of the runs on the disk, by the first id of each.
fn starts(run: &Run) -> Vec<u64> {
    all_frames(run)
        .iter()
        .filter_map(|frame| frame.start)
        .collect()
}

#[test]
fn a_stop_drains_the_queue_and_syncs_with_no_seal() {
    let mut run = Run::started();
    send(&run, 0, 1_000, NOW);
    let feed = run.flow().feed();
    for _ in 0..7 {
        feed.count(count(NOW, 1));
    }
    assert!(run.stop());
    let ids = run.ids_on_disk();
    assert_eq!(once(&ids).len(), 1_000);
    let frames = all_frames(&run);
    assert_eq!(counted(&frames), 7);
    assert!(
        frames.iter().all(|frame| frame.kind != Kind::TrailerPart),
        "no seal"
    );
}

#[test]
fn a_stop_at_the_bound_of_the_intake_after_a_failed_write_ends_with_every_row_on_the_disk() {
    let mut run = Run::started();
    let shared = Arc::clone(run.flow().shared());
    run.recorder.fail(Step::Write, SEGMENT, Errno::IO);
    // More rows than the bound of the intake: the rest waits in the queue.
    let sent = 600u64;
    let feed = run.flow().feed();
    for n in 0..sent {
        let mut facts = facts(NOW + n as i64, 1, 0, Source::Forwarded);
        facts.path = Some(format!("{n}-{}", "p".repeat(8_000)));
        feed.record_stamped(QueryRow::new(facts, Privacy::STORE_ALL));
    }
    let failed = format!("write {SEGMENT} failed");
    run.step_until("the failed write", Duration::from_secs(5), |_| {
        run.recorder.lines(0).contains(&failed)
    });
    assert!(shared.pending() >= TAKE_BOUND, "{}", shared.pending());
    assert!(shared.queued.load(Ordering::Acquire) > 0);
    // The write goes again after its gap: the stop steps the clock.
    assert!(run.stop_stepping(PATIENCE, |_| {}));
    let ids = run.ids_on_disk();
    assert_eq!(once(&ids).len(), sent as usize);
    assert_eq!(shared.dropped.ever(), 0);
}

#[test]
fn a_stop_while_a_backup_holds_the_start_writes_every_item_once_the_backup_ends() {
    let held = Arc::new(AtomicBool::new(true));
    let mut run = Run::new();
    run.start(switch(Arc::clone(&held)));
    let shared = Arc::clone(run.flow().shared());
    send(&run, 0, 5, NOW);
    let feed = run.flow().feed();
    for _ in 0..3 {
        feed.count(count(NOW, 1));
    }
    taken(&run);
    // The backup ends five seconds into the stop, well within its limit.
    let ended = run.stop_stepping(PATIENCE, |second| {
        if second == 5 {
            held.store(false, Ordering::Release);
        }
    });
    assert!(ended);
    let ids = run.ids_on_disk();
    assert_eq!(once(&ids).len(), 5);
    let starts = starts(&run);
    assert_eq!(starts.len(), 1);
    assert_eq!(ids.first(), starts.first());
    assert_eq!(counted(&all_frames(&run)), 3);
    assert_eq!(shared.dropped.ever(), 0);
}

#[test]
fn a_stop_while_a_backup_holds_the_start_past_the_limit_counts_every_item_as_dropped() {
    let mut run = Run::new();
    run.start(switch(Arc::new(AtomicBool::new(true))));
    let shared = Arc::clone(run.flow().shared());
    send(&run, 0, 5, NOW);
    let feed = run.flow().feed();
    for _ in 0..3 {
        feed.count(count(NOW, 1));
    }
    taken(&run);
    assert!(run.stop_stepping(Duration::from_secs(10), |_| {}));
    assert_eq!(run.ids_on_disk(), [] as [u64; 0]);
    assert_eq!(counted(&all_frames(&run)), 0);
    assert_eq!(shared.dropped.ever(), 8);
}

#[test]
fn a_stop_after_the_writes_stopped_counts_every_item_that_no_sync_covers_as_dropped() {
    let mut run = Run::started();
    let shared = Arc::clone(run.flow().shared());
    send(&run, 0, 20, NOW);
    taken(&run);
    shown(&run, 20);
    let first = run.flow().snapshot().waiting().map(Held::id).min().unwrap();
    run.recorder.fail(Step::SyncData, SEGMENT, Errno::IO);
    run.recorder.fail(Step::SyncData, SEGMENT, Errno::IO);
    run.step(FLUSH_EVERY);
    run.until("the stop of the writes", |flow| {
        flow.health().writes_stopped.is_some()
    });
    send(&run, 20, 30, NOW);
    let feed = run.flow().feed();
    for _ in 0..4 {
        feed.count(count(NOW, 1));
    }
    taken(&run);
    // No sync of the run covered a row: the synced id stays the one of its start, the id before
    // its first id, which every row on the disk is at or below and no row of the run is.
    assert_eq!(run.flow().snapshot().synced(), Some(first - 1));
    assert!(run.stop());
    // No sync covers a row or a count: each of the 54 is counted.
    assert_eq!(shared.dropped.ever(), 54);
}

#[test]
fn a_drain_that_cannot_end_stops_at_the_limit_of_the_stop_and_counts_the_rest() {
    let mut run = Run::started();
    let shared = Arc::clone(run.flow().shared());
    send(&run, 0, 5, NOW);
    taken(&run);
    shown(&run, 5);
    // A new day seals the segment, and the next one never opens: the rows have no segment.
    let next = "telemetry/log/2026/12/04/001.seg";
    for _ in 0..1_000 {
        run.recorder.fail(Step::Create, next, Errno::IO);
    }
    run.clock.step_wall(14 * HOUR);
    assert!(run.stop_stepping(Duration::from_secs(10), |_| {}));
    assert_eq!(run.ids_on_disk(), [] as [u64; 0]);
    assert!(
        run.recorder
            .lines(0)
            .contains(&format!("create {next} failed"))
    );
    assert_eq!(shared.dropped.ever(), 5);
}

/// Break: a send after the close goes to the queue, or counts in a gap frame that the drain waits for.
#[test]
fn a_send_after_the_last_read_of_the_drain_is_counted_as_dropped() {
    let mut run = Run::started();
    let shared = Arc::clone(run.flow().shared());
    // The intake read the queue empty and closed it: a send now finds no one to take its item.
    let feed = run.flow().feed();
    shared
        .after_drain
        .set(move || feed.record_stamped(row(NOW, 99)));
    send(&run, 0, 3, NOW);
    taken(&run);
    assert!(run.stop());
    assert_eq!(once(&run.ids_on_disk()).len(), 3);
    assert_eq!(shared.dropped.ever(), 1);
    // The run ended before the send: no gap frame holds it, and the drain did not wait for it.
    assert!(all_frames(&run).iter().all(|frame| frame.dropped.is_none()));
}

/// Break: the intake reads on past the limit of the stop, as long as the queue holds an item.
#[test]
fn a_queue_that_never_empties_at_a_stop_closes_at_the_end_of_the_limit() {
    let mut run = Run::started();
    let shared = Arc::clone(run.flow().shared());
    let fed = Arc::new(AtomicU64::new(0));
    let late = Arc::new(AtomicU64::new(0));
    // Each read of the queue at the stop finds a new count behind it. The counts of one hour merge
    // into one group, so the intake never reaches its bound: only the limit ends the drain.
    let (feed, counter, past) = (run.flow().feed(), Arc::clone(&fed), Arc::clone(&late));
    let stop_of = Arc::downgrade(&shared);
    shared.each_read.every(move || {
        if stop_of.upgrade().is_some_and(|shared| shared.past_stop()) {
            past.fetch_add(1, Ordering::AcqRel);
        }
        counter.fetch_add(1, Ordering::AcqRel);
        feed.count(count(NOW, 1));
    });
    send(&run, 0, 3, NOW);
    assert!(run.stop_stepping(Duration::from_secs(5), |_| {}));
    shared.each_read.clear();
    // The clock can step between the look at the limit and the read: one read past it at most.
    assert!(
        late.load(Ordering::Acquire) <= 1,
        "{late:?} reads past the limit"
    );
    assert_eq!(once(&run.ids_on_disk()).len(), 3);
    assert_eq!(
        counted(&all_frames(&run)) + shared.dropped.ever(),
        fed.load(Ordering::Acquire)
    );
}

/// Break: the close waits for no send that is on its way to the queue.
#[test]
fn sends_that_go_on_through_a_stop_are_each_on_the_disk_or_counted() {
    let mut run = Run::started();
    let shared = Arc::clone(run.flow().shared());
    let sending = Arc::new(AtomicBool::new(true));
    let sent = Arc::new(AtomicU64::new(0));
    let sender = {
        let (feed, sending, sent) = (run.flow().feed(), Arc::clone(&sending), Arc::clone(&sent));
        std::thread::spawn(move || {
            let mut n = 0;
            while sending.load(Ordering::Acquire) {
                feed.record_stamped(row(NOW, n));
                n += 1;
                sent.store(n, Ordering::Release);
                if n % 64 == 0 {
                    std::thread::yield_now();
                }
            }
        })
    };
    until("rows in the queue", || sent.load(Ordering::Acquire) > 2_000);
    // The queue closes once the intake reads it empty, or at the end of the limit.
    assert!(run.stop_stepping(Duration::from_secs(5), |_| {}));
    // The sends go on after the stop too.
    let after = sent.load(Ordering::Acquire);
    until("sends after the stop", || {
        sent.load(Ordering::Acquire) > after + 2_000
    });
    sending.store(false, Ordering::Release);
    sender.join().unwrap();
    let ids = run.ids_on_disk();
    once(&ids);
    assert_eq!(
        ids.len() as u64 + shared.dropped.ever(),
        sent.load(Ordering::Acquire)
    );
}

/// Break: the end of the limit syncs nothing, so the rows on the disk are counted too.
#[test]
fn a_limit_that_ends_after_a_failed_write_syncs_what_is_written_and_counts_the_rest() {
    let mut run = Run::started();
    let shared = Arc::clone(run.flow().shared());
    send(&run, 0, 10, NOW);
    let feed = run.flow().feed();
    for _ in 0..3 {
        feed.count(count(NOW, 1));
    }
    taken(&run);
    shown(&run, 10);
    // The frame of the rows goes to the file, and the counts frame after it fails: the rows wait
    // unsynced for the gap after the failed write.
    run.recorder.pass(Step::Write, SEGMENT);
    run.recorder.fail(Step::Write, SEGMENT, Errno::IO);
    let mark = run.recorder.mark();
    run.step(FLUSH_EVERY);
    let failed = format!("write {SEGMENT} failed");
    until("the failed write", || {
        run.recorder.lines(mark).contains(&failed)
    });
    // The limit ends before the gap after the failed write ends.
    let _ = run.stop_stepping(Duration::from_millis(900), |_| {});
    until("the end of the flow", || shared.threads_ended());
    let ids = run.ids_on_disk();
    assert_eq!(once(&ids).len(), 10);
    assert_eq!(counted(&all_frames(&run)), 0);
    // The rows are on the disk and not counted, and the counts are counted.
    assert_eq!(shared.dropped.ever(), 3);
}

/// Break: the drain ends with drops that no gap frame holds.
#[test]
fn rows_that_drop_in_the_drain_get_their_gap_frame() {
    let mut run = Run::started();
    let shared = Arc::clone(run.flow().shared());
    send(&run, 0, 4, NOW);
    taken(&run);
    shown(&run, 4);
    // The frame of the rows that the drain writes cannot be encoded: its rows drop after the
    // writer took the drops of the turn.
    shared.unencodable.lock().unwrap().push(Kind::Rows);
    assert!(run.stop());
    assert_eq!(run.ids_on_disk(), [] as [u64; 0]);
    let gaps: Vec<u64> = all_frames(&run)
        .iter()
        .filter(|frame| frame.gap == Some(GapCause::Dropped))
        .filter_map(|frame| frame.dropped)
        .collect();
    assert_eq!(gaps, [4]);
    assert_eq!(shared.dropped.ever(), 4);
}

/// Break: a counts frame that waits for room sets the flag of a failed step.
#[test]
fn a_frame_that_waits_for_room_at_a_stop_goes_at_once_with_no_gap_of_a_failed_step() {
    let mut run = Run::started();
    let shared = Arc::clone(run.flow().shared());
    // Rows that barely compress, to 2.7 MB of what waits, then counts of many hours: the first
    // counts frame, of 1,024 groups, finds no room beside the frame of the rows, and waits for its
    // sync.
    let feed = run.flow().feed();
    let mut sent = 0u64;
    while shared.pending() < 2_700_000 {
        for _ in 0..20 {
            let path: String = (0..8_000)
                .map(|_| char::from(b'!' + rand::random::<u8>() % 94))
                .collect();
            let mut facts = facts(NOW + sent as i64, 1, 0, Source::Forwarded);
            facts.path = Some(format!("{sent}-{path}"));
            feed.record_stamped(QueryRow::new(facts, Privacy::STORE_ALL));
            sent += 1;
        }
        taken(&run);
    }
    // Every row shows, so the first turn of the stop takes them all into one frame.
    shown(&run, sent as usize);
    let hours = 1_100u64;
    for n in 0..hours {
        feed.count(count(NOW - n as i64 * HOUR, 1));
    }
    taken(&run);
    assert!(shared.pending() < TAKE_BOUND, "{}", shared.pending());
    // The clock does not move: a turn that waited for the gap after a failed step would never come.
    assert!(run.stop());
    assert!(
        shared.splits.load(Ordering::Acquire) > 0,
        "no frame waited for room"
    );
    assert_eq!(once(&run.ids_on_disk()).len() as u64, sent);
    assert_eq!(counted(&all_frames(&run)), hours);
}

/// Break: the intake closes the queue only once it reads it empty past the limit, so the sends
/// that go on keep it taking and counting items.
#[test]
fn a_limit_that_ends_while_sends_go_on_closes_the_queue_before_it_counts_what_it_holds() {
    let mut run = Run::started();
    let shared = Arc::clone(run.flow().shared());
    // The first read of the queue at the stop waits until the limit ends: the intake then finds
    // the queue full, past the limit, while the sends go on.
    let stop_of = Arc::downgrade(&shared);
    shared.each_read.set(move || {
        until("the end of the limit", || {
            stop_of.upgrade().is_none_or(|shared| shared.past_stop())
        });
    });
    let sending = Arc::new(AtomicBool::new(true));
    let sent = Arc::new(AtomicU64::new(0));
    let senders: Vec<_> = (0..4)
        .map(|_| {
            let (feed, sending, sent) =
                (run.flow().feed(), Arc::clone(&sending), Arc::clone(&sent));
            let one = count(NOW, 1);
            std::thread::spawn(move || {
                while sending.load(Ordering::Acquire) {
                    feed.count(one);
                    sent.fetch_add(1, Ordering::AcqRel);
                }
            })
        })
        .collect();
    until("counts in the queue", || {
        sent.load(Ordering::Acquire) > 10_000
    });
    // The stop ends while the sends go on: the queue closed before the intake counted it.
    assert!(run.stop_stepping(Duration::from_secs(5), |_| {}));
    until("the end of the flow", || shared.threads_ended());
    let after = sent.load(Ordering::Acquire);
    until("sends after the end", || {
        sent.load(Ordering::Acquire) > after + 10_000
    });
    sending.store(false, Ordering::Release);
    for sender in senders {
        sender.join().unwrap();
    }
    assert_eq!(
        counted(&all_frames(&run)) + shared.dropped.ever(),
        sent.load(Ordering::Acquire)
    );
}

/// Break: the wait of a start that a backup holds ends at its own second, past the limit of the
/// stop, so the stop ends late. A manual clock hides it, as its waits end after 2 ms of real time.
#[test]
fn a_stop_while_a_backup_holds_the_start_ends_within_its_limit_on_the_clock_of_the_system() {
    let root = tempfile::tempdir().unwrap();
    let tries = Arc::new(AtomicU64::new(0));
    let keep_out: Arc<dyn KeepBackupsOut> = {
        let tries = Arc::clone(&tries);
        Arc::new(move || {
            tries.fetch_add(1, Ordering::AcqRel);
            Ok(None)
        })
    };
    let tree = Tree::make(root.path(), "telemetry", keep_out).unwrap();
    let settings = Settings {
        privacy: Privacy::STORE_ALL,
        size_bound: segment_bytes(1024),
        stats_days: STATS_DAYS,
        log_bytes: 1 << 40,
        retention_days: 3650,
        rollups_bytes: None,
    };
    crate::testing::state_file(root.path());
    let part = crate::flow::PartAt::new(root.path()).on_queue(own_queue());
    let flow = Flow::start_on(tree, part, settings, Clock::system()).unwrap();
    let shared = Arc::clone(flow.shared());
    let feed = flow.feed();
    for n in 0..5 {
        feed.record_stamped(row(NOW, n));
    }
    // The stop comes just after a try of the start, so the next try is a second away, and the one
    // after it past the limit.
    let first = tries.load(Ordering::Acquire);
    until("a try of the start", || {
        tries.load(Ordering::Acquire) > first
    });
    let limit = Duration::from_millis(1_500);
    let began = Instant::now();
    assert!(flow.stop(limit));
    // The wait ends at the limit, not at the next try half a second past it.
    let took = began.elapsed();
    assert!(
        took < limit + Duration::from_millis(250),
        "the stop took {took:?}"
    );
    assert!(shared.threads_ended());
    assert_eq!(shared.dropped.ever(), 5);
}

/// Break: a frame of rows that waits for room sets the flag of a failed step, so at a stop it
/// waits for the gap after one, which never ends on a clock that does not move.
#[test]
fn a_frame_of_rows_that_waits_for_room_at_a_stop_goes_at_once() {
    let mut run = Run::started();
    let shared = Arc::clone(run.flow().shared());
    send(&run, 0, 1, NOW);
    run.flow().feed().count(count(NOW, 1));
    taken(&run);
    shown(&run, 1);
    // The frame of the first row goes to the file, and the counts frame after it fails: the frame
    // of the row stays, with no sync, for the next turn.
    run.recorder.pass(Step::Write, SEGMENT);
    run.recorder.fail(Step::Write, SEGMENT, Errno::IO);
    let mark = run.recorder.mark();
    // One step, so the clock stays within the gap after the failed write.
    run.clock.step(FLUSH_EVERY);
    let failed = format!("write {SEGMENT} failed");
    until("the failed write", || {
        run.recorder.lines(mark).contains(&failed)
    });
    // The step passed a tick of the intake. That tick comes first, so it cannot publish a part of
    // the rows below and leave the rest open, with no later tick to show them.
    let stepped = run.clock.mono();
    until("the tick of the intake", || {
        run.clock.intake_published() >= stepped
    });
    // 4,096 rows of 1,024 bytes each in a frame: one frame of 4 MiB, which finds no room beside
    // the frame that no sync covers. The 16 chunks of 256 rows show with no step of the clock.
    let base = Held::of(&wide(0, 0), Privacy::STORE_ALL).encoded_bytes();
    let width = 1_024 - base;
    let feed = run.flow().feed();
    for n in 1..=4_096 {
        let one = wide(n, width);
        assert_eq!(Held::of(&one, Privacy::STORE_ALL).encoded_bytes(), 1_024);
        feed.record_stamped(one);
    }
    taken(&run);
    run.until("the rows show", |flow| {
        flow.snapshot().waiting().count() == 4_097
    });
    assert!(shared.pending() < TAKE_BOUND, "{}", shared.pending());
    assert_eq!(shared.splits.load(Ordering::Acquire), 0);
    // The stop begins, and the clock passes the gap after the failed write once, then stops.
    let flow = run.flow.take().unwrap();
    let stopping = std::thread::spawn(move || flow.stop(Duration::from_secs(10)));
    until("the stop", || shared.is_stopping());
    run.clock.step(SYNC_GAP);
    assert!(stopping.join().unwrap(), "the drain did not end");
    assert!(
        shared.splits.load(Ordering::Acquire) > 0,
        "no frame of rows waited for room"
    );
    let ids = run.ids_on_disk();
    assert_eq!(once(&ids).len(), 4_097);
    assert_eq!(counted(&all_frames(&run)), 1);
    assert_eq!(shared.dropped.ever(), 0);
}

/// A row of `at` = [`NOW`] for the name number `n`, with a path of `width` bytes.
fn wide(n: u64, width: usize) -> QueryRow {
    let mut facts = facts(NOW, 1, 0, Source::Forwarded);
    facts.name = Some(crate::testing::name(&format!("host-{n:05}.example.")));
    facts.path = (width > 0).then(|| "p".repeat(width));
    QueryRow::new(facts, Privacy::STORE_ALL)
}

/// Break: a send looks at `closed` only after it counted its item in `queued`, so the sends that
/// go on after the close keep `queued` above zero, and the drop loop of the intake has no bound.
#[test]
fn a_send_after_the_close_counts_its_item_and_touches_no_count_of_the_queue() {
    let run = Run::started();
    let shared = Arc::clone(run.flow().shared());
    let counted_in = Arc::new(AtomicBool::new(false));
    let seen = Arc::clone(&counted_in);
    shared
        .admitted
        .every(move || seen.store(true, Ordering::Release));
    shared.closed.store(true, Ordering::SeqCst);
    let before = shared.dropped.ever();
    let feed = run.flow().feed();
    feed.count(count(NOW, 1));
    feed.record_stamped(row(NOW, 0));
    shared.admitted.clear();
    assert!(
        !counted_in.load(Ordering::Acquire),
        "a send after the close counted its item in the queue"
    );
    assert_eq!(shared.dropped.ever(), before + 2);
    assert_eq!(shared.queued.load(Ordering::Acquire), 0);
}

/// Break: a send takes a refused item out of `queued` before it counts the drop, so the drain of a
/// stop can end first, and no gap frame holds the drop.
#[test]
fn a_drop_for_the_bytes_of_the_queue_at_a_stop_gets_its_gap_frame() {
    let mut run = Run::started();
    let shared = Arc::clone(run.flow().shared());
    send(&run, 0, 3, NOW);
    taken(&run);
    // The queue holds its bound of bytes: the next send is refused.
    shared.queued_bytes.store(QUEUE_BYTES, Ordering::Release);
    // The refused send waits until the intake closed the queue at the stop. Where its item no
    // longer counts in `queued`, it also waits for the end of the flow before it counts the drop.
    let stop_of = Arc::downgrade(&shared);
    shared.refused.set(move || {
        let Some(shared) = stop_of.upgrade() else {
            return;
        };
        until("the close of the queue", || {
            shared.closed.load(Ordering::SeqCst)
        });
        if shared.queued.load(Ordering::SeqCst) == 0 {
            until("the end of the flow", || shared.threads_ended());
        }
    });
    let sender = {
        let feed = run.flow().feed();
        std::thread::spawn(move || feed.record_stamped(row(NOW, 99)))
    };
    until("the refused send", || {
        shared.queued.load(Ordering::Acquire) == 1
    });
    assert!(run.stop());
    sender.join().unwrap();
    assert_eq!(once(&run.ids_on_disk()).len(), 3);
    let gaps: Vec<u64> = all_frames(&run)
        .iter()
        .filter(|frame| frame.gap == Some(GapCause::Dropped))
        .filter_map(|frame| frame.dropped)
        .collect();
    assert_eq!(gaps, [1]);
    assert_eq!(shared.dropped.ever(), 1);
}

/// Break: the drain ends a tenth of the limit before it, so the try of the start that falls just
/// before the limit does not come, and the rows are counted as dropped.
#[test]
fn a_backup_that_ends_just_before_the_limit_of_the_stop_lets_the_rows_reach_the_disk() {
    let held = Arc::new(AtomicBool::new(true));
    let tries = Arc::new(AtomicU64::new(0));
    let keep_out: Arc<dyn KeepBackupsOut> = {
        let (held, tries) = (Arc::clone(&held), Arc::clone(&tries));
        Arc::new(move || {
            tries.fetch_add(1, Ordering::AcqRel);
            Ok((!held.load(Ordering::Acquire)).then(|| Box::new(()) as Hold))
        })
    };
    let mut run = Run::new();
    run.start(keep_out);
    let shared = Arc::clone(run.flow().shared());
    send(&run, 0, 5, NOW);
    taken(&run);
    // The first try of the start found the lock held: the next one is a second away on a clock
    // that does not move until the stop.
    until("a try of the start", || tries.load(Ordering::Acquire) > 0);
    let flow = run.flow.take().unwrap();
    let stopping = std::thread::spawn(move || flow.stop(Duration::from_millis(1_100)));
    until("the stop", || shared.is_stopping());
    // The backup ends at 900 ms, and the try at 1 s comes within the limit of 1.1 s.
    run.clock.step(Duration::from_millis(900));
    held.store(false, Ordering::Release);
    run.clock.step(Duration::from_millis(100));
    assert!(
        stopping.join().unwrap(),
        "the stop did not end within its limit"
    );
    assert_eq!(once(&run.ids_on_disk()).len(), 5);
    assert_eq!(shared.dropped.ever(), 0);
}

/// Break: a stop past its limit waits for a write that still runs, and then says that the flow
/// ended in time.
#[test]
fn a_stop_whose_limit_ends_while_a_write_runs_returns_false() {
    let mut run = Run::started();
    let shared = Arc::clone(run.flow().shared());
    send(&run, 0, 5, NOW);
    taken(&run);
    shown(&run, 5);
    let still = run.recorder.hold();
    let flow = run.flow.take().unwrap();
    let limit = Duration::from_millis(300);
    let began = Instant::now();
    let stopping = std::thread::spawn(move || flow.stop(limit));
    // The drain writes the rows, and its write waits on the disk past the limit.
    assert!(
        run.recorder.until_waiting(1, Duration::from_secs(30)),
        "the drain waits on the disk"
    );
    // The disk goes on once the stop ended, or 300 ms past the limit, well within the wait of a
    // stop for the count of what is left.
    until("the stop, or 300 ms past its limit", || {
        stopping.is_finished() || began.elapsed() > limit + Duration::from_millis(300)
    });
    drop(still);
    assert!(!stopping.join().unwrap(), "the stop waited for a write");
    until("the end of the flow", || shared.threads_ended());
    assert_eq!(once(&run.ids_on_disk()).len(), 5);
}

/// Break: a send that looked at `closed` before the close hands its item to the queue after it,
/// so the drain writes an item that came after the close.
#[test]
fn a_send_that_looked_before_the_close_and_counts_its_item_after_it_drops_it_as_log_off() {
    let mut run = Run::started();
    let shared = Arc::clone(run.flow().shared());
    send(&run, 0, 3, NOW);
    taken(&run);
    // The send counts its item in `queued`, then waits until the intake closed the queue at the
    // stop: the intake waits for it in turn.
    let stop_of = Arc::downgrade(&shared);
    shared.admitted.set(move || {
        if let Some(shared) = stop_of.upgrade() {
            until("the close of the queue", || {
                shared.closed.load(Ordering::SeqCst)
            });
        }
    });
    let sender = {
        let feed = run.flow().feed();
        std::thread::spawn(move || feed.record_stamped(row(NOW, 99)))
    };
    until("the send", || shared.queued.load(Ordering::Acquire) == 1);
    assert!(run.stop());
    sender.join().unwrap();
    assert_eq!(once(&run.ids_on_disk()).len(), 3);
    assert_eq!(shared.dropped.ever(), 1);
    assert!(all_frames(&run).iter().all(|frame| frame.dropped.is_none()));
}

/// Break: the intake ends the drain once it reads the queue empty, with no wait for a send that
/// counted its item in `queued` before the close, so that item is lost with no count.
#[test]
fn a_send_on_its_way_when_the_queue_closes_reaches_the_disk() {
    let mut run = Run::started();
    let shared = Arc::clone(run.flow().shared());
    send(&run, 0, 3, NOW);
    taken(&run);
    // The send passed its looks at `closed`, and waits until the intake closed the queue at the
    // stop before it hands its item to the queue.
    let stop_of = Arc::downgrade(&shared);
    shared.let_in.set(move || {
        if let Some(shared) = stop_of.upgrade() {
            until("the close of the queue", || {
                shared.closed.load(Ordering::SeqCst)
            });
        }
    });
    let sender = {
        let feed = run.flow().feed();
        std::thread::spawn(move || feed.record_stamped(row(NOW, 99)))
    };
    until("the send", || shared.queued.load(Ordering::Acquire) == 1);
    assert!(run.stop());
    sender.join().unwrap();
    assert_eq!(once(&run.ids_on_disk()).len(), 4);
    assert_eq!(shared.dropped.ever(), 0);
}

/// Break: a stop past its limit looks only whether a step on the disk runs, so a sync at the end of
/// the limit that begins and ends between two looks passes as a count in memory.
#[test]
fn a_sync_at_the_end_of_the_limit_that_ends_between_two_looks_makes_the_stop_late() {
    let mut run = Run::started();
    let shared = Arc::clone(run.flow().shared());
    send(&run, 0, 10, NOW);
    let feed = run.flow().feed();
    for _ in 0..3 {
        feed.count(count(NOW, 1));
    }
    taken(&run);
    shown(&run, 10);
    // The frame of the rows goes to the file, and the counts frame after it fails: the rows wait
    // with no sync for the gap after the failed write.
    run.recorder.pass(Step::Write, SEGMENT);
    run.recorder.fail(Step::Write, SEGMENT, Errno::IO);
    let mark = run.recorder.mark();
    run.clock.step(FLUSH_EVERY);
    let failed = format!("write {SEGMENT} failed");
    until("the failed write", || {
        run.recorder.lines(mark).contains(&failed)
    });
    // After its sync at the end of the limit, the writer waits until the stop looked once more,
    // or ended.
    let done = Arc::new(AtomicBool::new(false));
    {
        let (of, done) = (Arc::downgrade(&shared), Arc::clone(&done));
        shared.end_turn.set(move || {
            let Some(shared) = of.upgrade() else {
                return;
            };
            let looks = shared.past_looks.load(Ordering::Acquire);
            until("a look of the stop", || {
                done.load(Ordering::Acquire) || shared.past_looks.load(Ordering::Acquire) > looks
            });
        });
    }
    let flow = run.flow.take().unwrap();
    let stopping = std::thread::spawn(move || flow.stop(Duration::from_millis(300)));
    // The stop passes its limit while the writer waits for the gap after the failed write. Then
    // the clock passes the limit of the drain.
    until("the stop past its limit", || {
        shared.past_looks.load(Ordering::Acquire) > 0
    });
    run.clock.step(SYNC_GAP);
    let in_time = stopping.join().unwrap();
    done.store(true, Ordering::Release);
    assert!(!in_time, "the stop passed a sync past its limit as a count");
    until("the end of the flow", || shared.threads_ended());
    assert_eq!(once(&run.ids_on_disk()).len(), 10);
    assert_eq!(shared.dropped.ever(), 3);
}

/// Break: a stop that ends past its limit looks no more after its last wait, so a sync past the
/// limit that begins and ends within that wait passes as a count in memory.
#[test]
fn a_sync_past_the_limit_within_the_last_wait_of_the_stop_makes_the_stop_late() {
    let mut run = Run::started();
    let shared = Arc::clone(run.flow().shared());
    send(&run, 0, 10, NOW);
    let feed = run.flow().feed();
    for _ in 0..3 {
        feed.count(count(NOW, 1));
    }
    taken(&run);
    shown(&run, 10);
    // The frame of the rows goes to the file, and the counts frame after it fails: the rows wait
    // with no sync for the gap after the failed write.
    run.recorder.pass(Step::Write, SEGMENT);
    run.recorder.fail(Step::Write, SEGMENT, Errno::IO);
    let mark = run.recorder.mark();
    run.clock.step(FLUSH_EVERY);
    let failed = format!("write {SEGMENT} failed");
    until("the failed write", || {
        run.recorder.lines(mark).contains(&failed)
    });
    // After its first look past the limit, the stop waits until both threads ended: the sync
    // past the limit and the end of the threads all come before its next wait.
    {
        let of = Arc::downgrade(&shared);
        shared.past_look.set(move || {
            let Some(shared) = of.upgrade() else {
                return;
            };
            until("the end of the flow", || shared.threads_ended());
        });
    }
    let flow = run.flow.take().unwrap();
    let stopping = std::thread::spawn(move || flow.stop(Duration::from_millis(300)));
    until("the stop past its limit", || {
        shared.past_looks.load(Ordering::Acquire) > 0
    });
    run.clock.step(SYNC_GAP);
    assert!(
        !stopping.join().unwrap(),
        "the stop passed a sync past its limit as a count"
    );
    assert_eq!(shared.past_looks.load(Ordering::Acquire), 1);
    assert_eq!(once(&run.ids_on_disk()).len(), 10);
    assert_eq!(shared.dropped.ever(), 3);
}

/// Break: the look after the last wait of a stop runs only where the stop looked past its limit
/// before, so a sync past the limit that ends within a wait that began before the limit passes as
/// a count in memory.
#[test]
fn a_sync_past_the_limit_within_a_wait_that_began_before_it_makes_the_stop_late() {
    let mut run = Run::started();
    let shared = Arc::clone(run.flow().shared());
    send(&run, 0, 10, NOW);
    let feed = run.flow().feed();
    for _ in 0..3 {
        feed.count(count(NOW, 1));
    }
    taken(&run);
    shown(&run, 10);
    // The frame of the rows goes to the file, and the counts frame after it fails: the rows wait
    // with no sync for the gap after the failed write.
    run.recorder.pass(Step::Write, SEGMENT);
    run.recorder.fail(Step::Write, SEGMENT, Errno::IO);
    let mark = run.recorder.mark();
    run.clock.step(FLUSH_EVERY);
    let failed = format!("write {SEGMENT} failed");
    until("the failed write", || {
        run.recorder.lines(mark).contains(&failed)
    });
    // The intake ends in the first wait of the stop. In its second wait, with the writer alone
    // left, the stop stands still while the clock of the flow passes the limit, the writer syncs
    // past it and ends, and the real limit passes too.
    let limit = Duration::from_secs(2);
    {
        let (of, clock) = (Arc::downgrade(&shared), Arc::clone(&run.clock));
        let waits = AtomicU64::new(0);
        shared.within_wait.every(move || {
            if waits.fetch_add(1, Ordering::AcqRel) != 1 {
                return;
            }
            let began = Instant::now();
            clock.step(limit + SYNC_GAP);
            if let Some(shared) = of.upgrade() {
                until("the end of the flow", || shared.threads_ended());
            }
            std::thread::sleep(
                (limit + Duration::from_millis(100)).saturating_sub(began.elapsed()),
            );
        });
    }
    let flow = run.flow.take().unwrap();
    assert!(
        !flow.stop(limit),
        "the stop passed a sync past its limit as a count"
    );
    assert_eq!(shared.past_looks.load(Ordering::Acquire), 0);
    assert_eq!(once(&run.ids_on_disk()).len(), 10);
}
