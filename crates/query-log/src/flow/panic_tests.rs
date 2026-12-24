//! A panic of a thread of the flow counts as a crash: the writes stop, with the words of the
//! thread in the health, and gaps of an unknown count cover the time from the least time that the
//! panic can lose to the panic, and from the panic to the stop, or to the largest such time where
//! it is later. A start writes the second gap where the process ended before it. A read of that
//! time finds a gap of an unknown count, so it knows that the log is not whole there.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use super::panicked::{INTAKE, WRITER};
use super::testing::{
    HOUR, NOW, Run, all_frames, count, frames, free, row, send, shown, taken, until,
};
use super::{FLUSH_EVERY, START_AGAIN};
use crate::durable::Step;
use crate::frame::{GapCause, Kind};
use crate::keep_out::KeepBackupsOut;

/// The ranges of the gaps of a panic on the disk, in the order of the files and their frames.
fn panic_gaps(run: &Run) -> Vec<(i64, i64)> {
    all_frames(run)
        .iter()
        .filter(|frame| frame.gap == Some(GapCause::Dropped) && frame.dropped.is_none())
        .filter_map(|frame| frame.span)
        .collect()
}

/// Whether a read of `from..=to` finds the log whole there: no gap of an unknown count meets it.
fn whole(run: &Run, from: i64, to: i64) -> bool {
    all_frames(run)
        .iter()
        .filter(|frame| frame.kind == Kind::Gap && frame.dropped.is_none())
        .filter_map(|frame| frame.span)
        .all(|(first, last)| last < from || first > to)
}

/// Wait until the writer has no turn due at the clock of now. The rows of a flush are on the disk
/// before its sync, so a panic that a test sets at once can come in that same flush.
fn writer_past_its_flush(run: &Run) {
    let now = run.clock.mono();
    until("the writer past its flush", || {
        run.clock.writer_waits() >= now
    });
}

/// Break: a panic of the intake in a run closes the queue and nothing more, so the writes go on
/// with no gap, and each send after it counts only as a query of a log that is off.
#[test]
fn an_intake_that_panics_in_a_run_stops_the_writes_and_two_gaps_cover_the_time_to_the_stop() {
    let mut run = Run::started();
    let shared = Arc::clone(run.flow().shared());
    send(&run, 0, 5, NOW);
    taken(&run);
    run.flush_until("the rows on the disk", |_| run.ids_on_disk().len() == 5);
    // The intake panics in its run once two items wait in the queue.
    {
        let of = Arc::downgrade(&shared);
        shared.before_wait.set(move || {
            if let Some(shared) = of.upgrade() {
                until("two items in the queue", || {
                    shared.queued.load(Ordering::Acquire) >= 2
                });
            }
            panic!("the intake panics in a run");
        });
    }
    send(&run, 5, 3, NOW);
    until("the gap of the panic", || panic_gaps(&run).len() == 1);
    assert_eq!(run.flow().health().writes_stopped.as_deref(), Some(INTAKE));
    let panicked_at = *shared.panicked.get().unwrap();
    assert_eq!(panic_gaps(&run), [(NOW, panicked_at)]);
    // A send after the panic goes into no queue, and the second gap covers its time.
    send(&run, 8, 4, panicked_at);
    run.step(Duration::from_secs(10));
    let stopped_at = shared.clock.wall_ms();
    assert!(run.stop());
    assert_eq!(
        panic_gaps(&run),
        [(NOW, panicked_at), (panicked_at, stopped_at)]
    );
    assert!(!whole(&run, NOW + 1, stopped_at));
    assert_eq!(run.ids_on_disk().len(), 5);
    assert!(shared.dropped.ever() >= 2);
}

/// Break: the writer does not catch its panic, so the writes stop with no gap, and a read of the
/// time of the loss finds the log whole.
#[test]
fn a_writer_that_panics_in_its_counts_frames_stops_the_writes_and_two_gaps_cover_the_time() {
    let mut run = Run::started();
    let shared = Arc::clone(run.flow().shared());
    send(&run, 0, 5, NOW);
    let feed = run.flow().feed();
    for qtype in 1..=3 {
        feed.count(count(NOW, qtype));
    }
    taken(&run);
    // The rows show, so the flush takes them before its counts frames.
    shown(&run, 5);
    // The panic comes with the groups of the counts frames out of the writer, in its locals.
    shared
        .in_counts
        .set(|| panic!("the writer panics in its counts frames"));
    run.step(FLUSH_EVERY);
    until("the gap of the panic", || panic_gaps(&run).len() == 1);
    assert_eq!(run.flow().health().writes_stopped.as_deref(), Some(WRITER));
    let panicked_at = *shared.panicked.get().unwrap();
    assert_eq!(panic_gaps(&run), [(NOW, panicked_at)]);
    run.step(Duration::from_secs(10));
    let stopped_at = shared.clock.wall_ms();
    assert!(run.stop());
    // The count groups that the panic lost hold questions up to the end of their hour.
    let lost_to = (NOW + HOUR - 1).max(stopped_at);
    assert_eq!(
        panic_gaps(&run),
        [(NOW, panicked_at), (panicked_at, lost_to)]
    );
    assert!(!whole(&run, NOW, lost_to));
    // The read of the disk after the panic found the rows of the flush, so none of them counts
    // as lost.
    assert_eq!(run.ids_on_disk().len(), 5);
    assert_eq!(shared.dropped.ever(), 0);
}

/// Break: a start takes each gap of a panic that ends the newest segment as one that no second gap
/// closed, so it writes a gap over the time between two runs that lost nothing.
#[test]
fn a_start_after_the_second_gap_of_a_panic_owes_no_gap() {
    let mut run = Run::started();
    let shared = Arc::clone(run.flow().shared());
    send(&run, 0, 5, NOW);
    taken(&run);
    run.flush_until("the rows on the disk", |_| run.ids_on_disk().len() == 5);
    shared
        .before_wait
        .set(|| panic!("the intake panics in a run"));
    until("the gap of the panic", || panic_gaps(&run).len() == 1);
    assert!(run.stop());
    assert_eq!(panic_gaps(&run).len(), 2);
    run.step(Duration::from_secs(30));
    run.start(free());
    run.until_started();
    assert!(run.stop());
    assert_eq!(panic_gaps(&run).len(), 2);
}

/// Break: a start passes over the first gap of a panic that no second gap closed, so the time from
/// the panic on reads as whole.
#[test]
fn a_start_after_a_panic_whose_second_gap_is_missing_writes_it() {
    let mut run = Run::started();
    let shared = Arc::clone(run.flow().shared());
    send(&run, 0, 5, NOW);
    taken(&run);
    run.flush_until("the rows on the disk", |_| run.ids_on_disk().len() == 5);
    shared
        .before_wait
        .set(|| panic!("the intake panics in a run"));
    until("the gap of the panic", || panic_gaps(&run).len() == 1);
    let first = panic_gaps(&run)[0];
    // The stop has no time for the second gap, as where the process ends first.
    run.flow.take().unwrap().stop(Duration::ZERO);
    assert_eq!(panic_gaps(&run), [first]);
    released(shared);
    run.step(Duration::from_secs(30));
    let started_at = run.clock.wall_ms();
    run.start(free());
    run.until_started();
    assert_eq!(panic_gaps(&run), [first, (first.1, started_at)]);
    assert!(!whole(&run, first.1 + 1, started_at));
    // The second gap closes the first, so the next start owes none.
    assert!(run.stop());
    run.start(free());
    run.until_started();
    assert!(run.stop());
    assert_eq!(panic_gaps(&run).len(), 2);
}

/// Break: the writer does not catch a panic in the start of its run, so the writes stop with no
/// gap of the panic. Where no row reached the log, the gap begins at the time of the rows that the
/// intake kept, so it covers them.
#[test]
fn a_start_that_panics_stops_the_writes_and_counts_the_rows_that_the_intake_kept() {
    let armed = Arc::new(AtomicBool::new(false));
    let keep_out: Arc<dyn KeepBackupsOut> = {
        let armed = Arc::clone(&armed);
        Arc::new(move || {
            assert!(
                !armed.load(Ordering::Acquire),
                "a hold of the backups that panics"
            );
            Ok(None)
        })
    };
    let mut run = Run::new();
    run.start(keep_out);
    let shared = Arc::clone(run.flow().shared());
    send(&run, 0, 5, NOW);
    taken(&run);
    // A backup holds the lock, and the next try of the start panics.
    armed.store(true, Ordering::Release);
    run.step(START_AGAIN);
    until("the gap of the panic", || panic_gaps(&run).len() == 1);
    assert_eq!(run.flow().health().writes_stopped.as_deref(), Some(WRITER));
    let panicked_at = *shared.panicked.get().unwrap();
    let stopped_at = shared.clock.wall_ms();
    assert!(run.stop());
    assert_eq!(run.ids_on_disk(), [] as [u64; 0]);
    // No row reached the log, so the first gap begins at the time of the rows that the intake
    // kept.
    assert!(panicked_at > NOW);
    assert_eq!(
        panic_gaps(&run),
        [(NOW, panicked_at), (panicked_at, stopped_at)]
    );
    assert!(!whole(&run, NOW, NOW));
    assert_eq!(shared.dropped.ever(), 5);
}

/// Break: a panic of the intake skips the count of what the queue holds, so the items of the
/// queue at the panic go with no count.
#[test]
fn an_intake_that_panics_at_a_stop_with_items_in_the_queue_counts_them() {
    let mut run = Run::started();
    let shared = Arc::clone(run.flow().shared());
    send(&run, 0, 5, NOW);
    taken(&run);
    run.flush_until("the rows on the disk", |_| run.ids_on_disk().len() == 5);
    // Park the intake before its next read. Queue the rows while it waits, then let the stop
    // trigger the panic before it can take any of them.
    let entered = Arc::new(AtomicBool::new(false));
    {
        let (of, entered) = (Arc::downgrade(&shared), Arc::clone(&entered));
        shared.before_wait.set(move || {
            entered.store(true, Ordering::Release);
            if let Some(shared) = of.upgrade() {
                until("the stop", || shared.is_stopping());
            }
            panic!("the intake panics at the stop");
        });
    }
    until("the intake in its hook", || entered.load(Ordering::Acquire));
    send(&run, 5, 4, NOW);
    assert_eq!(shared.queued.load(Ordering::Acquire), 4);
    let ever = shared.dropped.ever();
    assert!(run.stop());
    assert_eq!(shared.dropped.ever(), ever + 4);
    assert_eq!(panic_gaps(&run).len(), 2);
    assert_eq!(run.ids_on_disk().len(), 5);
}

/// Break: a panic in a step on the disk leaves the step marked as running, so a stop past its
/// limit after the panic says that the flow is late although no step runs. The writer panics in
/// its flush, and again in the step that writes the gap of the panic, so no later step ends the
/// mark.
#[test]
fn a_panic_in_a_step_on_the_disk_ends_the_step() {
    let mut run = Run::started();
    let shared = Arc::clone(run.flow().shared());
    let feed = run.flow().feed();
    for qtype in 1..=3 {
        feed.count(count(NOW, qtype));
    }
    taken(&run);
    shared
        .before_sync
        .set(|| panic!("the writer panics in its flush"));
    shared
        .in_recovery
        .set(|| panic!("the writer panics in the write of the gap"));
    run.step(FLUSH_EVERY);
    until("the end of the recovery", || {
        shared.recovered.load(Ordering::Acquire)
    });
    assert_eq!(run.flow().health().writes_stopped.as_deref(), Some(WRITER));
    assert_eq!(panic_gaps(&run), []);
    assert!(!shared.in_step.load(Ordering::Acquire));
    // A stop with no limit looks at once whether a step on the disk runs.
    let flow = run.flow.take().unwrap();
    assert!(flow.stop(Duration::ZERO));
}

/// Break: a writer that waits for its turn passes over a stop of the writes, so after a panic of
/// the intake it writes the gap only at its next flush, and not at once.
#[test]
fn a_panic_of_the_intake_while_the_writer_waits_for_its_turn_gets_its_gap_at_once() {
    let mut run = Run::started();
    let shared = Arc::clone(run.flow().shared());
    // The clock of the flow stands still, so the first flush never comes.
    shared
        .before_wait
        .set(|| panic!("the intake panics in a run"));
    until("the gap of the panic", || panic_gaps(&run).len() == 1);
    let panicked_at = *shared.panicked.get().unwrap();
    assert_eq!(panic_gaps(&run), [(panicked_at, panicked_at)]);
    assert!(run.stop());
    assert_eq!(panic_gaps(&run).len(), 2);
}

/// Break: the gap of a panic begins at the last row on the disk, so the count groups that the
/// writer held in its locals, of a time before that row, are lost with no gap.
#[test]
fn a_panic_that_loses_counts_older_than_the_rows_on_the_disk_covers_their_time() {
    let mut run = Run::started();
    let shared = Arc::clone(run.flow().shared());
    send(&run, 0, 5, NOW + 5_000);
    run.flow().feed().count(count(NOW, 1));
    taken(&run);
    shown(&run, 5);
    shared
        .in_counts
        .set(|| panic!("the writer panics in its counts frames"));
    run.step(FLUSH_EVERY);
    until("the gap of the panic", || panic_gaps(&run).len() == 1);
    assert!(!whole(&run, NOW, NOW));
    assert!(run.stop());
    assert!(!whole(&run, NOW, NOW));
}

/// Break: the gap of a panic begins at the last row on the disk, so a row that came late, of a
/// time before that row, is lost with no gap. Here the frame of the late row is in the file when
/// the writer panics, and the read of the disk after the panic keeps it: the gap covers a row that
/// the log holds. The test pins that the gap begins at the floor of what the flush took, which a
/// panic before the append of the frame needs.
#[test]
fn a_panic_that_loses_a_late_row_older_than_the_rows_on_the_disk_covers_its_time() {
    let mut run = Run::started();
    let shared = Arc::clone(run.flow().shared());
    send(&run, 0, 5, NOW + 5_000);
    taken(&run);
    run.flush_until("the rows on the disk", |_| run.ids_on_disk().len() == 5);
    send(&run, 5, 1, NOW);
    taken(&run);
    shared
        .before_sync
        .set(|| panic!("the writer panics in its flush"));
    run.step(FLUSH_EVERY);
    until("the gap of the panic", || panic_gaps(&run).len() == 1);
    assert!(!whole(&run, NOW, NOW));
    assert!(run.stop());
    assert!(!whole(&run, NOW, NOW));
}

/// Break: the second gap of a panic ends at the clock of the stop, so a row of a later time that
/// the drain of the stop takes, and that nothing writes, is lost with no gap.
#[test]
fn a_row_of_a_later_time_that_the_drain_takes_after_a_panic_is_inside_the_second_gap() {
    let mut run = Run::started();
    let shared = Arc::clone(run.flow().shared());
    shared
        .before_sync
        .set(|| panic!("the writer panics in its flush"));
    run.flow().feed().count(count(NOW, 1));
    taken(&run);
    run.step(FLUSH_EVERY);
    until("the gap of the panic", || panic_gaps(&run).len() == 1);
    // A send at the first read of the queue at the stop, of a time a day after the stop.
    let later = shared.clock.wall_ms() + 24 * 3_600_000;
    let feed = run.flow().feed();
    shared
        .each_read
        .set(move || feed.record_stamped(row(later, 99)));
    assert!(run.stop());
    assert_eq!(panic_gaps(&run).len(), 2);
    assert!(!whole(&run, later, later));
}

/// Break: a start takes a first gap of a panic as closed where an earlier gap of a panic ends at
/// its begin, so after two panics with equal times the time after the second reads as whole.
#[test]
fn a_start_after_two_panics_with_equal_times_writes_the_second_gap_of_the_later_one() {
    let mut run = Run::started();
    let shared = Arc::clone(run.flow().shared());
    let at = shared.clock.wall_ms();
    // The first run panics with nothing to lose, and its two gaps are one moment.
    shared
        .before_wait
        .set(|| panic!("the intake panics in a run"));
    until("the gap of the first panic", || panic_gaps(&run).len() == 1);
    assert!(run.stop());
    assert_eq!(panic_gaps(&run), [(at, at), (at, at)]);
    // The second run loses a row of that moment, so its first gap begins where the earlier pair
    // ends, and the process ends before its second gap.
    drop(shared);
    run.start(free());
    run.until_started();
    let shared = Arc::clone(run.flow().shared());
    send(&run, 0, 1, at);
    taken(&run);
    shown(&run, 1);
    shared
        .before_wait
        .set(|| panic!("the intake panics in a run"));
    run.step(Duration::from_secs(10));
    until("the gap of the second panic", || {
        panic_gaps(&run).len() == 3
    });
    let first = panic_gaps(&run)[2];
    assert_eq!(first.0, at);
    run.flow.take().unwrap().stop(Duration::ZERO);
    released(shared);
    run.step(Duration::from_secs(30));
    let started_at = run.clock.wall_ms();
    run.start(free());
    run.until_started();
    assert!(run.stop());
    assert_eq!(panic_gaps(&run)[3], (first.1, started_at));
    assert!(!whole(&run, first.1 + 1, started_at));
}

/// The names of the files that hold a gap of a panic, in their order.
fn files_of_panic_gaps(run: &Run) -> Vec<String> {
    frames(&run.telemetry())
        .into_iter()
        .filter(|(_, frames)| {
            frames
                .iter()
                .any(|frame| frame.gap == Some(GapCause::Dropped) && frame.dropped.is_none())
        })
        .map(|(name, _)| name)
        .collect()
}

/// A run whose segments hold one frame after the head each, so each gap of a panic seals the
/// segment before it, with five rows on the disk and a panic of the intake.
fn a_panic_in_small_segments() -> Run {
    let mut run = Run::new();
    run.size_bound = 1;
    run.start(free());
    run.until_started();
    send(&run, 0, 5, NOW);
    taken(&run);
    run.flush_until("the rows on the disk", |_| run.ids_on_disk().len() == 5);
    run.flow()
        .shared()
        .before_wait
        .set(|| panic!("the intake panics in a run"));
    until("the gap of the panic", || panic_gaps(&run).len() == 1);
    run
}

/// Break: a start reads the gaps of a panic of the newest segment alone, so where a seal put the
/// second gap in a segment of its own, it takes that gap for a first one with no second gap, and
/// writes one more.
#[test]
fn a_pair_of_gaps_of_a_panic_in_two_segments_is_closed() {
    let mut run = a_panic_in_small_segments();
    assert!(run.stop());
    let files = files_of_panic_gaps(&run);
    assert_eq!(files.len(), 2, "{files:?}");
    run.step(Duration::from_secs(30));
    run.start(free());
    run.until_started();
    assert!(run.stop());
    assert_eq!(panic_gaps(&run).len(), 2);
}

/// Break: a start looks for a first gap of a panic with no second gap only in a newest segment that
/// takes appends, so where the seal before the second gap closed the segment of the first one and
/// the process ended before the next segment, the time after the panic reads as whole.
#[test]
fn a_start_after_a_seal_that_closed_the_segment_of_the_first_gap_writes_the_second() {
    let mut run = a_panic_in_small_segments();
    let shared = Arc::clone(run.flow().shared());
    let first = panic_gaps(&run)[0];
    // The seal for the second gap closes the segment of the first, and the process ends before
    // the file of the next segment.
    run.recorder
        .stop(Step::Create, "telemetry/log/2026/12/03/004.seg");
    run.step(Duration::from_secs(10));
    assert!(run.stop());
    assert_eq!(panic_gaps(&run), [first]);
    run.step(Duration::from_secs(30));
    let started_at = shared.clock.wall_ms();
    run.start(free());
    run.until_started();
    assert!(run.stop());
    assert_eq!(panic_gaps(&run), [first, (first.1, started_at)]);
    assert!(!whole(&run, first.1 + 1, started_at));
}

/// Break: the intake keeps the time of the item that it took off the queue nowhere, so a panic
/// before the shared state holds it loses the item with no count, and a late one with no gap.
#[test]
fn an_intake_that_panics_with_a_late_row_in_its_hand_counts_it_and_covers_its_time() {
    a_panic_with_a_row_in_the_hand_of_the_intake(NOW);
}

/// Break: the mark of the hand of the intake takes its largest time for an empty hand, so a panic
/// with a row of that time in the hand counts nothing and covers nothing.
#[test]
fn an_intake_that_panics_with_a_row_of_the_largest_time_in_its_hand_counts_it_and_covers_it() {
    a_panic_with_a_row_in_the_hand_of_the_intake(i64::MAX);
}

/// Rows on the disk, then a row of `at` that the intake panics with in its hand: the stop counts it
/// and a gap covers its time.
fn a_panic_with_a_row_in_the_hand_of_the_intake(at: i64) {
    let mut run = Run::started();
    let shared = Arc::clone(run.flow().shared());
    send(&run, 0, 5, NOW + 5_000);
    taken(&run);
    run.flush_until("the rows on the disk", |_| run.ids_on_disk().len() == 5);
    let ever = shared.dropped.ever();
    shared
        .in_take
        .set(|| panic!("the intake panics with an item in its hand"));
    send(&run, 5, 1, at);
    until("the gap of the panic", || panic_gaps(&run).len() == 1);
    assert!(run.stop());
    assert!(!whole(&run, at, at));
    assert!(shared.dropped.ever() > ever);
}

/// Break: a panic of the intake leaves its open rows out of the shared state until its end, so
/// the first gap of the panic begins above a late row that waits there.
#[test]
fn an_intake_that_panics_with_a_late_row_in_its_open_rows_begins_the_gap_at_it() {
    let mut run = Run::started();
    let shared = Arc::clone(run.flow().shared());
    send(&run, 0, 5, NOW + 5_000);
    taken(&run);
    run.flush_until("the rows on the disk", |_| run.ids_on_disk().len() == 5);
    // The intake looks for its tick before each wait, and panics at the first wait once it took
    // the late row, the sixth.
    let turns = Arc::new(AtomicUsize::new(0));
    {
        let (of, turns) = (Arc::downgrade(&shared), Arc::clone(&turns));
        shared.before_wait.every(move || {
            turns.fetch_add(1, Ordering::SeqCst);
            if of.upgrade().is_some_and(|shared| {
                shared.sent.load(Ordering::SeqCst) == 6
                    && shared.handled.load(Ordering::SeqCst) == 6
            }) {
                panic!("the intake panics with a row in its open rows");
            }
        });
    }
    // The clock stays still from here. A whole turn of the intake after this read looks for the
    // tick at the clock of now and takes it where it is due, so no tick publishes the late row.
    let seen = turns.load(Ordering::SeqCst);
    until("a whole turn of the intake", || {
        turns.load(Ordering::SeqCst) >= seen + 2
    });
    // The writer writes the first gap before the intake goes on with its end.
    {
        let of = Arc::downgrade(&shared);
        shared.after_mark.set(move || {
            if let Some(shared) = of.upgrade() {
                until("the first gap", || shared.recovered.load(Ordering::Acquire));
            }
        });
    }
    send(&run, 5, 1, NOW);
    until("the gap of the panic", || panic_gaps(&run).len() == 1);
    assert_eq!(panic_gaps(&run)[0].0, NOW);
    assert!(run.stop());
}

/// Break: the writer reads no item in the hand of the intake after a panic of its own, so the
/// first gap begins above a late row that the intake holds there.
#[test]
fn a_writer_that_panics_while_the_intake_holds_a_late_row_begins_the_gap_at_it() {
    let mut run = Run::started();
    let shared = Arc::clone(run.flow().shared());
    send(&run, 0, 5, NOW + 5_000);
    taken(&run);
    run.flush_until("the rows on the disk", |_| run.ids_on_disk().len() == 5);
    writer_past_its_flush(&run);
    // The intake holds the late row in its hand until the writer wrote the first gap.
    {
        let of = Arc::downgrade(&shared);
        shared.in_take.set(move || {
            if let Some(shared) = of.upgrade() {
                until("the first gap", || shared.recovered.load(Ordering::Acquire));
            }
        });
    }
    shared
        .before_sync
        .set(|| panic!("the writer panics in its flush"));
    send(&run, 5, 1, NOW);
    until("the row in the hand of the intake", || {
        shared.in_hand.get().is_some()
    });
    run.step(FLUSH_EVERY);
    until("the gap of the panic", || panic_gaps(&run).len() == 1);
    assert_eq!(panic_gaps(&run)[0].0, NOW);
    assert!(run.stop());
}

/// The writer panics while two late rows wait in the open rows of the intake, as the intake is late
/// at its tick, and the process ends with no time for a stop. The rows are lost, and the first gap
/// begins at the older one, which came second, as no later gap begins before it. Breaks: the writer
/// reads no open row of the intake after a panic of its own, so the time of the rows reads as whole
/// after the next start. The marks keep the time of the first open row alone.
#[test]
fn a_writer_that_panics_while_the_intake_keeps_a_late_row_open_begins_the_gap_at_it() {
    let mut run = Run::started();
    let shared = Arc::clone(run.flow().shared());
    send(&run, 0, 5, NOW + 5_000);
    taken(&run);
    run.flush_until("the rows on the disk", |_| run.ids_on_disk().len() == 5);
    writer_past_its_flush(&run);
    // Once the intake kept the two late rows, the sixth and the seventh, it waits before its next
    // tick until the writer wrote the first gap.
    let turns = Arc::new(AtomicUsize::new(0));
    let holds = Arc::new(AtomicBool::new(false));
    {
        let (of, turns) = (Arc::downgrade(&shared), Arc::clone(&turns));
        let holds = Arc::clone(&holds);
        shared.before_wait.every(move || {
            turns.fetch_add(1, Ordering::SeqCst);
            if let Some(shared) = of.upgrade()
                && shared.handled.load(Ordering::SeqCst) == 7
            {
                holds.store(true, Ordering::SeqCst);
                until("the first gap", || shared.recovered.load(Ordering::Acquire));
            }
        });
    }
    // The clock stays still from here. A whole turn of the intake takes a tick that is due, so no
    // tick publishes a late row.
    let seen = turns.load(Ordering::SeqCst);
    until("a whole turn of the intake", || {
        turns.load(Ordering::SeqCst) >= seen + 2
    });
    shared
        .before_sync
        .set(|| panic!("the writer panics in its flush"));
    // The older row comes second, so the marks move down for it.
    send(&run, 5, 1, NOW + 2_000);
    send(&run, 6, 1, NOW);
    until("the intake past its tick", || holds.load(Ordering::SeqCst));
    assert_eq!(shared.open_rows.load(Ordering::Acquire), 2);
    run.step(FLUSH_EVERY);
    until("the gap of the panic", || panic_gaps(&run).len() == 1);
    assert_eq!(panic_gaps(&run)[0].0, NOW);
    // The process ends before the stop has time for a gap.
    run.flow.take().unwrap().stop(Duration::ZERO);
    released(shared);
    run.step(Duration::from_secs(30));
    run.start(free());
    run.until_started();
    assert_eq!(run.ids_on_disk().len(), 5, "a late row is on the disk");
    assert!(!whole(&run, NOW, NOW));
    assert!(run.stop());
}

/// The first gap of a panic says no more than the panic can lose: it begins at the last row on the
/// disk, not at an older row that a sync covered. Break: the marks of the open rows of the intake
/// stay once the shared state holds the rows.
#[test]
fn the_first_gap_of_a_panic_begins_at_no_row_that_an_earlier_sync_covered() {
    let mut run = Run::started();
    let shared = Arc::clone(run.flow().shared());
    for (from, at) in [(0, NOW), (5, NOW + 5_000)] {
        send(&run, from, 5, at);
        taken(&run);
        shown(&run, 5);
        run.flush_until("the rows synced", |flow| {
            flow.snapshot().waiting().count() == 0 && shared.taken.get().is_none()
        });
    }
    shared
        .before_wait
        .set(|| panic!("the intake panics in a run"));
    until("the gap of the panic", || panic_gaps(&run).len() == 1);
    assert_eq!(panic_gaps(&run)[0].0, NOW + 5_000);
    assert!(run.stop());
}

/// Break: the writer keeps no upper bound of the times that it took, so a count group of a time
/// past the stop that a panic loses from the locals of the writer is outside every gap.
#[test]
fn a_panic_that_loses_a_count_group_past_the_stop_covers_its_time() {
    let mut run = Run::started();
    let shared = Arc::clone(run.flow().shared());
    let later = NOW + 5 * HOUR;
    let feed = run.flow().feed();
    feed.count(count(NOW, 1));
    feed.count(count(later, 1));
    taken(&run);
    shared
        .in_counts
        .set(|| panic!("the writer panics in its counts frames"));
    run.step(FLUSH_EVERY);
    until("the gap of the panic", || panic_gaps(&run).len() == 1);
    assert!(run.stop());
    assert!(!whole(&run, NOW, NOW));
    assert!(!whole(&run, later, later));
}

/// Break: a loss after the first gap of a panic, of a time before it, gets no gap of its own, so
/// the time of a late row that the drain of the stop takes reads as whole.
#[test]
fn a_late_row_that_the_drain_takes_after_a_panic_gets_a_gap_before_the_first() {
    a_late_row_that_the_drain_takes_after_a_panic(NOW);
}

/// Break: the slots of the drops take the time 0 for no time yet, so the loss of a late row of
/// the time 0 in the drain after a panic gets no gap, and the time 0 reads as whole.
#[test]
fn a_late_row_of_the_time_0_that_the_drain_takes_after_a_panic_gets_a_gap() {
    a_late_row_that_the_drain_takes_after_a_panic(0);
}

/// Break: the slots of the drops take the time 0 for no time yet, so a late row of the time 0 that
/// waits in the queue at a panic of the intake is lost with no gap, as the writer takes no drop
/// after the panic and reads the slots alone.
#[test]
fn a_late_row_of_the_time_0_in_the_queue_at_a_panic_of_the_intake_gets_a_gap() {
    let mut run = Run::started();
    let shared = Arc::clone(run.flow().shared());
    send(&run, 0, 5, NOW + 5_000);
    taken(&run);
    run.flush_until("the rows on the disk", |_| run.ids_on_disk().len() == 5);
    // The intake panics once the late row waits in the queue. The row goes only once the intake
    // waits in its hook, so the intake does not take it first.
    let entered = Arc::new(AtomicBool::new(false));
    {
        let (of, entered) = (Arc::downgrade(&shared), Arc::clone(&entered));
        shared.before_wait.set(move || {
            entered.store(true, Ordering::SeqCst);
            if let Some(shared) = of.upgrade() {
                until("the late row in the queue", || {
                    shared.queued.load(Ordering::Acquire) >= 1
                });
            }
            panic!("the intake panics with a row in the queue");
        });
    }
    // The writer writes the first gap before the intake counts the queue.
    {
        let of = Arc::downgrade(&shared);
        shared.after_mark.set(move || {
            if let Some(shared) = of.upgrade() {
                until("the first gap", || shared.recovered.load(Ordering::Acquire));
            }
        });
    }
    until("the intake in its hook", || entered.load(Ordering::SeqCst));
    send(&run, 5, 1, 0);
    until("the gap of the panic", || panic_gaps(&run).len() == 1);
    assert_eq!(panic_gaps(&run)[0].0, NOW + 5_000);
    assert!(run.stop());
    assert!(!whole(&run, 0, 0));
}

/// Rows on the disk, a panic of the writer, and then a late row of `at` that the drain of the stop
/// takes: a gap covers its time.
fn a_late_row_that_the_drain_takes_after_a_panic(at: i64) {
    let mut run = Run::started();
    let shared = Arc::clone(run.flow().shared());
    send(&run, 0, 5, NOW + 5_000);
    taken(&run);
    run.flush_until("the rows on the disk", |_| run.ids_on_disk().len() == 5);
    shared
        .before_sync
        .set(|| panic!("the writer panics in its flush"));
    run.step(FLUSH_EVERY);
    until("the gap of the panic", || panic_gaps(&run).len() == 1);
    assert_eq!(panic_gaps(&run)[0].0, NOW + 5_000);
    // A send at the first read of the queue at the stop, of a time before the first gap.
    let feed = run.flow().feed();
    shared
        .each_read
        .set(move || feed.record_stamped(row(at, 99)));
    assert!(run.stop());
    assert!(!whole(&run, at, at));
}

/// Break: the floor of the writer takes no drop that came between its read of the slots and the
/// take of the drops, so a panic that loses those drops from the locals of the writer leaves
/// their time outside every gap.
#[test]
fn a_drop_that_comes_between_the_floor_and_the_take_of_the_drops_is_inside_the_gap() {
    let mut run = Run::started();
    let shared = Arc::clone(run.flow().shared());
    run.flow().feed().count(count(NOW, 1));
    taken(&run);
    let earlier = NOW - HOUR;
    {
        let of = Arc::downgrade(&shared);
        shared.before_drops.set(move || {
            if let Some(shared) = of.upgrade() {
                shared.dropped.record(earlier);
            }
        });
    }
    // The panic comes before the gap frame of the drops, which the writer holds in its locals.
    shared
        .in_counts
        .set(|| panic!("the writer panics in its counts frames"));
    run.step(FLUSH_EVERY);
    until("the gap of the panic", || panic_gaps(&run).len() == 1);
    assert!(!whole(&run, earlier, earlier));
    assert!(run.stop());
}

/// Break: the ceiling of the writer takes no drop that came between its set and the take of the
/// drops, so a panic that loses those drops from the locals of the writer leaves a later time of
/// them outside every gap.
#[test]
fn a_drop_of_a_later_time_between_the_marks_and_the_take_of_the_drops_is_inside_the_gap() {
    let mut run = Run::started();
    let shared = Arc::clone(run.flow().shared());
    run.flow().feed().count(count(NOW, 1));
    taken(&run);
    let later = NOW + 5 * HOUR;
    {
        let of = Arc::downgrade(&shared);
        shared.before_drops.set(move || {
            if let Some(shared) = of.upgrade() {
                shared.dropped.record(later);
            }
        });
    }
    shared
        .in_counts
        .set(|| panic!("the writer panics in its counts frames"));
    run.step(FLUSH_EVERY);
    until("the gap of the panic", || panic_gaps(&run).len() == 1);
    assert!(run.stop());
    assert!(!whole(&run, later, later));
}

/// The number of the segment whose file holds the first gap of a panic, and whether the snapshot
/// names that segment and holds the entry of the gap among its frames.
fn the_snapshot_holds_the_first_gap(run: &Run) -> bool {
    let files = frames(&run.telemetry());
    let Some(number) = files.iter().find_map(|(_, frames)| {
        frames
            .iter()
            .any(|frame| frame.gap == Some(GapCause::Dropped) && frame.dropped.is_none())
            .then(|| {
                frames
                    .iter()
                    .find_map(|frame| frame.head.map(|(_, number)| number))
            })
            .flatten()
    }) else {
        return false;
    };
    let snapshot = run.flow().snapshot();
    snapshot.segment() == Some(number) && snapshot.frames().any(|entry| entry.kind == Kind::Gap)
}

/// The snapshot after a panic names the segment that the read of the disk took up, with the frame
/// of the first gap, where the log holds no row.
#[test]
fn the_snapshot_after_a_panic_with_no_row_on_the_disk_holds_the_first_gap() {
    let mut run = Run::started();
    let shared = Arc::clone(run.flow().shared());
    shared
        .before_wait
        .set(|| panic!("the intake panics in a run"));
    until("the gap of the panic", || panic_gaps(&run).len() == 1);
    until("the snapshot of the gap", || {
        the_snapshot_holds_the_first_gap(&run)
    });
    assert!(run.stop());
}

/// The snapshot after a panic names the segment that a seal before the first gap opened, with the
/// frame of the gap.
#[test]
fn the_snapshot_after_a_panic_whose_first_gap_seals_holds_the_first_gap() {
    let mut run = a_panic_in_small_segments();
    until("the snapshot of the gap", || {
        the_snapshot_holds_the_first_gap(&run)
    });
    assert_eq!(run.flow().snapshot().segment(), Some(3));
    assert!(run.stop());
}

/// Drop `shared`, the last holder of a flow whose stop had no time, and wait until the core of its
/// barrier went, so a later start on the root is not refused: a stop with no time does not say
/// that the threads ended, and its result is not asserted here.
fn released(shared: Arc<super::shared::Shared>) {
    let core = shared.barrier().core_watch();
    drop(shared);
    until("the end of the flow that had no time to stop", || {
        !core.lives()
    });
}
