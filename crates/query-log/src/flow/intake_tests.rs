//! The queue and the intake: the two bounds of the queue, the drops and their counts, the
//! snapshots of the rows that wait, a row that the ids refuse, and `lag`.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use super::clock::{Clock, Manual};
use super::running::health_of;
use super::shared::Shared;
use super::testing::{NOW, Run, count, free, row, until};
use super::{Feed, Item, PUBLISH_ROWS, QUEUE_BYTES, QUEUE_DEPTH, intake};
use crate::durable::Tree;
use crate::part::{self, Part};
use crate::testing::facts;
use crate::{Privacy, QueryRow, Source};

/// A feed on a queue that nothing reads, with its shared state and its clock.
fn feed() -> (
    Feed,
    std::sync::mpsc::Receiver<Item>,
    Arc<Shared>,
    Arc<Manual>,
) {
    let clock = Manual::at(NOW);
    let shared = Arc::new(Shared::new(Clock::Manual(Arc::clone(&clock))));
    let (items, taken) = std::sync::mpsc::sync_channel(QUEUE_DEPTH);
    (Feed::new(items, Arc::clone(&shared)), taken, shared, clock)
}

/// A row of `at` whose path is `bytes` long.
fn long_row(at: i64, bytes: usize) -> QueryRow {
    let mut facts = facts(at, 1, 0, Source::Forwarded);
    facts.path = Some("p".repeat(bytes));
    QueryRow::new(facts, Privacy::STORE_ALL)
}

#[test]
fn a_full_queue_drops_each_item_past_its_depth_and_counts_it() {
    let (feed, taken, shared, _clock) = feed();
    for n in 0..QUEUE_DEPTH as u64 + 10 {
        match n % 2 {
            0 => feed.record_stamped(row(NOW, n)),
            _ => feed.count(count(NOW, 1)),
        }
    }
    assert_eq!(shared.queued.load(Ordering::Acquire), QUEUE_DEPTH);
    assert_eq!(shared.dropped.total(), 10);
    assert_eq!(shared.dropped.lost_to_a_full_queue(), 10);
    assert_eq!(taken.try_iter().count(), QUEUE_DEPTH);
}

#[test]
fn the_bytes_of_the_queue_bound_it_before_its_depth() {
    let (feed, taken, shared, _clock) = feed();
    // A row made before the first generation keeps no name, and its path is a name.
    shared.switches.set(Privacy::STORE_ALL);
    let sent = 3_000;
    for n in 0..sent {
        feed.record_stamped(long_row(NOW + n, 8_000));
    }
    let held = shared.queued_bytes.load(Ordering::Acquire);
    assert!(held <= QUEUE_BYTES, "{held}");
    let queued = shared.queued.load(Ordering::Acquire);
    assert!(queued < QUEUE_DEPTH, "{queued}");
    assert_eq!(queued as u64 + shared.dropped.total(), sent as u64);
    assert!(shared.dropped.lost_to_a_full_queue() > 0);
    // Each item counts its bytes, and the queue holds what the count says.
    let bytes: usize = taken.try_iter().map(|item| item.bytes).sum();
    assert_eq!(bytes, held);
}

#[test]
fn a_queue_that_nobody_reads_any_more_counts_its_items_as_off() {
    let (feed, taken, shared, _clock) = feed();
    drop(taken);
    feed.record_stamped(row(NOW, 1));
    assert_eq!(shared.dropped.total(), 1);
    assert_eq!(shared.dropped.lost_to_a_full_queue(), 0);
    assert_eq!(shared.queued.load(Ordering::Acquire), 0);
    assert_eq!(shared.queued_bytes.load(Ordering::Acquire), 0);
}

#[test]
fn rows_show_in_the_snapshot_at_256_rows_and_each_second() {
    let run = Run::started();
    let flow = run.flow();
    let shared = flow.shared();
    let feed = flow.feed();
    let rows = |from: u64, count: u64| {
        for n in from..from + count {
            feed.record_stamped(row(NOW, n));
        }
    };
    let waiting = || flow.snapshot().waiting().count();
    rows(0, PUBLISH_ROWS as u64 - 1);
    until("the intake took 255 rows", || {
        shared.queued.load(Ordering::Acquire) == 0
    });
    assert_eq!(waiting(), 0);
    rows(1_000, 1);
    run.until("a chunk of 256 rows", |_| waiting() == PUBLISH_ROWS);
    rows(2_000, 10);
    until("the intake took 10 rows", || {
        shared.queued.load(Ordering::Acquire) == 0
    });
    let pending = shared.pending();
    until("the 10 rows are counted", || shared.pending() >= pending);
    assert_eq!(waiting(), PUBLISH_ROWS, "a chunk before its second");
    run.step(Duration::from_secs(1));
    run.until("the rows of the second", |_| waiting() == PUBLISH_ROWS + 10);
    // The ids rise with no hole, in the order of the queue.
    let snapshot = flow.snapshot();
    let ids: Vec<u64> = snapshot.waiting().map(super::Held::id).collect();
    let first = ids[0];
    assert_eq!(ids, (first..first + ids.len() as u64).collect::<Vec<_>>());
    let ats: Vec<i64> = snapshot.waiting().map(super::Held::at).collect();
    assert!(ats.iter().all(|at| *at == NOW));
}

#[test]
fn a_row_that_the_ids_refuse_drops_and_is_counted() {
    let root = tempfile::tempdir().unwrap();
    Tree::make(root.path(), "telemetry", free()).unwrap();
    crate::testing::state_file(root.path());
    // The ids of a start whose start frame is not synced: they refuse every id.
    // A queue of its own, so that no write of another test takes the time of a write in the queue.
    let queue = Box::leak(Box::new(sqlite_base::write::WriteQueue::new()));
    let started = Part::start(root.path(), queue, part::Log::default(), NOW).unwrap();
    let (feed, taken, shared, _clock) = feed();
    shared.switches.set(Privacy::STORE_ALL);
    shared.lock().ids = Some(started.ids);
    let intake = {
        let shared = Arc::clone(&shared);
        std::thread::spawn(move || intake::run(shared, &taken))
    };
    for n in 0..5 {
        feed.record_stamped(row(NOW, n));
    }
    feed.count(count(NOW, 1));
    until("five rows dropped", || shared.dropped.total() == 5);
    until("the queue is taken", || {
        shared.queued.load(Ordering::Acquire) == 0
    });
    shared.stopping.store(true, Ordering::Release);
    feed.wake();
    intake.join().unwrap();
    assert_eq!(shared.dropped.lost_to_a_full_queue(), 0);
    let state = shared.lock();
    assert!(state.chunks.is_empty() && state.unnumbered.is_empty());
    assert!(!state.counts.is_empty(), "the count is kept");
    drop(state);
    // The bytes of the rows left what waits: only the group of the count is held.
    assert!(shared.pending() < 2_048, "{}", shared.pending());
}

#[test]
fn lag_shows_the_age_of_the_oldest_item_in_the_queue() {
    let (feed, taken, shared, clock) = feed();
    assert_eq!(health_of(&shared).lag, None);
    feed.record_stamped(row(NOW, 1));
    clock.step(Duration::from_millis(400));
    feed.record_stamped(row(NOW, 2));
    assert_eq!(health_of(&shared).lag, None, "younger than a second");
    clock.step(Duration::from_secs(2));
    assert_eq!(
        health_of(&shared).lag,
        Some(Duration::from_millis(2_400)),
        "the age of the first item"
    );
    shared.switches.set(Privacy::STORE_ALL);
    let intake = {
        let shared = Arc::clone(&shared);
        std::thread::spawn(move || intake::run(shared, &taken))
    };
    until("the intake took the queue", || {
        health_of(&shared).lag.is_none()
    });
    shared.stopping.store(true, Ordering::Release);
    feed.wake();
    intake.join().unwrap();
}
