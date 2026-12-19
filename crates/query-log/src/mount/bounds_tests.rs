//! The bounds of the memory of the queue of the flow, each driven to its limit with its degraded
//! result: its bytes and its items. Also the hand-off of the query path, which never waits while
//! the writer is held on the disk, the reads hold their snapshots, or the lock of the flow is
//! taken.
//!
//! Each case but the one of the lock starts from a run whose disk is held still with the rows
//! that wait at the bound of the intake, so the intake takes no more item and each later item
//! stays in the queue or drops. Each case holds its bound to its stated figure as a literal, so a
//! bound moved alone fails its case.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::atomic::Ordering;
use std::sync::{Arc, Barrier, mpsc};
use std::time::{Duration, Instant};

use crate::durable::Tree;
use crate::durable::hooks::Still;
use crate::flow::testing::{NOW, PATIENCE, Run, count, free, row, until};
use crate::flow::{QUEUE_DEPTH, TAKE_BOUND};
use crate::index::Catalog;
use crate::reads::Reads;
use crate::testing::facts;
use crate::{Privacy, QueryRow, Source};

/// The longest that a burst of sends may take before the test fails: far past any burst that
/// waits for nothing.
const BURST_DEADLINE: Duration = Duration::from_secs(30);

/// A row of `at` for the name `host-<n>.example.` whose path is `bytes` long.
fn long_row(at: i64, n: u64, bytes: usize) -> QueryRow {
    let mut facts = facts(at, 1, 0, Source::Forwarded);
    facts.name = Some(crate::testing::name(&format!("host-{n}.example.")));
    facts.path = Some("p".repeat(bytes));
    QueryRow::new(facts, Privacy::STORE_ALL)
}

/// The items in the queue, its bytes, and the items that dropped.
fn queue_of(run: &Run) -> (usize, usize, u64) {
    let shared = run.flow().shared();
    (
        shared.queued.load(Ordering::Acquire),
        shared.queued_bytes.load(Ordering::Acquire),
        shared.dropped.total(),
    )
}

/// A run whose disk is held still, with the rows that wait at the bound of the intake and the
/// writer waiting on the disk. A probe row then stays in the queue: the intake takes nothing more.
pub(super) fn at_the_bound() -> (Run, Still) {
    let run = Run::started();
    let still = run.recorder.hold();
    let feed = run.flow().feed();
    let shared = Arc::clone(run.flow().shared());
    let mut n = 0;
    let began = Instant::now();
    loop {
        assert!(began.elapsed() < PATIENCE, "the intake reaches its bound");
        // Each row is taken before the next is sent, so the queue stays empty until the intake
        // stops at its bound.
        while shared.pending() < TAKE_BOUND {
            feed.record_stamped(long_row(NOW, n, 8_000));
            n += 1;
            until("the intake takes the row or stops", || {
                shared.queued.load(Ordering::Acquire) == 0 || shared.pending() >= TAKE_BOUND
            });
        }
        // The bound wakes the writer, whose flush comes with the next second of the clock and
        // then waits on the disk.
        run.step(Duration::from_secs(1));
        if !run.recorder.until_waiting(1, Duration::from_secs(2)) {
            continue;
        }
        // The flush that the bound woke may free the bytes of rows that it encoded: the bound
        // holds once a probe stays in the queue with the writer still on the disk.
        let before = shared.queued.load(Ordering::Acquire);
        feed.record_stamped(row(NOW, n));
        n += 1;
        std::thread::sleep(Duration::from_millis(200));
        if shared.pending() >= TAKE_BOUND && shared.queued.load(Ordering::Acquire) > before {
            break;
        }
    }
    assert_eq!(
        shared.dropped.total(),
        0,
        "nothing drops before the queue fills"
    );
    (run, still)
}

/// The queue holds items of more than 4,096 bytes each: it drops them by its bytes, before it
/// holds 4,096 items, at the first item that would take it past 16 MiB, and counts each drop.
/// Break: raise or lower the bound of the bytes in the check of `Feed::send`.
#[test]
fn the_queue_drops_long_items_by_its_bytes_before_its_items() {
    let (run, still) = at_the_bound();
    let feed = run.flow().feed();
    let (queued, held, dropped) = queue_of(&run);
    assert!(held <= 16 << 20 && queued < 4_096, "{queued} {held}");
    let before = queued as u64 + dropped;
    let mut first_drop = None;
    for n in 0..QUEUE_DEPTH as u64 {
        let item = long_row(NOW + 1, 1_000_000 + n, 8_000);
        let bytes = item.queue_bytes();
        assert!(bytes > 4_096, "{bytes}");
        let (_, held_before, dropped_before) = queue_of(&run);
        feed.record_stamped(item);
        let (queued, held, dropped) = queue_of(&run);
        assert!(held <= 16 << 20, "the queue held {held} bytes");
        match dropped > dropped_before {
            // An item drops only where it would take the queue past 16 MiB.
            true => {
                assert!(
                    held_before + bytes > 16 << 20,
                    "an item of {bytes} bytes dropped with {held_before} bytes in the queue"
                );
                first_drop.get_or_insert(queued);
            }
            false => assert_eq!(held, held_before + bytes),
        }
    }
    let first_drop = first_drop.expect("the queue drops by its bytes");
    assert!(
        first_drop < 4_096,
        "the first drop came with {first_drop} items in the queue"
    );
    let shared = run.flow().shared();
    assert!(shared.dropped.lost_to_a_full_queue() > 0);
    // Every item is in the queue or counted as dropped.
    let (queued, _, dropped) = queue_of(&run);
    assert_eq!(
        queued as u64 + dropped,
        before + QUEUE_DEPTH as u64,
        "{queued} {dropped}"
    );
    drop(still);
}

/// Small items fill the queue to its 4,096 items within its bytes: each item past them drops and
/// counts. Break: a channel of 8,192 items.
#[test]
fn the_queue_drops_small_items_past_its_items() {
    let (run, still) = at_the_bound();
    let feed = run.flow().feed();
    let (queued, _, _) = queue_of(&run);
    let past = 10u64;
    let sent = (QUEUE_DEPTH - queued) as u64 + past;
    for n in 0..sent {
        match n % 2 {
            0 => feed.record_stamped(row(NOW + 1, 2_000_000 + n)),
            _ => feed.count(count(NOW + 1, 1)),
        }
    }
    let (queued, held, dropped) = queue_of(&run);
    assert_eq!(queued, 4_096);
    assert!(held < 8 << 20, "the items bound it, not the bytes: {held}");
    assert_eq!(dropped, past);
    assert_eq!(run.flow().shared().dropped.lost_to_a_full_queue(), past);
    drop(still);
}

/// Four threads of the reads, each holding a snapshot of the flow until `release` ends, the
/// receivers of their ends, and the folder of their tree. The tree is apart from the root of the
/// run, whose disk is held.
fn four_reads_held(
    run: &Run,
    release: &Arc<Barrier>,
) -> (Reads, Vec<mpsc::Receiver<()>>, tempfile::TempDir) {
    let folder = tempfile::tempdir().unwrap();
    let tree = Tree::make(folder.path(), "telemetry", free()).unwrap();
    let reads = Reads::new(Arc::new(tree), Catalog::default());
    let (started, starts) = mpsc::channel();
    let held = (0..crate::reads::READ_THREADS)
        .map(|_| {
            let snapshot = run.flow().snapshot();
            let (started, release) = (started.clone(), Arc::clone(release));
            reads
                .run(move |_| {
                    let held = snapshot;
                    started.send(()).unwrap();
                    release.wait();
                    drop(held);
                })
                .unwrap()
        })
        .collect();
    for _ in 0..crate::reads::READ_THREADS {
        starts
            .recv_timeout(PATIENCE)
            .expect("each read holds its snapshot");
    }
    (reads, held, folder)
}

/// Send `items` small items with no pace from one thread, and give how long the burst took. The
/// test fails where the burst does not end within [`BURST_DEADLINE`].
fn burst(run: &Run, items: u64) -> Duration {
    let feed = run.flow().feed();
    let (done, ended) = mpsc::channel();
    let began = Instant::now();
    std::thread::spawn(move || {
        for n in 0..items {
            match n % 2 {
                0 => feed.record_stamped(row(NOW + 1, 4_000_000 + n)),
                _ => feed.count(count(NOW + 1, 1)),
            }
        }
        let _ = done.send(began.elapsed());
    });
    ended
        .recv_timeout(BURST_DEADLINE)
        .expect("every send returns while the holds stand")
}

/// The hand-off never waits while the writer is held on the disk with all that waits at its
/// bound, the queue holds its 4,096 items, and the four reads hold their snapshots: 10,000 sends
/// with no pace each return, and each item is in the queue or counted as dropped. The queue keeps
/// room of bytes, so its items bound it. Break: `try_send` becomes `send` in `Feed::send`, so a
/// full queue waits for the held writer.
#[test]
fn the_hand_off_never_waits_while_the_writer_and_the_reads_are_held() {
    let (run, still) = at_the_bound();
    let feed = run.flow().feed();
    let (queued, _, _) = queue_of(&run);
    for n in 0..(QUEUE_DEPTH - queued) as u64 {
        feed.record_stamped(row(NOW + 1, 5_000_000 + n));
    }
    let release = Arc::new(Barrier::new(crate::reads::READ_THREADS + 1));
    let (reads, held, _folder) = four_reads_held(&run, &release);
    let (queued, bytes, dropped) = queue_of(&run);
    assert_eq!((queued, dropped), (QUEUE_DEPTH, 0));
    let items = 10_000u64;
    let one = row(NOW + 1, 0).queue_bytes();
    assert!(
        bytes + one <= 16 << 20,
        "the queue keeps room of bytes: {bytes}"
    );
    let took = burst(&run, items);
    eprintln!("10,000 sends with the writer and the reads held took {took:?}");
    let (queued, _, dropped) = queue_of(&run);
    assert_eq!((queued, dropped), (QUEUE_DEPTH, items));
    assert!(
        run.recorder.until_waiting(1, Duration::ZERO),
        "the writer is still held"
    );
    release.wait();
    for end in held {
        end.recv_timeout(PATIENCE).unwrap();
    }
    drop(reads);
    drop(still);
}

/// The hand-off never waits while the lock of the flow is held: the test holds it itself, and
/// 10,000 sends with no pace each return. Break: `Feed::send` takes the lock of the flow.
#[test]
fn the_hand_off_never_waits_while_the_lock_of_the_flow_is_held() {
    let run = Run::started();
    let shared = Arc::clone(run.flow().shared());
    let guard = shared.lock();
    let items = 10_000u64;
    let sent = shared.sent.load(Ordering::Acquire);
    let took = burst(&run, items);
    eprintln!("10,000 sends with the lock of the flow held took {took:?}");
    // Each send handed its item to the queue or counted its drop.
    let taken = shared.sent.load(Ordering::Acquire) - sent;
    let dropped = shared.dropped.total();
    assert_eq!(taken as u64 + dropped, items, "{taken} {dropped}");
    drop(guard);
}
