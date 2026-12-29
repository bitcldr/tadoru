//! The part of the log under the flow: a reservation of ids that waits in the write queue holds the
//! flush turn, and the intake drops and counts what comes past its bound meanwhile, and the part
//! stays in the state root where the tree is elsewhere, as in memory mode.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use rusqlite::Connection;
use sqlite_base::write::{WRITE_WAIT, WriteQueue};

use super::clock::{Clock, Manual};
use super::testing::{
    NOW, PATIENCE, Run, STATS_DAYS, all_frames, frames, free, own_queue, row, send, taken, until,
};
use super::{FLUSH_EVERY, Flow, PartAt, QUEUE_DEPTH, Settings, TAKE_BOUND};
use crate::Privacy;
use crate::durable::Tree;
use crate::part::hooks;
use crate::segment::segment_bytes;

/// The reserved end that the part of the state file `file` holds, read with no authorizer.
fn reserved(file: &Path) -> i64 {
    Connection::open(file)
        .unwrap()
        .query_row("SELECT reserved FROM query_log_ids", [], |row| row.get(0))
        .unwrap()
}

/// A writer of another state file that holds the one place of `queue` from its return until the
/// sender that it gives drops or sends, on a thread of its own.
fn hold(queue: &'static WriteQueue) -> (mpsc::Sender<()>, std::thread::JoinHandle<()>) {
    let other = tempfile::tempdir().unwrap();
    let file = crate::testing::state_file(other.path());
    let (held, holding) = mpsc::channel();
    let (go, gone) = mpsc::channel::<()>();
    let holder = std::thread::spawn(move || {
        let _other = other;
        let mut connection = Connection::open(&file).unwrap();
        queue
            .ask()
            .write(&mut connection, |_| {
                held.send(()).unwrap();
                let _ = gone.recv_timeout(PATIENCE);
                Ok(())
            })
            .unwrap();
    });
    holding.recv().unwrap();
    (go, holder)
}

/// A run on a write queue of its own, started, with its rows on the disk, and the count of the
/// asks of a write of its part in the queue from here on.
fn on_its_own_queue() -> (Run, &'static WriteQueue, Arc<AtomicUsize>) {
    let queue: &'static WriteQueue = own_queue();
    let mut run = Run::new();
    run.queue = Some(queue);
    run.start(free());
    run.until_started();
    send(&run, 0, 3, NOW + 1);
    taken(&run);
    run.flush_until("the first rows", |_| run.ids_on_disk().len() == 3);
    let asks = Arc::new(AtomicUsize::new(0));
    hooks::at_each_ask(&run.state_file(), {
        let asks = Arc::clone(&asks);
        move || {
            asks.fetch_add(1, Ordering::AcqRel);
        }
    });
    (run, queue, asks)
}

/// Make the ids of the run due, so the next flush turn reserves.
fn due(run: &Run) {
    run.flow()
        .shared()
        .lock()
        .ids
        .as_mut()
        .unwrap()
        .due_for_tests();
}

/// 13b, a hold below the deadline of the queue: while the reservation waits for its place, the
/// turn writes no frame and the end stays. The intake takes nothing past its bound, the queue
/// fills, and each item past the queue drops and is counted. Once the place is free, the
/// reservation commits in that turn, the flush goes on, and each item of the queue is in a frame.
/// Break: the reservation asks the queue of the process in place of the queue of the part, so the
/// hold delays nothing and the end moves at once.
#[test]
fn a_reservation_that_waits_in_the_queue_holds_the_flush_and_counts_the_drops() {
    let (run, queue, asks) = on_its_own_queue();
    let file = run.state_file();
    let before = reserved(&file);
    let written = run.ids_on_disk();
    due(&run);
    let (go, holder) = hold(queue);
    let held = Instant::now();
    run.step(FLUSH_EVERY);
    until("the ask of the reservation", || {
        asks.load(Ordering::Acquire) == 1
    });
    let shared = Arc::clone(run.flow().shared());
    shared.add_pending(TAKE_BOUND);
    let (dropped, handled) = (
        shared.dropped.total(),
        shared.handled.load(Ordering::Acquire),
    );
    let sent = QUEUE_DEPTH as u64 + 100;
    let feed = run.flow().feed();
    for n in 0..sent {
        feed.record_stamped(row(NOW + 2, 10 + n));
    }
    let counted = || {
        (
            shared.queued.load(Ordering::Acquire) as u64,
            shared.dropped.total() - dropped,
            (shared.handled.load(Ordering::Acquire) - handled) as u64,
        )
    };
    until("each item sent in the queue or dropped", || {
        let (queued, dropped, taken) = counted();
        queued + dropped + taken == sent
    });
    // The intake held one item in its wait as the bound came, and takes no other.
    let (queued, past, taken) = counted();
    assert_eq!(queued, QUEUE_DEPTH as u64);
    assert!(taken <= 1, "{taken}");
    assert_eq!(past, sent - queued - taken);
    // The hold lasts a second: a reservation that does not wait for its place commits within it.
    std::thread::sleep(Duration::from_secs(1));
    assert_eq!(run.ids_on_disk(), written);
    assert_eq!(reserved(&file), before);
    // The checks above take far less than the deadline of the queue, so the hold ends below it.
    assert!(held.elapsed() < WRITE_WAIT, "{:?}", held.elapsed());
    go.send(()).unwrap();
    holder.join().unwrap();
    until("the reservation", || reserved(&file) > before);
    assert_eq!(asks.load(Ordering::Acquire), 1);
    shared.free_pending(TAKE_BOUND);
    run.flush_until("each row of the queue on the disk", |_| {
        run.ids_on_disk().len() as u64 == written.len() as u64 + queued + taken
    });
    // The drops are in the gap frames of the log once the writer goes on.
    run.flush_until("the drops in the log", |_| {
        let logged: u64 = all_frames(&run)
            .iter()
            .filter_map(|frame| frame.dropped)
            .sum();
        logged + shared.dropped.total() == dropped + past
    });
}

/// 13b, a hold past the deadline of the queue: the reservation fails at its deadline, the turn
/// still writes its frames, and the end stays. The next turn reserves once the hold ends. Break: a
/// failed reservation that ends the turn before its frames.
#[test]
fn a_reservation_past_its_deadline_still_writes_the_frames_of_its_turn() {
    let (run, queue, asks) = on_its_own_queue();
    let file = run.state_file();
    let before = reserved(&file);
    let written = run.ids_on_disk().len();
    due(&run);
    let (go, holder) = hold(queue);
    send(&run, 10, 2, NOW + 2);
    taken(&run);
    let began = Instant::now();
    run.step(FLUSH_EVERY);
    until("the frames of the turn", || {
        run.ids_on_disk().len() == written + 2
    });
    assert!(began.elapsed() >= WRITE_WAIT, "{:?}", began.elapsed());
    assert_eq!(asks.load(Ordering::Acquire), 1);
    assert_eq!(reserved(&file), before);
    go.send(()).unwrap();
    holder.join().unwrap();
    run.flush_until("the reservation", |_| reserved(&file) > before);
}

/// Start a flow on the tree in `runtime` with the part in the state file of `state`, record
/// `count` rows from the name number `from`, and stop, which writes them. Gives the ids that the
/// tree holds.
fn run_apart(state: &Path, runtime: &Path, from: u64, count: u64) -> Vec<u64> {
    let tree = Tree::make(runtime, "telemetry", free()).unwrap();
    crate::retention::bind(
        &tree,
        crate::retention::Policy::of(1 << 40, segment_bytes(1024)),
    )
    .unwrap();
    let settings = Settings {
        privacy: Privacy::STORE_ALL,
        size_bound: segment_bytes(1024),
        stats_days: STATS_DAYS,
        log_bytes: 1 << 40,
        retention_days: 3650,
        rollups_bytes: None,
    };
    let clock = Manual::at(NOW);
    let flow = Flow::start_on(
        tree,
        PartAt::new(state).on_queue(own_queue()),
        settings,
        Clock::Manual(Arc::clone(&clock)),
    )
    .unwrap();
    until("the start", || !flow.health().starting);
    let feed = flow.feed();
    for n in from..from + count {
        feed.record_stamped(row(NOW + 1, n));
    }
    drop(feed);
    let began = Instant::now();
    let stopping = std::thread::spawn(move || flow.stop(PATIENCE));
    while !stopping.is_finished() {
        assert!(began.elapsed() < PATIENCE, "the stop");
        clock.step(Duration::from_secs(1));
        std::thread::sleep(Duration::from_millis(5));
    }
    assert!(stopping.join().unwrap(), "the flow did not stop");
    frames(&runtime.join("telemetry"))
        .into_iter()
        .flat_map(|(_, frames)| frames)
        .flat_map(|frame| frame.ids)
        .collect()
}

/// The names under `root`.
fn names(root: &Path) -> Vec<PathBuf> {
    let mut names: Vec<PathBuf> = std::fs::read_dir(root)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .collect();
    names.sort();
    names
}

/// 15: a flow whose tree is in a runtime root keeps its part in the state file of the state root.
/// After the tree goes, as a reboot empties a tmpfs, the next start goes on above the reserved
/// end, so no id comes twice. Break: open the part in the folder of the tree.
#[test]
fn the_part_stays_in_the_state_root_in_memory_mode() {
    let state = tempfile::tempdir().unwrap();
    let runtime = tempfile::tempdir().unwrap();
    let file = crate::testing::state_file(state.path());
    let first = run_apart(state.path(), runtime.path(), 0, 5);
    assert_eq!(first.len(), 5, "{first:?}");
    let end = u64::try_from(reserved(&file)).unwrap();
    assert!(first.iter().all(|id| *id < end), "{first:?} {end}");
    assert_eq!(names(runtime.path()), [runtime.path().join("telemetry")]);
    std::fs::remove_dir_all(runtime.path().join("telemetry")).unwrap();
    let second = run_apart(state.path(), runtime.path(), 5, 5);
    assert_eq!(second.len(), 5, "{second:?}");
    assert!(second.iter().all(|id| *id >= end), "{second:?} {end}");
    assert!(u64::try_from(reserved(&file)).unwrap() > end);
}
