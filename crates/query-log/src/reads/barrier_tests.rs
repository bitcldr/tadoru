//! The barrier of the reads: the order of a lease and of the set of the bit, the count across a
//! refused lease and an open, the lease of a job of the reads across a panic, a dropped receiver
//! and the end of the job, the refusals of a read, and the cache of the index at each generation.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::channel;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use super::barrier::Point;
use super::testing::{Asked, DAY, TestLog, read};
use super::threads::Point as ThreadPoint;
use super::{Barrier, Held, ReadError, Reads};
use crate::cursor::{Cursor, Direction, Order, Sort};
use crate::frame::Position;
use crate::index::{Catalog, INDEX_CACHE};

const NEWEST: Order = Order {
    sort: Sort::Time,
    direction: Direction::Descending,
};

/// The longest that a test waits for a thread of the reads.
const PATIENCE: Duration = Duration::from_secs(60);

/// Times a second apart from `at`.
fn seconds(at: i64, count: usize) -> Vec<i64> {
    (0..count).map(|n| at + n as i64 * 1_000).collect()
}

/// A barrier of a test alone.
fn barrier() -> Arc<Barrier> {
    Arc::new(Barrier::new())
}

/// Wait, for real, until `holds`.
fn until(what: &str, holds: impl Fn() -> bool) {
    let began = Instant::now();
    while !holds() {
        assert!(
            began.elapsed() < PATIENCE,
            "{what}: not within {PATIENCE:?}"
        );
        std::thread::sleep(Duration::from_millis(2));
    }
}

/// A log behind `barrier` with a sealed segment of 20 rows at [`DAY`] and an open segment with a
/// frame of 10 rows an hour later.
fn log_behind(barrier: &Arc<Barrier>) -> TestLog {
    let mut log = TestLog::behind(INDEX_CACHE, Arc::clone(barrier));
    log.open_at(DAY);
    log.wait(&seconds(DAY + 1_000, 20), &[1]);
    log.flush();
    log.open_at(DAY + 3_600_000);
    log.wait(&seconds(DAY + 3_601_000, 10), &[2]);
    log.flush();
    log
}

/// Every row of `log`, as one page.
fn every(log: &TestLog) -> Result<crate::cursor::Page, ReadError> {
    read(
        &log.reads,
        &log.snapshots,
        Asked::every(NEWEST, Cursor::Newest, 1000),
    )
}

/// The rows of `log` from `from` on, as one page.
fn from(log: &TestLog, from: i64) -> Result<crate::cursor::Page, ReadError> {
    read(
        &log.reads,
        &log.snapshots,
        Asked {
            from,
            ..Asked::every(NEWEST, Cursor::Newest, 1000)
        },
    )
}

/// The frame at `position` of `log`, read by `on` on a thread of its reads.
fn frame_on(on: &Arc<Reads>, log: &TestLog, position: Position) -> Result<bool, ReadError> {
    let reads = Arc::clone(&log.reads);
    let published = Arc::clone(&log.snapshots.lock().unwrap());
    on.run(move |slot| {
        reads
            .frame_at(slot, &published, &mut Held::default(), position)
            .map(|bytes| bytes.is_some())
    })
    .unwrap()
    .recv()
    .unwrap()
}

/// The position of the first frame of rows of the open segment of `log`.
fn open_frame(log: &TestLog) -> Position {
    let published = Arc::clone(&log.snapshots.lock().unwrap());
    Position {
        segment: published.open.unwrap(),
        frame: published.frames.last().unwrap()[0].number,
    }
}

/// A job sets the bit between the add of a lease and its look at the value that the add gave. The
/// job finds the lease out, so it waits; the lease is granted, and the job is quiet only once it
/// drops. Break: the lease looks at the bit before it adds 1, so the job finds no lease out while a
/// read goes on.
#[test]
fn a_shut_between_the_add_and_the_look_waits_for_the_lease() {
    let barrier = barrier();
    let quiet_in_hook = Arc::new(Mutex::new(None));
    {
        let barrier = Arc::clone(&barrier);
        let quiet_in_hook = Arc::clone(&quiet_in_hook);
        let once = AtomicBool::new(false);
        barrier.clone().set_hook(move |point| {
            if point == Point::AfterAdd && !once.swap(true, Ordering::AcqRel) {
                barrier.shut();
                *quiet_in_hook.lock().unwrap() = Some(barrier.quiet());
            }
        });
    }
    let lease = barrier.lease();
    barrier.clear_hook();
    assert_eq!(
        *quiet_in_hook.lock().unwrap(),
        Some(false),
        "the job found no lease out while one was taken"
    );
    assert!(lease.is_some(), "a lease whose add came first is granted");
    assert!(!barrier.quiet(), "the job waits for the lease");
    drop(lease);
    assert!(barrier.quiet());
    assert_eq!(barrier.leases(), 0);
}

/// A job sets the bit before the add of a lease: the lease refuses, and the count is as it was.
/// Break: a refused lease keeps its 1.
#[test]
fn a_shut_before_the_add_refuses_and_leaves_no_count() {
    let barrier = barrier();
    {
        let barrier = Arc::clone(&barrier);
        let once = AtomicBool::new(false);
        barrier.clone().set_hook(move |point| {
            if point == Point::BeforeAdd && !once.swap(true, Ordering::AcqRel) {
                barrier.shut();
            }
        });
    }
    let lease = barrier.lease();
    barrier.clear_hook();
    assert!(lease.is_none(), "a lease after the shut");
    assert_eq!(barrier.leases(), 0);
    assert!(barrier.quiet());
    assert!(barrier.is_shut());
    let again = barrier.lease();
    assert!(again.is_none());
    assert_eq!(barrier.leases(), 0);
}

/// The bit opens while a refused lease holds its 1, between its add and its sub: the bit is clear
/// after, and the count is 0. Break: an open is a store of 0, so the sub then takes the word below
/// 0.
#[test]
fn an_open_during_a_refused_lease_keeps_the_count() {
    for after_job in [true, false] {
        let barrier = barrier();
        barrier.shut();
        {
            let barrier = Arc::clone(&barrier);
            let once = AtomicBool::new(false);
            barrier.clone().set_hook(move |point| {
                if point == Point::AfterAdd && !once.swap(true, Ordering::AcqRel) {
                    match after_job {
                        true => barrier.open_after_job(),
                        false => barrier.open_unchanged(),
                    }
                }
            });
        }
        let lease = barrier.lease();
        barrier.clear_hook();
        assert!(lease.is_none(), "the add came while the bit was set");
        assert!(!barrier.is_shut(), "after_job: {after_job}");
        assert_eq!(barrier.leases(), 0, "after_job: {after_job}");
        assert!(barrier.lease().is_some());
        assert_eq!(barrier.leases(), 0);
    }
}

/// A job of the reads that panics gives its lease back by the time its receiver ends, and the same
/// thread runs the next job with a lease of its own. Break: the slot is forgotten on a panic.
#[test]
fn a_read_that_panics_gives_its_lease_back() {
    let barrier = barrier();
    let log = log_behind(&barrier);
    let answer = log
        .reads
        .run(|_| -> u8 { panic!("a read of the test panics") });
    assert!(
        answer.unwrap().recv().is_err(),
        "a job that panicked answers nothing"
    );
    assert_eq!(barrier.leases(), 0, "the lease of the job that panicked");
    for _ in 0..super::READ_THREADS * 2 {
        let held = log.reads.run(|slot| slot.lease().is_some()).unwrap();
        assert!(held.recv().unwrap());
        assert_eq!(barrier.leases(), 0);
    }
    assert_eq!(every(&log).unwrap().rows.len(), 30);
}

/// A job stalled on a gate keeps its lease, also once its receiver dropped, until it ends. A job
/// that ended has given its lease back before its thread is free and before its answer goes out:
/// the hooks there see no lease out. Breaks: the lease drops when the job starts; the slot drops
/// after the answer goes out.
#[test]
fn a_read_holds_its_lease_until_it_ends_and_not_past_its_answer() {
    let barrier = barrier();
    let log = log_behind(&barrier);
    let (open, gate) = channel::<()>();
    let (began, started) = channel::<()>();
    let answer = log
        .reads
        .run(move |_| {
            began.send(()).unwrap();
            gate.recv().unwrap();
        })
        .unwrap();
    started.recv().unwrap();
    drop(answer);
    std::thread::sleep(Duration::from_millis(20));
    assert_eq!(barrier.leases(), 1, "a stalled read whose receiver dropped");
    assert!(!barrier.quiet());
    open.send(()).unwrap();
    until("the end of the stalled read", || barrier.quiet());

    // The thread of the stalled read can still be before its own points: only those of the
    // thread of the next job count.
    let seen = Arc::new(Mutex::new(Vec::new()));
    let next: Arc<Mutex<Option<std::thread::ThreadId>>> = Arc::default();
    {
        let (seen, next) = (Arc::clone(&seen), Arc::clone(&next));
        let barrier = Arc::clone(&barrier);
        log.reads.thread_hooks().set(move |point| {
            if *next.lock().unwrap() == Some(std::thread::current().id()) {
                seen.lock().unwrap().push((point, barrier.leases()));
            }
        });
    }
    let answer = {
        let next = Arc::clone(&next);
        log.reads
            .run(move |slot| {
                *next.lock().unwrap() = Some(std::thread::current().id());
                slot.lease().is_some()
            })
            .unwrap()
    };
    assert!(answer.recv_timeout(PATIENCE).unwrap());
    log.reads.thread_hooks().clear();
    assert_eq!(
        *seen.lock().unwrap(),
        vec![(ThreadPoint::BeforeFree, 0), (ThreadPoint::BeforeAnswer, 0)],
        "a lease out past the end of its job"
    );
}

/// While the bit is set, a page and a read of a frame each refuse with `Clearing`; once it opens,
/// both answer. Breaks: `page_within` does not look at the slot; `frame_within` does not look at
/// the slot.
#[test]
fn each_read_refuses_while_the_bit_is_set() {
    let barrier = barrier();
    let log = log_behind(&barrier);
    let position = open_frame(&log);
    barrier.shut();
    assert!(matches!(every(&log), Err(ReadError::Clearing)), "a page");
    assert!(
        matches!(
            frame_on(&log.reads, &log, position),
            Err(ReadError::Clearing)
        ),
        "a frame"
    );
    assert_eq!(barrier.leases(), 0);
    barrier.open_unchanged();
    assert_eq!(every(&log).unwrap().rows.len(), 30);
    assert!(frame_on(&log.reads, &log, position).unwrap());
}

/// A slot of one reads, behind its own barrier, on another reads: a page and a read of a frame are
/// refused. Break: no look at the barrier of the slot.
#[test]
fn a_slot_of_another_barrier_is_refused() {
    let barrier = barrier();
    let log = log_behind(&barrier);
    let other = Arc::new(Reads::with_barrier(
        Arc::clone(&log.tree),
        Catalog::default(),
        Arc::new(Barrier::new()),
        Arc::default(),
    ));
    let position = open_frame(&log);
    assert!(matches!(
        frame_on(&other, &log, position),
        Err(ReadError::Refused(_))
    ));
    let reads = Arc::clone(&log.reads);
    let snapshots = Arc::clone(&log.snapshots);
    let page = other
        .run(move |slot| {
            let take = || Arc::clone(&snapshots.lock().unwrap());
            let view: &super::View<'_, Arc<super::testing::Chunk>> =
                &|chunk: &Arc<super::testing::Chunk>| chunk.rows.clone();
            let filter = crate::Filter::default();
            let ask = super::Ask {
                from: i64::MIN,
                to: i64::MAX,
                order: NEWEST,
                cursor: Cursor::Newest,
                limit: 100,
                filter: &filter,
            };
            reads
                .page(slot, &take, view, &ask)
                .map(|page| page.rows.len())
        })
        .unwrap()
        .recv()
        .unwrap();
    assert!(matches!(page, Err(ReadError::Refused(_))), "{page:?}");
    assert!(frame_on(&log.reads, &log, position).unwrap());
}

/// A page loads the index of the sealed segment. A job that ends moves the generation, and the next
/// read drops the cache: a page off that segment finds it empty. An open where no job changed a
/// file keeps the cache. Breaks: no new cache at a new generation; `open_unchanged` moves the
/// generation.
#[test]
fn a_job_that_ends_drops_the_cache_of_the_index() {
    let barrier = barrier();
    let log = log_behind(&barrier);
    assert_eq!(every(&log).unwrap().rows.len(), 30);
    assert_eq!(
        log.reads.cache().len(),
        1,
        "the index of the sealed segment"
    );
    barrier.shut();
    barrier.open_unchanged();
    assert_eq!(from(&log, DAY + 3_600_000).unwrap().rows.len(), 10);
    assert_eq!(
        log.reads.cache().len(),
        1,
        "an open with no job keeps the cache"
    );
    barrier.shut();
    barrier.open_after_job();
    assert_eq!(from(&log, DAY + 3_600_000).unwrap().rows.len(), 10);
    assert_eq!(log.reads.cache().len(), 0, "an index of before the job");
    assert_eq!(every(&log).unwrap().rows.len(), 30);
    assert_eq!(log.reads.cache().len(), 1);
    assert_eq!(barrier.generation(), 1);
}

/// Reads and stats made with no flow share the barrier that no flow holds: a slot of `Reads::new`
/// answers `top` and `top_blocked` of `Stats::new`. Break: `Stats::new` makes a barrier of its own.
#[test]
fn the_reads_and_the_stats_of_no_flow_pair() {
    let root = tempfile::tempdir().unwrap();
    let tree = || {
        crate::durable::Tree::make(root.path(), "telemetry", crate::flow::testing::free()).unwrap()
    };
    let reads = Arc::new(Reads::new(Arc::new(tree()), Catalog::default()));
    let stats = Arc::new(crate::stats::Stats::new(tree(), 400));
    let range = (DAY, DAY + 3_600_000 - 1);
    for blocked in [false, true] {
        let (held, stats) = (Arc::clone(&reads), Arc::clone(&stats));
        let answer = reads
            .run(move |slot| {
                let published = Arc::new(super::Published::<()> {
                    open: None,
                    frames: Vec::new(),
                    names: None,
                    synced: None,
                    chunks: Vec::new(),
                    issued: 0,
                });
                let take = || Arc::clone(&published);
                match blocked {
                    false => stats
                        .top(slot, &held, &take, crate::Top::Domains, range, 10, DAY)
                        .map(|_| ()),
                    true => stats
                        .top_blocked(slot, &held, &take, range, 10, DAY)
                        .map(|_| ()),
                }
            })
            .unwrap()
            .recv()
            .unwrap();
        assert!(answer.is_ok(), "{blocked}: {answer:?}");
    }
}
