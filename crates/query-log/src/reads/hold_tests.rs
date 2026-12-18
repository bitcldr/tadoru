//! Reads that hold old snapshots while the writer seals, makes and deletes segments: they stay
//! within the cache of the index, keep their own copies of the first level, and the store frees
//! the entry and the index of each deleted segment. A read that finds a segment gone starts again
//! once, and passes a segment over that is gone again.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::Receiver;
use std::sync::{Arc, Barrier};

use super::testing::{Asked, DAY, Keep, TestLog, read, start};
use super::{Bounds, Busy, Page, READ_THREADS, ReadError};
use crate::cursor::{Cursor, Direction, Order, Sort};
use crate::index::INDEX_CACHE;
use crate::segment::MAX_INDEX_BYTES;

const NEWEST: Order = Order {
    sort: Sort::Time,
    direction: Direction::Descending,
};

/// A filter that keeps every row, and holds the read at its first row until the test lets it go.
fn pausing(arrived: &Arc<Barrier>, go: &Arc<Barrier>) -> Keep {
    let (arrived, go) = (Arc::clone(arrived), Arc::clone(go));
    let first = AtomicBool::new(true);
    Arc::new(move |_| {
        if first.swap(false, Ordering::SeqCst) {
            arrived.wait();
            go.wait();
        }
        true
    })
}

/// A read held at its first row, and what lets it go.
struct HeldRead {
    answer: Receiver<Result<Page, ReadError>>,
    go: Arc<Barrier>,
}

/// Start a read of every row newest first, and wait until it holds its first row.
fn hold(log: &TestLog) -> HeldRead {
    let (arrived, go) = (Arc::new(Barrier::new(2)), Arc::new(Barrier::new(2)));
    let asked = Asked {
        keep: pausing(&arrived, &go),
        ..Asked::every(NEWEST, Cursor::Newest, 1000)
    };
    let answer = start(&log.reads, &log.snapshots, asked).unwrap();
    arrived.wait();
    HeldRead { answer, go }
}

impl HeldRead {
    fn finish(self) -> Page {
        self.go.wait();
        self.answer.recv().unwrap().unwrap()
    }
}

/// Every row of `log` up to `ceiling` that no delete took, newest first.
fn standing(log: &TestLog, ceiling: i64) -> Vec<i64> {
    let mut rows: Vec<(i64, i64)> = log
        .rows
        .iter()
        .filter(|(id, _)| **id as i64 <= ceiling && !log.gone(**id))
        .map(|(id, row)| (row.at, *id as i64))
        .collect();
    rows.sort_unstable();
    rows.reverse();
    rows.into_iter().map(|(_, id)| id).collect()
}

fn ids(page: &Page) -> Vec<i64> {
    page.rows.iter().map(|row| row.id).collect()
}

/// A new segment of three frames of ten rows each, from `at`.
fn segment(log: &mut TestLog, at: i64) {
    log.open_at(at);
    for frame in 0..3 {
        let times: Vec<i64> = (0..10).map(|n| at + frame * 10_000 + n * 1_000).collect();
        log.wait(&times, &[1, 2]);
        log.flush();
    }
}

#[test]
fn four_reads_that_hold_old_snapshots_through_many_seals_stay_within_the_cache() {
    // Room for three indexes of a segment of this test.
    let bound = 3 * (3 * std::mem::size_of::<crate::frame::IndexEntry>() + 256);
    let mut log = TestLog::new(bound);
    let mut at = DAY;
    for _ in 0..6 {
        segment(&mut log, at);
        at += 60_000;
    }
    log.wait(&[at], &[1]);
    let mut held = Vec::new();
    let mut snapshots = Vec::new();
    for _ in 0..READ_THREADS {
        let read = hold(&log);
        // The snapshot that the read took, with the frames of its open segment.
        snapshots.push(Arc::clone(&log.snapshots.lock().unwrap()));
        held.push((read, log.newest() as i64));
        segment(&mut log, at);
        at += 60_000;
    }
    assert!(matches!(
        read(
            &log.reads,
            &log.snapshots,
            Asked::every(NEWEST, Cursor::Newest, 10)
        ),
        Err(ReadError::Busy(Busy::Threads))
    ));
    for _ in 0..20 {
        segment(&mut log, at);
        at += 60_000;
    }
    let cache = log.reads.cache();
    assert!(cache.charged() <= bound);
    assert_eq!(
        cache.charged(),
        cache.kept_bytes(),
        "a read held at a row holds no index"
    );
    let mut open_bytes = 0;
    for snapshot in &snapshots {
        assert!(
            Arc::strong_count(snapshot) >= 2,
            "the read still holds its snapshot"
        );
        let bytes: usize = snapshot
            .frames
            .iter()
            .map(|frames| std::mem::size_of_val(&**frames))
            .sum();
        assert!(bytes <= MAX_INDEX_BYTES);
        open_bytes += bytes;
    }
    assert!(open_bytes <= READ_THREADS * MAX_INDEX_BYTES);
    for (read, ceiling) in held {
        let page = read.finish();
        assert_eq!(page.after, ceiling);
        assert_eq!(ids(&page), standing(&log, ceiling));
    }
    assert!(log.reads.cache().charged() <= bound);
    drop(snapshots);
}

#[test]
fn four_held_reads_keep_their_copies_while_segments_go_and_the_store_frees_each_entry() {
    let mut log = TestLog::new(INDEX_CACHE);
    let mut at = DAY;
    for _ in 0..8 {
        segment(&mut log, at);
        at += 60_000;
    }
    log.seal();
    // A whole read loads the index of each sealed segment.
    let page = read(
        &log.reads,
        &log.snapshots,
        Asked::every(NEWEST, Cursor::Newest, 1000),
    )
    .unwrap();
    assert_eq!(page.rows.len(), 240);
    assert_eq!(
        log.reads.cache().len(),
        7,
        "the last segment is read from its snapshot"
    );
    let held: Vec<HeldRead> = (0..READ_THREADS).map(|_| hold(&log)).collect();
    let mut deleted = Vec::new();
    for _ in 0..4 {
        deleted.push(log.delete_oldest().unwrap());
    }
    for _ in 0..6 {
        segment(&mut log, at);
        at += 60_000;
    }
    log.seal();
    let reads = &log.reads;
    assert_eq!(reads.catalog().len(), log.sealed.len());
    assert_eq!(
        reads.cache().len(),
        3,
        "the index of each deleted segment went"
    );
    assert_eq!(reads.cache().charged(), reads.cache().kept_bytes());
    for read in held {
        let page = read.finish();
        let given = ids(&page);
        assert_eq!(
            given,
            standing(&log, page.after),
            "every row that stands, once"
        );
        assert!(given.iter().all(|id| !log.gone(*id as u64)));
    }
}

#[test]
fn a_read_that_finds_a_segment_gone_starts_again_once_and_then_passes_it_over() {
    let mut log = TestLog::new(INDEX_CACHE);
    let mut at = DAY;
    for _ in 0..4 {
        segment(&mut log, at);
        at += 60_000;
    }
    log.open_at(at);
    log.wait(&[at], &[1]);
    // The prune deletes the oldest segment while the read holds a copy that names it.
    let held = hold(&log);
    log.delete_oldest().unwrap();
    let page = held.finish();
    assert_eq!(ids(&page), standing(&log, page.after));
    assert_eq!(page.rows.len(), 91);
    // A file that went with its entry still in the catalog: the read starts again, finds it gone
    // again, and passes it over.
    let (_, place) = log.sealed[0];
    std::fs::remove_file(log.tree.path().join(place.path())).unwrap();
    let page = read(
        &log.reads,
        &log.snapshots,
        Asked::every(NEWEST, Cursor::Newest, 1000),
    )
    .unwrap();
    assert_eq!(page.rows.len(), 61);
    assert!(ids(&page).iter().all(|id| *id > 60));
}

#[test]
fn a_file_at_the_place_of_a_segment_that_names_another_segment_is_not_read_as_it() {
    let mut log = TestLog::new(INDEX_CACHE);
    let mut at = DAY;
    for _ in 0..3 {
        segment(&mut log, at);
        at += 60_000;
    }
    log.open_at(at);
    // The file of the first segment goes, and a copy of the second stands at its place.
    let (_, first) = log.sealed[0];
    let (_, second) = log.sealed[1];
    let root = log.tree.path().to_path_buf();
    std::fs::remove_file(root.join(first.path())).unwrap();
    std::fs::copy(root.join(second.path()), root.join(first.path())).unwrap();
    let page = read(
        &log.reads,
        &log.snapshots,
        Asked::every(NEWEST, Cursor::Newest, 1000),
    )
    .unwrap();
    let given = ids(&page);
    assert_eq!(
        given.len(),
        60,
        "the rows of the second and the third segment, once"
    );
    assert!(given.iter().all(|id| *id > 30));
}

#[test]
fn a_read_that_starts_again_goes_on_from_the_rows_that_its_first_walk_examined() {
    let mut log = TestLog::new(INDEX_CACHE);
    let mut at = DAY;
    for _ in 0..4 {
        segment(&mut log, at);
        at += 60_000;
    }
    log.open_at(at);
    log.wait(&[at], &[1]);
    let (arrived, go) = (Arc::new(Barrier::new(2)), Arc::new(Barrier::new(2)));
    let asked = Asked {
        keep: pausing(&arrived, &go),
        bounds: Bounds {
            examined: 120,
            ..Bounds::PAGE
        },
        ..Asked::every(NEWEST, Cursor::Newest, 1000)
    };
    let answer = start(&log.reads, &log.snapshots, asked).unwrap();
    arrived.wait();
    log.delete_oldest().unwrap();
    go.wait();
    let page = answer.recv().unwrap().unwrap();
    // The first walk examined the 91 rows that stand before it found the oldest segment gone.
    // The second goes on from them, so the bound of 120 rows ends its page early.
    assert!(page.before.is_some());
    assert!(page.rows.len() < 91, "{}", page.rows.len());
    let standing = standing(&log, page.after);
    assert_eq!(ids(&page), standing[..page.rows.len()]);
}

#[test]
fn a_newer_read_that_starts_again_with_its_bound_spent_is_busy_and_gives_no_empty_page() {
    let mut log = TestLog::new(INDEX_CACHE);
    // Two sealed segments of one frame of ten rows each, and an open one with no row.
    for at in [DAY, DAY + 60_000] {
        log.open_at(at);
        let times: Vec<i64> = (0..10).map(|n| at + n * 1_000).collect();
        log.wait(&times, &[1, 2]);
        log.flush();
    }
    log.open_at(DAY + 120_000);
    // The file of the second goes with its entry still in the catalog. The first walk examines
    // the ten rows of the first segment, then finds the second gone, and the second walk starts
    // with its bound spent: it gives no row and cannot move its cursor.
    let (_, second) = log.sealed[1];
    std::fs::remove_file(log.tree.path().join(second.path())).unwrap();
    let asked = Asked {
        bounds: Bounds {
            examined: 10,
            ..Bounds::PAGE
        },
        ..Asked::every(NEWEST, Cursor::After(0), 1000)
    };
    assert!(matches!(
        read(&log.reads, &log.snapshots, asked),
        Err(ReadError::Busy(Busy::NoProgress))
    ));
    // With room for its rows, the same read gives the rows of the first segment and passes the
    // second over.
    let page = read(
        &log.reads,
        &log.snapshots,
        Asked::every(NEWEST, Cursor::After(0), 1000),
    )
    .unwrap();
    assert_eq!(page.rows.len(), 10);
    assert!(ids(&page).iter().all(|id| *id <= 10));
}

/// The bytes of the blocks of each file under `log/` of the tree of `log`.
fn on_disk(log: &TestLog) -> u64 {
    crate::segment::stat_files(&log.tree, "log")
        .unwrap()
        .iter()
        .map(|(_, stat)| crate::retention::blocks(stat))
        .sum()
}

/// A walk that holds a segment while the prune deletes it keeps its blocks in the account until
/// the walk lets the file go.
#[test]
fn a_walk_that_holds_a_segment_through_its_delete_keeps_its_blocks_in_the_account() {
    const OLDEST: Order = Order {
        sort: Sort::Time,
        direction: crate::cursor::Direction::Ascending,
    };
    let mut log = TestLog::new(INDEX_CACHE);
    let policy = crate::retention::Policy::of(64 << 20, 1 << 20);
    let account = crate::retention::bind(&log.tree, policy).unwrap();
    let mut at = DAY;
    for _ in 0..3 {
        segment(&mut log, at);
        at += 60_000;
    }
    log.open_at(at);
    log.wait(&[at], &[1]);
    let (_, oldest) = log.sealed[0];
    let (_, stat) = crate::segment::stat_files(&log.tree, "log")
        .unwrap()
        .into_iter()
        .find(|(path, _)| *path == oldest.path())
        .unwrap();
    let blocks = crate::retention::blocks(&stat);
    // The walk of the oldest rows first holds the oldest segment at its first row.
    let (arrived, go) = (Arc::new(Barrier::new(2)), Arc::new(Barrier::new(2)));
    let asked = Asked {
        keep: pausing(&arrived, &go),
        ..Asked::every(OLDEST, Cursor::Newest, 1000)
    };
    let answer = start(&log.reads, &log.snapshots, asked).unwrap();
    arrived.wait();
    log.delete_oldest().unwrap();
    let usage = account.usage();
    assert_eq!(usage.held, 1, "{usage:?}");
    assert!(
        usage.bytes >= on_disk(&log) + blocks,
        "the held file keeps its {blocks} bytes: {usage:?}"
    );
    go.wait();
    answer.recv().unwrap().unwrap();
    let usage = account.usage();
    assert_eq!(usage.held, 0, "{usage:?}");
    assert!(usage.bytes >= on_disk(&log), "{usage:?}");
    assert!(usage.bytes < on_disk(&log) + blocks, "{usage:?}");
}
