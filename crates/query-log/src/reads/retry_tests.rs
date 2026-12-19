//! The budgets of a page over its walks: a walk that starts again, after a segment that went or
//! after a page that did not stand, goes on from the rows and the time of the walks before it,
//! and a page walks its snapshots three times at most.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, PoisonError};
use std::time::Duration;

use super::testing::{Chunk, DAY, TestLog};
use super::{Ask, Bounds, Busy, PAGE_WALKS, Page, ReadError, View};
use crate::Filter;
use crate::cursor::{Cursor, Direction, Order, Sort};

const NEWEST: Order = Order {
    sort: Sort::Time,
    direction: Direction::Descending,
};

/// A log of `count` sealed segments of three frames each, and an open segment with no row.
fn sealed(count: usize) -> TestLog {
    let mut log = TestLog::new(crate::index::INDEX_CACHE);
    let mut at = DAY;
    for _ in 0..count {
        log.open_at(at);
        for frame in 0..3 {
            let times: Vec<i64> = (0..10).map(|n| at + frame * 10_000 + n * 1_000).collect();
            log.wait(&times, &[1, 2]);
            log.flush();
        }
        at += 60_000;
    }
    log.open_at(at);
    log
}

/// The files of the sealed segments of `log`, newest first.
fn files_newest_first(log: &TestLog) -> Vec<PathBuf> {
    log.sealed
        .iter()
        .rev()
        .map(|(_, place)| log.tree.path().join(place.path()))
        .collect()
}

/// A page of every row of `log` under `bounds`, through `page_within`. Before each take of a
/// snapshot, `before` runs with the count of the takes so far. `stands` refuses the first `refused`
/// pages. The answer, and the count of the takes.
fn page_of(
    log: &TestLog,
    bounds: Bounds,
    before: impl Fn(usize) + Send + 'static,
    refused: usize,
) -> (Result<Page, ReadError>, usize) {
    let reads = Arc::clone(&log.reads);
    let snapshots = Arc::clone(&log.snapshots);
    let takes = Arc::new(AtomicUsize::new(0));
    let counted = Arc::clone(&takes);
    let answer = log
        .reads
        .run(move |slot| {
            let take = || {
                before(counted.fetch_add(1, Ordering::AcqRel));
                Arc::clone(&snapshots.lock().unwrap_or_else(PoisonError::into_inner))
            };
            let view: &View<'_, Arc<Chunk>> = &|chunk: &Arc<Chunk>| chunk.rows.clone();
            let filter = Filter::default();
            let ask = Ask {
                from: i64::MIN,
                to: i64::MAX,
                order: NEWEST,
                cursor: Cursor::Newest,
                limit: 1000,
                filter: &filter,
            };
            let asked = AtomicUsize::new(0);
            let stands = || asked.fetch_add(1, Ordering::AcqRel) >= refused;
            reads.page_within(slot, &take, view, &ask, bounds, &stands)
        })
        .unwrap()
        .recv_timeout(Duration::from_secs(60))
        .unwrap();
    (answer, takes.load(Ordering::Acquire))
}

/// A segment that goes before the first walk, with no time left in the bounds: the walk finds it
/// gone and stops before a second snapshot, and the read is busy. Break: a walk after a segment
/// that went starts with no look at the bounds.
#[test]
fn a_segment_that_goes_after_the_time_of_the_page_starts_no_walk_again() {
    let log = sealed(2);
    let newest = files_newest_first(&log)[0].clone();
    let bounds = Bounds {
        time: Duration::ZERO,
        ..Bounds::PAGE
    };
    let (answer, takes) = page_of(
        &log,
        bounds,
        move |taken| {
            if taken == 0 {
                std::fs::remove_file(&newest).unwrap();
            }
        },
        0,
    );
    assert!(
        matches!(answer, Err(ReadError::Busy(Busy::NoProgress))),
        "{answer:?}"
    );
    assert_eq!(takes, 1);
}

/// A first page that does not stand, under a bound of five rows with time left: the walk spent the
/// rows, so no second walk starts, and the read is busy. Break: the count of the rows starts again
/// at a second try.
#[test]
fn a_page_that_spent_its_rows_walks_once() {
    let log = sealed(2);
    let bounds = Bounds {
        examined: 5,
        ..Bounds::PAGE
    };
    let (answer, takes) = page_of(&log, bounds, |_| {}, 1);
    assert!(
        matches!(answer, Err(ReadError::Busy(Busy::NoProgress))),
        "{answer:?}"
    );
    assert_eq!(takes, 1);
}

/// A segment goes before each walk, and the first page does not stand: the first walk finds a
/// segment gone and starts again past it, its page is refused, and the second try passes the
/// gone segments over. Three takes, no more. Break: the count of the walks starts again at each
/// try.
#[test]
fn a_page_takes_three_snapshots_at_most() {
    let log = sealed(4);
    let files = files_newest_first(&log);
    let (answer, takes) = page_of(
        &log,
        Bounds::PAGE,
        move |taken| {
            if let Some(file) = files.get(taken) {
                std::fs::remove_file(file).unwrap();
            }
        },
        1,
    );
    assert!(takes <= PAGE_WALKS, "{takes} takes");
    assert!(answer.is_ok(), "{answer:?}");
}

/// The indexes of the segments are in the cache from a first page, so no walk loads one from the
/// disk. A segment goes before the first walk, which finds it gone with no decode. The walk after
/// it starts within the time of the page, and its snapshot then takes past that time: its time
/// counts at its first step of work, so the page gives no row. No break of the mark of a walk
/// after the first fails this alone: the first walk marked its work at the search of the names of
/// the segment that went, so the time counts in the second walk either way. The mark holds the
/// rule for a walk that did no such work.
#[test]
fn the_time_of_a_walk_after_the_first_counts_before_its_first_decode() {
    let log = sealed(3);
    let (warm, _) = page_of(&log, Bounds::PAGE, |_| {}, 0);
    assert_eq!(
        warm.unwrap().rows.len(),
        90,
        "the first page reads every row"
    );
    let newest = files_newest_first(&log)[0].clone();
    let bounds = Bounds {
        time: Duration::from_secs(2),
        ..Bounds::PAGE
    };
    let (answer, takes) = page_of(
        &log,
        bounds,
        move |taken| match taken {
            0 => std::fs::remove_file(&newest).unwrap(),
            _ => std::thread::sleep(Duration::from_secs(3)),
        },
        0,
    );
    assert!(takes <= 2, "{takes} takes");
    assert!(
        !matches!(&answer, Ok(page) if !page.rows.is_empty()),
        "a page of rows past its time: {answer:?}"
    );
}
