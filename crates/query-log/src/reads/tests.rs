//! The pages of the reads at their edges: the order across sealed segments, the open segment and
//! the rows that wait, the cursors, a filtered page with no row at the edge that it reached, the
//! answer of no progress, and the refusals.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::Arc;

use super::testing::{Asked, DAY, Keep, TestLog, client_of, read};
use super::{Bounds, Busy, ReadError};
use crate::cursor::{Cursor, Direction, Order, Page, Sort};
use crate::index::INDEX_CACHE;

const NEWEST: Order = Order {
    sort: Sort::Time,
    direction: Direction::Descending,
};

const OLDEST: Order = Order {
    sort: Sort::Time,
    direction: Direction::Ascending,
};

/// The ids of a page.
fn ids(page: &Page) -> Vec<i64> {
    page.rows.iter().map(|row| row.id).collect()
}

/// Times a second apart from `at`.
fn seconds(at: i64, count: usize) -> Vec<i64> {
    (0..count).map(|n| at + n as i64 * 1_000).collect()
}

/// A log of two sealed segments, a frame of the open segment, and rows that wait, whose times
/// overlap across all four after a step of the clock back.
fn overlapping() -> TestLog {
    let mut log = TestLog::new(INDEX_CACHE);
    log.open_at(DAY);
    log.wait(&seconds(DAY + 10_000, 20), &[1, 2]);
    log.flush();
    log.open_at(DAY + 60_000);
    // The clock stepped back by 5 seconds.
    log.wait(&seconds(DAY + 5_000, 20), &[3]);
    log.flush();
    log.open_at(DAY + 120_000);
    log.wait(&seconds(DAY + 15_000, 10), &[1]);
    log.flush();
    log.wait(&seconds(DAY + 12_500, 10), &[2]);
    log
}

/// Every row of `log` in the order of `order`.
fn expected(log: &TestLog, order: Order) -> Vec<i64> {
    let mut rows: Vec<(i64, i64)> = log
        .rows
        .iter()
        .map(|(id, row)| (row.at, *id as i64))
        .collect();
    rows.sort_unstable();
    if order.direction == Direction::Descending {
        rows.reverse();
    }
    rows.into_iter().map(|(_, id)| id).collect()
}

/// Every page of a walk from its first, and the pages it took.
fn walk(log: &TestLog, mut asked: Asked) -> (Vec<i64>, usize) {
    let mut given = Vec::new();
    let mut pages = 0;
    loop {
        let page = read(&log.reads, &log.snapshots, asked.clone()).unwrap();
        pages += 1;
        given.extend(ids(&page));
        match page.before {
            Some(before) => asked.cursor = Cursor::Before(before),
            None => return (given, pages),
        }
        assert!(pages < 10_000, "the walk ends");
    }
}

/// Every page of a walk, where a page that is busy for want of progress is asked again under the
/// bound of a page, as a caller asks a narrower range.
fn walk_retrying(log: &TestLog, mut asked: Asked) -> Vec<i64> {
    let mut given = Vec::new();
    for _ in 0..10_000 {
        let page = match read(&log.reads, &log.snapshots, asked.clone()) {
            Ok(page) => page,
            Err(ReadError::Busy(Busy::NoProgress)) => read(
                &log.reads,
                &log.snapshots,
                Asked {
                    bounds: Bounds::PAGE,
                    ..asked.clone()
                },
            )
            .unwrap(),
            Err(error) => panic!("{error}"),
        };
        given.extend(ids(&page));
        match page.before {
            Some(before) => asked.cursor = Cursor::Before(before),
            None => return given,
        }
    }
    panic!("the walk ends")
}

#[test]
fn a_page_merges_sealed_segments_the_open_one_and_the_rows_that_wait_in_order() {
    let log = overlapping();
    for order in [NEWEST, OLDEST] {
        let page = read(
            &log.reads,
            &log.snapshots,
            Asked::every(order, Cursor::Newest, 1000),
        )
        .unwrap();
        assert_eq!(ids(&page), expected(&log, order), "{order:?}");
        assert_eq!(page.before, None);
        assert_eq!(page.after, log.newest() as i64);
        assert!(page.caught_up);
        let at: Vec<i64> = page.rows.iter().map(|row| row.row.at).collect();
        assert_eq!(at.len(), 60);
        assert!(page.rows.iter().all(|row| row.row.name.is_some()));
    }
}

#[test]
fn a_walk_of_small_pages_gives_each_row_once_in_both_orders() {
    let log = overlapping();
    for order in [NEWEST, OLDEST] {
        for limit in [1, 3, 7] {
            let (given, pages) = walk(&log, Asked::every(order, Cursor::Newest, limit));
            assert_eq!(given, expected(&log, order), "{order:?} {limit}");
            assert!(pages >= 60 / limit);
        }
    }
}

#[test]
fn a_walk_under_a_bound_of_one_frame_a_page_gives_each_row_once() {
    let log = overlapping();
    for order in [NEWEST, OLDEST] {
        for bounds in [
            Bounds {
                examined: 1,
                ..Bounds::PAGE
            },
            Bounds {
                time: std::time::Duration::ZERO,
                ..Bounds::PAGE
            },
        ] {
            let asked = Asked {
                bounds,
                ..Asked::every(order, Cursor::Newest, 1000)
            };
            let given = walk_retrying(&log, asked);
            assert_eq!(given, expected(&log, order), "{order:?} {bounds:?}");
        }
    }
}

/// Two frames: the first `older` by its times, the second newer, and one row of client 9 at the
/// edge where the first page stops. `newest_first` puts the newer ids in the frame of the older
/// times, so the row at the edge holds the last id of the log.
fn edge(newest_first: bool) -> (TestLog, i64) {
    let mut log = TestLog::new(INDEX_CACHE);
    log.open_at(DAY);
    let (first, second) = match newest_first {
        // Ids 1 to 100 at 1,001 to 1,100 s; ids 101 to 200 at 901 to 1,000 s.
        true => (DAY + 1_001_000, DAY + 901_000),
        // Ids 1 to 100 at 1,000 to 1,099 s; ids 101 to 200 at 900 to 999 s.
        false => (DAY + 1_000_000, DAY + 900_000),
    };
    log.wait(&seconds(first, 100), &[1]);
    log.flush();
    log.wait(&seconds(second, 100), &[1]);
    log.flush();
    log.seal();
    let edge_id = match newest_first {
        true => 200,
        false => 1,
    };
    // The row at the edge: the largest time of the second frame newest first, the least of the
    // first oldest first.
    let at = log.rows[&edge_id].at;
    (log, at)
}

#[test]
fn a_filtered_page_with_no_row_never_passes_a_row_at_its_edge() {
    for (order, newest_first, edge_id) in [(NEWEST, true, 200i64), (OLDEST, false, 1)] {
        let (log, at) = edge(newest_first);
        let keep: Keep = Arc::new(move |row| row.id as i64 == edge_id);
        let asked = Asked {
            keep,
            bounds: Bounds {
                examined: 100,
                ..Bounds::PAGE
            },
            ..Asked::every(order, Cursor::Newest, 10)
        };
        let first = read(&log.reads, &log.snapshots, asked.clone()).unwrap();
        assert!(first.rows.is_empty(), "{order:?}");
        let before = first.before.expect("a cursor past what the page read");
        assert_eq!(before.at, at, "{order:?}: the cursor stops at the edge");
        let id = match order.direction {
            Direction::Descending => 201,
            Direction::Ascending => 0,
        };
        assert_eq!(before.id, id, "{order:?}");
        let second = read(
            &log.reads,
            &log.snapshots,
            Asked {
                cursor: Cursor::Before(before),
                ..asked
            },
        )
        .unwrap();
        assert_eq!(ids(&second), [edge_id], "{order:?}: the row at the edge");
        assert_eq!(second.before, None);
    }
}

#[test]
fn a_page_that_certifies_no_row_and_cannot_move_is_busy() {
    let mut log = TestLog::new(INDEX_CACHE);
    log.open_at(DAY);
    // Two frames whose rows run over the same seconds, interleaved by time.
    let times: Vec<i64> = (0..50).map(|n| DAY + n * 2_000).collect();
    log.wait(&times, &[1]);
    log.flush();
    let times: Vec<i64> = (0..50).map(|n| DAY + 1_000 + n * 2_000).collect();
    log.wait(&times, &[1]);
    log.flush();
    let keep: Keep = Arc::new(|_| false);
    let asked = Asked {
        keep: Arc::clone(&keep),
        bounds: Bounds {
            examined: 50,
            ..Bounds::PAGE
        },
        ..Asked::every(NEWEST, Cursor::Newest, 10)
    };
    let first = read(&log.reads, &log.snapshots, asked.clone()).unwrap();
    let before = first
        .before
        .expect("the first page moves to the largest time left");
    // The second frame read whole and matched nothing, so the largest time left is the first one's.
    assert_eq!(before.at, DAY + 98_000);
    let again = Asked {
        cursor: Cursor::Before(before),
        ..asked.clone()
    };
    match read(&log.reads, &log.snapshots, again.clone()) {
        Err(ReadError::Busy(Busy::NoProgress)) => {}
        other => panic!("{other:?}"),
    }
    // The same page under the bound of a page reads both frames, and ends the walk.
    let whole = read(
        &log.reads,
        &log.snapshots,
        Asked {
            bounds: Bounds::PAGE,
            ..again
        },
    )
    .unwrap();
    assert!(whole.rows.is_empty());
    assert_eq!(whole.before, None);
}

#[test]
fn a_newer_read_gives_the_rows_past_its_id_in_order_and_starts_again_past_the_log() {
    let mut log = overlapping();
    for order in [NEWEST, OLDEST] {
        let page = read(
            &log.reads,
            &log.snapshots,
            Asked::every(order, Cursor::After(25), 10),
        )
        .unwrap();
        let mut got = ids(&page);
        got.sort_unstable();
        assert_eq!(got, (26..=35).collect::<Vec<_>>(), "{order:?}");
        assert_eq!(page.after, 35);
        assert!(!page.caught_up);
        assert_eq!(page.before, None);
    }
    let page = read(
        &log.reads,
        &log.snapshots,
        Asked::every(NEWEST, Cursor::After(55), 10),
    )
    .unwrap();
    assert_eq!(page.after, 60);
    assert!(page.caught_up);
    // A cursor past the last id is of another log.
    let page = read(
        &log.reads,
        &log.snapshots,
        Asked::every(OLDEST, Cursor::After(1_000), 5),
    )
    .unwrap();
    assert_eq!(ids(&page).len(), 5);
    assert_eq!(page.after, 5);
    log.wait(&[DAY], &[1]);
    let page = read(
        &log.reads,
        &log.snapshots,
        Asked::every(OLDEST, Cursor::After(60), 5),
    )
    .unwrap();
    assert_eq!(ids(&page), [61]);
}

#[test]
fn a_cursor_of_another_order_is_refused_and_a_sort_by_time_taken_answers() {
    let log = overlapping();
    let first = read(
        &log.reads,
        &log.snapshots,
        Asked::every(NEWEST, Cursor::Newest, 5),
    )
    .unwrap();
    let before = first.before.unwrap();
    assert!(matches!(
        read(
            &log.reads,
            &log.snapshots,
            Asked::every(OLDEST, Cursor::Before(before), 5)
        ),
        Err(ReadError::Refused(_))
    ));
    let slowest = read(
        &log.reads,
        &log.snapshots,
        Asked::every(
            Order {
                sort: Sort::Duration,
                direction: Direction::Descending,
            },
            Cursor::Newest,
            5,
        ),
    )
    .unwrap();
    assert_eq!(slowest.rows.len(), 5);
}

#[test]
fn a_page_holds_the_ceiling_of_its_walk_and_a_ceiling_past_the_log_starts_again() {
    let mut log = overlapping();
    let first = read(
        &log.reads,
        &log.snapshots,
        Asked::every(NEWEST, Cursor::Newest, 5),
    )
    .unwrap();
    let before = first.before.unwrap();
    assert_eq!(before.ceiling, 60);
    // New rows past the ceiling, older than every row of the walk after a step of the clock back,
    // in one frame with rows of the walk: the walk holds none of them.
    log.wait(&seconds(DAY + 1_000, 5), &[4]);
    log.flush();
    let next = read(
        &log.reads,
        &log.snapshots,
        Asked::every(NEWEST, Cursor::Before(before), 1000),
    )
    .unwrap();
    assert!(ids(&next).iter().all(|id| *id <= 60));
    assert_eq!(next.rows.len(), 55);
    assert!(!next.caught_up);
    let foreign = crate::cursor::Position {
        ceiling: 10_000,
        ..before
    };
    let again = read(
        &log.reads,
        &log.snapshots,
        Asked::every(NEWEST, Cursor::Before(foreign), 1000),
    )
    .unwrap();
    assert_eq!(again.rows.len(), 65);
}

#[test]
fn a_range_and_a_filter_keep_their_rows_alone() {
    let log = overlapping();
    let keep: Keep = Arc::new(|row| client_of(row) == Some(1));
    let (from, to) = (DAY + 12_000, DAY + 20_000);
    let asked = Asked {
        from,
        to,
        keep,
        ..Asked::every(OLDEST, Cursor::Newest, 2)
    };
    let (given, _) = walk(&log, asked);
    let mut want: Vec<(i64, i64)> = log
        .rows
        .iter()
        .filter(|(_, row)| row.client == 1 && (from..=to).contains(&row.at))
        .map(|(id, row)| (row.at, *id as i64))
        .collect();
    want.sort_unstable();
    assert!(!want.is_empty());
    assert_eq!(given, want.iter().map(|(_, id)| *id).collect::<Vec<_>>());
}

#[test]
fn a_page_stops_at_the_bound_of_the_entries_of_its_frames() {
    let mut log = TestLog::new(INDEX_CACHE);
    // Two sealed segments of three frames each, over the same seconds.
    for segment in 0..2 {
        log.open_at(DAY + segment * 1_000);
        for frame in 0..3 {
            log.wait(&seconds(DAY + frame * 10_000 + segment * 500, 10), &[1]);
            log.flush();
        }
    }
    log.seal();
    log.open_at(DAY + 100_000);
    let asked = Asked {
        bounds: Bounds {
            entries: 3,
            ..Bounds::PAGE
        },
        ..Asked::every(NEWEST, Cursor::Newest, 1000)
    };
    let page = read(&log.reads, &log.snapshots, asked.clone()).unwrap();
    assert!(
        page.rows.len() < 60,
        "the second segment waits for the next page"
    );
    assert!(page.before.is_some());
    assert_eq!(walk_retrying(&log, asked), expected(&log, NEWEST));
}

#[test]
fn a_frame_that_no_longer_reads_counts_as_unreadable() {
    let mut log = TestLog::new(INDEX_CACHE);
    log.open_at(DAY);
    log.wait(&seconds(DAY, 10), &[1]);
    log.flush();
    log.wait(&seconds(DAY + 20_000, 10), &[1]);
    log.flush();
    log.seal();
    let (_, place) = log.sealed[0];
    // A byte of the body of the first frame of rows goes bad on the disk.
    let path = log.tree.path().join(place.path());
    let mut bytes = std::fs::read(&path).unwrap();
    let head = crate::frame::Header::parse(&bytes).unwrap().frame_len();
    bytes[head + 120] ^= 0xff;
    std::fs::write(&path, bytes).unwrap();
    let page = read(
        &log.reads,
        &log.snapshots,
        Asked::every(NEWEST, Cursor::Newest, 1000),
    )
    .unwrap();
    assert_eq!(ids(&page), (11..=20).rev().collect::<Vec<_>>());
    assert_eq!(page.unreadable, 10);
}

#[test]
fn a_fifth_read_finds_no_thread_free() {
    let log = overlapping();
    let (release, wait) = std::sync::mpsc::channel::<()>();
    let wait = Arc::new(std::sync::Mutex::new(wait));
    let mut held = Vec::new();
    let (started, starts) = std::sync::mpsc::channel::<()>();
    for _ in 0..super::READ_THREADS {
        let wait = Arc::clone(&wait);
        let started = started.clone();
        held.push(
            log.reads
                .run(move |_| {
                    started.send(()).unwrap();
                    wait.lock().unwrap().recv().unwrap();
                })
                .unwrap(),
        );
    }
    for _ in 0..super::READ_THREADS {
        starts.recv().unwrap();
    }
    match read(
        &log.reads,
        &log.snapshots,
        Asked::every(NEWEST, Cursor::Newest, 5),
    ) {
        Err(ReadError::Busy(Busy::Threads)) => {}
        other => panic!("{other:?}"),
    }
    // The jobs share one queue of releases: any job can take any release.
    for _ in 0..super::READ_THREADS {
        release.send(()).unwrap();
    }
    for answer in held {
        answer.recv().unwrap();
    }
    read_once_free(&log);
}

/// A read of `log`, which finds a thread free: each thread is free before its answer goes out.
fn read_once_free(log: &TestLog) {
    let page = read(
        &log.reads,
        &log.snapshots,
        Asked::every(NEWEST, Cursor::Newest, 5),
    );
    assert!(page.is_ok(), "{page:?}");
}

#[test]
fn a_read_that_panics_frees_its_thread() {
    let log = overlapping();
    for _ in 0..super::READ_THREADS + 1 {
        let answer = log.reads.run(|_| panic!("a read of the test panics"));
        assert!(answer.unwrap().recv().is_err());
    }
    read_once_free(&log);
}

#[test]
fn a_page_under_a_bound_of_rows_or_of_time_gives_its_certified_rows_alone() {
    let log = overlapping();
    for bounds in [
        Bounds {
            examined: 1,
            ..Bounds::PAGE
        },
        Bounds {
            time: std::time::Duration::ZERO,
            ..Bounds::PAGE
        },
    ] {
        let page = read(
            &log.reads,
            &log.snapshots,
            Asked {
                bounds,
                ..Asked::every(NEWEST, Cursor::Newest, 1000)
            },
        )
        .unwrap();
        assert!(!page.rows.is_empty() && page.rows.len() < 20, "{bounds:?}");
        let want = expected(&log, NEWEST);
        assert_eq!(ids(&page), want[..page.rows.len()], "{bounds:?}");
        let before = page.before.unwrap();
        assert_eq!(before.id, *ids(&page).last().unwrap());
    }
}

#[test]
fn a_row_that_a_chunk_and_a_frame_both_hold_comes_once() {
    let mut log = TestLog::new(INDEX_CACHE);
    log.open_at(DAY);
    log.wait(&seconds(DAY, 10), &[1]);
    let stale = Arc::clone(&log.snapshots.lock().unwrap().chunks[0]);
    log.flush();
    log.wait(&seconds(DAY + 30_000, 5), &[2]);
    // A snapshot whose one chunk still holds three rows of a synced frame, which the swap of a
    // writer never publishes: the rows at or below the synced id are read from the disk alone.
    {
        let mut snapshot = log.snapshots.lock().unwrap();
        let mut rows = stale.rows[7..].to_vec();
        rows.extend(snapshot.chunks[0].rows.iter().cloned());
        *snapshot = Arc::new(super::Published {
            open: snapshot.open,
            frames: snapshot.frames.clone(),
            names: snapshot.names.clone(),
            synced: snapshot.synced,
            chunks: vec![Arc::new(super::testing::Chunk { rows })],
            issued: snapshot.issued,
        });
    }
    for order in [NEWEST, OLDEST] {
        let page = read(
            &log.reads,
            &log.snapshots,
            Asked::every(order, Cursor::Newest, 1000),
        )
        .unwrap();
        assert_eq!(ids(&page), expected(&log, order), "{order:?}");
        let page = read(
            &log.reads,
            &log.snapshots,
            Asked::every(order, Cursor::After(0), 1000),
        )
        .unwrap();
        assert_eq!(ids(&page), expected(&log, order), "{order:?}");
    }
}

#[test]
fn a_sealed_segment_whose_trailer_no_longer_reads_is_read_by_its_frames() {
    let mut log = TestLog::new(INDEX_CACHE);
    log.open_at(DAY);
    for frame in 0..3 {
        log.wait(&seconds(DAY + frame * 20_000, 10), &[1]);
        log.flush();
    }
    log.open_at(DAY + 100_000);
    let (_, place) = log.sealed[0];
    let path = log.tree.path().join(place.path());
    let mut bytes = std::fs::read(&path).unwrap();
    let end = bytes.len();
    // The footer goes bad: its CRC no longer holds.
    bytes[end - 20] ^= 0xff;
    std::fs::write(&path, bytes).unwrap();
    for order in [NEWEST, OLDEST] {
        let page = read(
            &log.reads,
            &log.snapshots,
            Asked::every(order, Cursor::Newest, 1000),
        )
        .unwrap();
        assert_eq!(ids(&page), expected(&log, order), "{order:?}");
        assert_eq!(page.unreadable, 0);
    }
}

#[test]
fn the_catalog_of_a_start_reads_every_row_of_the_log() {
    let mut log = TestLog::new(INDEX_CACHE);
    for segment in 0..3 {
        log.open_at(DAY + segment * 60_000);
        for frame in 0..2 {
            log.wait(&seconds(DAY + frame * 30_000 + segment * 7_000, 10), &[1]);
            log.flush();
        }
    }
    log.stop();
    let started = crate::segment::start(
        &log.tree,
        &crate::segment::Start {
            store: [7; 16],
            now: DAY + 300_000,
            covered: None,
            size_bound: crate::segment::segment_bytes(1024),
            bound: crate::frame::HeadBound::Unknown,
        },
    )
    .unwrap();
    assert_eq!(started.segments.len(), 2);
    let reads = Arc::new(super::Reads::new(
        Arc::clone(&log.tree),
        crate::index::Catalog::of_start(&started),
    ));
    assert_eq!(reads.catalog().len(), 2);
    let snapshots = Arc::new(std::sync::Mutex::new(Arc::new(super::Published {
        open: Some(started.open.number()),
        frames: vec![Arc::from(started.open.entries().to_vec())],
        names: None,
        synced: started.report.last_id,
        chunks: Vec::new(),
        issued: started.report.last_id.unwrap_or(0),
    })));
    for order in [NEWEST, OLDEST] {
        let page = read(
            &reads,
            &snapshots,
            Asked::every(order, Cursor::Newest, 1000),
        )
        .unwrap();
        assert_eq!(ids(&page), expected(&log, order), "{order:?}");
    }
}
