//! The reads against snapshots whose last id fell, a snapshot with no open segment, a segment whose
//! head no longer reads, the index of a trailer as a read loads it, and a walk of frames that the
//! budget of its page ends.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::BTreeSet;
use std::sync::Arc;

use super::testing::{Asked, DAY, TestLog, read};
use super::{Bounds, Busy, Published, ReadError};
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

fn ids(page: &Page) -> Vec<i64> {
    page.rows.iter().map(|row| row.id).collect()
}

/// Times a second apart from `at`.
fn seconds(at: i64, count: usize) -> Vec<i64> {
    (0..count).map(|n| at + n as i64 * 1_000).collect()
}

/// Two sealed segments of 20 rows, a frame of the open segment, and 10 rows that wait, whose
/// times overlap.
fn log_with_waiting_rows() -> TestLog {
    let mut log = TestLog::new(INDEX_CACHE);
    log.open_at(DAY);
    log.wait(&seconds(DAY + 10_000, 20), &[1]);
    log.flush();
    log.open_at(DAY + 60_000);
    log.wait(&seconds(DAY + 5_000, 20), &[2]);
    log.flush();
    log.open_at(DAY + 120_000);
    log.wait(&seconds(DAY + 15_000, 10), &[3]);
    log.flush();
    log.wait(&seconds(DAY + 12_500, 10), &[4]);
    log
}

/// The rows of `log` newest first.
fn newest_first(log: &TestLog) -> Vec<i64> {
    let mut rows: Vec<(i64, i64)> = log
        .rows
        .iter()
        .map(|(id, row)| (row.at, *id as i64))
        .collect();
    rows.sort_unstable();
    rows.reverse();
    rows.into_iter().map(|(_, id)| id).collect()
}

#[test]
fn a_walk_newest_first_goes_on_with_no_row_twice_after_the_last_id_fell() {
    let mut log = log_with_waiting_rows();
    let first = read(
        &log.reads,
        &log.snapshots,
        Asked::every(NEWEST, Cursor::Newest, 5),
    )
    .unwrap();
    let mut cursor = first.before.unwrap();
    assert_eq!(cursor.ceiling, 60);
    let mut given = ids(&first);
    // The frame of the rows that wait is lost: the last id of the snapshot falls to 50.
    log.lose_chunk();
    loop {
        let page = read(
            &log.reads,
            &log.snapshots,
            Asked::every(NEWEST, Cursor::Before(cursor), 7),
        )
        .unwrap();
        assert_eq!(page.after, 60, "the walk keeps its ceiling");
        given.extend(ids(&page));
        match page.before {
            Some(before) => cursor = before,
            None => break,
        }
    }
    let once: BTreeSet<i64> = given.iter().copied().collect();
    assert_eq!(once.len(), given.len(), "no row twice: {given:?}");
    // The first page gave rows that went since; every row that stands comes once, in order.
    let standing: Vec<i64> = given
        .iter()
        .copied()
        .filter(|id| log.rows.contains_key(&(*id as u64)))
        .collect();
    assert_eq!(standing, newest_first(&log));
}

#[test]
fn a_newer_read_holds_its_cursor_after_the_last_id_fell_and_gives_the_new_rows_once() {
    let mut log = log_with_waiting_rows();
    let page = read(
        &log.reads,
        &log.snapshots,
        Asked::every(NEWEST, Cursor::After(0), 1000),
    )
    .unwrap();
    assert_eq!((page.after, page.rows.len()), (60, 60));
    log.lose_chunk();
    let page = read(
        &log.reads,
        &log.snapshots,
        Asked::every(NEWEST, Cursor::After(60), 1000),
    )
    .unwrap();
    assert!(page.rows.is_empty(), "no row again: {:?}", ids(&page));
    assert_eq!(page.after, 60);
    assert!(page.caught_up);
    log.wait(&seconds(DAY + 1_000, 5), &[5]);
    let page = read(
        &log.reads,
        &log.snapshots,
        Asked::every(NEWEST, Cursor::After(60), 1000),
    )
    .unwrap();
    assert_eq!(ids(&page), [65, 64, 63, 62, 61]);
    // A cursor past every id that the log gave is of another log: the read starts again.
    let page = read(
        &log.reads,
        &log.snapshots,
        Asked::every(NEWEST, Cursor::After(66), 1000),
    )
    .unwrap();
    assert_eq!(page.rows.len(), 55);
}

#[test]
fn a_newer_read_of_a_snapshot_with_no_open_segment_passes_no_row_that_waits() {
    let mut log = TestLog::new(INDEX_CACHE);
    log.open_at(DAY);
    log.wait(&seconds(DAY, 10), &[1]);
    log.flush();
    log.open_at(DAY + 60_000);
    log.wait(&seconds(DAY + 60_000, 10), &[2]);
    // The snapshot of a read: no open segment holds a row yet, and rows 11 to 20 wait.
    let held = {
        let snapshot = log.snapshots.lock().unwrap();
        Arc::new(Published {
            open: None,
            frames: Vec::new(),
            names: None,
            synced: snapshot.synced,
            chunks: snapshot.chunks.clone(),
            issued: snapshot.issued,
        })
    };
    // The writer then writes them and seals their segment, while the read still holds that
    // snapshot.
    log.flush();
    log.open_at(DAY + 120_000);
    *log.snapshots.lock().unwrap() = held;
    let mut after = 0;
    let mut given = Vec::new();
    for _ in 0..10 {
        let page = read(
            &log.reads,
            &log.snapshots,
            Asked {
                // The bound ends a page that read both frames before it reads the chunk.
                bounds: Bounds {
                    examined: 20,
                    ..Bounds::PAGE
                },
                ..Asked::every(NEWEST, Cursor::After(after), 1000)
            },
        )
        .unwrap();
        given.extend(ids(&page));
        after = page.after;
        if page.caught_up {
            break;
        }
    }
    given.sort_unstable();
    assert_eq!(given, (1..=20).collect::<Vec<_>>());
}

#[test]
fn a_segment_whose_head_no_longer_reads_counts_its_rows_as_unreadable_and_is_passed_over() {
    let mut log = TestLog::new(INDEX_CACHE);
    for segment in 0..3 {
        log.open_at(DAY + segment * 60_000);
        log.wait(&seconds(DAY + segment * 60_000, 30), &[1]);
        log.flush();
    }
    log.open_at(DAY + 200_000);
    let (_, place) = log.sealed[0];
    let path = log.tree.path().join(place.path());
    let mut bytes = std::fs::read(&path).unwrap();
    // A byte of the head goes bad: its CRC no longer holds.
    bytes[40] ^= 0xff;
    std::fs::write(&path, bytes).unwrap();
    for cursor in [Cursor::Newest, Cursor::After(0)] {
        let page = read(
            &log.reads,
            &log.snapshots,
            Asked::every(NEWEST, cursor, 1000),
        )
        .unwrap();
        assert_eq!(page.rows.len(), 60, "{cursor:?}");
        assert!(ids(&page).iter().all(|id| *id > 30));
        assert_eq!(page.unreadable, 30, "{cursor:?}");
    }
}

#[test]
fn the_index_that_a_read_loads_from_a_trailer_is_the_index_of_the_seal() {
    let mut log = TestLog::new(INDEX_CACHE);
    log.open_at(DAY);
    for frame in 0..40 {
        log.wait(&seconds(DAY + frame * 10_000, 5), &[1]);
        log.flush();
    }
    log.open_at(DAY + 500_000);
    log.stop();
    let (number, place) = log.sealed[0];
    let reading = crate::segment::Reading::open(&log.tree, &place.path())
        .unwrap()
        .unwrap();
    let head = crate::segment::first(&reading).unwrap();
    let crate::segment::Footing::Valid(footer) = crate::segment::footing(&reading).unwrap() else {
        panic!("a sealed segment has a footer");
    };
    let loaded = super::trailer::sealed_index(&reading, footer, head)
        .unwrap()
        .unwrap()
        .entries;
    let started = crate::segment::start(
        &log.tree,
        &crate::segment::Start {
            store: [7; 16],
            now: DAY + 600_000,
            covered: None,
            size_bound: crate::segment::segment_bytes(1024),
            bound: crate::frame::HeadBound::Unknown,
        },
    )
    .unwrap();
    let known = started
        .segments
        .iter()
        .find(|known| known.number == Some(number))
        .unwrap();
    assert_eq!(known.shape, crate::segment::Shape::Sealed);
    assert_eq!(loaded.len(), 41, "the head and 40 frames");
    let rows: u64 = loaded.iter().map(|entry| u64::from(entry.rows)).sum();
    assert_eq!(rows, known.rows);
    // A part that no longer reads: the read gives no index from the trailer.
    let mut bytes = std::fs::read(log.tree.path().join(place.path())).unwrap();
    let at = usize::try_from(footer.offset).unwrap() + 40;
    bytes[at] ^= 0xff;
    std::fs::write(log.tree.path().join(place.path()), bytes).unwrap();
    let reading = crate::segment::Reading::open(&log.tree, &place.path())
        .unwrap()
        .unwrap();
    assert!(
        super::trailer::sealed_index(&reading, footer, head)
            .unwrap()
            .is_none()
    );
}

/// A log whose first segment has a footer that no longer reads, so a read gives its index from a
/// walk of its frames: `frames` frames of 10 rows, and an empty open segment after it.
fn broken_footer(frames: i64) -> TestLog {
    let mut log = TestLog::new(INDEX_CACHE);
    log.open_at(DAY);
    for frame in 0..frames {
        log.wait(&seconds(DAY + frame * 20_000, 10), &[1]);
        log.flush();
    }
    log.open_at(DAY + frames * 20_000 + 100_000);
    let (_, place) = log.sealed[0];
    let path = log.tree.path().join(place.path());
    let mut bytes = std::fs::read(&path).unwrap();
    let end = bytes.len();
    bytes[end - 20] ^= 0xff;
    std::fs::write(&path, bytes).unwrap();
    log
}

#[test]
fn a_walk_of_frames_that_the_time_of_its_page_ends_gives_no_index_and_passes_no_row() {
    let log = broken_footer(3);
    // No time at all: the walk stops after its first frame.
    let small = Bounds {
        time: std::time::Duration::ZERO,
        ..Bounds::PAGE
    };
    let page = read(
        &log.reads,
        &log.snapshots,
        Asked {
            bounds: small,
            ..Asked::every(NEWEST, Cursor::Newest, 1000)
        },
    )
    .unwrap();
    assert!(page.rows.is_empty());
    assert_eq!(log.reads.cache().len(), 0, "no part of an index is kept");
    let before = page.before.unwrap();
    assert!(matches!(
        read(
            &log.reads,
            &log.snapshots,
            Asked {
                bounds: small,
                ..Asked::every(NEWEST, Cursor::Before(before), 1000)
            },
        ),
        Err(ReadError::Busy(Busy::NoProgress))
    ));
    // A newer read that gave no row and did not move is busy, so its caller waits.
    assert!(matches!(
        read(
            &log.reads,
            &log.snapshots,
            Asked {
                bounds: small,
                ..Asked::every(NEWEST, Cursor::After(0), 1000)
            },
        ),
        Err(ReadError::Busy(Busy::NoProgress))
    ));
    // The page of the bounds of a page reads it whole, from the cursor of the first.
    let page = read(
        &log.reads,
        &log.snapshots,
        Asked::every(NEWEST, Cursor::Before(before), 1000),
    )
    .unwrap();
    assert_eq!(page.rows.len(), 30);
    assert_eq!(log.reads.cache().len(), 1);
}

#[test]
fn a_walk_of_frames_with_more_rows_than_the_bound_of_a_page_is_cached_and_read_whole() {
    let log = broken_footer(8);
    let small = Bounds {
        examined: 25,
        ..Bounds::PAGE
    };
    let mut given = Vec::new();
    let mut cursor = Cursor::Newest;
    for pages in 0.. {
        assert!(pages < 100, "the walk ends");
        let page = read(
            &log.reads,
            &log.snapshots,
            Asked {
                bounds: small,
                ..Asked::every(NEWEST, cursor, 7)
            },
        )
        .unwrap();
        given.extend(ids(&page));
        match page.before {
            Some(before) => cursor = Cursor::Before(before),
            None => break,
        }
    }
    assert_eq!(given, newest_first(&log), "each row once, in order");
    assert_eq!(
        log.reads.cache().len(),
        1,
        "the index of the walk is cached"
    );
    let mut given = Vec::new();
    let mut after = 0;
    for pages in 0.. {
        assert!(pages < 100, "the walk ends");
        let page = read(
            &log.reads,
            &log.snapshots,
            Asked {
                bounds: small,
                ..Asked::every(NEWEST, Cursor::After(after), 7)
            },
        )
        .unwrap();
        given.extend(ids(&page));
        after = page.after;
        if page.caught_up {
            break;
        }
    }
    given.sort_unstable();
    assert_eq!(given, (1..=80).collect::<Vec<_>>(), "each row once");
}

#[test]
fn a_head_that_stops_reading_after_its_index_is_cached_counts_its_frames_as_unreadable() {
    let mut log = TestLog::new(INDEX_CACHE);
    for segment in 0..3 {
        log.open_at(DAY + segment * 60_000);
        for frame in 0..3 {
            log.wait(&seconds(DAY + segment * 60_000 + frame * 10_000, 10), &[1]);
            log.flush();
        }
    }
    log.open_at(DAY + 200_000);
    let every = |cursor| Asked::every(NEWEST, cursor, 1000);
    let page = read(&log.reads, &log.snapshots, every(Cursor::Newest)).unwrap();
    assert_eq!((page.rows.len(), page.unreadable), (90, 0));
    assert_eq!(log.reads.cache().len(), 3);
    let (_, place) = log.sealed[0];
    let path = log.tree.path().join(place.path());
    let mut bytes = std::fs::read(&path).unwrap();
    bytes[40] ^= 0xff;
    std::fs::write(&path, bytes).unwrap();
    for order in [NEWEST, OLDEST] {
        for cursor in [Cursor::Newest, Cursor::After(0)] {
            let page = read(
                &log.reads,
                &log.snapshots,
                Asked::every(order, cursor, 1000),
            )
            .unwrap();
            assert_eq!(page.rows.len(), 60, "{order:?} {cursor:?}");
            assert!(ids(&page).iter().all(|id| *id > 30));
            assert_eq!(page.unreadable, 30, "{order:?} {cursor:?}");
        }
    }
}
