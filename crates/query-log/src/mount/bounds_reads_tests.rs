//! The bounds of the memory of a page of the log at their real limits, with their degraded
//! results: the frames that a page holds decoded at once, and the entries of the frames of the
//! segments that it opened.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use crate::cursor::{Cursor, Direction, Order, Sort};
use crate::frame::Body;
use crate::index::INDEX_CACHE;
use crate::reads::testing::{Asked, DAY, TestLog, read, row};
use crate::reads::{Busy, Published, ReadError};
use crate::segment::{OpenSegment, Place, Rule, Sealed, segment_bytes};

const NEWEST: Order = Order {
    sort: Sort::Time,
    direction: Direction::Descending,
};

/// Each id of `log` once, newest first by its time and then by its id.
fn every(log: &TestLog) -> Vec<i64> {
    let mut rows: Vec<(i64, i64)> = log
        .rows
        .iter()
        .map(|(id, row)| (row.at, i64::try_from(*id).unwrap()))
        .collect();
    rows.sort_unstable();
    rows.into_iter().rev().map(|(_, id)| id).collect()
}

/// Three sealed segments of one frame each and a frame of the open segment, their times
/// interleaved, so a page needs four frames at once: it holds two decoded, puts the oldest back
/// at the third, and decodes it again. Each row comes once, and the count of the rows decoded is
/// that of two frames held. Break: a page that holds one frame, three or four.
#[test]
fn a_page_holds_two_frames_decoded_and_decodes_a_frame_put_back_again() {
    let mut log = TestLog::new(INDEX_CACHE);
    for segment in 0..4_i64 {
        log.open_at(DAY + segment * 100_000);
        let times: Vec<i64> = (0..50).map(|n| DAY + 1_000 * (4 * n + segment)).collect();
        log.wait(&times, &[1]);
        log.flush();
    }
    let decoded = Arc::new(AtomicUsize::new(0));
    let counted = Arc::clone(&decoded);
    let asked = Asked {
        keep: Arc::new(move |_| {
            counted.fetch_add(1, Ordering::Relaxed);
            true
        }),
        ..Asked::every(NEWEST, Cursor::Newest, 1_000)
    };
    let page = read(&log.reads, &log.snapshots, asked).unwrap();
    let ids: Vec<i64> = page.rows.iter().map(|row| row.id).collect();
    assert_eq!(ids, every(&log));
    // Two frames held decoded put a frame back at nearly each row, and each frame put back decodes
    // again: 6,700 rows decoded for the 200 of the page. Three held decode 3,450.
    assert_eq!(decoded.load(Ordering::Relaxed), 6_700, "the rows decoded");
}

/// Write `segments` sealed segments of `frames` frames of one row each straight into the tree of
/// `log`, with one sync for each segment in place of one for each frame, and change its catalog
/// as the writer rolls and seals them. Segment `s` opens 8 seconds after the one before it, and
/// its frame `f` holds the row `1 + s * frames + f` at `DAY + (s * 8 + f)` seconds. Give the ids
/// of the rows, newest first by their time and then by their id.
fn overlapping(log: &TestLog, segments: u64, frames: u64) -> Vec<i64> {
    let catalog = log.reads.catalog();
    let mut rows = Vec::new();
    let mut last: Option<Sealed> = None;
    for segment in 0..segments {
        let number = segment + 1;
        let opened = DAY + i64::try_from(segment * 8_000).unwrap();
        let place = Place::of_day(opened, u32::try_from(number).unwrap()).unwrap();
        let mut open = OpenSegment::open(
            &log.tree,
            place,
            number,
            [7; 16],
            opened,
            segment_bytes(1024),
        )
        .unwrap();
        match last.take() {
            Some(sealed) => catalog.rolled(&sealed, number - 1, number, place),
            None => catalog.opened(number, place),
        }
        for frame in 0..frames {
            let id = 1 + segment * frames + frame;
            let at = DAY + i64::try_from((segment * 8 + frame) * 1_000).unwrap();
            open.append(&Body::Rows(vec![row(id, at, 1)])).unwrap();
            rows.push((at, i64::try_from(id).unwrap()));
        }
        open.sync().unwrap();
        last = Some(open.seal(Rule::Size).unwrap());
    }
    catalog.sealed(&last.expect("a segment"), segments);
    let issued = segments * frames;
    *log.snapshots.lock().unwrap() = Arc::new(Published {
        open: None,
        frames: Vec::new(),
        names: None,
        synced: Some(issued),
        chunks: Vec::new(),
        issued,
    });
    rows.sort_unstable();
    rows.into_iter().rev().map(|(_, id)| id).collect()
}

/// Sealed segments with the most frames that an index holds, of one row each, each 8 seconds
/// newer than the one before, so all twelve overlap below their first seconds. A page from the
/// newest holds the entries of more than 16,384 frames before it reaches the oldest of them: it
/// ends at the bound with the newest rows that it certified and its cursor, before its limit. The
/// next page, with more than ten segments over its cursor, answers busy and keeps its cursor, the
/// accepted limit of the bound. Break: a page bound of half or twice the entries.
#[test]
fn a_page_ends_at_the_bound_of_the_entries_of_its_segments() {
    let log = TestLog::new(INDEX_CACHE);
    let entry = std::mem::size_of::<crate::frame::IndexEntry>();
    let most = (crate::segment::MAX_INDEX_BYTES / entry).min(crate::frame::MAX_ENTRIES) - 1;
    let frames = u64::try_from(most).unwrap();
    let every = overlapping(&log, 16_384 / frames + 2, frames);
    let asked = Asked::every(NEWEST, Cursor::Newest, 1_000);
    let first = read(&log.reads, &log.snapshots, asked.clone()).unwrap();
    let ids: Vec<i64> = first.rows.iter().map(|row| row.id).collect();
    // The page holds 16,384 entries before its limit: 450 rows certify, the newest. Half the
    // bound certifies 125.
    assert_eq!(ids.len(), 450, "the rows of the first page");
    assert_eq!(ids, every[..ids.len()], "the newest rows, in order");
    let before = first.before.expect("the page gives its cursor");
    let next = Asked {
        cursor: Cursor::Before(before),
        ..asked
    };
    for _ in 0..2 {
        assert!(matches!(
            read(&log.reads, &log.snapshots, next.clone()),
            Err(ReadError::Busy(Busy::NoProgress))
        ));
    }
}
