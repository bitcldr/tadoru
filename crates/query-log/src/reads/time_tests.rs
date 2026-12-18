//! The time of a page against the work of its filters (`walk.rs`, `newer.rs`, `merge.rs`): the
//! page checks its time before each segment and inside the checks of the blooms, so filters that
//! pass many segments or frames over end the page at its bound, and a walk of such pages still
//! gives every row that matches.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr};
use std::time::Duration;

use dns_proto::Name;

use super::filter_tests::{HOUR, ORDERS, page, varied};
use super::testing::{Asked, DAY, TestLog, read};
use super::{Bounds, Busy, ReadError};
use crate::cursor::Cursor;
use crate::index::INDEX_CACHE;
use crate::{Filter, NameFilter};

/// The bounds of a page whose time is up once it did any work.
const STOPPED: Bounds = Bounds {
    time: Duration::ZERO,
    ..Bounds::PAGE
};

/// Ten sealed segments of two frames of three rows each, ids 1 to 60, at times that fall from
/// one segment to the next, and an open segment with no row.
fn segments() -> TestLog {
    let mut log = TestLog::new(INDEX_CACHE);
    log.make = varied;
    for segment in 0..10i64 {
        log.open_at(DAY + segment * 60_000);
        for frame in 0..2 {
            let times: Vec<i64> = (0..3)
                .map(|n| DAY + segment * 60_000 + frame * 10_000 + n * 1_000)
                .collect();
            log.wait(&times, &[1, 2]);
            log.flush();
        }
    }
    log.open_at(DAY + HOUR);
    log
}

/// The ids of every row of `log` that `filter` matches.
fn matching(log: &TestLog, filter: &Filter) -> BTreeSet<i64> {
    log.rows
        .keys()
        .filter(|id| filter.matches(&log.row_of(**id)))
        .map(|id| *id as i64)
        .collect()
}

/// The ids of a walk of newer reads from the first row under `bounds`, the count of its pages,
/// and the count of its busy pages, each asked again under the bound of a page. Every page that
/// answers moves its cursor or gives a row.
fn newer_walk(log: &TestLog, filter: &Filter, bounds: Bounds) -> (BTreeSet<i64>, usize, usize) {
    let mut seen = BTreeSet::new();
    let mut after = 0;
    let mut busy = 0;
    for pages in 1.. {
        assert!(pages < 1000, "the walk ends");
        let asked = Asked {
            filter: filter.clone(),
            bounds,
            ..Asked::every(ORDERS[0], Cursor::After(after), 1000)
        };
        let answer = page(log, &asked, &mut busy);
        assert!(
            !answer.rows.is_empty() || answer.after > after,
            "page {pages} moved nothing"
        );
        for row in &answer.rows {
            assert!(seen.insert(row.id), "{} twice", row.id);
        }
        after = answer.after;
        if answer.caught_up {
            return (seen, pages, busy);
        }
    }
    unreachable!()
}

/// The ids of a walk of older reads, newest first, from the first page under `bounds`, and the
/// count of its pages. A busy page is asked again under the bound of a page.
fn older_walk(log: &TestLog, filter: &Filter, bounds: Bounds) -> (BTreeSet<i64>, usize) {
    let mut asked = Asked {
        filter: filter.clone(),
        bounds,
        ..Asked::every(ORDERS[0], Cursor::Newest, 1000)
    };
    let mut seen = BTreeSet::new();
    let mut busy = 0;
    for pages in 1.. {
        assert!(pages < 1000, "the walk ends");
        let answer = page(log, &asked, &mut busy);
        for row in &answer.rows {
            assert!(seen.insert(row.id), "{} twice", row.id);
        }
        match answer.before {
            Some(before) => asked.cursor = Cursor::Before(before),
            None => return (seen, pages),
        }
    }
    unreachable!()
}

/// Filters that pass every segment over, by the union of its client blooms or by its dictionary
/// of names, end a page whose time is up after one segment, before the index of the next one
/// loads: the newer read moves its cursor past the first segment alone, and the older read moves
/// its cursor to the next one. A walk of such pages takes a page a segment, none busy for the
/// newer reads, and a walk of a filter that matches some rows gives each of them. Breaks: check
/// no time before a segment that the union of its blooms passes over; count no such segment as
/// work; let an older read check no bound before a segment opens.
#[test]
fn filters_that_pass_many_segments_over_end_a_page_at_its_time() {
    let log = segments();
    let absent = Filter {
        client: Some(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 200))),
        ..Filter::default()
    };
    let first = read(
        &log.reads,
        &log.snapshots,
        Asked {
            filter: absent.clone(),
            bounds: STOPPED,
            ..Asked::every(ORDERS[0], Cursor::After(0), 1000)
        },
    )
    .unwrap();
    assert!(first.rows.is_empty());
    assert_eq!(
        (first.after, first.caught_up),
        (6, false),
        "past the first segment alone"
    );
    let nothing = Filter {
        name: Some(NameFilter::exact(&Name::from_text("nothing.test").unwrap())),
        ..Filter::default()
    };
    let first = read(
        &log.reads,
        &log.snapshots,
        Asked {
            filter: nothing.clone(),
            bounds: STOPPED,
            ..Asked::every(ORDERS[0], Cursor::Newest, 1000)
        },
    )
    .unwrap();
    assert!(first.rows.is_empty());
    let before = first.before.expect("the older walk goes on");
    assert_eq!(before.at, DAY + 8 * 60_000 + 12_000, "at the next segment");
    // The older read leaves the segments that the union of their blooms passes over out of its
    // heap at its start, from the copy in memory, so it opens none of them.
    for (filter, older_pages) in [(absent, 1), (nothing, 10)] {
        let (newer, pages, busy) = newer_walk(&log, &filter, STOPPED);
        assert_eq!((newer, busy), (BTreeSet::new(), 0), "{filter:?}");
        assert!(pages >= 10, "{filter:?}: {pages} pages");
        assert_eq!(
            older_walk(&log, &filter, STOPPED),
            (BTreeSet::new(), older_pages)
        );
    }
    let some = Filter {
        name: Some(NameFilter::exact(
            &Name::from_text("a.example.com").unwrap(),
        )),
        ..Filter::default()
    };
    let expected = matching(&log, &some);
    assert!(expected.len() > 1 && expected.len() < 60);
    assert_eq!(newer_walk(&log, &some, STOPPED).0, expected);
    assert_eq!(older_walk(&log, &some, STOPPED).0, expected);
    assert_eq!(newer_walk(&log, &some, Bounds::PAGE), (expected, 1, 0));
}

/// A segment of 70 frames whose only row of the client of the filter lies in its 68th frame,
/// past the first step of the checks of the blooms: a page whose time is up ends inside those
/// checks, and the walk gives that row later, never an end with no row. The older read moves its
/// cursor or answers 429, the newer read answers 429, and the same cursor under the bound of a
/// page gives the row. Breaks: end the checks of the blooms with the frames found so far in place
/// of the fault; pass over the segment whose checks the time ended in a newer read.
#[test]
fn a_page_whose_time_ends_in_the_checks_of_the_blooms_loses_no_row() {
    let mut log = TestLog::new(INDEX_CACHE);
    log.open_at(DAY);
    for frame in 1..=70i64 {
        let client = if frame == 68 { 9 } else { 1 };
        log.wait(&[DAY + frame * 1_000], &[client]);
        log.flush();
    }
    log.open_at(DAY + HOUR);
    let filter = Filter {
        client: Some(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 9))),
        ..Filter::default()
    };
    assert_eq!(matching(&log, &filter), BTreeSet::from([68]));
    let (older, _) = older_walk(&log, &filter, STOPPED);
    assert_eq!(older, BTreeSet::from([68]));
    let asked = Asked {
        filter: filter.clone(),
        bounds: STOPPED,
        ..Asked::every(ORDERS[0], Cursor::After(0), 1000)
    };
    assert!(matches!(
        read(&log.reads, &log.snapshots, asked.clone()),
        Err(ReadError::Busy(Busy::NoProgress))
    ));
    let page = read(
        &log.reads,
        &log.snapshots,
        Asked {
            bounds: Bounds::PAGE,
            ..asked
        },
    )
    .unwrap();
    let ids: Vec<i64> = page.rows.iter().map(|row| row.id).collect();
    assert_eq!(ids, [68]);
}

/// Ten sealed segments of one frame of three rows each, ids 1 to 30.
fn single_frames() -> TestLog {
    let mut log = TestLog::new(INDEX_CACHE);
    log.make = varied;
    for segment in 0..10i64 {
        log.open_at(DAY + segment * 60_000);
        let times: Vec<i64> = (0..3).map(|n| DAY + segment * 60_000 + n * 1_000).collect();
        log.wait(&times, &[1, 2]);
        log.flush();
    }
    log.open_at(DAY + HOUR);
    log
}

/// A newer page whose time ends between two segments, with the indexes in the cache and filters
/// that do no work on an index, gives the rows of the segment that it read, with its cursor at
/// the last id of that segment, and a walk of such pages gives every row that matches once.
/// Break: give no row where the time ends before a segment.
#[test]
fn a_page_whose_time_ends_between_segments_gives_the_rows_that_it_read() {
    let log = single_frames();
    let warm = newer_walk(&log, &Filter::default(), Bounds::PAGE);
    assert_eq!(warm.0.len(), 30, "every index is in the cache");
    let qtype = Filter {
        qtype: Some(crate::Values::new(vec![1]).unwrap()),
        ..Filter::default()
    };
    for filter in [Filter::default(), qtype] {
        let expected = matching(&log, &filter);
        let first = read(
            &log.reads,
            &log.snapshots,
            Asked {
                filter: filter.clone(),
                bounds: STOPPED,
                ..Asked::every(ORDERS[0], Cursor::After(0), 1000)
            },
        )
        .unwrap();
        let ids: BTreeSet<i64> = first.rows.iter().map(|row| row.id).collect();
        let first_segment: BTreeSet<i64> = expected.iter().copied().filter(|id| *id <= 3).collect();
        assert!(!first_segment.is_empty(), "{filter:?}");
        assert_eq!((ids, first.after), (first_segment, 3), "{filter:?}");
        let (walked, pages, busy) = newer_walk(&log, &filter, STOPPED);
        assert_eq!((walked, busy), (expected, 0), "{filter:?}");
        assert!(pages >= 10, "{filter:?}: {pages} pages");
    }
}

/// A walk with a range of times alone, over segments whose ranges hold it and whose frames do
/// not, loads an index of each segment and decodes nothing: a load from the disk counts against
/// the time of the page, so a page whose time is up ends after one load. The newer read moves its
/// cursor past the first segment alone, and the older read moves its cursor to the next one.
/// Break: count no load of an index as work of the page.
#[test]
fn a_walk_that_loads_indexes_and_decodes_nothing_ends_at_its_time() {
    let mut log = TestLog::new(INDEX_CACHE);
    log.make = varied;
    for segment in 0..10i64 {
        log.open_at(DAY + segment * 1_000);
        for start in [DAY, DAY + HOUR] {
            let times: Vec<i64> = (0..3).map(|n| start + segment * 1_000 + n).collect();
            log.wait(&times, &[1, 2]);
            log.flush();
        }
    }
    log.open_at(DAY + 2 * HOUR);
    let (from, to) = (DAY + 30 * 60_000, DAY + 31 * 60_000);
    let asked = |cursor, bounds| Asked {
        from,
        to,
        bounds,
        ..Asked::every(ORDERS[0], cursor, 1000)
    };
    let newer = read(&log.reads, &log.snapshots, asked(Cursor::After(0), STOPPED)).unwrap();
    assert!(newer.rows.is_empty());
    assert_eq!(
        (newer.after, newer.caught_up),
        (6, false),
        "past the first segment alone"
    );
    let older = read(&log.reads, &log.snapshots, asked(Cursor::Newest, STOPPED)).unwrap();
    assert!(older.rows.is_empty());
    assert!(older.before.is_some(), "the older walk goes on");
    let whole = read(
        &log.reads,
        &log.snapshots,
        asked(Cursor::Newest, Bounds::PAGE),
    )
    .unwrap();
    assert!(whole.rows.is_empty() && whole.before.is_none());
}
