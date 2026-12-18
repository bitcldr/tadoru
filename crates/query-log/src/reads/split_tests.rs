//! The reads of a log that holds the parts of a split: a redaction writes a segment that one
//! trailer cannot hold as parts, and the parts past the first take numbers past the open segment
//! of that time. So a part holds older ids than the segments of the numbers between. Each walk
//! gives each row once, from `after` too.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr};

use super::testing::{Asked, DAY, TestLog, read};
use super::{Bounds, Busy, ReadError};
use crate::Filter;
use crate::cursor::{Cursor, Direction, Order, Sort};
use crate::index::INDEX_CACHE;

const MINUTE: i64 = 60_000;

const ORDERS: [Order; 2] = [
    Order {
        sort: Sort::Time,
        direction: Direction::Descending,
    },
    Order {
        sort: Sort::Time,
        direction: Direction::Ascending,
    },
];

/// Segment 1 (ids 1 to 5, client 1), segment 2 (ids 12 to 16, client 2), the part 3 of the split
/// of segment 1 (ids 6 to 11, client 1), the open segment 4 (ids 17 to 19, client 2), and two rows
/// that wait (ids 20 and 21, client 1).
fn split_log() -> TestLog {
    let mut log = TestLog::new(INDEX_CACHE);
    log.open_at(DAY);
    log.wait(&[DAY, DAY + 1, DAY + 2, DAY + 3, DAY + 4], &[1]);
    log.flush();
    let part = log.skip_ids(6);
    log.open_at(DAY + 60 * MINUTE);
    let at = DAY + 60 * MINUTE;
    log.wait(&[at, at + 1, at + 2, at + 3, at + 4], &[2]);
    log.flush();
    let number = log.skip_numbers(1);
    let at = DAY + 120 * MINUTE;
    log.open_at(at);
    log.wait(&[at, at + 1, at + 2], &[2]);
    log.flush();
    log.put_part(number, part..part + 6, DAY + 30 * MINUTE, 1);
    log.wait(&[at + 3, at + 4], &[1]);
    log.publish();
    log
}

/// Every id of `log` that `matches` takes, by the client of its row.
fn ids_of(log: &TestLog, client: Option<u8>) -> BTreeSet<i64> {
    log.rows
        .iter()
        .filter(|(_, row)| client.is_none_or(|client| row.client == client))
        .map(|(id, _)| *id as i64)
        .collect()
}

/// The ids that a walk of newer reads from the first row gives, each page of `limit` rows under
/// `bounds`, with each id once.
fn walk_after(log: &TestLog, filter: &Filter, limit: usize, bounds: Bounds) -> BTreeSet<i64> {
    let mut seen = BTreeSet::new();
    let mut asked = Asked {
        filter: filter.clone(),
        bounds,
        ..Asked::every(ORDERS[0], Cursor::After(0), limit)
    };
    for _ in 0..1_000 {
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
        for row in &page.rows {
            assert!(seen.insert(row.id), "{} twice", row.id);
        }
        if page.caught_up {
            return seen;
        }
        asked.cursor = Cursor::After(page.after);
    }
    panic!("the walk ends")
}

/// A walk from `after` with a page of 3 rows, and one under a bound of one row examined, each give
/// every row once, the rows of the part with them, though a segment of a lower number holds newer
/// ids. Break: the walk reads the sealed segments in the order of their numbers.
#[test]
fn a_walk_from_after_gives_the_rows_of_a_part_past_newer_segments_once() {
    let log = split_log();
    let every = Filter::default();
    let one = Bounds {
        examined: 1,
        ..Bounds::PAGE
    };
    for bounds in [Bounds::PAGE, one] {
        assert_eq!(
            walk_after(&log, &every, 3, bounds),
            ids_of(&log, None),
            "{bounds:?}"
        );
    }
}

/// A filter of the client of the part passes over the newer segments by their blooms: the edge of
/// the walk moves past them, and never past a row of the part. Break: the walk reads the sealed
/// segments in the order of their numbers.
#[test]
fn a_filter_that_passes_over_the_newer_segments_keeps_the_rows_of_the_part() {
    let log = split_log();
    let filter = Filter {
        client: Some(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))),
        ..Filter::default()
    };
    let one = Bounds {
        examined: 1,
        ..Bounds::PAGE
    };
    for limit in [1, 3] {
        for bounds in [Bounds::PAGE, one] {
            assert_eq!(
                walk_after(&log, &filter, limit, bounds),
                ids_of(&log, Some(1)),
                "{limit} {bounds:?}"
            );
        }
    }
}

/// A walk of the pages by time, in both orders, gives every row once, the rows of the part in
/// their place by time.
#[test]
fn a_walk_by_time_gives_the_rows_of_a_part_once_in_both_orders() {
    let log = split_log();
    for order in ORDERS {
        let mut asked = Asked::every(order, Cursor::Newest, 4);
        let mut keys = Vec::new();
        for _ in 0..100 {
            let page = read(&log.reads, &log.snapshots, asked.clone()).unwrap();
            keys.extend(page.rows.iter().map(|row| (row.row.at, row.id)));
            match page.before {
                Some(before) => asked.cursor = Cursor::Before(before),
                None => break,
            }
        }
        let ids: BTreeSet<i64> = keys.iter().map(|(_, id)| *id).collect();
        assert_eq!(ids.len(), keys.len(), "{order:?}: a row twice");
        assert_eq!(ids, ids_of(&log, None), "{order:?}");
        let mut sorted = keys.clone();
        sorted.sort_unstable();
        if order.direction == Direction::Descending {
            sorted.reverse();
        }
        assert_eq!(keys, sorted, "{order:?}: the order of the page");
    }
}
