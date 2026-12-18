//! The property test of the cursor on a log of many segments and frames whose ranges of `at`
//! overlap, with rows that wait, steps of the clock, seals and deletes between the pages. Every
//! walk gives each row once, in order, also under small bounds, in both orders and from `after`.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::BTreeSet;
use std::sync::Arc;

use rand::rngs::StdRng;
use rand::{Rng, SeedableRng};

use super::testing::{Asked, DAY, Keep, TestLog, client_of, read};
use super::{Bounds, Busy, ReadError};
use crate::cursor::{Cursor, Direction, Order, Page, Sort};
use crate::index::INDEX_CACHE;

const SECOND: i64 = 1_000;
const HOUR: i64 = 3_600 * SECOND;

/// The cases of the test, each with its own seed.
const CASES: u64 = 24;

/// Rows at `clock`, each a little before or after it, with the clock a few seconds on for each.
fn times(rng: &mut StdRng, clock: &mut i64, count: usize) -> Vec<i64> {
    (0..count)
        .map(|_| {
            *clock += rng.random_range(0..20 * SECOND);
            *clock + rng.random_range(-30 * SECOND..30 * SECOND)
        })
        .collect()
}

/// A step of the clock back by up to three hours, now and then, within the day of the test.
fn step(rng: &mut StdRng, clock: &mut i64) {
    if rng.random_ratio(1, 5) {
        *clock -= rng.random_range(1..3 * HOUR);
    }
    *clock = (*clock).clamp(DAY, DAY + 18 * HOUR);
}

/// A log of many segments of a few frames each, ending with an open segment and rows that wait.
fn build(rng: &mut StdRng, clock: &mut i64) -> TestLog {
    let cache = match rng.random_ratio(1, 3) {
        // Room for a few indexes alone, so the cache puts them out and loads them again.
        true => 40_000,
        false => INDEX_CACHE,
    };
    let mut log = TestLog::new(cache);
    for _ in 0..rng.random_range(4..10) {
        log.open_at(*clock);
        for _ in 0..rng.random_range(1..5) {
            let count = rng.random_range(1..50);
            let at = times(rng, clock, count);
            log.wait(&at, &[1, 2, 3]);
            log.flush();
            step(rng, clock);
        }
    }
    let count = rng.random_range(0..30);
    let at = times(rng, clock, count);
    log.wait(&at, &[1, 2, 3]);
    log
}

/// What the writer does between two pages: rows that wait, a flush, a new segment, or the delete
/// of the oldest one.
fn change(rng: &mut StdRng, clock: &mut i64, log: &mut TestLog) {
    match rng.random_range(0..10) {
        0..=2 => {
            let count = rng.random_range(1..20);
            let at = times(rng, clock, count);
            log.wait(&at, &[1, 2, 3]);
        }
        3 => log.flush(),
        4 => {
            step(rng, clock);
            log.open_at(*clock);
        }
        5 if log.sealed.len() > 1 => {
            log.delete_oldest();
        }
        _ => {}
    }
}

/// Small bounds, or the bounds of a page.
fn bounds(rng: &mut StdRng) -> Bounds {
    match rng.random_bool(0.5) {
        true => Bounds {
            examined: rng.random_range(1..200),
            entries: rng.random_range(1..12),
            ..Bounds::PAGE
        },
        false => Bounds::PAGE,
    }
}

/// A filter of one client, or none.
fn keep(rng: &mut StdRng) -> (Option<u8>, Keep) {
    match rng.random_ratio(1, 3) {
        true => {
            let client = rng.random_range(1..=3);
            (
                Some(client),
                Arc::new(move |row| client_of(row) == Some(client)),
            )
        }
        false => (None, Arc::new(|_| true)),
    }
}

/// A range of the day of the test, or every time.
fn range(rng: &mut StdRng) -> (i64, i64) {
    match rng.random_ratio(1, 3) {
        true => {
            let from = DAY + rng.random_range(0..10 * HOUR);
            (from, from + rng.random_range(0..8 * HOUR))
        }
        false => (i64::MIN, i64::MAX),
    }
}

/// The page of `asked`; a page that is busy for want of progress is asked again under the bound
/// of a page, which must answer.
fn page(log: &TestLog, asked: &Asked) -> Page {
    match read(&log.reads, &log.snapshots, asked.clone()) {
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
    }
}

/// A walk newest or oldest first while the writer changes the log between its pages.
fn walk_older(rng: &mut StdRng, clock: &mut i64, log: &mut TestLog, direction: Direction) {
    let (client, keep) = keep(rng);
    let (from, to) = range(rng);
    let order = Order {
        sort: Sort::Time,
        direction,
    };
    let mut asked = Asked {
        from,
        to,
        order,
        cursor: Cursor::Newest,
        limit: rng.random_range(1..15),
        filter: crate::Filter::default(),
        keep,
        bounds: bounds(rng),
    };
    let deleted_before: BTreeSet<u64> = log.deleted.iter().copied().collect();
    let mut given: Vec<(i64, i64)> = Vec::new();
    let mut ceiling = None;
    for pages in 0.. {
        assert!(pages < 20_000, "the walk ends");
        let answer = page(log, &asked);
        ceiling.get_or_insert(answer.after);
        assert_eq!(Some(answer.after), ceiling, "the walk keeps its ceiling");
        given.extend(answer.rows.iter().map(|row| (row.row.at, row.id)));
        match answer.before {
            Some(before) => asked.cursor = Cursor::Before(before),
            None => break,
        }
        change(rng, clock, log);
    }
    let ceiling = ceiling.unwrap();
    for pair in given.windows(2) {
        match direction {
            Direction::Descending => assert!(pair[0] > pair[1], "{pair:?} out of order"),
            Direction::Ascending => assert!(pair[0] < pair[1], "{pair:?} out of order"),
        }
    }
    let matches = |id: u64| {
        let row = log.rows[&id];
        client.is_none_or(|client| row.client == client) && (from..=to).contains(&row.at)
    };
    let seen: BTreeSet<i64> = given.iter().map(|(_, id)| *id).collect();
    for (at, id) in &given {
        let id = u64::try_from(*id).unwrap();
        assert!(id <= ceiling as u64, "{id} past the ceiling {ceiling}");
        assert!(matches(id), "{id} does not match");
        assert_eq!(log.rows[&id].at, *at);
        let segment = log.rows[&id].segment;
        assert!(
            segment.is_none_or(|segment| !deleted_before.contains(&segment)),
            "{id} of a segment deleted before the walk"
        );
    }
    for id in log.rows.keys().copied().filter(|id| *id <= ceiling as u64) {
        if matches(id) && !log.gone(id) {
            assert!(seen.contains(&(id as i64)), "{id} missing, {direction:?}");
        }
    }
}

/// A walk of newer reads from the first row while the writer changes the log.
fn walk_newer(rng: &mut StdRng, clock: &mut i64, log: &mut TestLog) {
    let (client, keep) = keep(rng);
    let (from, to) = range(rng);
    let direction = match rng.random_bool(0.5) {
        true => Direction::Descending,
        false => Direction::Ascending,
    };
    let mut asked = Asked {
        from,
        to,
        order: Order {
            sort: Sort::Time,
            direction,
        },
        cursor: Cursor::After(0),
        limit: rng.random_range(1..15),
        filter: crate::Filter::default(),
        keep,
        bounds: bounds(rng),
    };
    let deleted_before: BTreeSet<u64> = log.deleted.iter().copied().collect();
    let mut seen = BTreeSet::new();
    let mut after = 0;
    let changes = rng.random_range(0..30);
    for pages in 0.. {
        assert!(pages < 20_000, "the walk ends");
        let answer = page(log, &asked);
        for row in &answer.rows {
            assert!(
                row.id > after && row.id <= answer.after,
                "{} outside",
                row.id
            );
            assert!(seen.insert(row.id), "{} twice", row.id);
            let segment = log.rows[&(row.id as u64)].segment;
            assert!(segment.is_none_or(|segment| !deleted_before.contains(&segment)));
        }
        let keys: Vec<(i64, i64)> = answer.rows.iter().map(|row| (row.row.at, row.id)).collect();
        let mut sorted = keys.clone();
        sorted.sort_unstable();
        if direction == Direction::Descending {
            sorted.reverse();
        }
        assert_eq!(keys, sorted, "the page in its order");
        assert!(answer.after >= after);
        after = answer.after;
        asked.cursor = Cursor::After(after);
        if pages < changes {
            change(rng, clock, log);
        } else if answer.caught_up {
            break;
        }
    }
    let matches = |id: u64| {
        let row = log.rows[&id];
        client.is_none_or(|client| row.client == client) && (from..=to).contains(&row.at)
    };
    for id in log.rows.keys().copied().filter(|id| *id <= after as u64) {
        let seen = seen.contains(&(id as i64));
        if matches(id) && !log.gone(id) {
            assert!(seen, "{id} missing from the newer reads");
        }
        assert!(matches(id) || !seen, "{id} does not match");
    }
}

#[test]
fn every_walk_gives_each_row_once_in_order_over_many_segments() {
    for case in 0..CASES {
        let mut rng = StdRng::seed_from_u64(0x6375_7273_6f72 + case);
        let mut clock = DAY + rng.random_range(0..HOUR);
        let mut log = build(&mut rng, &mut clock);
        for direction in [Direction::Descending, Direction::Ascending] {
            walk_older(&mut rng, &mut clock, &mut log, direction);
        }
        walk_newer(&mut rng, &mut clock, &mut log);
        walk_older(&mut rng, &mut clock, &mut log, Direction::Descending);
    }
}
