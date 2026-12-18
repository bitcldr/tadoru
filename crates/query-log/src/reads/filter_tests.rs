//! The filters and the sort by time taken on a log of many segments: the property tests of the
//! cursor, the sort and the filters of today, every combination of filters in the four orders,
//! with rows that wait, steps of the clock, seals and deletes between the pages, under small
//! bounds. Also the 429 of a page of the time taken, which keeps its cursor, the segments with no
//! dictionary, a read held through an append and a seal, and the reads that take no place.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError, mpsc};
use std::time::Duration;

use dns_proto::Name;
use rand::rngs::StdRng;
use rand::{Rng, SeedableRng};

use super::testing::{Asked, DAY, TestLog, read, row, start};
use super::{Bounds, Busy, ReadError};
use crate::cursor::{Cursor, Direction, Order, Page, Sort};
use crate::frame::{Client, Row};
use crate::index::INDEX_CACHE;
use crate::{Filter, Kind, NameFilter, NamePart, PolicyState, Source, Values};

const SECOND: i64 = 1_000;
/// The longest that a test waits for the read thread.
const OUTER: Duration = Duration::from_secs(60);
pub(super) const HOUR: i64 = 3_600 * SECOND;

pub(super) const ORDERS: [Order; 4] = [
    Order {
        sort: Sort::Time,
        direction: Direction::Descending,
    },
    Order {
        sort: Sort::Time,
        direction: Direction::Ascending,
    },
    Order {
        sort: Sort::Duration,
        direction: Direction::Descending,
    },
    Order {
        sort: Sort::Duration,
        direction: Direction::Ascending,
    },
];

/// The names of the rows as the log holds them, with their trailing dot: under and beside a zone,
/// an escaped dot, and `%` and `_`.
const NAMES: [&str; 7] = [
    "example.com.",
    "a.example.com.",
    "xexample.com.",
    "a\\.example.com.",
    "50%_off.example.org.",
    "example.org.",
    "b.a.example.com.",
];
const ASKED: [&str; 4] = ["example.com", "a.example.com", "example.org", "com"];
const PARTS: [&str; 5] = ["exa", "%_", "a.e", "\\.", "org"];
const CLIENT_NAMES: [&str; 2] = ["laptop", "phone"];
const GROUPS: [&str; 2] = ["kids", "adults"];
/// Few times taken, so many keys tie on their first part, on both sides of the edges of bands.
const TIMES: [u32; 6] = [0, 99, 100, 5_000, 1_000_000, 10_000_000];
const SOURCES: [Source; 3] = [Source::Cache, Source::Forwarded, Source::Blocked];
const POLICIES: [PolicyState; 2] = [PolicyState::Applied, PolicyState::Bypassed];

/// The row of `id`, from bits of the id, with every column that a filter reads.
pub(super) fn varied(id: u64, at: i64, client: u8) -> Row<'static> {
    let bits = id.wrapping_mul(0x9e37_79b9_7f4a_7c15) >> 20;
    let take = |shift: u32, count: usize| ((bits >> shift) as usize) % count;
    Row {
        elapsed_us: TIMES[take(0, TIMES.len())],
        qtype: [1, 28][take(4, 2)],
        rcode: [0, 2, 3][take(6, 3)],
        source: SOURCES[take(9, SOURCES.len())],
        policy: POLICIES[take(12, POLICIES.len())],
        kind: [Kind::Query, Kind::Query, Kind::Update][take(14, 3)],
        name: (take(17, 8) < 7).then(|| NAMES[take(20, NAMES.len())]),
        client: Some(Client {
            address: Some(IpAddr::V4(Ipv4Addr::new(10, 0, 0, client))),
            name: (take(24, 3) < 2).then(|| CLIENT_NAMES[take(27, 2)]),
            group: (take(29, 3) < 2).then(|| GROUPS[take(32, 2)]),
        }),
        ..row(id, at, client)
    }
}

/// A filter of the fields of `mask` with random values.
fn filter_of(rng: &mut StdRng, mask: u16) -> Filter {
    let bit = |n: u16| mask & (1 << n) != 0;
    let asked = Name::from_text(ASKED[rng.random_range(0..ASKED.len())]).unwrap();
    let whole = rng.random_bool(0.5);
    let mut pick = |count: usize| rng.random_range(0..count);
    Filter {
        name: bit(0).then(|| match whole {
            true => NameFilter::exact(&asked),
            false => NameFilter::subtree(&asked).unwrap(),
        }),
        name_contains: bit(1).then(|| NamePart::new(PARTS[pick(PARTS.len())]).unwrap()),
        client: bit(2).then(|| IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1 + pick(3) as u8))),
        qtype: bit(3).then(|| Values::new(vec![[1, 28][pick(2)]]).unwrap()),
        rcode: bit(4).then(|| Values::new(vec![[0, 3][pick(2)], 2]).unwrap()),
        failure: bit(5).then(|| pick(2) == 0),
        source: bit(6).then(|| Values::new(vec![SOURCES[pick(3)]]).unwrap()),
        policy: bit(7).then(|| Values::new(vec![POLICIES[pick(2)]]).unwrap()),
        group: bit(8).then(|| GROUPS[pick(2)].to_string()),
        client_name: bit(9).then(|| CLIENT_NAMES[pick(2)].to_string()),
    }
}

/// A random filter: none, one or two fields, or any combination.
fn any_filter(rng: &mut StdRng) -> Filter {
    let mask = match rng.random_range(0..4) {
        0 => 0,
        1 => 1 << rng.random_range(0..10),
        2 => (1 << rng.random_range(0..10)) | (1 << rng.random_range(0..10)),
        _ => rng.random_range(0..1024),
    };
    filter_of(rng, mask)
}

/// Rows at whole seconds near `clock`, so many rows share their time, with the clock on.
fn times(rng: &mut StdRng, clock: &mut i64, count: usize) -> Vec<i64> {
    (0..count)
        .map(|_| {
            *clock += rng.random_range(0..10) * SECOND;
            *clock + rng.random_range(-20..20) * SECOND
        })
        .collect()
}

fn step(rng: &mut StdRng, clock: &mut i64) {
    if rng.random_ratio(1, 5) {
        *clock -= rng.random_range(1..3 * HOUR);
    }
    *clock = (*clock).clamp(DAY, DAY + 18 * HOUR);
}

/// A log of many sealed segments of a few frames each, an open segment and rows that wait.
fn build(rng: &mut StdRng, clock: &mut i64) -> TestLog {
    let cache = match rng.random_ratio(1, 3) {
        true => 60_000,
        false => INDEX_CACHE,
    };
    let mut log = TestLog::new(cache);
    log.make = varied;
    for _ in 0..rng.random_range(3..8) {
        log.open_at(*clock);
        for _ in 0..rng.random_range(1..4) {
            let count = rng.random_range(1..40);
            let at = times(rng, clock, count);
            log.wait(&at, &[1, 2, 3]);
            log.flush();
            step(rng, clock);
        }
    }
    let count = rng.random_range(0..20);
    let at = times(rng, clock, count);
    log.wait(&at, &[1, 2, 3]);
    log
}

fn change(rng: &mut StdRng, clock: &mut i64, log: &mut TestLog) {
    match rng.random_range(0..10) {
        0..=2 => {
            let count = rng.random_range(1..15);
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

fn bounds(rng: &mut StdRng) -> Bounds {
    match rng.random_bool(0.5) {
        true => Bounds {
            examined: rng.random_range(1..150),
            entries: rng.random_range(1..10),
            ..Bounds::PAGE
        },
        false => Bounds::PAGE,
    }
}

fn range(rng: &mut StdRng) -> (i64, i64) {
    match rng.random_ratio(1, 3) {
        true => {
            let from = DAY + rng.random_range(0..10 * HOUR);
            (from, from + rng.random_range(0..8 * HOUR))
        }
        false => (i64::MIN, i64::MAX),
    }
}

/// The key of the row `id` in `order`, from what the log wrote.
fn key_of(log: &TestLog, order: Order, id: u64) -> (i64, i64, i64) {
    let row = log.row_of(id);
    let at = log.rows[&id].at;
    let value = match order.sort {
        Sort::Time => at,
        Sort::Duration => i64::from(row.elapsed_us),
    };
    (value, at, id as i64)
}

/// Whether `pair` runs strictly in `order`.
fn runs(order: Order, pair: &[(i64, i64, i64)]) -> bool {
    match order.direction {
        Direction::Descending => pair[0] > pair[1],
        Direction::Ascending => pair[0] < pair[1],
    }
}

/// The page of `asked`. A page that is busy for want of progress moves no cursor, so the same
/// cursor is asked again under the bound of a page, which must answer. The number of such pages
/// counts into `busy`.
pub(super) fn page(log: &TestLog, asked: &Asked, busy: &mut usize) -> Page {
    match read(&log.reads, &log.snapshots, asked.clone()) {
        Ok(page) => page,
        Err(ReadError::Busy(Busy::NoProgress)) => {
            *busy += 1;
            read(
                &log.reads,
                &log.snapshots,
                Asked {
                    bounds: Bounds::PAGE,
                    ..asked.clone()
                },
            )
            .unwrap()
        }
        Err(error) => panic!("{error}"),
    }
}

/// A walk in `order` from its first page, with the writer changing the log between its pages
/// where `moving`. Each row comes once, in the order of the whole key, under the ceiling, and
/// matches. Every row that matches and outlives the walk comes, and a still log gives exactly the
/// rows that match, ties and all.
fn walk_older(
    rng: &mut StdRng,
    clock: &mut i64,
    log: &mut TestLog,
    order: Order,
    moving: bool,
    filter: &Filter,
) {
    let (from, to) = range(rng);
    let mut asked = Asked {
        from,
        to,
        filter: filter.clone(),
        ..Asked::every(order, Cursor::Newest, rng.random_range(1..12))
    };
    asked.bounds = bounds(rng);
    let matches = |log: &TestLog, id: u64| {
        let at = log.rows[&id].at;
        (from..=to).contains(&at) && filter.matches(&log.row_of(id))
    };
    let deleted_before: BTreeSet<u64> = log.deleted.iter().copied().collect();
    let mut walked: Vec<(i64, i64, i64)> = Vec::new();
    let mut ceiling = None;
    let mut busy = 0;
    for pages in 0.. {
        assert!(pages < 20_000, "the walk ends");
        let answer = page(log, &asked, &mut busy);
        assert_eq!(*ceiling.get_or_insert(answer.after), answer.after);
        for given in &answer.rows {
            let id = given.id as u64;
            assert!(given.id <= answer.after, "{id} past the ceiling");
            assert!(matches(log, id), "{id} does not match {filter:?}");
            let segment = log.rows[&id].segment;
            assert!(segment.is_none_or(|segment| !deleted_before.contains(&segment)));
            walked.push(key_of(log, order, id));
        }
        match answer.before {
            Some(before) => {
                assert_eq!(before.order, order);
                asked.cursor = Cursor::Before(before);
            }
            None => break,
        }
        if moving {
            change(rng, clock, log);
        }
    }
    assert!(
        walked.windows(2).all(|pair| runs(order, pair)),
        "{order:?} {filter:?}: {walked:?}"
    );
    let ceiling = ceiling.unwrap() as u64;
    let seen: BTreeSet<u64> = walked.iter().map(|key| key.2 as u64).collect();
    let mut reference: Vec<(i64, i64, i64)> = log
        .rows
        .keys()
        .copied()
        .filter(|id| *id <= ceiling && matches(log, *id) && !log.gone(*id))
        .map(|id| key_of(log, order, id))
        .collect();
    for key in &reference {
        assert!(
            seen.contains(&(key.2 as u64)),
            "{key:?} missing, {order:?} {filter:?}"
        );
    }
    if !moving {
        reference.sort_unstable();
        if order.direction == Direction::Descending {
            reference.reverse();
        }
        assert_eq!(walked, reference, "{order:?} {filter:?}");
    }
}

/// Newer reads from the first row while the writer changes the log between its first `changes`
/// pages: each row once, past its cursor, the page in the order of its whole key, and every row
/// that matches comes.
fn walk_newer(
    rng: &mut StdRng,
    clock: &mut i64,
    log: &mut TestLog,
    order: Order,
    filter: &Filter,
    changes: usize,
) {
    let (from, to) = range(rng);
    let mut asked = Asked {
        from,
        to,
        filter: filter.clone(),
        ..Asked::every(order, Cursor::After(0), rng.random_range(1..12))
    };
    asked.bounds = bounds(rng);
    let mut seen = BTreeSet::new();
    let mut after = 0;
    let mut busy = 0;
    for pages in 0.. {
        assert!(pages < 20_000, "the walk ends");
        let answer = page(log, &asked, &mut busy);
        let keys: Vec<(i64, i64, i64)> = answer
            .rows
            .iter()
            .map(|given| {
                assert!(given.id > after && given.id <= answer.after);
                assert!(seen.insert(given.id as u64), "{} twice", given.id);
                key_of(log, order, given.id as u64)
            })
            .collect();
        assert!(keys.windows(2).all(|pair| runs(order, pair)), "{keys:?}");
        assert!(answer.after >= after);
        after = answer.after;
        asked.cursor = Cursor::After(after);
        if pages < changes {
            change(rng, clock, log);
        } else if answer.caught_up {
            break;
        }
    }
    for id in log.rows.keys().copied().filter(|id| *id <= after as u64) {
        let at = log.rows[&id].at;
        let matches = (from..=to).contains(&at) && filter.matches(&log.row_of(id));
        if matches && !log.gone(id) {
            assert!(
                seen.contains(&id),
                "{id} missing from the newer reads, {filter:?}"
            );
        }
        assert!(matches || !seen.contains(&id), "{id} does not match");
    }
}

/// The walks of every order under every combination of filters, on logs of many segments with
/// their dictionaries, an open segment and rows that wait, still and moving, under small bounds:
/// each row once, in the order of its whole key, and every row that matches. A page that a bound
/// ends with no row is asked again with the same cursor. Breaks: order the sort by time taken by
/// `(elapsed_us, id)`; pass over a frame by its client bloom where the bit is set; hold the place
/// of the cap at every time taken, not only at the time of the cap.
#[test]
fn every_walk_of_every_filter_and_order_gives_each_row_once_over_many_segments() {
    for case in 0..48u64 {
        let mut rng = StdRng::seed_from_u64(0x6669_6c74_6572 + case);
        let mut clock = DAY + rng.random_range(0..HOUR);
        let mut log = build(&mut rng, &mut clock);
        for order in ORDERS {
            let filter = any_filter(&mut rng);
            walk_older(&mut rng, &mut clock, &mut log, order, false, &filter);
        }
        for order in ORDERS {
            let filter = any_filter(&mut rng);
            walk_older(&mut rng, &mut clock, &mut log, order, true, &filter);
        }
        let filter = any_filter(&mut rng);
        let changes = rng.random_range(0..20);
        let order = ORDERS[(case % 4) as usize];
        walk_newer(&mut rng, &mut clock, &mut log, order, &filter, changes);
    }
}

/// Each of the 1,024 combinations of the ten filters, with random values, walks the four orders
/// and the newer reads of one still log of many segments, under random ranges, limits and small
/// bounds: each row once, in the order of its whole key, and exactly the rows that match.
#[test]
fn every_combination_of_filters_walks_every_order_of_a_still_log() {
    let mut rng = StdRng::seed_from_u64(0x6d61_736b);
    let mut clock = DAY;
    let mut log = build(&mut rng, &mut clock);
    let mut matched = 0;
    for mask in 0..1024u16 {
        let filter = filter_of(&mut rng, mask);
        for order in ORDERS {
            walk_older(&mut rng, &mut clock, &mut log, order, false, &filter);
        }
        let order = ORDERS[usize::from(mask % 4)];
        walk_newer(&mut rng, &mut clock, &mut log, order, &filter, 0);
        matched += usize::from(log.rows.keys().any(|id| filter.matches(&log.row_of(*id))));
    }
    assert!(matched > 100, "the filters match some rows: {matched}");
}

/// Fifteen frames whose times overlap, each with its one slow row first: a first page of the time
/// taken that reads fewer rows than they hold certifies none, in both directions, because each
/// frame can hold a row before any that it read. It answers 429 and keeps its cursor, and the same
/// request answers 429 again. A deep page does the same. A range that holds three of the frames
/// answers. A walk that ends with nothing left gives an empty page with no `before`, not a 429.
/// Breaks: answer the page with a `before` at the place left; give `before` at the cursor.
#[test]
fn a_page_of_the_time_taken_with_no_certified_row_is_busy_and_keeps_its_cursor() {
    let mut log = TestLog::new(INDEX_CACHE);
    // The first row of each frame is its slow one.
    log.make = |id, at, client| Row {
        elapsed_us: if (id - 1) % 10 == 0 { 9_000 } else { 100 },
        ..row(id, at, client)
    };
    log.open_at(DAY);
    for frame in 0..15i64 {
        let times: Vec<i64> = (0..10).map(|n| DAY + frame * 100 + n * 1_000).collect();
        log.wait(&times, &[1]);
        log.flush();
    }
    for direction in [Direction::Descending, Direction::Ascending] {
        let order = Order {
            sort: Sort::Duration,
            direction,
        };
        let asked = Asked {
            bounds: Bounds {
                examined: 40,
                ..Bounds::PAGE
            },
            ..Asked::every(order, Cursor::Newest, 5)
        };
        for _ in 0..2 {
            match read(&log.reads, &log.snapshots, asked.clone()) {
                Err(ReadError::Busy(Busy::NoProgress)) => {}
                other => panic!("{direction:?}: {other:?}"),
            }
        }
        // A deep page, from a cursor inside the rows, is busy too.
        let whole = read(
            &log.reads,
            &log.snapshots,
            Asked {
                bounds: Bounds::PAGE,
                ..asked.clone()
            },
        )
        .unwrap();
        assert_eq!(whole.rows.len(), 5);
        let deep = Asked {
            cursor: Cursor::Before(whole.before.unwrap()),
            ..asked.clone()
        };
        match read(&log.reads, &log.snapshots, deep) {
            Err(ReadError::Busy(Busy::NoProgress)) => {}
            other => panic!("{direction:?}: {other:?}"),
        }
        // The first three frames alone answer within the same bound: their slow rows.
        let mut narrow = Asked {
            to: DAY + 250,
            ..asked.clone()
        };
        let mut ids = Vec::new();
        loop {
            let page = read(&log.reads, &log.snapshots, narrow.clone()).unwrap();
            ids.extend(page.rows.iter().map(|row| row.id));
            match page.before {
                Some(before) => narrow.cursor = Cursor::Before(before),
                None => break,
            }
        }
        let expected = match direction {
            Direction::Descending => [21, 11, 1],
            Direction::Ascending => [1, 11, 21],
        };
        assert_eq!(ids, expected, "{direction:?}");
        // No row of the filter: the walk ends with nothing left, under the same bound.
        let none = read(
            &log.reads,
            &log.snapshots,
            Asked {
                filter: Filter {
                    name: Some(NameFilter::exact(&Name::from_text("nothing.test").unwrap())),
                    ..Filter::default()
                },
                ..asked.clone()
            },
        )
        .unwrap();
        assert!(none.rows.is_empty() && none.before.is_none(), "{none:?}");
    }
}

/// Rows of one time taken and one `at` in two frames, read a row a page in both directions of
/// the time taken: the cursor at the last row given passes no row at its edge. Break: take the
/// cap at the cursor itself, and the row of the next id is lost.
#[test]
fn a_page_of_the_time_taken_never_passes_a_row_at_its_edge() {
    let mut log = TestLog::new(INDEX_CACHE);
    log.make = |id, at, client| Row {
        elapsed_us: 100,
        ..row(id, at, client)
    };
    log.open_at(DAY);
    for _ in 0..2 {
        log.wait(&[DAY + 5_000, DAY + 5_000, DAY + 4_000], &[1]);
        log.flush();
    }
    log.wait(&[DAY + 5_000], &[1]);
    for direction in [Direction::Descending, Direction::Ascending] {
        let order = Order {
            sort: Sort::Duration,
            direction,
        };
        let mut asked = Asked::every(order, Cursor::Newest, 1);
        let mut ids = Vec::new();
        loop {
            assert!(
                ids.len() <= 7,
                "{direction:?}: the walk gives a row again: {ids:?}"
            );
            let page = read(&log.reads, &log.snapshots, asked.clone()).unwrap();
            ids.extend(page.rows.iter().map(|row| row.id));
            match page.before {
                Some(before) => asked.cursor = Cursor::Before(before),
                None => break,
            }
        }
        let expected: Vec<i64> = match direction {
            Direction::Descending => vec![7, 5, 4, 2, 1, 6, 3],
            Direction::Ascending => vec![3, 6, 1, 2, 4, 5, 7],
        };
        assert_eq!(ids, expected, "{direction:?}");
    }
}

/// A segment whose trailer no longer reads gives its index from its frames with no dictionary,
/// and the open segment has none in the snapshot, as after the read of the disk that follows a
/// panic of the writer: a name alone, a subtree and a part of a name still give every row that
/// matches, in both. Break: answer `NoName` for a segment with no dictionary.
#[test]
fn the_name_filters_read_the_segments_with_no_dictionary_whole() {
    let mut log = TestLog::new(INDEX_CACHE);
    log.make = varied;
    log.open_names = false;
    log.open_at(DAY);
    for frame in 0..4i64 {
        let times: Vec<i64> = (0..12).map(|n| DAY + frame * 20_000 + n * 1_000).collect();
        log.wait(&times, &[1, 2]);
        log.flush();
    }
    log.open_at(DAY + HOUR);
    let (_, place) = log.sealed[0];
    let path = log.tree.path().join(place.path());
    let mut bytes = std::fs::read(&path).unwrap();
    let end = bytes.len();
    bytes[end - 20] ^= 0xff;
    std::fs::write(&path, bytes).unwrap();
    for frame in 0..3i64 {
        let times: Vec<i64> = (0..12)
            .map(|n| DAY + HOUR + frame * 20_000 + n * 1_000)
            .collect();
        log.wait(&times, &[1, 2]);
        log.flush();
    }
    let zone = Name::from_text("example.com").unwrap();
    let filters = [
        Filter {
            name: Some(NameFilter::exact(
                &Name::from_text("a.example.com").unwrap(),
            )),
            ..Filter::default()
        },
        Filter {
            name: NameFilter::subtree(&zone),
            ..Filter::default()
        },
        Filter {
            name_contains: NamePart::new("%_"),
            ..Filter::default()
        },
    ];
    for filter in filters {
        let expected: BTreeSet<i64> = log
            .rows
            .keys()
            .filter(|id| filter.matches(&log.row_of(**id)))
            .map(|id| *id as i64)
            .collect();
        assert!(!expected.is_empty());
        let in_both = expected.iter().any(|id| *id <= 48) && expected.iter().any(|id| *id > 48);
        assert!(in_both, "{filter:?} holds rows of both segments");
        let page = read(
            &log.reads,
            &log.snapshots,
            Asked {
                filter: filter.clone(),
                ..Asked::every(ORDERS[0], Cursor::Newest, 1000)
            },
        )
        .unwrap();
        let given: BTreeSet<i64> = page.rows.iter().map(|row| row.id).collect();
        assert_eq!(given, expected, "{filter:?}");
    }
}

/// A read of the time taken held at its first row while the writer appends its rows that wait as
/// a frame, seals the open segment and opens the next one gives the rows of its snapshot, in
/// their order. Break: drop the row at the synced id from its frame.
#[test]
fn a_read_of_the_time_taken_held_through_an_append_and_a_seal_gives_its_snapshot() {
    let mut log = TestLog::new(INDEX_CACHE);
    log.make = varied;
    log.open_at(DAY);
    for frame in 0..3i64 {
        let times: Vec<i64> = (0..10).map(|n| DAY + frame * 3_000 + n * 1_000).collect();
        log.wait(&times, &[1, 2, 3]);
        log.flush();
    }
    log.open_at(DAY + HOUR);
    log.wait(&[DAY + HOUR, DAY + HOUR + 1_000, DAY + 500], &[1]);
    let order = ORDERS[2];
    let mut expected: Vec<(i64, i64, i64)> =
        log.rows.keys().map(|id| key_of(&log, order, *id)).collect();
    expected.sort_unstable();
    expected.reverse();
    let (arrived_tx, arrived) = mpsc::channel::<()>();
    let (go, go_rx) = mpsc::channel::<()>();
    let go_rx = Mutex::new(go_rx);
    let first = AtomicBool::new(true);
    let asked = Asked {
        keep: Arc::new(move |_| {
            if first.swap(false, Ordering::SeqCst) {
                let _ = arrived_tx.send(());
                // The test lets the read go on, or ends and drops `go`: the wait ends either way,
                // and at the deadline at most.
                let go = go_rx.lock().unwrap_or_else(PoisonError::into_inner);
                let _ = go.recv_timeout(OUTER);
            }
            true
        }),
        ..Asked::every(order, Cursor::Newest, 1000)
    };
    let answer = start(&log.reads, &log.snapshots, asked).unwrap();
    arrived
        .recv_timeout(OUTER)
        .expect("the read reached its first row");
    log.flush();
    log.open_at(DAY + 2 * HOUR);
    log.wait(&[DAY + 2 * HOUR], &[2]);
    go.send(()).unwrap();
    let page = answer
        .recv_timeout(OUTER)
        .expect("the read answers")
        .unwrap();
    let given: Vec<(i64, i64, i64)> = page
        .rows
        .iter()
        .map(|row| key_of(&log, order, row.id as u64))
        .collect();
    assert_eq!(given, expected);
}

/// A first page newest first with no filter, and a newer read of the last rows with no filter
/// and no range, take no place: each reads only the frames of its rows, so a bound of the rows of
/// two frames, and of one frame for the newer read, fills it on a log of many segments. Break:
/// read every frame of a segment past the cursor of a newer read, its last id aside.
#[test]
fn a_read_that_takes_no_place_reads_only_the_frames_of_its_rows() {
    let mut log = TestLog::new(INDEX_CACHE);
    for segment in 0..30i64 {
        log.open_at(DAY + segment * 60_000);
        for frame in 0..2 {
            let times: Vec<i64> = (0..10)
                .map(|n| DAY + segment * 60_000 + frame * 20_000 + n * 1_000)
                .collect();
            log.wait(&times, &[1]);
            log.flush();
        }
    }
    let bound = Bounds {
        examined: 20,
        ..Bounds::PAGE
    };
    let newest = Filter::default().scans(i64::MIN, i64::MAX, ORDERS[0], Cursor::Newest);
    assert!(!newest, "a first page with no filter takes no place");
    let first = read(
        &log.reads,
        &log.snapshots,
        Asked {
            bounds: bound,
            ..Asked::every(ORDERS[0], Cursor::Newest, 10)
        },
    )
    .unwrap();
    let ids: Vec<i64> = first.rows.iter().map(|row| row.id).collect();
    assert_eq!(ids, (591..=600).rev().collect::<Vec<i64>>());
    let after = Cursor::After(595);
    assert!(!Filter::default().scans(i64::MIN, i64::MAX, ORDERS[0], after));
    let newer = read(
        &log.reads,
        &log.snapshots,
        Asked {
            bounds: Bounds {
                examined: 10,
                ..Bounds::PAGE
            },
            ..Asked::every(ORDERS[0], after, 1000)
        },
    )
    .unwrap();
    assert_eq!(newer.rows.len(), 5);
    assert!(newer.caught_up);
}

/// `Filter::scans` gives the places of today: every combination of the ten filters, each order,
/// each cursor and a range, against the table of the route written here. Break: let a first page
/// by the time taken with no filter take no place.
#[test]
fn filter_scans_takes_a_place_where_it_did() {
    let mut rng = StdRng::seed_from_u64(0x7363_616e);
    let position = |order| crate::cursor::Position {
        order,
        value: 5,
        at: DAY,
        id: 3,
        ceiling: 9,
    };
    for mask in 0..1024u16 {
        let filter = filter_of(&mut rng, mask);
        for order in ORDERS {
            let duration = order.sort == Sort::Duration;
            // The table: the first page, a `Before`, an `after` of every row, and an `after` of a
            // range.
            let table: [(Cursor, i64, i64, bool); 5] = [
                (Cursor::Newest, i64::MIN, i64::MAX, mask != 0 || duration),
                (Cursor::Before(position(order)), i64::MIN, i64::MAX, true),
                (Cursor::After(7), i64::MIN, i64::MAX, mask != 0),
                (Cursor::After(7), 0, i64::MAX, mask != 0),
                (Cursor::After(7), 1, i64::MAX - 1, true),
            ];
            for (cursor, from, to, scans) in table {
                assert_eq!(
                    filter.scans(from, to, order, cursor),
                    scans,
                    "{filter:?} {order:?} {cursor:?} {from} {to}"
                );
            }
        }
    }
}

/// The names of [`many`]: each row its own, more than one step of the scan of a dictionary.
static MANY: std::sync::LazyLock<Vec<String>> =
    std::sync::LazyLock::new(|| (0..=1200).map(|n| format!("n{n:05}.many.test.")).collect());

/// The row of `id`, with a name that no other row holds.
fn many(id: u64, at: i64, client: u8) -> Row<'static> {
    Row {
        name: Some(MANY[usize::try_from(id).unwrap()].as_str()),
        ..row(id, at, client)
    }
}

/// A page whose time ends in the scan of the dictionary of a segment, before any frame decodes,
/// loses no row: the one name that matches sits past the first step of the scan. The time sort
/// moves its cursor to the segment and then answers 429 there, the sort by time taken answers 429
/// at once, and the same cursor with the time of a page gives the row. Break: answer `NoName`
/// where the time stops the scan.
#[test]
fn a_page_whose_time_stops_the_scan_of_a_dictionary_loses_no_row() {
    let mut log = TestLog::new(INDEX_CACHE);
    log.make = many;
    log.open_at(DAY);
    let times: Vec<i64> = (0..1100).map(|n| DAY + n).collect();
    log.wait(&times, &[1]);
    log.flush();
    log.open_at(DAY + HOUR);
    log.wait(&[DAY + HOUR], &[1]);
    log.flush();
    let filter = Filter {
        name_contains: NamePart::new("n01050"),
        ..Filter::default()
    };
    let stopped = Bounds {
        time: Duration::ZERO,
        ..Bounds::PAGE
    };
    for order in ORDERS {
        let asked = |cursor, bounds| Asked {
            filter: filter.clone(),
            bounds,
            ..Asked::every(order, cursor, 10)
        };
        let ids = |page: &Page| page.rows.iter().map(|row| row.id).collect::<Vec<_>>();
        let first = read(&log.reads, &log.snapshots, asked(Cursor::Newest, stopped));
        let cursor = match order.sort {
            Sort::Time => {
                let page = first.unwrap();
                assert!(page.rows.is_empty(), "{order:?}");
                let before = page.before.expect("the walk goes on");
                let cursor = Cursor::Before(before);
                assert!(
                    matches!(
                        read(&log.reads, &log.snapshots, asked(cursor, stopped)),
                        Err(ReadError::Busy(Busy::NoProgress))
                    ),
                    "{order:?}"
                );
                cursor
            }
            Sort::Duration => {
                assert!(
                    matches!(first, Err(ReadError::Busy(Busy::NoProgress))),
                    "{order:?}: {first:?}"
                );
                Cursor::Newest
            }
        };
        let page = read(&log.reads, &log.snapshots, asked(cursor, Bounds::PAGE)).unwrap();
        assert_eq!(ids(&page), [1050], "{order:?}");
    }
}
