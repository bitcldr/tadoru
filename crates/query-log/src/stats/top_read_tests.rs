//! The reads of `top` across the frames of one read and across a restart: the segment that a
//! read holds, the segments that went, and an hour whose early seal went before a restart.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::Arc;

use super::catalog_tests::{seal, sealed, store, write};
use super::hourly_tests::{DAY, MINUTE, publish, row, tree};
use super::span::State;
use super::top::{ListKind, Log};
use super::top_tests::{DECEMBER, NOW, empty_published, on_slot, sealed_log};
use super::{MERGE_BYTES, Stats};
use crate::frame::{Body, Counters, Position, UNKNOWN_PARTS};
use crate::index::{Catalog, INDEX_CACHE};
use crate::reads::{Held, Reads};
use crate::rollup::bench::{Bench, in_the_log};
use crate::rollup::{HOUR_MS, Months, OPEN_HOUR};
use crate::segment::{OpenSegment, Place, Rule, segment_bytes};
use crate::{OneIn, Source};

/// What a restart gives the hour `H` of two early seals, the first and the last, where damage
/// took one of them before the restart.
#[derive(Debug)]
struct Restarted {
    /// The count of early parts that the start set.
    started: u8,
    /// The count that the seal of `H` that is not early holds, and that of the next hour.
    next: (u8, u8),
    /// The totals of `H`, queries and blocked, in the read and in the log.
    totals: (u64, u64),
    logged: (u64, u64),
    /// Whether `H` and the next hour are exact.
    exact: (bool, bool),
    /// The states of `H` and the next hour.
    states: (State, State),
}

fn after_restart(lose_first: bool) -> Restarted {
    let root = tempfile::tempdir().unwrap();
    let mut bench = Bench::fresh(root.path(), DAY);
    let hour = DAY + HOUR_MS;
    let mut rows = |at: i64, name: &'static str, source: Source| {
        let position = bench.rows(vec![row(at, name, 1, source)], OneIn::of(1));
        bench.flush(at + MINUTE);
        position
    };
    rows(DAY + MINUTE, "a.example.", Source::Blocked);
    let first = rows(hour + 2 * MINUTE, "b.example.", Source::Blocked);
    let second = rows(hour + 4 * MINUTE, "c.example.", Source::Cache);
    rows(hour + 6 * MINUTE, "d.example.", Source::Blocked);
    drop(bench);
    // The early seals that a redaction writes: each counts the frames after the one before it.
    let early = |covers, queries, blocked| {
        let mut one = seal(hour, 0);
        one.counters = Counters {
            queries,
            blocked,
            ..Counters::default()
        };
        one.covers = Some(covers);
        one.early = true;
        one.lists = None;
        one.origin = Some(DAY);
        one
    };
    let left = match lose_first {
        true => early(second, 1, 0),
        false => early(first, 1, 1),
    };
    write(&tree(root.path()), DECEMBER, &[sealed(left)]);
    let (mut bench, _) = Bench::start(root.path(), hour + 8 * MINUTE, OPEN_HOUR, 400);
    let started = bench.rollups.early_parts();
    bench.rows(
        vec![row(hour + 9 * MINUTE, "e.example.", 1, Source::Blocked)],
        OneIn::of(1),
    );
    bench.flush(hour + 2 * HOUR_MS + MINUTE);
    let months = Months::read(&tree(root.path())).unwrap();
    let parts_of = |at: i64| {
        months
            .seals()
            .into_iter()
            .find(|one| one.hour == at && !one.early)
            .map(|one| one.early_parts)
            .unwrap()
    };
    let next = (parts_of(hour), parts_of(hour + HOUR_MS));
    let stats = Arc::new(Stats::new(tree(root.path()), 400));
    publish(&stats, &mut bench);
    let open = bench.log.open.take().unwrap();
    let (reads, published) = sealed_log(tree(root.path()), open, INDEX_CACHE);
    let read = |range: (i64, i64)| {
        let (stats, published) = (Arc::clone(&stats), Arc::clone(&published));
        on_slot(&reads, move |slot, reads| {
            let take = || Arc::clone(&published);
            let log = Log {
                slot,
                reads,
                take: &take,
            };
            let found = stats
                .top_read(&log, ListKind::Blocked, range, NOW, MERGE_BYTES)
                .unwrap();
            ((found.tally.queries, found.tally.blocked), found.exact())
        })
    };
    let (totals, exact) = read((hour, hour));
    let (_, next_exact) = read((hour + HOUR_MS, hour + HOUR_MS));
    let logged = &in_the_log(root.path())[&hour];
    let (_, states) = stats.hours(hour, hour + HOUR_MS, NOW).unwrap();
    Restarted {
        started,
        next,
        totals,
        logged: (logged.queries, logged.blocked),
        exact: (exact, next_exact),
        states: (states[0].state, states[1].state),
    }
}

/// Two early seals of an hour, then damage takes one, then a restart before the seal of the hour
/// that is not early. Where the first went, the start finds the last, sets the count of early
/// parts to unknown, and the seal of the hour says so: the hour is never exact, and it lacks the
/// part of the first. Where the last went, the start counts its frames again from the first: the
/// totals of the hour equal the log, and it is never exact either. The hour ends with a seal of
/// its own, so the empty hour after it is whole. Break: read an unknown count of early parts as
/// whole.
#[test]
fn an_early_seal_lost_before_a_restart_keeps_its_hour_not_exact() {
    for lose_first in [true, false] {
        let after = after_restart(lose_first);
        assert_eq!(
            (after.started, after.next),
            (UNKNOWN_PARTS, (UNKNOWN_PARTS, 0))
        );
        assert_eq!(after.exact, (false, true), "{after:?}");
        assert_eq!(after.states, (State::PartMissing, State::Whole));
        assert_eq!(after.logged, (4, 3));
        match lose_first {
            true => assert_eq!(after.totals, (3, 2), "the part of the first went"),
            false => assert_eq!(
                after.totals, after.logged,
                "the replay counts the last again"
            ),
        }
    }
}

/// A read keeps the segment that it opened across its frames, and a segment that went stays gone
/// for it. Break: open the segment again for each frame, or forget the segments that went.
#[test]
fn a_read_holds_its_segment_and_the_segments_that_went() {
    let (_root, tree) = store();
    let place = Place::of_day(DAY, 1).unwrap();
    let mut open = OpenSegment::open(&tree, place, 1, [7; 16], DAY, segment_bytes(1024)).unwrap();
    let rows = vec![crate::reads::testing::row(1, DAY, 1)];
    let at: Position = open.append(&Body::Rows(rows)).unwrap();
    open.sync().unwrap();
    let sealed = open.seal(Rule::Size).unwrap();
    let reads = Arc::new(Reads::with_cache(
        Arc::new(tree),
        Catalog::default(),
        INDEX_CACHE,
    ));
    let published = empty_published();
    let seen = on_slot(&reads, move |slot, reads| {
        let frame = |held: &mut Held| reads.frame_at(slot, &published, held, at).unwrap();
        let mut held = Held::default();
        let before = frame(&mut held).is_some();
        let gone = held.gone().to_vec();
        reads.catalog().sealed(&sealed, 1);
        let still_gone = frame(&mut held).is_some();
        let mut fresh = Held::default();
        let found = frame(&mut fresh).is_some();
        let last = fresh.last();
        reads.forget(1);
        let kept = frame(&mut fresh).is_some();
        let forgotten = frame(&mut Held::default()).is_some();
        (before, gone, still_gone, found, last, kept, forgotten)
    });
    assert_eq!(seen, (false, vec![1], false, true, Some(1), true, false));
}
