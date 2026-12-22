//! `top` and `top-blocked` on the rollups: the read of a lists frame by its place, admission,
//! the ranks against the log of the writer, the partition of the days, each condition of `exact`,
//! `names_since` and `names_missing`, and the bound of the merge.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::BTreeMap;
use std::sync::{Arc, PoisonError};

use super::catalog_tests::{seal, sealed, store, write};
use super::hourly_tests::{DAY, MINUTE, publish, row, stats, view_of};
use super::top::{ListKind, Log, MERGE_BYTES, Rounded, blocked_answer};
use super::{Stats, StatsError};
use crate::durable::Tree;
use crate::frame::{Body, Correction, Counters, HourlyLists, IndexEntry, Mark, Position, Sampling};
use crate::index::{Catalog, INDEX_CACHE};
use crate::reads::testing::TestLog;
use crate::reads::{Bounds, Busy, Held, Published, ReadError, Reads, Slot};
use crate::rollup::bench::Bench;
use crate::rollup::{DAY_MS, HOUR_MS, OwnedList, OwnedLists, SealKey};
use crate::segment::{OpenSegment, Place, Rule, Sealed, segment_bytes};
use crate::{BlockedRanked, BlockedTop, Kept, OTHER, OneIn, Ranked, RankedTop, Source, Top};

pub(super) const DECEMBER: (i32, u8) = (2026, 12);
/// Two days after the day of the tests, so each hour of it is past.
pub(super) const NOW: i64 = DAY + 2 * DAY_MS;

/// The reads of a log, and the snapshot of its writer.
pub(super) type LogOf = (Arc<Reads>, Arc<Published<()>>);

/// Run `job` on a thread of `reads`, as the route does.
pub(super) fn on_slot<T: Send + 'static>(
    reads: &Arc<Reads>,
    job: impl FnOnce(&Slot, &Reads) -> T + Send + 'static,
) -> T {
    let held = Arc::clone(reads);
    reads
        .run(move |slot| job(slot, &held))
        .unwrap()
        .recv()
        .unwrap()
}

pub(super) fn top(
    stats: &Arc<Stats>,
    log: &LogOf,
    which: Top,
    range: (i64, i64),
) -> Rounded<RankedTop> {
    try_top(stats, log, which, range, 10).unwrap()
}

fn try_top(
    stats: &Arc<Stats>,
    (reads, published): &LogOf,
    which: Top,
    range: (i64, i64),
    limit: usize,
) -> Result<Rounded<RankedTop>, StatsError> {
    let (stats, published) = (Arc::clone(stats), Arc::clone(published));
    on_slot(reads, move |slot, reads| {
        let take = || Arc::clone(&published);
        stats.top(slot, reads, &take, which, range, limit, NOW)
    })
}

pub(super) fn blocked(stats: &Arc<Stats>, log: &LogOf, range: (i64, i64)) -> Rounded<BlockedTop> {
    blocked_within(stats, log, range, 10, MERGE_BYTES)
}

/// `top_blocked` with a bound of `bound` bytes for its merge.
pub(super) fn blocked_within(
    stats: &Arc<Stats>,
    (reads, published): &LogOf,
    range: (i64, i64),
    limit: usize,
    bound: usize,
) -> Rounded<BlockedTop> {
    let (stats, published) = (Arc::clone(stats), Arc::clone(published));
    on_slot(reads, move |slot, reads| {
        let take = || Arc::clone(&published);
        let log = Log {
            slot,
            reads,
            take: &take,
        };
        let found = stats
            .top_read(&log, ListKind::Blocked, range, NOW, bound)
            .unwrap();
        blocked_answer(found, limit)
    })
}

pub(super) fn empty_published() -> Arc<Published<()>> {
    Arc::new(Published {
        open: None,
        frames: Vec::new(),
        names: None,
        synced: None,
        chunks: Vec::new(),
        issued: 0,
    })
}

/// Seal `open`, and the reads of a log that holds it alone, whose cache holds `cache` bytes.
pub(super) fn sealed_log(tree: Tree, open: OpenSegment, cache: usize) -> LogOf {
    sealed_log_of(tree, vec![open], cache)
}

/// Seal each of `opens`, and the reads of a log that holds them.
fn sealed_log_of(tree: Tree, opens: Vec<OpenSegment>, cache: usize) -> LogOf {
    let catalog = Catalog::default();
    for open in opens {
        let number = open.number();
        catalog.sealed(&open.seal(Rule::Size).unwrap(), number);
    }
    let reads = Reads::with_cache(Arc::new(tree), catalog, cache);
    (Arc::new(reads), empty_published())
}

/// The frame at `position` of the log of `test`, read on a thread of its reads.
fn frame_of(test: &TestLog, position: Position) -> Option<Vec<u8>> {
    let published = Arc::clone(
        &test
            .snapshots
            .lock()
            .unwrap_or_else(PoisonError::into_inner),
    );
    on_slot(&test.reads, move |slot, reads| {
        reads
            .frame_at(slot, &published, &mut Held::default(), position)
            .unwrap()
    })
}

/// A frame of the open segment reads from the snapshot, and of a sealed one through the cache.
/// A frame that the segment does not hold, a segment that the log never had, and a segment that
/// the prune deleted give nothing. Break: take the entry of another frame.
#[test]
fn frame_at_gives_nothing_for_a_gone_segment_or_entry() {
    let mut test = TestLog::new(INDEX_CACHE);
    test.open_at(DAY);
    test.wait(&[DAY + MINUTE], &[1]);
    test.flush();
    let number = test.snapshots.lock().unwrap().frames[0][0].number;
    let at = Position {
        segment: 1,
        frame: number,
    };
    let open = frame_of(&test, at).expect("the frame of the open segment");
    assert!(matches!(
        crate::frame::read(&open, 0, crate::frame::Before::default(), &mut Vec::new()),
        Ok(crate::frame::Read::Valid {
            body: Body::Rows(_),
            ..
        })
    ));
    let other = Position {
        segment: 1,
        frame: number + 50,
    };
    assert_eq!(frame_of(&test, other), None);
    let unknown = Position {
        segment: 9,
        frame: number,
    };
    assert_eq!(frame_of(&test, unknown), None);
    test.open_at(DAY + HOUR_MS);
    assert_eq!(frame_of(&test, at), Some(open));
    assert_eq!(frame_of(&test, other), None);
    assert_eq!(test.delete_oldest(), Some(1));
    assert_eq!(frame_of(&test, at), None);
}

/// Each refusal of the reads gives a busy read: a cache with no room for the index of the
/// segment of the lists, and no thread free. A read that failed is a file that did not read.
/// Break: map a busy read to another error.
#[test]
fn a_top_read_that_meets_a_full_cache_is_busy() {
    let root = tempfile::tempdir().unwrap();
    let mut bench = Bench::fresh(root.path(), DAY);
    bench.rows(
        vec![row(DAY, "a.example.", 1, Source::Blocked)],
        OneIn::of(1),
    );
    bench.flush(DAY + 2 * HOUR_MS);
    let stats = Arc::new(stats(root.path()));
    publish(&stats, &mut bench);
    let open = bench.log.open.take().unwrap();
    let log = sealed_log(super::hourly_tests::tree(root.path()), open, 1);
    let range = (DAY, DAY + HOUR_MS);
    assert!(matches!(
        try_top(&stats, &log, Top::Domains, range, 10),
        Err(StatsError::Busy)
    ));
    assert!(matches!(
        StatsError::from(ReadError::Busy(Busy::Cache)),
        StatsError::Busy
    ));
    assert!(matches!(StatsError::from(Busy::Threads), StatsError::Busy));
    assert!(matches!(
        StatsError::from(ReadError::Refused(String::from("no"))),
        StatsError::Refused(_)
    ));
    let failed = crate::segment::SegmentError::Clock(0);
    assert!(matches!(
        StatsError::from(ReadError::from(failed)),
        StatsError::Fault(_)
    ));
}

/// The questions of the rows of a test, by key: queries and blocked.
type Oracle = BTreeMap<String, (u64, u64)>;

fn oracle_of(rows: &[(i64, &str, u8, Source)], one_in: u64) -> (Oracle, Oracle, Oracle) {
    let (mut names, mut clients, mut blocked) = (Oracle::new(), Oracle::new(), Oracle::new());
    for (_, name, client, source) in rows {
        let is = u64::from(*source == Source::Blocked) * one_in;
        let add = |map: &mut Oracle, key: String| {
            let sum = map.entry(key).or_default();
            sum.0 += one_in;
            sum.1 += is;
        };
        add(&mut names, (*name).to_owned());
        add(&mut clients, format!("10.0.0.{client}"));
        if is > 0 {
            add(&mut blocked, (*name).to_owned());
        }
    }
    (names, clients, blocked)
}

fn ranked_of(answer: &RankedTop) -> Oracle {
    answer
        .ranked
        .iter()
        .map(|ranked| (ranked.key.clone(), (ranked.queries, ranked.blocked)))
        .collect()
}

/// The ranks of the three routes equal the rows of the log that the writer counted, over sealed
/// hours and the open hour of the view, with no `other` row where every key is listed. The
/// blocked names are exact. Break: merge the list of another kind, or leave out the view.
#[test]
fn the_ranks_equal_the_log_of_the_writer() {
    for one_in in [1u64, 3] {
        let root = tempfile::tempdir().unwrap();
        let mut bench = Bench::fresh(root.path(), DAY);
        let rows: Vec<(i64, &str, u8, Source)> = (0..60)
            .map(|index: i64| {
                let names = ["a.example.", "b.example.", "c.example.", "d.example."];
                let source = match index % 5 {
                    0 | 3 => Source::Blocked,
                    _ => Source::Cache,
                };
                let name = names[usize::try_from(index * 7 % 4).unwrap()];
                let client = u8::try_from(index % 3 + 1).unwrap();
                (DAY + index * 4 * MINUTE, name, client, source)
            })
            .collect();
        for chunk in rows.chunks(5) {
            let built = chunk
                .iter()
                .map(|(at, name, client, source)| row(*at, name, *client, *source))
                .collect();
            bench.rows(built, OneIn::of(u32::try_from(one_in).unwrap()));
            bench.flush(chunk[chunk.len() - 1].0);
        }
        let stats = Arc::new(stats(root.path()));
        publish(&stats, &mut bench);
        let open = bench.log.open.take().unwrap();
        let log = sealed_log(super::hourly_tests::tree(root.path()), open, INDEX_CACHE);
        let range = (DAY, DAY + 5 * HOUR_MS);
        let (names, clients, blocked_names) = oracle_of(&rows, one_in);
        let domains = top(&stats, &log, Top::Domains, range);
        assert_eq!(ranked_of(&domains.answer), names, "one in {one_in}");
        assert_eq!(
            ranked_of(&top(&stats, &log, Top::Clients, range).answer),
            clients
        );
        let answer = blocked(&stats, &log, range).answer;
        let found: Oracle = answer
            .names
            .iter()
            .map(|ranked| (ranked.key.clone(), (ranked.blocked, ranked.blocked)))
            .collect();
        assert_eq!(found, blocked_names);
        assert_eq!(answer.exact, one_in == 1);
        assert_eq!(domains.answer.names_since, Some(DAY));
        assert!(!domains.answer.names_missing && !domains.rounded_to_days);
        let kept = match one_in {
            1 => Kept::All,
            n => Kept::OneIn(OneIn::of(u32::try_from(n).unwrap())),
        };
        assert_eq!(domains.answer.kept, kept);
        let limited = try_top(&stats, &log, Top::Domains, range, 1)
            .unwrap()
            .answer;
        let total: u64 = names.values().map(|sum| sum.0).sum();
        let blocked_total: u64 = names.values().map(|sum| sum.1).sum();
        assert_eq!(limited.ranked.len(), 2);
        assert_eq!(limited.ranked[1].key, OTHER);
        // A sampled rank weighs its rows by N, past the counters, and `other` is not scaled.
        if one_in == 1 {
            assert_eq!(limited.ranked[0].queries + limited.ranked[1].queries, total);
            assert_eq!(
                limited.ranked[0].blocked + limited.ranked[1].blocked,
                blocked_total
            );
        }
    }
}

/// How a test hour points at its list.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum ListAt {
    Own,
    None,
    Gone,
    Of(i64),
}

/// An hour of a store written by hand: its seal and its list of names, with blocked counts.
#[derive(Debug, Clone)]
pub(super) struct HourCase {
    pub(super) hour: i64,
    pub(super) names: Vec<(&'static str, u64, u64)>,
    /// The questions past those of the names.
    pub(super) unnamed: (u64, u64),
    pub(super) whole: bool,
    pub(super) list: ListAt,
    /// Blocked questions that the seal counts past its list.
    pub(super) blocked_more: u64,
    pub(super) purged: bool,
    pub(super) sampling: Sampling,
    pub(super) early: bool,
    pub(super) early_parts: u8,
    pub(super) corrections: Vec<Correction>,
}

pub(super) fn hour_case(hour: i64, names: &[(&'static str, u64, u64)]) -> HourCase {
    HourCase {
        hour,
        names: names.to_vec(),
        unnamed: (0, 0),
        whole: true,
        list: ListAt::Own,
        blocked_more: 0,
        purged: false,
        sampling: Sampling::default(),
        early: false,
        early_parts: 0,
        corrections: Vec::new(),
    }
}

/// The lists of `names`, by count down and then by key, as the writer orders them.
pub(super) fn lists_of(names: &[(&'static str, u64, u64)], whole: bool) -> OwnedLists {
    let list = |mut entries: Vec<(Box<str>, u64, u64)>| {
        entries.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
        OwnedList {
            entries,
            other: 0,
            whole,
        }
    };
    let (queries, blocked) = names.iter().fold((0, 0), |(q, b), (_, count, blocked)| {
        (q + count, b + blocked)
    });
    OwnedLists {
        names: list(
            names
                .iter()
                .map(|(key, count, blocked)| ((*key).into(), *count, *blocked))
                .collect(),
        ),
        clients: list(
            std::iter::once(("10.0.0.1".into(), queries, blocked))
                .filter(|(_, count, _)| *count > 0)
                .collect(),
        ),
        blocked: list(
            names
                .iter()
                .filter(|(_, _, blocked)| *blocked > 0)
                .map(|(key, _, blocked)| ((*key).into(), *blocked, *blocked))
                .collect(),
        ),
    }
}

/// A store written by hand: the hours of `hours` with their seals in the December file and their
/// lists in segment 1, after a frame of rows, and `more` after them in the file. Where `keep` is
/// false, the prune took the segment. A view of the next day, after every seal, is in the slot.
pub(super) fn hand(
    hours: &[HourCase],
    more: &[Body<'_>],
    keep: bool,
) -> (tempfile::TempDir, Arc<Stats>, LogOf) {
    hand_in(hours, more, keep, false)
}

/// [`hand`] with the lists in segment 2, sealed with no row, after segment 1 with its rows.
pub(super) fn hand_lists_alone(
    hours: &[HourCase],
    more: &[Body<'_>],
) -> (tempfile::TempDir, Arc<Stats>, LogOf) {
    hand_in(hours, more, true, true)
}

fn hand_in(
    hours: &[HourCase],
    more: &[Body<'_>],
    keep: bool,
    lists_alone: bool,
) -> (tempfile::TempDir, Arc<Stats>, LogOf) {
    let (root, tree) = store();
    let segment_at = |number: u32| {
        let place = Place::of_day(DAY, number).unwrap();
        OpenSegment::open(
            &tree,
            place,
            u64::from(number),
            [7; 16],
            DAY,
            segment_bytes(1024),
        )
        .unwrap()
    };
    let mut first = segment_at(1);
    let rows = vec![crate::reads::testing::row(1, DAY, 1)];
    first.append(&Body::Rows(rows)).unwrap();
    let mut opens = vec![first];
    if lists_alone {
        opens.push(segment_at(2));
    }
    let list_segment = u64::try_from(opens.len()).unwrap();
    let open = opens.last_mut().unwrap();
    let mut places = Vec::new();
    for case in hours {
        let lists = lists_of(&case.names, case.whole);
        let body = Body::HourlyLists(Box::new(HourlyLists {
            hour: case.hour,
            lists: lists.view(),
        }));
        places.push(open.append(&body).unwrap());
    }
    open.sync().unwrap();
    let mut bodies = Vec::new();
    for (index, case) in hours.iter().enumerate() {
        let mut one = seal(case.hour, 1);
        let (queries, blocked) = case
            .names
            .iter()
            .fold(case.unnamed, |(q, b), (_, count, more)| {
                (q + count, b + more)
            });
        one.counters = Counters {
            queries,
            blocked: blocked + case.blocked_more,
            ..Counters::default()
        };
        one.origin = Some(DAY);
        one.purged = case.purged;
        one.sampling = case.sampling;
        one.early = case.early;
        one.early_parts = case.early_parts;
        one.corrections.clone_from(&case.corrections);
        one.lists = match case.list {
            ListAt::Own => Some(places[index]),
            ListAt::None => None,
            ListAt::Gone => Some(Position {
                segment: list_segment,
                frame: 999,
            }),
            ListAt::Of(hour) => hours
                .iter()
                .position(|other| other.hour == hour)
                .map(|at| places[at]),
        };
        bodies.push(sealed(one));
    }
    bodies.extend(more.iter().cloned());
    write(&tree, DECEMBER, &bodies);
    let stats = Arc::new(Stats::new(super::hourly_tests::tree(root.path()), 400));
    stats.publish(view_of(DAY + DAY_MS, 0, Some(CUT), 0));
    let log = if keep {
        sealed_log_of(tree, opens, INDEX_CACHE)
    } else {
        drop(opens);
        let reads = Reads::with_cache(Arc::new(tree), Catalog::default(), INDEX_CACHE);
        (Arc::new(reads), empty_published())
    };
    (root, stats, log)
}

pub(super) const H0: i64 = DAY;
pub(super) const H1: i64 = DAY + HOUR_MS;
pub(super) const H2: i64 = DAY + 2 * HOUR_MS;
pub(super) const H5: i64 = DAY + 5 * HOUR_MS;

/// A cutoff of a view past every seal.
pub(super) const CUT: SealKey = SealKey {
    covers: Some(Position {
        segment: u64::MAX,
        frame: u32::MAX,
    }),
    end: i64::MAX,
    ordinary: true,
    hour: i64::MAX,
};

pub(super) fn two_hours() -> Vec<HourCase> {
    vec![
        hour_case(H0, &[("a.example.", 4, 3), ("b.example.", 2, 2)]),
        hour_case(H1, &[("a.example.", 4, 3), ("b.example.", 2, 2)]),
    ]
}

/// Whole lists that sum to their blocked counters are exact. The ranks sum the hours, ties go by
/// the key, and `limit` makes an `other` row that keeps the answer exact. An empty range is
/// exact and names nothing. Break: order ties against the key, or read the limit as inexact.
#[test]
fn whole_lists_are_exact_and_rank_by_their_counts() {
    let (_root, stats, log) = hand(&two_hours(), &[], true);
    let range = (H0, H1);
    let answer = blocked(&stats, &log, range).answer;
    assert_eq!(
        answer.names,
        vec![
            BlockedRanked {
                key: "a.example.".into(),
                blocked: 6
            },
            BlockedRanked {
                key: "b.example.".into(),
                blocked: 4
            },
        ]
    );
    assert!(answer.exact);
    assert_eq!(
        (answer.names_since, answer.names_missing),
        (Some(H0), false)
    );
    let limited = blocked_within(&stats, &log, range, 1, MERGE_BYTES).answer;
    assert_eq!(
        limited.names[1],
        BlockedRanked {
            key: OTHER.into(),
            blocked: 4
        }
    );
    assert!(limited.exact);
    let domains = top(&stats, &log, Top::Domains, range).answer;
    assert_eq!(
        domains.ranked[0],
        Ranked {
            key: "a.example.".into(),
            queries: 8,
            blocked: 6
        }
    );
    let mut tied = two_hours();
    tied[0].names = vec![("b.example.", 2, 1), ("a.example.", 2, 1)];
    tied[1].names = vec![];
    let (_root, stats, log) = hand(&tied, &[], true);
    let names = blocked(&stats, &log, range).answer.names;
    assert_eq!(names[0].key, "a.example.");
    let none = blocked(&stats, &log, (H1 + 1, H1)).answer;
    assert!(none.exact && none.names.is_empty() && none.names_since.is_none());
}

/// A change of the hours of a case.
type Change = Box<dyn Fn(&mut Vec<HourCase>)>;

/// Each condition alone makes `top_blocked` not exact: a correction, a purge, sampling, a list
/// that is not whole, a list that does not sum to its seal, no list, a list frame that went, a
/// list frame of another hour, a missing hour, a part that went, a mark of the day, and the bound
/// of the merge. Break: leave each condition out in turn.
#[test]
fn each_condition_alone_makes_top_blocked_not_exact() {
    let exact = |hours: &[HourCase], more: &[Body<'_>], bound: usize| {
        let (_root, stats, log) = hand(hours, more, true);
        blocked_within(&stats, &log, (H0, H2), 10, bound)
            .answer
            .exact
    };
    let base = || {
        let mut hours = two_hours();
        hours.push(hour_case(H2, &[("c.example.", 2, 2)]));
        hours
    };
    assert!(exact(&base(), &[], MERGE_BYTES), "the base case");
    let cases: Vec<(&str, Change)> = vec![
        (
            "a correction",
            Box::new(|hours| {
                hours[2].corrections = vec![Correction {
                    hour: H0,
                    counters: Counters {
                        queries: 1,
                        ..Counters::default()
                    },
                    sampling: Sampling::default(),
                }];
            }),
        ),
        ("a purge", Box::new(|hours| hours[1].purged = true)),
        (
            "sampling",
            Box::new(|hours| hours[1].sampling.n = Some((3, 3))),
        ),
        (
            "counts alone",
            Box::new(|hours| hours[1].sampling.counts = true),
        ),
        ("not whole", Box::new(|hours| hours[1].whole = false)),
        ("a sum short", Box::new(|hours| hours[1].blocked_more = 1)),
        ("no list", Box::new(|hours| hours[1].list = ListAt::None)),
        (
            "a frame gone",
            Box::new(|hours| hours[1].list = ListAt::Gone),
        ),
        (
            "another hour",
            Box::new(|hours| hours[1].list = ListAt::Of(H0)),
        ),
        ("a missing hour", Box::new(|hours| drop(hours.remove(1)))),
        ("a part gone", Box::new(|hours| hours[1].early_parts = 1)),
    ];
    for (name, change) in &cases {
        let mut hours = base();
        change(&mut hours);
        assert!(!exact(&hours, &[], MERGE_BYTES), "{name}");
    }
    assert!(
        !exact(&base(), &[Body::Mark(Mark::Day(DAY))], MERGE_BYTES),
        "a mark"
    );
    assert!(!exact(&base(), &[], 100), "the bound of the merge");
}

/// A walk of the index of a segment that runs out of the time of a page is busy, though the frame
/// is still there: the read can go again. With the time of a page, the frame reads. An entry past
/// the end of its file gives nothing. Break: read an interrupted walk as a frame that went.
#[test]
fn an_interrupted_walk_of_an_index_is_busy() {
    let mut test = TestLog::new(INDEX_CACHE);
    test.open_at(DAY);
    for minute in 1..4 {
        test.wait(&[DAY + minute * MINUTE], &[1]);
        test.flush();
    }
    let snapshot = Arc::clone(&test.snapshots.lock().unwrap());
    let entries: Vec<IndexEntry> = snapshot
        .frames
        .iter()
        .flat_map(|frames| frames.iter().cloned())
        .collect();
    test.stop();
    let catalog = Catalog::default();
    catalog.sealed(
        &Sealed {
            place: Place::of_day(DAY, 1).unwrap(),
            entries: entries.clone(),
            damaged: false,
        },
        1,
    );
    let reads = Arc::new(Reads::with_cache(
        Arc::clone(&test.tree),
        catalog,
        INDEX_CACHE,
    ));
    let last = entries.last().unwrap();
    let at = Position {
        segment: 1,
        frame: last.number,
    };
    let walk = move |bounds: Bounds| {
        let published = empty_published();
        on_slot(&reads, move |slot, reads| {
            reads.frame_within(slot, &published, &mut Held::default(), at, &bounds)
        })
    };
    let ended = Bounds {
        time: std::time::Duration::ZERO,
        ..Bounds::PAGE
    };
    assert!(matches!(
        walk(ended),
        Err(ReadError::Busy(Busy::NoProgress))
    ));
    assert!(walk(Bounds::PAGE).unwrap().is_some());
    let mut past = last.clone();
    past.number += 70;
    past.offset += 1 << 20;
    let mut frames = snapshot.frames.clone();
    frames.push(Arc::from(vec![past.clone()]));
    let published = Arc::new(Published {
        open: Some(1),
        frames,
        names: None,
        synced: None,
        chunks: Vec::<()>::new(),
        issued: 0,
    });
    let gone = Position {
        segment: 1,
        frame: past.number,
    };
    let reads = Arc::new(Reads::with_cache(
        Arc::clone(&test.tree),
        Catalog::default(),
        INDEX_CACHE,
    ));
    reads.catalog().opened(1, Place::of_day(DAY, 1).unwrap());
    let read = on_slot(&reads, move |slot, reads| {
        reads.frame_at(slot, &published, &mut Held::default(), gone)
    });
    assert_eq!(read.unwrap(), None);
}
