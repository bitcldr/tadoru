//! The tests of the delete by the days of a part of a segment that a redaction wrote as parts,
//! out of the order of the numbers: such a part holds older rows than the segments of the numbers
//! between, and the days still take it. An ordinary segment keeps the order.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use super::account_tests::bound;
use super::{Ask, Bound, bind, prune};
use crate::durable::Tree;
use crate::frame::{Body, Position, Row};
use crate::segment::{Known, OpenSegment, Place, Rule, survey};

const T0: i64 = 1_796_256_000_000;
const DAY_MS: i64 = 24 * 3_600_000;
const STORE: [u8; 16] = [7; 16];

/// A row of the id `id` at `at`, with a name and a client.
fn row(id: u64, at: i64) -> Row<'static> {
    crate::reads::testing::row(id, at, 1)
}

/// A sealed segment of number `number` in the folder of the day of `day`, with a frame of one row
/// for each pair of an id and a time of `rows`.
fn sealed(tree: &Tree, number: u64, day: i64, rows: &[(u64, i64)]) {
    let place = Place::of_day(day, u32::try_from(number).unwrap()).unwrap();
    tree.make_folders(&place.folder()).unwrap();
    let mut open = OpenSegment::open(tree, place, number, STORE, day, 8 << 20).unwrap();
    for (id, at) in rows {
        open.append(&Body::Rows(vec![row(*id, *at)])).unwrap();
    }
    open.sync().unwrap();
    open.seal(Rule::Size).unwrap();
}

/// The floor that covers each frame of the segment `number`.
const fn through(number: u64) -> Option<Position> {
    Some(Position {
        segment: number,
        frame: u32::MAX,
    })
}

fn ask(now: i64, floor: Option<Position>) -> Ask {
    Ask {
        now,
        days: 2,
        floor,
        open: None,
        keep_newest: true,
        keep: None,
        slots: 0,
        source: None,
    }
}

fn numbers(segments: &[Known]) -> Vec<Option<u64>> {
    segments.iter().map(|known| known.number).collect()
}

/// The numbers that one prune of `segments` at `ask` took, with their bounds.
fn pruned(
    tree: &Tree,
    account: &super::Account,
    segments: &mut Vec<Known>,
    ask: &Ask,
) -> Vec<(u64, Bound)> {
    let out = tree.backups_out().unwrap().unwrap();
    prune(tree, &out, account, segments, ask)
        .deleted
        .iter()
        .map(|(_, number, bound)| (number.unwrap(), *bound))
        .collect()
}

/// A log of a split: segment 1 (the first part, old rows of ids 1 to 3), segment 2 (newer rows of
/// ids 10 to 11), segment 3 (the second part, old rows of ids 4 to 6, in the folder of the day of
/// segment 1), and segment 4, the newest. Once the old rows are past their days, the prune takes
/// segment 1 in the order, stops at segment 2, and the days then take segment 3 before it.
/// Break: no pass out of the order.
#[test]
fn the_days_take_a_part_past_its_days_before_a_newer_segment_of_a_lower_number() {
    let (_root, tree, account) = bound(64 << 20);
    let young = T0 + 3 * DAY_MS;
    sealed(&tree, 1, T0, &[(1, T0), (2, T0 + 1), (3, T0 + 2)]);
    sealed(&tree, 2, young, &[(10, young), (11, young + 1)]);
    sealed(&tree, 3, T0, &[(4, T0 + 3), (5, T0 + 4), (6, T0 + 5)]);
    sealed(&tree, 4, young, &[(12, young + 2)]);
    let mut segments = survey(&tree).unwrap();
    let now = T0 + 5 + 2 * DAY_MS + 1;
    let gone = pruned(&tree, &account, &mut segments, &ask(now, through(9)));
    assert_eq!(gone, [(1, Bound::Days), (3, Bound::Days)]);
    assert_eq!(numbers(&segments), [Some(2), Some(4)]);
}

/// An old segment 1, then an empty segment 2 that a roll of the reserve sealed young, the second
/// part 3 with old rows, and the newest segment 4. A segment with no row is no witness: once the
/// rows are past their days, the days take segment 1 and the part 3, and leave the empty segment
/// for its own day. The same holds after a start, which reads the log again. Break: the empty
/// segment stops the pass, as a witness.
#[test]
fn a_segment_of_no_row_is_no_witness_before_a_part_also_after_a_start() {
    let (_root, tree, account) = bound(64 << 20);
    let young = T0 + 3 * DAY_MS;
    sealed(&tree, 1, T0, &[(1, T0), (2, T0 + 1)]);
    sealed(&tree, 2, young, &[]);
    sealed(&tree, 3, T0, &[(3, T0 + 2), (4, T0 + 3)]);
    sealed(&tree, 4, young, &[(10, young)]);
    let mut segments = survey(&tree).unwrap();
    // Before the days: nothing goes.
    let early = T0 + 1 + 2 * DAY_MS;
    assert!(pruned(&tree, &account, &mut segments, &ask(early, through(9))).is_empty());
    // A start reads the log again.
    drop(segments);
    let mut segments = survey(&tree).unwrap();
    let late = T0 + 3 + 2 * DAY_MS + 1;
    let gone = pruned(&tree, &account, &mut segments, &ask(late, through(9)));
    assert_eq!(gone, [(1, Bound::Days), (3, Bound::Days)]);
    assert_eq!(numbers(&segments), [Some(2), Some(4)]);
}

/// After a step of the clock back, an ordinary segment 2 holds older times than segment 1, but its
/// ids are above those of segment 1, which is not past its days. So the days keep the order, and
/// segment 2 waits for segment 1. Break: the pass leaves out the test of the ids.
#[test]
fn an_ordinary_segment_after_a_step_of_the_clock_back_keeps_the_order() {
    let (_root, tree, account) = bound(64 << 20);
    let young = T0 + 3 * DAY_MS;
    sealed(&tree, 1, young, &[(1, young), (2, young + 1)]);
    sealed(&tree, 2, T0, &[(3, T0), (4, T0 + 1)]);
    sealed(&tree, 3, young, &[(5, young + 2)]);
    let mut segments = survey(&tree).unwrap();
    let now = T0 + 1 + 2 * DAY_MS + 1;
    assert!(pruned(&tree, &account, &mut segments, &ask(now, through(9))).is_empty());
    assert_eq!(numbers(&segments), [Some(1), Some(2), Some(3)]);
}

/// A part whose number is not below the segment of the floor stays: the start reads that segment
/// for a loss. Break: the pass leaves out the test of the floor.
#[test]
fn a_part_at_the_segment_of_the_floor_stays() {
    let (_root, tree, account) = bound(64 << 20);
    let young = T0 + 3 * DAY_MS;
    sealed(&tree, 1, T0, &[(1, T0)]);
    sealed(&tree, 2, young, &[(10, young)]);
    sealed(&tree, 3, T0, &[(2, T0 + 1)]);
    sealed(&tree, 4, young, &[(11, young + 1)]);
    let mut segments = survey(&tree).unwrap();
    let now = T0 + 1 + 2 * DAY_MS + 1;
    let gone = pruned(&tree, &account, &mut segments, &ask(now, through(3)));
    assert_eq!(gone, [(1, Bound::Days)]);
    assert_eq!(numbers(&segments), [Some(2), Some(3), Some(4)]);
}

/// The size and the count keep the order of the numbers: a part outlives a newer segment of a
/// lower number by them. With a target of 0, the size takes segment 1, the newer segment 2, then
/// the part 3, and keeps the newest.
#[test]
fn the_size_keeps_the_order_of_the_numbers() {
    let root = tempfile::tempdir().unwrap();
    let tree = Tree::make(root.path(), "telemetry", crate::flow::testing::free()).unwrap();
    let young = T0 + 3 * DAY_MS;
    sealed(&tree, 1, T0, &[(1, T0)]);
    sealed(&tree, 2, young, &[(10, young)]);
    sealed(&tree, 3, T0, &[(2, T0 + 1)]);
    sealed(&tree, 4, young, &[(11, young + 1)]);
    let account = bind(
        &tree,
        super::Policy {
            limit: 64 << 20,
            target: 0,
            max_segments: 8,
        },
    )
    .unwrap();
    let mut segments = survey(&tree).unwrap();
    let gone = pruned(&tree, &account, &mut segments, &ask(T0 + 1, through(9)));
    assert_eq!(gone, [(1, Bound::Size), (2, Bound::Size), (3, Bound::Size)]);
}

/// The count keeps the order of the numbers too: at more segment files than the most, it takes
/// segment 1, then the newer segment 2, before the part 3, and keeps the newest.
#[test]
fn the_count_keeps_the_order_of_the_numbers() {
    let root = tempfile::tempdir().unwrap();
    let tree = Tree::make(root.path(), "telemetry", crate::flow::testing::free()).unwrap();
    let young = T0 + 3 * DAY_MS;
    sealed(&tree, 1, T0, &[(1, T0)]);
    sealed(&tree, 2, young, &[(10, young)]);
    sealed(&tree, 3, T0, &[(2, T0 + 1)]);
    sealed(&tree, 4, young, &[(11, young + 1)]);
    let account = bind(
        &tree,
        super::Policy {
            limit: 64 << 20,
            target: 64 << 20,
            max_segments: 2,
        },
    )
    .unwrap();
    let mut segments = survey(&tree).unwrap();
    let gone = pruned(&tree, &account, &mut segments, &ask(T0 + 1, through(9)));
    assert_eq!(gone, [(1, Bound::Count), (2, Bound::Count)]);
    assert_eq!(numbers(&segments), [Some(3), Some(4)]);
}

/// Segment 1 is past its days but its input is not known in full, so the seals do not cover it
/// and the walk stops at it. Segments 2 and 3 are ordinary, past their days and covered, with ids
/// above those of segment 1. Segment 1 stands with rows below them, so it is a witness: neither
/// goes out of the order. Break: only a segment that is not past its days is a witness.
#[test]
fn a_standing_segment_past_its_days_is_a_witness_too() {
    let (_root, tree, account) = bound(64 << 20);
    let young = T0 + 3 * DAY_MS;
    let place = Place::of_day(T0, 1).unwrap();
    tree.make_folders(&place.folder()).unwrap();
    let mut open = OpenSegment::open(&tree, place, 1, STORE, T0, 8 << 20).unwrap();
    open.append(&Body::Rows(vec![row(1, T0)])).unwrap();
    open.append(&Body::Rows(vec![row(2, T0 + 1)])).unwrap();
    open.sync().unwrap();
    drop(open);
    let path = place.path();
    let size = std::fs::metadata(tree.path().join(&path)).unwrap().len();
    let file = tree.reopen(&path).unwrap();
    file.cut(size - 9).unwrap();
    file.sync_data().unwrap();
    drop(file);
    sealed(&tree, 2, T0, &[(10, T0 + 2)]);
    sealed(&tree, 3, T0, &[(11, T0 + 3)]);
    sealed(&tree, 4, young, &[(12, young)]);
    let mut segments = survey(&tree).unwrap();
    assert!(!segments[0].input_known);
    let now = T0 + 3 + 2 * DAY_MS + 1;
    assert!(pruned(&tree, &account, &mut segments, &ask(now, through(9))).is_empty());
    assert_eq!(numbers(&segments), [Some(1), Some(2), Some(3), Some(4)]);
}
