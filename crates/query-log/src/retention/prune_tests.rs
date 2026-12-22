//! The tests of the prune on real segment files, with no writer: the order, the coverage, the three
//! bounds, the slot of the count, the files with no number, and the survey that feeds it.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;

use super::account_tests::bound;
use super::{Account, Ask, Bound, Policy, bind, prune};
use crate::durable::Tree;
use crate::flow::testing::free;
use crate::frame::{
    self, Body, CRC_AT, Client, Gap, GapCause, HEADER_BYTES, Head, HeadBound, MAX_BODY, Position,
    Row, crc_for,
};
use crate::segment::{DAMAGED_INPUT, Kept, Known, OpenSegment, Place, Rule, Shape, survey};
use crate::{Kind as Request, PolicyState, Source};

const T0: i64 = 1_796_256_000_000;
const DAY_MS: i64 = 24 * 3_600_000;
const STORE: [u8; 16] = [7; 16];

fn row(id: u64, at: i64) -> Row<'static> {
    Row {
        id,
        at,
        elapsed_us: 1_000,
        qtype: 1,
        rcode: 0,
        answers: 1,
        source: Source::Cache,
        dnssec: None,
        policy: PolicyState::Applied,
        block_origin: None,
        kind: Request::Query,
        authoritative: None,
        extended_errors: None,
        transport: None,
        name: Some("example.org"),
        client: Some(Client {
            address: Some(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))),
            name: None,
            group: None,
        }),
        via: None,
        upstream: None,
        block_list: None,
        block_rule: None,
        block_name: None,
        chain: None,
        path: None,
        block_group: None,
    }
}

/// A sealed segment of number `number` in the folder of the day of `at`, with one row at each time
/// of `rows`. Its place.
fn sealed(tree: &Tree, number: u64, at: i64, rows: &[i64]) -> Place {
    let open = open(tree, number, at, rows);
    let place = open.place();
    open.seal(Rule::Size).unwrap();
    place
}

fn open(tree: &Tree, number: u64, at: i64, rows: &[i64]) -> OpenSegment {
    let place = Place::of_day(at, u32::try_from(number).unwrap()).unwrap();
    let mut open = OpenSegment::open(tree, place, number, STORE, at, 8 << 20).unwrap();
    for (n, at) in rows.iter().enumerate() {
        let id = number * 1_000 + n as u64 + 1;
        open.append(&Body::Rows(vec![row(id, *at)])).unwrap();
    }
    open.sync().unwrap();
    open
}

/// The floor that covers each frame of the segment `number`.
const fn through(number: u64) -> Option<Position> {
    Some(Position {
        segment: number,
        frame: u32::MAX,
    })
}

fn ask(now: i64, days: u32, floor: Option<Position>) -> Ask {
    Ask {
        now,
        days,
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

/// By size, the prune deletes from the oldest and stops at the first segment that the seals do not
/// cover, so no delete is in the middle. The newest one stays for the start.
#[test]
fn the_prune_deletes_oldest_first_and_stops_at_the_first_segment_not_covered() {
    let (_root, tree) = fresh();
    for number in 1..=4 {
        sealed(&tree, number, T0, &[T0 + 1_000 * number as i64]);
    }
    let account = bind_at(&tree, 0);
    let mut segments = survey(&tree).unwrap();
    assert!(segments.iter().all(|known| known.input_known));
    let out = tree.backups_out().unwrap().unwrap();
    let pruned = prune(
        &tree,
        &out,
        &account,
        &mut segments,
        &ask(T0, 30, through(2)),
    );
    let gone: Vec<_> = pruned
        .deleted
        .iter()
        .map(|(_, number, bound)| (*number, *bound))
        .collect();
    assert_eq!(gone, [(Some(1), Bound::Size), (Some(2), Bound::Size)]);
    assert_eq!(numbers(&segments), [Some(3), Some(4)]);
    assert!(
        !tree
            .path()
            .join(Place::of_day(T0, 1).unwrap().path())
            .exists()
    );
    // A floor that covers every segment still keeps the newest, which a start takes up again.
    let pruned = prune(
        &tree,
        &out,
        &account,
        &mut segments,
        &ask(T0, 30, through(9)),
    );
    assert_eq!(pruned.deleted.len(), 1);
    assert_eq!(numbers(&segments), [Some(4)]);
}

/// A segment whose input is not known in full stops the prune where it stands, though a floor
/// covers its number: here the gap of its torn tail is not written yet.
#[test]
fn a_segment_whose_input_is_not_known_in_full_stops_the_prune() {
    let (_root, tree) = fresh();
    sealed(&tree, 1, T0, &[T0 + 1]);
    let torn = open(&tree, 2, T0, &[T0 + 2, T0 + 3]);
    let path = torn.place().path();
    let size = std::fs::metadata(tree.path().join(&path)).unwrap().len();
    drop(torn);
    // The last frame of rows, torn by a cut.
    let file = tree.reopen(&path).unwrap();
    file.cut(size - 9).unwrap();
    file.sync_data().unwrap();
    drop(file);
    sealed(&tree, 3, T0, &[T0 + 4]);
    let account = bind_at(&tree, 0);
    let mut segments = survey(&tree).unwrap();
    let flags: Vec<_> = segments.iter().map(|known| known.input_known).collect();
    assert_eq!(flags, [true, false, true]);
    let out = tree.backups_out().unwrap().unwrap();
    let pruned = prune(
        &tree,
        &out,
        &account,
        &mut segments,
        &ask(T0, 30, through(9)),
    );
    assert_eq!(pruned.deleted.len(), 1);
    assert_eq!(numbers(&segments), [Some(2), Some(3)]);
}

/// A segment goes one day past the days of retention, by the newest of its rows, and not before.
/// With no row, the end of the day of its folder counts.
#[test]
fn a_segment_goes_by_age_past_the_days_of_retention_and_not_before() {
    let (_root, tree, account) = bound(64 << 20);
    sealed(&tree, 1, T0, &[T0 + 5_000]);
    sealed(&tree, 2, T0, &[]);
    sealed(&tree, 3, T0 + DAY_MS, &[T0 + DAY_MS]);
    let mut segments = survey(&tree).unwrap();
    let out = tree.backups_out().unwrap().unwrap();
    let floor = through(9);
    let early = T0 + 5_000 + 2 * DAY_MS;
    assert!(
        prune(&tree, &out, &account, &mut segments, &ask(early, 2, floor))
            .deleted
            .is_empty()
    );
    let pruned = prune(
        &tree,
        &out,
        &account,
        &mut segments,
        &ask(early + 1, 2, floor),
    );
    assert_eq!(pruned.deleted.len(), 1);
    assert_eq!(pruned.deleted[0].2, Bound::Days);
    // The segment with no row goes once the end of its day is past.
    let end_of_day = T0 + DAY_MS - 1 + 2 * DAY_MS;
    assert!(
        prune(
            &tree,
            &out,
            &account,
            &mut segments,
            &ask(end_of_day, 2, floor)
        )
        .deleted
        .is_empty()
    );
    let pruned = prune(
        &tree,
        &out,
        &account,
        &mut segments,
        &ask(end_of_day + 1, 2, floor),
    );
    assert_eq!(pruned.deleted.len(), 1);
    assert_eq!(numbers(&segments), [Some(3)]);
}

/// At exactly the most segment files, with age and size not due, only a request of one free slot
/// takes the oldest covered segment (test 21 of the plan).
#[test]
fn a_request_of_one_slot_takes_the_oldest_segment_at_exactly_the_most() {
    let (_root, tree, account) = bound(64 << 20);
    for number in 1..=8 {
        sealed(&tree, number, T0, &[T0 + number as i64]);
    }
    assert_eq!(account.usage().segments, 8);
    let mut segments = survey(&tree).unwrap();
    let out = tree.backups_out().unwrap().unwrap();
    let plain = ask(T0, 30, through(9));
    assert!(
        prune(&tree, &out, &account, &mut segments, &plain)
            .deleted
            .is_empty()
    );
    let slot = Ask { slots: 1, ..plain };
    let pruned = prune(&tree, &out, &account, &mut segments, &slot);
    assert_eq!(pruned.deleted.len(), 1);
    assert_eq!(pruned.deleted[0].1, Some(1));
    assert_eq!(pruned.deleted[0].2, Bound::Count);
    assert_eq!(account.usage().segments, 7);
    // The slot goes only to a covered segment.
    let mut segments = survey(&tree).unwrap();
    tree.create(&Place::of_day(T0, 9).unwrap().path()).unwrap();
    let pruned = prune(
        &tree,
        &out,
        &account,
        &mut segments,
        &Ask {
            floor: None,
            ..slot
        },
    );
    assert!(pruned.deleted.is_empty());
}

/// At exactly the most segment files, a split whose source is the oldest segment asks two slots.
/// The prune takes the source and no more, as the split counts as gone with it: segment 2 stays,
/// as its age, the size and the plain count let it. The control: the same two slots with no source
/// take segment 2 too. Break: the prune frees the slots of a split after its source went.
#[test]
fn the_slots_of_a_split_end_once_its_source_goes() {
    let (_root, tree, account) = bound(64 << 20);
    for number in 1..=8 {
        sealed(&tree, number, T0, &[T0 + number as i64]);
    }
    assert_eq!(account.usage().segments, 8);
    let out = tree.backups_out().unwrap().unwrap();
    let plain = ask(T0, 30, through(9));
    let split = Ask {
        slots: 2,
        source: Some(1),
        ..plain
    };
    let mut segments = survey(&tree).unwrap();
    let pruned = prune(&tree, &out, &account, &mut segments, &split);
    let gone: Vec<Option<u64>> = pruned
        .deleted
        .iter()
        .map(|(_, number, _)| *number)
        .collect();
    assert_eq!(gone, [Some(1)]);
    assert_eq!(account.usage().segments, 7);
    let no_source = Ask {
        slots: 2,
        source: None,
        ..plain
    };
    let pruned = prune(&tree, &out, &account, &mut segments, &no_source);
    let gone: Vec<Option<u64>> = pruned
        .deleted
        .iter()
        .map(|(_, number, _)| *number)
        .collect();
    assert_eq!(gone, [Some(2)]);
}

/// Coverage asks a known input and a floor at or past its last frame of input; a segment with no
/// input is covered with no floor.
#[test]
fn coverage_asks_known_input_and_a_floor_past_its_last_frame_of_input() {
    let (_root, tree, _account) = bound(64 << 20);
    sealed(&tree, 1, T0, &[T0 + 1, T0 + 2]);
    sealed(&tree, 2, T0, &[]);
    let segments = survey(&tree).unwrap();
    let (rows, empty) = (&segments[0], &segments[1]);
    let last = rows.last_input.unwrap();
    assert!(!rows.covered(None));
    assert!(!rows.covered(Some(Position {
        segment: 1,
        frame: last - 1
    })));
    assert!(rows.covered(Some(Position {
        segment: 1,
        frame: last
    })));
    assert!(rows.covered(Some(Position {
        segment: 2,
        frame: 0
    })));
    assert_eq!(empty.last_input, None);
    assert!(empty.covered(None));
    let unknown = Known {
        input_known: false,
        ..empty.clone()
    };
    assert!(!unknown.covered(through(9)));
}

/// A tree with no account yet: a test makes its files first, and [`bind_at`] then binds the
/// account that the prune and the deletes share, from the files that it finds.
fn fresh() -> (tempfile::TempDir, Tree) {
    let root = tempfile::tempdir().unwrap();
    let tree = Tree::make(root.path(), "telemetry", free()).unwrap();
    (root, tree)
}

/// Bind the account of `tree` with a limit of 64 MiB, the target `target` and eight segment
/// files at most.
fn bind_at(tree: &Tree, target: u64) -> Arc<Account> {
    bind(
        tree,
        Policy {
            limit: 64 << 20,
            target,
            max_segments: 8,
        },
    )
    .unwrap()
}

fn head(number: u64) -> Body<'static> {
    Body::Head(Head {
        store: STORE,
        segment: number,
        opened_at: T0,
        bound: HeadBound::Unknown,
    })
}

fn gap() -> Body<'static> {
    Body::Gap(Gap {
        from_at: T0,
        to_at: T0 + 1_000,
        rows: Some(3),
        cause: GapCause::Dropped,
    })
}

/// The frames `bodies`, numbered from `first`, as the bytes of a file.
fn frames(first: u32, bodies: &[Body<'_>]) -> Vec<u8> {
    let mut bytes = Vec::new();
    for (n, body) in bodies.iter().enumerate() {
        bytes.extend(frame::write(first + n as u32, body).unwrap());
    }
    bytes
}

/// A frame of a later version, number `number`: version 2, with its CRC written again.
fn later(number: u32) -> Vec<u8> {
    let mut frame = frame::write(number, &gap()).unwrap();
    frame[6] = 2;
    let crc = crc_for(&frame).unwrap();
    frame[CRC_AT..CRC_AT + 4].copy_from_slice(&crc.to_le_bytes());
    frame
}

/// Write `bytes` as the file of `place`, with no step of the durable layer.
fn put(tree: &Tree, place: Place, bytes: &[u8]) {
    tree.make_folders(&place.folder()).unwrap();
    std::fs::write(tree.path().join(place.path()), bytes).unwrap();
}

/// The places of the segments that `pruned` deleted.
fn deleted(pruned: &super::Pruned) -> Vec<Place> {
    pruned.deleted.iter().map(|(place, _, _)| *place).collect()
}

/// A segment whose frames pass the bound of the index keeps its input known by the whole scan:
/// a valid frame of rows past the last entry of the index is its last input, so a floor between
/// that entry and those rows keeps the segment, and a floor at the rows lets it go.
#[test]
fn a_segment_past_the_bound_of_its_index_stays_until_the_floor_covers_its_last_rows() {
    let (_root, tree) = fresh();
    let mut bodies = vec![head(1)];
    bodies.extend((0..2_100).map(|_| gap()));
    bodies.push(Body::Rows(vec![row(1, T0 + 1)]));
    put(&tree, Place::of_day(T0, 1).unwrap(), &frames(0, &bodies));
    sealed(&tree, 2, T0, &[T0 + 2]);
    let account = bind_at(&tree, 0);
    let mut segments = survey(&tree).unwrap();
    assert_eq!(segments[0].number, Some(1));
    assert_eq!(segments[0].shape, Shape::Kept(Kept::Bounds));
    assert!(segments[0].input_known);
    assert_eq!(segments[0].last_input, Some(2_101));
    let out = tree.backups_out().unwrap().unwrap();
    let between = Some(Position {
        segment: 1,
        frame: 2_050,
    });
    let pruned = prune(&tree, &out, &account, &mut segments, &ask(T0, 30, between));
    assert!(pruned.deleted.is_empty(), "{:?}", pruned.deleted);
    assert_eq!(numbers(&segments), [Some(1), Some(2)]);
    let at_rows = Some(Position {
        segment: 1,
        frame: 2_101,
    });
    let pruned = prune(&tree, &out, &account, &mut segments, &ask(T0, 30, at_rows));
    assert_eq!(pruned.deleted.len(), 1);
    assert_eq!(numbers(&segments), [Some(2)]);
}

/// The file of the case above with a torn frame of rows after its rows: the scan past the bound
/// of the index ends at a loss that no gap records, so no floor lets the segment go.
#[test]
fn a_segment_past_the_bound_of_its_index_with_a_torn_tail_of_rows_stays() {
    let (_root, tree) = fresh();
    let mut bodies = vec![head(1)];
    bodies.extend((0..2_100).map(|_| gap()));
    bodies.push(Body::Rows(vec![row(1, T0 + 1)]));
    let mut bytes = frames(0, &bodies);
    let torn = frame::write(2_102, &Body::Rows(vec![row(2, T0 + 2)])).unwrap();
    bytes.extend_from_slice(&torn[..torn.len() - 9]);
    put(&tree, Place::of_day(T0, 1).unwrap(), &bytes);
    sealed(&tree, 2, T0, &[T0 + 2]);
    let account = bind_at(&tree, 0);
    let mut segments = survey(&tree).unwrap();
    assert_eq!(segments[0].shape, Shape::Kept(Kept::Bounds));
    assert!(!segments[0].input_known);
    let out = tree.backups_out().unwrap().unwrap();
    let pruned = prune(
        &tree,
        &out,
        &account,
        &mut segments,
        &ask(T0, 30, through(9)),
    );
    assert!(pruned.deleted.is_empty(), "{:?}", pruned.deleted);
    assert_eq!(numbers(&segments), [Some(1), Some(2)]);
}

/// Damaged bytes past the bound of the index, with only gaps after them: the damage can be input
/// of any number, so a floor past the last rows and the last frame keeps the segment, and a floor
/// in a later segment lets it go.
#[test]
fn damage_past_the_bound_of_the_index_counts_as_input_through_every_number() {
    let (_root, tree) = fresh();
    let mut bodies = vec![head(1)];
    bodies.extend((0..2_100).map(|_| gap()));
    bodies.push(Body::Rows(vec![row(1, T0 + 1)]));
    let mut bytes = frames(0, &bodies);
    let mut damaged = frame::write(2_102, &Body::Rows(vec![row(2, T0 + 2)])).unwrap();
    let middle = damaged.len() / 2;
    damaged[middle] ^= 0xff;
    bytes.extend_from_slice(&damaged);
    bytes.extend(frames(2_103, &[gap(), gap()]));
    put(&tree, Place::of_day(T0, 1).unwrap(), &bytes);
    sealed(&tree, 2, T0, &[T0 + 2]);
    let account = bind_at(&tree, 0);
    let mut segments = survey(&tree).unwrap();
    assert_eq!(segments[0].shape, Shape::Kept(Kept::Bounds));
    assert!(!segments[0].damaged.is_empty());
    assert_eq!(segments[0].last_input, Some(DAMAGED_INPUT));
    let out = tree.backups_out().unwrap().unwrap();
    let past_the_damage = Some(Position {
        segment: 1,
        frame: 2_103,
    });
    let pruned = prune(
        &tree,
        &out,
        &account,
        &mut segments,
        &ask(T0, 30, past_the_damage),
    );
    assert!(pruned.deleted.is_empty(), "{:?}", pruned.deleted);
    let pruned = prune(
        &tree,
        &out,
        &account,
        &mut segments,
        &ask(T0, 30, through(9)),
    );
    assert_eq!(pruned.deleted.len(), 1);
}

/// The age of a segment comes from its latest rows, also past the bound of its index: a bound of
/// days between the rows in the index and the later rows after it deletes nothing.
#[test]
fn the_age_of_a_segment_past_the_bound_of_its_index_is_that_of_its_latest_rows() {
    const HOUR: i64 = 3_600_000;
    let (_root, tree) = fresh();
    let mut bodies = vec![head(1), Body::Rows(vec![row(1, T0 + 1)])];
    bodies.extend((0..2_100).map(|_| gap()));
    bodies.push(Body::Rows(vec![row(2, T0 + HOUR)]));
    put(&tree, Place::of_day(T0, 1).unwrap(), &frames(0, &bodies));
    sealed(&tree, 2, T0, &[T0 + 2 * HOUR]);
    let account = bind_at(&tree, 60 << 20);
    let mut segments = survey(&tree).unwrap();
    assert_eq!(segments[0].shape, Shape::Kept(Kept::Bounds));
    assert_eq!(segments[0].max_at, Some(T0 + HOUR));
    let out = tree.backups_out().unwrap().unwrap();
    // One day back from here is half an hour after the rows in the index.
    let now = T0 + DAY_MS + HOUR / 2;
    let pruned = prune(
        &tree,
        &out,
        &account,
        &mut segments,
        &ask(now, 1, through(9)),
    );
    assert!(pruned.deleted.is_empty(), "{:?}", pruned.deleted);
    let later = T0 + DAY_MS + HOUR + 1;
    let pruned = prune(
        &tree,
        &out,
        &account,
        &mut segments,
        &ask(later, 1, through(9)),
    );
    assert_eq!(deleted(&pruned), [Place::of_day(T0, 1).unwrap()]);
    assert_eq!(pruned.deleted[0].2, Bound::Days);
}

/// Real files with no head: one whose whole scan read and holds no input goes by size first; one
/// with rows, and one whose scan ends at a torn tail, stay, however far the floor goes.
#[test]
fn a_file_with_no_head_goes_by_size_only_where_its_whole_scan_holds_no_input() {
    let (_root, tree) = fresh();
    let empty = Place::of_day(T0, 1).unwrap();
    put(&tree, empty, &frames(0, &[gap(), gap()]));
    let with_rows = Place::of_day(T0, 2).unwrap();
    put(
        &tree,
        with_rows,
        &frames(0, &[gap(), Body::Rows(vec![row(1, T0 + 1)])]),
    );
    let torn = Place::of_day(T0, 3).unwrap();
    let mut bytes = frames(0, &[gap(), gap()]);
    let last = frame::write(2, &gap()).unwrap();
    bytes.extend_from_slice(&last[..last.len() - 5]);
    put(&tree, torn, &bytes);
    sealed(&tree, 4, T0, &[T0 + 4]);
    sealed(&tree, 5, T0, &[T0 + 5]);
    let account = bind_at(&tree, 0);
    let mut segments = survey(&tree).unwrap();
    let input_known = |place: Place, segments: &[Known]| {
        segments
            .iter()
            .find(|known| known.place == place)
            .map(|known| (known.number, known.input_known))
    };
    assert_eq!(input_known(empty, &segments), Some((None, true)));
    assert_eq!(input_known(with_rows, &segments), Some((None, false)));
    assert_eq!(input_known(torn, &segments), Some((None, false)));
    let out = tree.backups_out().unwrap().unwrap();
    let pruned = prune(
        &tree,
        &out,
        &account,
        &mut segments,
        &ask(T0, 30, through(9)),
    );
    let gone = deleted(&pruned);
    assert!(gone.contains(&empty), "{gone:?}");
    assert!(
        !gone.contains(&with_rows) && !gone.contains(&torn),
        "{gone:?}"
    );
    assert_eq!(
        pruned.deleted[0].1, None,
        "the file with no number goes first"
    );
    assert!(tree.path().join(with_rows.path()).exists());
    assert!(tree.path().join(torn.path()).exists());
}

/// Five segments, the third not covered and the fourth covered: only the first two go, so no
/// delete is in the middle of the log.
#[test]
fn a_covered_segment_after_one_that_is_not_covered_stays() {
    let (_root, tree) = fresh();
    sealed(&tree, 1, T0, &[T0 + 1]);
    sealed(&tree, 2, T0, &[T0 + 2]);
    // Segment 3: rows, then a torn frame of rows, so its input is not known in full.
    let mut bytes = frames(0, &[head(3), Body::Rows(vec![row(3_001, T0 + 3)])]);
    let torn = frame::write(2, &Body::Rows(vec![row(3_002, T0 + 3)])).unwrap();
    bytes.extend_from_slice(&torn[..torn.len() - 9]);
    put(&tree, Place::of_day(T0, 3).unwrap(), &bytes);
    // Segment 4 holds no input, so any floor covers it.
    sealed(&tree, 4, T0, &[]);
    sealed(&tree, 5, T0, &[T0 + 5]);
    let account = bind_at(&tree, 0);
    let mut segments = survey(&tree).unwrap();
    let flags: Vec<_> = segments
        .iter()
        .map(|known| known.covered(through(2)))
        .collect();
    assert_eq!(flags, [true, true, false, true, false]);
    let out = tree.backups_out().unwrap().unwrap();
    let pruned = prune(
        &tree,
        &out,
        &account,
        &mut segments,
        &ask(T0, 30, through(2)),
    );
    let gone: Vec<_> = pruned
        .deleted
        .iter()
        .map(|(_, number, _)| *number)
        .collect();
    assert_eq!(gone, [Some(1), Some(2)]);
    assert_eq!(numbers(&segments), [Some(3), Some(4), Some(5)]);
}

/// A segment with covered rows, then a frame of a later version, then rows: what follows the later
/// frame is not known, so the segment stays though the floor covers every number.
#[test]
fn a_segment_with_a_frame_of_a_later_version_after_covered_rows_stays() {
    let (_root, tree) = fresh();
    let mut bytes = frames(0, &[head(1), Body::Rows(vec![row(1, T0 + 1)])]);
    bytes.extend(later(2));
    bytes.extend(frame::write(3, &Body::Rows(vec![row(2, T0 + 2)])).unwrap());
    put(&tree, Place::of_day(T0, 1).unwrap(), &bytes);
    sealed(&tree, 2, T0, &[T0 + 3]);
    let account = bind_at(&tree, 0);
    let mut segments = survey(&tree).unwrap();
    assert_eq!(segments[0].shape, Shape::Kept(Kept::Later));
    assert!(!segments[0].input_known);
    let out = tree.backups_out().unwrap().unwrap();
    let pruned = prune(
        &tree,
        &out,
        &account,
        &mut segments,
        &ask(T0, 30, through(9)),
    );
    assert!(pruned.deleted.is_empty(), "{:?}", pruned.deleted);
    assert_eq!(numbers(&segments), [Some(1), Some(2)]);
}

/// A segment with covered rows whose scan then runs out of its budget: the rest is not known, so
/// the segment stays though the floor covers every number.
#[test]
fn a_segment_whose_scan_runs_out_of_its_budget_stays() {
    let (_root, tree) = fresh();
    let mut bytes = frames(0, &[head(1), Body::Rows(vec![row(1, T0 + 1)])]);
    // Candidates every 32 bytes, each a header whose lengths reach the end of the file and whose
    // CRC fails: each costs the look ahead its whole length.
    let candidates: usize = 40_000;
    let template = frame::write(2, &Body::Rows(vec![row(2, T0 + 2)])).unwrap();
    for n in 0..candidates {
        let mut header = template[..32].to_vec();
        let left = ((candidates - n) * 32).saturating_sub(HEADER_BYTES) as u32;
        header[8..12].copy_from_slice(&(HEADER_BYTES as u32).to_le_bytes());
        header[12..16].copy_from_slice(&left.min(MAX_BODY as u32).to_le_bytes());
        header[16..20].copy_from_slice(&0u32.to_le_bytes());
        bytes.extend_from_slice(&header);
    }
    put(&tree, Place::of_day(T0, 1).unwrap(), &bytes);
    sealed(&tree, 2, T0, &[T0 + 3]);
    let account = bind_at(&tree, 0);
    let mut segments = survey(&tree).unwrap();
    assert_eq!(segments[0].shape, Shape::Kept(Kept::Unknown));
    assert!(!segments[0].input_known);
    let out = tree.backups_out().unwrap().unwrap();
    let pruned = prune(
        &tree,
        &out,
        &account,
        &mut segments,
        &ask(T0, 30, through(9)),
    );
    assert!(pruned.deleted.is_empty(), "{:?}", pruned.deleted);
}

/// By size, the prune stops once the account of the tree is within its target: with a target that
/// the delete of the oldest segment reaches, the next covered segment stays.
#[test]
fn the_prune_by_size_stops_at_the_target() {
    let (_root, tree) = fresh();
    for number in 1..=4 {
        sealed(&tree, number, T0, &[T0 + number as i64]);
    }
    let files = crate::segment::stat_files(&tree, "log").unwrap();
    let total: u64 = files.iter().map(|(_, stat)| super::blocks(stat)).sum();
    let first_path = Place::of_day(T0, 1).unwrap().path();
    let first: u64 = files
        .iter()
        .filter(|(path, _)| *path == first_path)
        .map(|(_, stat)| super::blocks(stat))
        .sum();
    assert!(first > 0 && total > first);
    let account = bind_at(&tree, total - first);
    assert_eq!(account.usage().bytes, total);
    let mut segments = survey(&tree).unwrap();
    let out = tree.backups_out().unwrap().unwrap();
    let pruned = prune(
        &tree,
        &out,
        &account,
        &mut segments,
        &ask(T0, 30, through(9)),
    );
    let gone: Vec<_> = pruned
        .deleted
        .iter()
        .map(|(_, number, bound)| (*number, *bound))
        .collect();
    assert_eq!(gone, [(Some(1), Bound::Size)]);
    assert_eq!(account.usage().bytes, total - first);
    assert_eq!(numbers(&segments), [Some(2), Some(3), Some(4)]);
}

/// A delete whose unlink fails keeps its segment in the list, and one whose unlink took place
/// before a later step failed counts as gone, by the account and not by a look at the path.
#[test]
fn a_failed_delete_counts_as_gone_only_where_its_unlink_took_place() {
    let root = tempfile::tempdir().unwrap();
    let recorder = crate::durable::hooks::Recorder::attach(root.path());
    let tree = Tree::make(root.path(), "telemetry", free()).unwrap();
    for number in 1..=3 {
        sealed(&tree, number, T0, &[T0 + 1_000 * number as i64]);
    }
    let account = bind_at(&tree, 0);
    let first = Place::of_day(T0, 1).unwrap();
    let out = tree.backups_out().unwrap().unwrap();
    recorder.fail(
        crate::durable::Step::Unlink,
        &format!("telemetry/{}", first.path()),
        rustix::io::Errno::IO,
    );
    let mut segments = survey(&tree).unwrap();
    let pruned = prune(
        &tree,
        &out,
        &account,
        &mut segments,
        &ask(T0, 30, through(9)),
    );
    assert!(pruned.failed.is_some());
    assert!(deleted(&pruned).is_empty());
    assert_eq!(numbers(&segments), [Some(1), Some(2), Some(3)]);
    assert!(tree.path().join(first.path()).exists());
    // The unlink works now, and the sync of its folder fails: the file is gone.
    recorder.fail(
        crate::durable::Step::Sync,
        &format!("telemetry/{}", first.folder()),
        rustix::io::Errno::IO,
    );
    let pruned = prune(
        &tree,
        &out,
        &account,
        &mut segments,
        &ask(T0, 30, through(9)),
    );
    assert!(pruned.failed.is_some());
    assert_eq!(deleted(&pruned), [first]);
    assert_eq!(numbers(&segments), [Some(2), Some(3)]);
    assert!(!tree.path().join(first.path()).exists());
}

/// A file that went by another hand after the survey, with an unlink that fails: the account still
/// holds its path, so the segment stays in the list though no file stands there.
#[test]
fn a_segment_whose_file_went_by_another_hand_stays_where_its_unlink_fails() {
    let root = tempfile::tempdir().unwrap();
    let recorder = crate::durable::hooks::Recorder::attach(root.path());
    let tree = Tree::make(root.path(), "telemetry", free()).unwrap();
    for number in 1..=3 {
        sealed(&tree, number, T0, &[T0 + 1_000 * number as i64]);
    }
    let account = bind_at(&tree, 0);
    let first = Place::of_day(T0, 1).unwrap();
    let out = tree.backups_out().unwrap().unwrap();
    let mut segments = survey(&tree).unwrap();
    std::fs::remove_file(tree.path().join(first.path())).unwrap();
    recorder.fail(
        crate::durable::Step::Unlink,
        &format!("telemetry/{}", first.path()),
        rustix::io::Errno::IO,
    );
    let pruned = prune(
        &tree,
        &out,
        &account,
        &mut segments,
        &ask(T0, 30, through(9)),
    );
    assert!(
        matches!(
            pruned.failed,
            Some(crate::durable::DurableError::Failed {
                step: crate::durable::Step::Unlink,
                ..
            })
        ),
        "{:?}",
        pruned.failed
    );
    assert!(deleted(&pruned).is_empty(), "{:?}", pruned.deleted);
    assert_eq!(numbers(&segments), [Some(1), Some(2), Some(3)]);
}

/// Damaged input between covered rows and a valid frame of metadata: the start resumes the newest
/// segment, which keeps the damaged bytes in its file and leaves them out of its index. Its seal
/// marks the damage in its footer, so its input runs through every number at its seal in memory
/// and by the trailer that a survey after a restart reads: a floor at the covered rows keeps it.
#[test]
fn damage_then_metadata_in_a_resumed_segment_counts_as_input_through_its_seal_and_a_restart() {
    let (_root, tree) = fresh();
    let mut bytes = frames(0, &[head(1), Body::Rows(vec![row(1, T0 + 1)])]);
    let mut damaged = frame::write(2, &Body::Rows(vec![row(2, T0 + 2)])).unwrap();
    let middle = damaged.len() / 2;
    damaged[middle] ^= 0xff;
    bytes.extend_from_slice(&damaged);
    bytes.extend(frames(
        3,
        &[Body::Start(frame::Begin {
            first_id: 10,
            at: T0 + 3,
        })],
    ));
    put(&tree, Place::of_day(T0, 1).unwrap(), &bytes);
    let at_the_rows = Some(Position {
        segment: 1,
        frame: 1,
    });
    let log = crate::segment::start(
        &tree,
        &crate::segment::Start {
            store: STORE,
            now: T0 + 4,
            covered: at_the_rows,
            size_bound: 8 << 20,
            bound: crate::frame::HeadBound::Unknown,
        },
    )
    .unwrap();
    assert_eq!(log.open.number(), 1);
    assert!(log.segments.is_empty());
    assert!(!log.report.damaged.is_empty());
    let number = log.open.number();
    let sealed = log.open.seal(Rule::Size).unwrap();
    assert!(sealed.damaged);
    let head = Head {
        store: STORE,
        segment: number,
        opened_at: T0,
        bound: HeadBound::Unknown,
    };
    let in_memory = crate::segment::of_sealed(&sealed, head);
    assert_eq!(in_memory.last_input, Some(DAMAGED_INPUT));
    assert!(!in_memory.covered(at_the_rows));
    sealed_at(&tree, 2, T0 + 5);
    let account = bind_at(&tree, 0);
    let mut segments = survey(&tree).unwrap();
    assert_eq!(numbers(&segments), [Some(1), Some(2)]);
    assert_eq!(segments[0].shape, Shape::Sealed);
    assert_eq!(segments[0].last_input, Some(DAMAGED_INPUT));
    let out = tree.backups_out().unwrap().unwrap();
    let pruned = prune(
        &tree,
        &out,
        &account,
        &mut segments,
        &ask(T0, 30, at_the_rows),
    );
    assert!(pruned.deleted.is_empty(), "{:?}", pruned.deleted);
    let pruned = prune(
        &tree,
        &out,
        &account,
        &mut segments,
        &ask(T0, 30, first_of(2)),
    );
    assert_eq!(deleted(&pruned), [Place::of_day(T0, 1).unwrap()]);
}

/// The floor at the first frame of the segment `number`: the least floor that a seal of input
/// in that segment gives, so the one that releases a segment with damage before it.
const fn first_of(number: u64) -> Option<Position> {
    Some(Position {
        segment: number,
        frame: 0,
    })
}

/// A sealed segment of number `number`, with one row at `at`, in the folder of the day of `at`.
fn sealed_at(tree: &Tree, number: u64, at: i64) {
    sealed(tree, number, at, &[at]);
}

/// A segment that a start knew, which the account does not hold, and whose day folder went by
/// another hand: it leaves the list as gone, and the prune goes on to the next segment.
#[test]
fn a_segment_that_the_account_does_not_hold_and_whose_folder_is_gone_leaves_the_list() {
    let (_root, tree) = fresh();
    let first = sealed(&tree, 1, T0, &[T0 + 1]);
    sealed_at(&tree, 2, T0 + DAY_MS);
    sealed_at(&tree, 3, T0 + DAY_MS + 1);
    let mut segments = survey(&tree).unwrap();
    std::fs::remove_dir_all(tree.path().join(first.folder())).unwrap();
    let account = bind_at(&tree, 0);
    assert!(account.generation(&first.path()).is_none());
    let out = tree.backups_out().unwrap().unwrap();
    let pruned = prune(
        &tree,
        &out,
        &account,
        &mut segments,
        &ask(T0 + DAY_MS, 30, through(9)),
    );
    assert!(pruned.failed.is_none(), "{:?}", pruned.failed);
    assert_eq!(
        deleted(&pruned),
        [first, Place::of_day(T0 + DAY_MS, 2).unwrap()]
    );
    assert_eq!(numbers(&segments), [Some(3)]);
}

/// A segment that the account holds, whose day folder went by another hand: the delete fails, the
/// segment stays in the list, and the account keeps its bytes, since no unlink took them out.
#[test]
fn a_segment_that_the_account_holds_and_whose_folder_is_gone_stays_and_the_prune_fails() {
    let (_root, tree) = fresh();
    let first = sealed(&tree, 1, T0, &[T0 + 1]);
    sealed_at(&tree, 2, T0 + DAY_MS);
    sealed_at(&tree, 3, T0 + DAY_MS + 1);
    let account = bind_at(&tree, 0);
    let mut segments = survey(&tree).unwrap();
    assert!(account.generation(&first.path()).is_some());
    std::fs::remove_dir_all(tree.path().join(first.folder())).unwrap();
    let usage = account.usage();
    let out = tree.backups_out().unwrap().unwrap();
    let pruned = prune(
        &tree,
        &out,
        &account,
        &mut segments,
        &ask(T0 + DAY_MS, 30, through(9)),
    );
    assert!(pruned.failed.is_some());
    assert!(deleted(&pruned).is_empty(), "{:?}", pruned.deleted);
    assert_eq!(numbers(&segments), [Some(1), Some(2), Some(3)]);
    assert_eq!(account.usage(), usage);
}

/// Write the segment 1 of covered rows, damaged rows, a valid trailer part and a damaged footer.
/// Its place.
fn damaged_before_a_stopped_trailer(tree: &Tree) -> Place {
    let mut bytes = frames(0, &[head(1), Body::Rows(vec![row(1, T0 + 1)])]);
    let mut damaged = frame::write(2, &Body::Rows(vec![row(2, T0 + 2)])).unwrap();
    let middle = damaged.len() / 2;
    damaged[middle] ^= 0xff;
    bytes.extend_from_slice(&damaged);
    let part_at = bytes.len() as u64;
    let part = frame::TrailerPart {
        first_name: 0,
        names: Vec::new(),
        entries: Vec::new(),
    };
    bytes.extend(frame::write(3, &Body::TrailerPart(part)).unwrap());
    let mut footer = frame::Footer {
        offset: part_at,
        parts: 1,
        damaged: false,
    }
    .encode();
    footer[0] ^= 0xff;
    bytes.extend_from_slice(&footer);
    let place = Place::of_day(T0, 1).unwrap();
    put(tree, place, &bytes);
    place
}

/// The start of the test of a tail of damage, with the seals at its covered rows.
const fn tail_start() -> crate::segment::Start {
    crate::segment::Start {
        store: STORE,
        now: T0 + 4,
        covered: Some(Position {
            segment: 1,
            frame: 1,
        }),
        size_bound: 8 << 20,
        bound: crate::frame::HeadBound::Unknown,
    }
}

/// After a start that sealed the segment 1 of a tail of damage again: a restart and a survey find
/// its input through every number, a floor at its covered rows keeps it, and a floor at the
/// first frame of segment 2 lets it go.
fn tail_stays_after_a_restart(tree: &Tree, first: Place) {
    let start = tail_start();
    let log = crate::segment::start(tree, &start).unwrap();
    assert_eq!(numbers(&log.segments)[0], Some(1));
    assert_eq!(log.segments[0].last_input, Some(DAMAGED_INPUT));
    drop(log);
    let account = bind_at(tree, 0);
    let mut segments = survey(tree).unwrap();
    assert_eq!(segments[0].shape, Shape::Sealed);
    assert_eq!(segments[0].last_input, Some(DAMAGED_INPUT));
    let out = tree.backups_out().unwrap().unwrap();
    let pruned = prune(
        tree,
        &out,
        &account,
        &mut segments,
        &ask(T0, 30, start.covered),
    );
    assert!(pruned.deleted.is_empty(), "{:?}", pruned.deleted);
    let pruned = prune(
        tree,
        &out,
        &account,
        &mut segments,
        &ask(T0, 30, first_of(2)),
    );
    assert_eq!(deleted(&pruned), [first]);
}

/// Covered rows, damaged rows, a valid trailer part and a damaged footer, in the newest segment:
/// the start seals it again with the damaged bytes before its new trailer and no entry for them,
/// and no number of its index is skipped. Its footer marks the damage, so the input runs through
/// every number at the start and after a restart, and a floor at the covered rows keeps it.
#[test]
fn damage_before_a_stopped_trailer_counts_as_input_before_and_after_a_restart() {
    let (_root, tree) = fresh();
    let first = damaged_before_a_stopped_trailer(&tree);
    let start = tail_start();
    let log = crate::segment::start(&tree, &start).unwrap();
    assert_eq!(log.open.number(), 2);
    assert_eq!(numbers(&log.segments), [Some(1)]);
    let at_start = &log.segments[0];
    assert_eq!(at_start.shape, Shape::Sealed);
    // The index holds the head and the rows alone: no number is skipped.
    assert_eq!(at_start.next_frame, Some(2));
    assert_eq!(at_start.last_input, Some(DAMAGED_INPUT));
    assert!(!at_start.covered(start.covered));
    drop(log);
    tail_stays_after_a_restart(&tree, first);
}

/// The same segment with a later one after it: the start seals it again as a segment that is not
/// the newest, with the same mark and the same input at the start and after a restart.
#[test]
fn damage_before_a_stopped_trailer_of_an_older_segment_counts_as_input_after_a_restart() {
    let (_root, tree) = fresh();
    let first = damaged_before_a_stopped_trailer(&tree);
    sealed_at(&tree, 2, T0 + 5);
    let start = tail_start();
    let log = crate::segment::start(&tree, &start).unwrap();
    let at_start = &log.segments[0];
    assert_eq!(at_start.number, Some(1));
    assert_eq!(at_start.shape, Shape::Sealed);
    assert_eq!(at_start.last_input, Some(DAMAGED_INPUT));
    assert!(!at_start.covered(start.covered));
    drop(log);
    tail_stays_after_a_restart(&tree, first);
}

/// A file in `set-aside/` before a restart: the bind of the next account charges it once, by its
/// inode, with the segments. A prune by the size deletes segments to bring the log toward its
/// target, and never the file of `set-aside/`, which keeps its charge. Break: the bind lists
/// `log/` alone.
#[test]
fn the_bind_charges_each_file_of_set_aside_once_and_the_prune_never_deletes_one() {
    let (root, tree) = fresh();
    for number in 1..=3 {
        sealed(&tree, number, T0, &[T0 + 1_000 * number as i64]);
    }
    let aside = "set-aside/log-2026-12-02-009.seg.damaged-20261202T101500Z";
    tree.make_folders(crate::segment::SET_ASIDE).unwrap();
    let file = tree.create(aside).unwrap();
    file.write_at(0, &vec![3u8; 300_000]).unwrap();
    file.sync_data().unwrap();
    drop(file);
    drop(tree);
    // The restart.
    let tree = Tree::make(root.path(), "telemetry", free()).unwrap();
    let account = bind_at(&tree, 0);
    let blocks = |path: &str| {
        let stat = rustix::fs::stat(tree.path().join(path)).unwrap();
        super::blocks(&stat)
    };
    let segments_of = |tree: &Tree| super::account_tests::on_disk(tree);
    let generation = account
        .generation(aside)
        .expect("the file of set-aside/ is charged");
    assert_eq!(
        account.identity(generation),
        Some(super::identity(
            &rustix::fs::stat(tree.path().join(aside)).unwrap()
        ))
    );
    let usage = account.usage();
    assert_eq!(usage.bytes, segments_of(&tree) + blocks(aside), "{usage:?}");
    assert_eq!(usage.segments, 3);
    let mut segments = survey(&tree).unwrap();
    let out = tree.backups_out().unwrap().unwrap();
    let pruned = prune(
        &tree,
        &out,
        &account,
        &mut segments,
        &ask(T0, 30, through(9)),
    );
    assert_eq!(pruned.deleted.len(), 2);
    assert_eq!(numbers(&segments), [Some(3)]);
    assert!(tree.path().join(aside).exists());
    let usage = account.usage();
    assert_eq!(usage.bytes, segments_of(&tree) + blocks(aside), "{usage:?}");
    assert_eq!(usage.segments, 1);
}
