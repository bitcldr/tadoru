//! The bound of each head that a start writes. The first segment of a new store takes `Empty`. A
//! segment that a start takes up again keeps its bound. Every other segment that a start opens
//! takes `Unknown`, as it opens before the rollups of its run count any frame. Also the carrier of
//! the bound in the prune.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use super::start_tests::begin;
use super::tests::{DAY, HOUR, STORE, rows, store};
use super::*;
use crate::durable::Tree;
use crate::frame::{Body, HeadBound, Position};

const OPEN: HeadBound = HeadBound::Open {
    hour: DAY + 3 * HOUR,
    policy: false,
};

/// Segment `number` of the day of `at`, as the writer opens it live, with `bound` in its head
/// and one frame of rows.
fn live(tree: &Tree, at: i64, number: u64, bound: HeadBound) -> OpenSegment {
    let place = Place::of_day(at, u32::try_from(number).unwrap()).unwrap();
    tree.make_folders(&place.folder()).unwrap();
    let mut open =
        OpenSegment::open_with(tree, place, number, STORE, (at, segment_bytes(1024)), bound)
            .unwrap();
    open.append(&rows(number * 10, 3, at)).unwrap();
    open.sync().unwrap();
    open
}

/// The bound of the head of each segment of `tree` on the disk, by its number.
fn heads(tree: &Tree) -> Vec<(u64, HeadBound)> {
    let mut heads: Vec<(u64, HeadBound)> = survey(tree)
        .unwrap()
        .iter()
        .filter_map(|known| known.number.zip(known.bound))
        .collect();
    heads.sort_unstable_by_key(|(number, _)| *number);
    heads
}

/// A store with no file and no seal opens its first segment with `Empty`: no frame came before
/// it. A seal can cover a position with no segment, as after a restore of the month files alone.
/// The start then knows of input that it cannot see, and writes `Unknown`. So does a start that
/// deleted a file shorter than a head. Break: the start gives `Empty` wherever it found no newest
/// segment.
#[test]
fn a_new_store_opens_with_empty_and_a_store_that_lost_its_segments_with_unknown() {
    let (_root, _recorder, tree) = store();
    let log = begin(&tree, DAY, None);
    assert_eq!(log.open.bound(), HeadBound::Empty);
    assert_eq!(heads(&tree), [(1, HeadBound::Empty)]);

    let (_root, _recorder, tree) = store();
    let covered = Position {
        segment: 12,
        frame: 3,
    };
    let log = begin(&tree, DAY, Some(covered));
    assert_eq!(log.open.number(), 13);
    assert_eq!(log.open.bound(), HeadBound::Unknown);

    let place = Place::of_day(DAY, 1).unwrap();
    // A head that a cut stopped before its end reached the disk: a file shorter than any head,
    // which the start deletes as empty. Empty or not, a file stood.
    for bytes in [&[][..], &[0u8; 4][..]] {
        let (root, _recorder, tree) = store();
        tree.make_folders(&place.folder()).unwrap();
        std::fs::write(root.path().join("telemetry").join(place.path()), bytes).unwrap();
        let log = begin(&tree, DAY, None);
        assert!(!log.report.empty_deleted.is_empty(), "{:?}", log.report);
        assert_eq!(
            log.open.bound(),
            HeadBound::Unknown,
            "{} bytes",
            bytes.len()
        );
    }
}

/// A new store whose `set-aside/` does not list, as a link or a plain file in its place: the start
/// goes on, takes the folder as evidence of an earlier log, and writes `Unknown` with the next
/// number past the one that it counts. Break: a list that fails gives no evidence.
#[test]
fn a_set_aside_that_does_not_list_counts_as_evidence() {
    for link in [true, false] {
        let (root, _recorder, tree) = store();
        let aside = root.path().join("telemetry").join(folders::SET_ASIDE);
        match link {
            true => std::os::unix::fs::symlink(root.path(), &aside).unwrap(),
            false => std::fs::write(&aside, b"not a folder").unwrap(),
        }
        let log = begin(&tree, DAY, None);
        assert_eq!(log.open.bound(), HeadBound::Unknown, "a link {link}");
        assert_eq!(log.open.number(), 2, "a link {link}");
    }
}

/// A start that takes the newest segment up again keeps the bound of its head, as no head is
/// written. A start that opens a new segment past a sealed newest one writes `Unknown`. So does a
/// start past a newest file that does not read, which goes to `set-aside/`. Break: a start that
/// opens a new segment gives it `Empty`.
#[test]
fn a_start_keeps_the_bound_of_the_head_that_it_takes_up_and_writes_unknown_else() {
    let (_root, _recorder, tree) = store();
    drop(live(&tree, DAY + HOUR, 1, OPEN));
    let log = begin(&tree, DAY + 2 * HOUR, None);
    assert_eq!(log.open.number(), 1);
    assert_eq!(log.open.bound(), OPEN);
    drop(log);

    let (_root, _recorder, tree) = store();
    live(&tree, DAY + HOUR, 1, OPEN).seal(Rule::Size).unwrap();
    let log = begin(&tree, DAY + 2 * HOUR, None);
    assert_eq!(log.open.number(), 2);
    assert_eq!(log.open.bound(), HeadBound::Unknown);
    drop(log);
    assert_eq!(heads(&tree), [(1, OPEN), (2, HeadBound::Unknown)]);

    let (root, _recorder, tree) = store();
    live(&tree, DAY + HOUR, 1, OPEN).seal(Rule::Size).unwrap();
    let place = Place::of_day(DAY + HOUR, 2).unwrap();
    // A whole file of zeros where the newest segment stands: it held input, so it goes aside.
    std::fs::write(
        root.path().join("telemetry").join(place.path()),
        vec![0u8; 64 << 10],
    )
    .unwrap();
    let log = begin(&tree, DAY + 2 * HOUR, None);
    assert!(!log.report.set_aside.is_empty(), "{:?}", log.report);
    assert_eq!(log.open.bound(), HeadBound::Unknown);
}

/// A sealed newest segment whose frame of counts no longer reads: the start reads it by its index
/// alone, and opens the next segment with `Unknown`, never with a value from the frames. Break:
/// the start gives `Empty` to a segment past a newest whose frame does not read.
#[test]
fn a_sealed_newest_whose_frame_of_counts_does_not_read_gives_unknown() {
    let (root, _recorder, tree) = store();
    let mut open = live(&tree, DAY + HOUR, 1, OPEN);
    let counts = Body::Counts(vec![crate::frame::CountGroup {
        hour: DAY + 5 * HOUR,
        counters: crate::frame::Counters {
            queries: 4,
            ..crate::frame::Counters::default()
        },
    }]);
    let at = open.append(&counts).unwrap();
    open.sync().unwrap();
    let place = open.place();
    let sealed = open.seal(Rule::Size).unwrap();
    let entry = sealed
        .entries
        .iter()
        .find(|entry| entry.number == at.frame)
        .unwrap()
        .clone();
    let path = root.path().join("telemetry").join(place.path());
    let mut bytes = std::fs::read(&path).unwrap();
    let last = usize::try_from(entry.offset).unwrap() + entry.length as usize - 1;
    bytes[last] ^= 0xff;
    std::fs::write(&path, bytes).unwrap();
    let log = begin(&tree, DAY + 6 * HOUR, None);
    assert_eq!(log.open.number(), 2);
    assert_eq!(log.open.bound(), HeadBound::Unknown);
}

/// A newest segment with a torn tail. Where it has room, the start takes it up again with the
/// gap of the tail, and its head keeps its bound. Where it is full, the start seals it and puts
/// the gap in a new segment, whose head is `Unknown`: the start opens it before the rollups of the
/// run count a frame. The sealed one keeps its bound in the `Known` of the start. Break: the start
/// opens the segment of the gap with `Empty`.
#[test]
fn a_torn_newest_keeps_its_bound_and_the_segment_of_its_gap_is_unknown() {
    let (root, _recorder, tree) = store();
    let open = live(&tree, DAY + HOUR, 1, OPEN);
    let path = open.place().path();
    drop(open);
    let torn = crate::frame::write(9, &rows(40, 2, DAY + HOUR)).unwrap();
    super::start_tests::append_raw(root.path(), &path, &torn[..torn.len() / 2]);
    let log = begin(&tree, DAY + 2 * HOUR, None);
    assert_eq!(log.open.number(), 1);
    assert_eq!(log.open.bound(), OPEN);
    drop(log);

    let (root, _recorder, tree) = store();
    let mut open = live(&tree, DAY + HOUR, 1, OPEN);
    while open.append(&super::tests::gap(DAY + HOUR)).is_ok() {}
    open.sync().unwrap();
    let path = open.place().path();
    drop(open);
    super::start_tests::append_raw(root.path(), &path, &torn[..torn.len() / 2]);
    let log = begin(&tree, DAY + 2 * HOUR, None);
    assert_eq!(log.open.number(), 2);
    assert_eq!(log.open.bound(), HeadBound::Unknown);
    let first = log.segments.iter().find(|known| known.number == Some(1));
    assert_eq!(first.and_then(|known| known.bound), Some(OPEN));
    drop(log);
    assert_eq!(heads(&tree), [(1, OPEN), (2, HeadBound::Unknown)]);
}

/// The second `Open` hour, of the head of segment 2, the carrier of the prune tests.
const CARRIED: HeadBound = HeadBound::Open {
    hour: DAY + 4 * HOUR,
    policy: false,
};

/// Segments 1 and 2 with `Open` heads and segment 3 with `Unknown`, each sealed. With `open`,
/// segment 4 open with `Unknown`, as after a start.
fn carried_log(tree: &Tree, open: bool) -> Option<OpenSegment> {
    live(tree, DAY + HOUR, 1, OPEN).seal(Rule::Size).unwrap();
    live(tree, DAY + 2 * HOUR, 2, CARRIED)
        .seal(Rule::Size)
        .unwrap();
    live(tree, DAY + 3 * HOUR, 3, HeadBound::Unknown)
        .seal(Rule::Size)
        .unwrap();
    open.then(|| live(tree, DAY + 4 * HOUR, 4, HeadBound::Unknown))
}

/// No target, so the size takes each covered segment.
const NO_TARGET: crate::retention::Policy = crate::retention::Policy {
    limit: 64 << 20,
    target: 0,
    max_segments: 8,
};

/// A prune of `tree` with the floor past segment 3, and the carrier of the open head `open`.
fn prune_carried(
    tree: &Tree,
    account: &crate::retention::Account,
    open: Option<&OpenSegment>,
    (now, slot): (i64, bool),
) -> Vec<Option<u64>> {
    let mut segments = survey(tree).unwrap();
    segments.retain(|known| Some(known.place) != open.map(OpenSegment::place));
    let ask = crate::retention::Ask {
        now,
        days: 30,
        floor: Some(Position {
            segment: 3,
            frame: u32::MAX,
        }),
        open: open.map(OpenSegment::place),
        keep_newest: false,
        keep: crate::retention::carrier(&segments, open.map(OpenSegment::bound)),
        slots: u64::from(slot),
        source: None,
    };
    let out = tree.backups_out().unwrap().unwrap();
    crate::retention::prune(tree, &out, account, &mut segments, &ask)
        .deleted
        .iter()
        .map(|(_, number, _)| *number)
        .collect()
}

/// The carrier, under the recorder: the open head is `Unknown`, as after a start, and the only
/// heads with a bound are older and covered. A prune by the target takes segment 1 and stops at
/// segment 2, the newest head with a bound: with the open segment in hand, and with none, as a
/// roll prunes for a slot before the next head. In each crash image of the prune, a start with no
/// seal finds segment 2 and its bound. Break: the prune keeps only the open segment.
#[test]
fn each_image_of_a_prune_keeps_the_newest_head_with_a_bound() {
    for (open, slot) in [(true, false), (false, true), (false, false)] {
        let (_root, recorder, tree) = store();
        let segment = carried_log(&tree, open);
        let account = crate::retention::bind(&tree, NO_TARGET).unwrap();
        let from = recorder.mark();
        let gone = prune_carried(&tree, &account, segment.as_ref(), (DAY + 5 * HOUR, slot));
        assert_eq!(gone, [Some(1)], "open {open}, slot {slot}");
        drop(segment);
        let mut images = 0;
        recorder.each_image(from, &mut |image: &crate::durable::images::Image| {
            let copy = tempfile::tempdir().unwrap();
            image.write_to(copy.path()).unwrap();
            let tree = Tree::make(copy.path(), "telemetry", super::tests::free()).unwrap();
            let log = begin(&tree, DAY + 6 * HOUR, None);
            let carrier = log.segments.iter().find(|known| known.number == Some(2));
            assert_eq!(
                carrier.and_then(|known| known.bound),
                Some(CARRIED),
                "open {open}, slot {slot}, in {}",
                image.describe()
            );
            images += 1;
        });
        assert!(images > 3, "{images} images");
    }
}

/// The carrier stands against the target alone. Where the days of retention take it, it goes, so
/// no row stays past its days. Where the count or the limit takes it, it goes, so the log never
/// stops for it. The count takes it also where the size is due as well. Where the head of the
/// open segment holds a bound, no segment carries one. The control: the target alone keeps it.
/// Breaks: the carrier stands against every bound, and the size masks the count.
#[test]
fn the_carrier_goes_by_the_days_the_count_and_the_limit_but_not_by_the_target() {
    let (_root, _recorder, tree) = store();
    let open = carried_log(&tree, true);
    let account = crate::retention::bind(&tree, NO_TARGET).unwrap();
    let gone = prune_carried(&tree, &account, open.as_ref(), (DAY + 5 * HOUR, false));
    assert_eq!(gone, [Some(1)]);
    // Past the days of every segment: each covered one goes, the carrier too.
    let gone = prune_carried(
        &tree,
        &account,
        open.as_ref(),
        (DAY + 40 * 24 * HOUR, false),
    );
    assert_eq!(gone, [Some(2), Some(3)]);

    let (_root, _recorder, tree) = store();
    let count = crate::retention::Policy {
        limit: 64 << 20,
        target: 64 << 20,
        max_segments: 2,
    };
    let open = carried_log(&tree, true);
    let account = crate::retention::bind(&tree, count).unwrap();
    let gone = prune_carried(&tree, &account, open.as_ref(), (DAY + 5 * HOUR, false));
    assert_eq!(gone, [Some(1), Some(2)], "the count of four files past two");

    // The size and the count at once: the size takes segment 1 first, and the carrier stands
    // against it alone. A prune for a slot at exactly the most files then takes the carrier, also
    // though the size is due first.
    let (_root, _recorder, tree) = store();
    let both = crate::retention::Policy {
        max_segments: 3,
        ..NO_TARGET
    };
    let open = carried_log(&tree, true);
    let account = crate::retention::bind(&tree, both).unwrap();
    let gone = prune_carried(&tree, &account, open.as_ref(), (DAY + 5 * HOUR, false));
    assert_eq!(gone, [Some(1)], "the size alone");
    let gone = prune_carried(&tree, &account, open.as_ref(), (DAY + 5 * HOUR, true));
    assert_eq!(
        gone.first(),
        Some(&Some(2)),
        "a slot at the most files: {gone:?}"
    );

    let (root, _recorder, tree) = store();
    let open = carried_log(&tree, true);
    let account = crate::retention::bind(&tree, NO_TARGET).unwrap();
    let gone = prune_carried(&tree, &account, open.as_ref(), (DAY + 5 * HOUR, false));
    assert_eq!(gone, [Some(1)]);
    // An account of a limit that holds the log left but not one more step of room.
    let limit = crate::retention::Policy {
        limit: account.usage().bytes + ROOM_STEP - 1,
        ..NO_TARGET
    };
    let full = Tree::make(root.path(), "telemetry", super::tests::free()).unwrap();
    let account = crate::retention::bind(&full, limit).unwrap();
    let gone = prune_carried(&full, &account, open.as_ref(), (DAY + 5 * HOUR, false));
    assert_eq!(gone, [Some(2), Some(3)], "the limit");

    let (_root, _recorder, tree) = store();
    carried_log(&tree, false);
    let open = live(&tree, DAY + 4 * HOUR, 4, OPEN);
    let account = crate::retention::bind(&tree, NO_TARGET).unwrap();
    let gone = prune_carried(&tree, &account, Some(&open), (DAY + 5 * HOUR, false));
    assert_eq!(
        gone,
        [Some(1), Some(2), Some(3)],
        "an open head with a bound"
    );
}

/// The summary that a seal gives keeps the head of the segment that it sealed, with its bound. A
/// start reads the same from the disk. Break: `of_sealed` gives the head no bound.
#[test]
fn the_summary_of_a_seal_holds_the_bound_of_its_head() {
    let (_root, _recorder, tree) = store();
    let open = live(&tree, DAY + HOUR, 1, OPEN);
    let head = open.head(STORE);
    assert_eq!(head.bound, OPEN);
    let sealed = open.seal(Rule::Size).unwrap();
    let known = of_sealed(&sealed, head);
    assert_eq!(known.bound, Some(OPEN));
    assert_eq!(known.opened_at, Some(DAY + HOUR));
    assert_eq!(heads(&tree), [(1, OPEN)]);
}
