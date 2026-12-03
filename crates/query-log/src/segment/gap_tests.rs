//! The gaps of a start where a segment that is not the newest has a torn tail: its gap is on the
//! disk before its tail goes, in the next segment where the open one refuses it. And a damaged
//! trailer behind a footer that reads: its bytes are the trailer or damage, never a torn tail.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use super::start_tests::{FIRST, append_raw, begin, ids, read_file, shape_of};
use super::tests::{DAY, HOUR, opened, rows, store};
use super::*;
use crate::durable::Tree;
use crate::frame::{self, Body, GapCause, HEADER_BYTES, Kind};

/// The path of a segment of the day before [`DAY`].
const OLD: &str = "log/2026/12/02/001.seg";

/// Segment 1 of the day before, with the rows 1 to 3 synced and a torn frame of rows after them.
fn torn_old(root: &std::path::Path, tree: &Tree) {
    let mut old = opened(tree, DAY - 24 * HOUR, 1);
    old.append(&rows(1, 3, DAY - 24 * HOUR)).unwrap();
    old.sync().unwrap();
    drop(old);
    let torn = frame::write(2, &rows(4, 2, DAY - 24 * HOUR)).unwrap();
    append_raw(root, OLD, &torn[..torn.len() / 2]);
}

#[test]
fn a_torn_tail_whose_gap_the_open_segment_refuses_keeps_it_until_the_next_segment_takes_it() {
    let (root, _recorder, tree) = store();
    torn_old(root.path(), &tree);
    // The newest segment takes the appends again, but its index is full.
    let mut newest = opened(&tree, DAY, 2);
    newest.append(&rows(10, 1, DAY)).unwrap();
    while newest.append(&super::tests::gap(DAY)).is_ok() {}
    newest.sync().unwrap();
    drop(newest);
    let log = begin(&tree, DAY + HOUR, None);
    let torn: Vec<_> = log
        .report
        .gaps
        .iter()
        .filter(|gap| gap.cause == GapCause::Torn)
        .collect();
    assert_eq!(torn.len(), 1, "{:?}", log.report.gaps);
    assert_eq!(torn[0].from_at, DAY - 24 * HOUR + 2_000);
    // The full segment is sealed, and the next one opens and takes the gap. Then the torn segment
    // is sealed again.
    assert_eq!(shape_of(&log, FIRST), Shape::Sealed);
    assert_eq!(shape_of(&log, OLD), Shape::Sealed);
    assert_eq!(log.report.resealed, [OLD]);
    assert_eq!(log.open.number(), 3);
    assert_eq!(log.open.place().path(), "log/2026/12/03/002.seg");
    let kinds: Vec<Kind> = log.open.entries().iter().map(|entry| entry.kind).collect();
    assert_eq!(kinds, [Kind::Head, Kind::Gap]);
    assert_eq!(log.report.last_id, Some(10));
    assert_eq!(ids(&tree), [1, 2, 3, 10].into());
    drop(log);
    let again = begin(&tree, DAY + 2 * HOUR, None);
    assert_eq!(again.report.gaps, []);
    assert_eq!(again.report.cut, []);
}

/// A sealed segment at `path` of `tree`, of the rows 1 to 3, whose `n`-th byte of the head of its
/// first trailer part is flipped, with its footer whole.
fn damaged_part_head(root: &std::path::Path, tree: &Tree, at: i64, n: usize) {
    let mut segment = opened(tree, at, 1);
    segment.append(&rows(1, 3, at)).unwrap();
    let path = segment.place().path();
    segment.seal(Rule::Day).unwrap();
    let mut file = read_file(root, &path);
    let footer = frame::Footer::read(&file).unwrap();
    file[footer.offset as usize + n] ^= 0xff;
    std::fs::write(root.join("telemetry").join(&path), &file).unwrap();
}

#[test]
fn a_footer_that_reads_with_a_damaged_head_of_its_trailer_part_writes_no_gap_and_cuts_nothing() {
    // The magic, the kind, and the length of the part. A seal synced each frame before its
    // trailer, so the bytes after the frames are the trailer, whatever they hold.
    for n in [0, 4, 12] {
        // A segment that is not the newest.
        let (root, _recorder, tree) = store();
        damaged_part_head(root.path(), &tree, DAY - 24 * HOUR, n);
        opened(&tree, DAY, 2);
        let log = begin(&tree, DAY + HOUR, None);
        assert_eq!(log.report.gaps, [], "{n}");
        assert_eq!(log.report.cut, [], "{n}");
        assert_eq!(log.report.damaged, [], "{n}");
        assert_eq!(shape_of(&log, OLD), Shape::Sealed, "{n}");
        assert_eq!(log.report.resealed, [OLD], "{n}");
        assert_eq!(ids(&tree), (1..=3).collect(), "{n}");
        // The newest.
        let (root, _recorder, tree) = store();
        damaged_part_head(root.path(), &tree, DAY, n);
        let log = begin(&tree, DAY + HOUR, None);
        assert_eq!(log.report.gaps, [], "{n}");
        assert_eq!(log.report.cut, [], "{n}");
        assert_eq!(log.report.damaged, [], "{n}");
        assert_eq!(shape_of(&log, FIRST), Shape::Sealed, "{n}");
        assert_eq!(log.open.number(), 2, "{n}");
        assert_eq!(ids(&tree), (1..=3).collect(), "{n}");
    }
}

#[test]
fn a_frame_of_rows_damaged_before_a_damaged_trailer_stays_as_damage_with_no_gap() {
    let (root, _recorder, tree) = store();
    let mut segment = opened(&tree, DAY, 1);
    segment.append(&rows(1, 3, DAY)).unwrap();
    let second = segment.written_end;
    segment.append(&rows(4, 2, DAY)).unwrap();
    segment.seal(Rule::Size).unwrap();
    let mut file = read_file(root.path(), FIRST);
    let footer = frame::Footer::read(&file).unwrap();
    // The last frame of rows fails its CRC, and the magic of the part is gone: no intact frame
    // follows the frame of rows.
    file[second as usize + HEADER_BYTES + 3] ^= 0xff;
    file[footer.offset as usize] ^= 0xff;
    std::fs::write(root.path().join("telemetry").join(FIRST), &file).unwrap();
    let log = begin(&tree, DAY + HOUR, None);
    assert_eq!(log.report.gaps, []);
    assert_eq!(log.report.cut, []);
    assert_eq!(
        log.report.damaged,
        [(FIRST.to_owned(), second, footer.offset)]
    );
    assert_eq!(shape_of(&log, FIRST), Shape::Sealed);
    let known = log
        .segments
        .iter()
        .find(|known| known.place.path() == FIRST)
        .unwrap();
    assert_eq!(known.damaged, [(second, footer.offset)]);
    // The reseal keeps the damaged bytes as they are, and drops the trailer.
    let after = read_file(root.path(), FIRST);
    let kept = footer.offset as usize;
    assert_eq!(after[..kept], file[..kept]);
    assert_eq!(ids(&tree), (1..=3).collect());
    assert_eq!(log.open.number(), 2);
}

#[test]
fn the_damage_of_a_newest_segment_with_a_damaged_trailer_is_reported_and_kept() {
    let (root, _recorder, tree) = store();
    let mut segment = opened(&tree, DAY, 1);
    segment.append(&rows(1, 3, DAY)).unwrap();
    let second = segment.written_end;
    segment.append(&rows(4, 2, DAY)).unwrap();
    let third = segment.written_end;
    segment.append(&rows(6, 2, DAY)).unwrap();
    segment.seal(Rule::Size).unwrap();
    let mut file = read_file(root.path(), FIRST);
    let footer = frame::Footer::read(&file).unwrap();
    file[second as usize + HEADER_BYTES + 3] ^= 0xff;
    file[footer.offset as usize + HEADER_BYTES + 2] ^= 0xff;
    std::fs::write(root.path().join("telemetry").join(FIRST), &file).unwrap();
    let log = begin(&tree, DAY + HOUR, None);
    assert_eq!(log.report.damaged, [(FIRST.to_owned(), second, third)]);
    let known = log
        .segments
        .iter()
        .find(|known| known.place.path() == FIRST)
        .unwrap();
    assert_eq!(known.damaged, [(second, third)]);
    assert_eq!(log.report.gaps, []);
    assert_eq!(log.report.cut, []);
    assert_eq!(shape_of(&log, FIRST), Shape::Sealed);
    assert_eq!(ids(&tree), [1, 2, 3, 6, 7].into());
}

#[test]
fn a_lost_gap_in_a_segment_that_is_no_longer_the_newest_is_not_written_again() {
    // The seal covers frame 5 of segment 1, which ends at frame 1. Segment 2 holds the gap and is
    // sealed. Segment 3 is the newest.
    let (_root, _recorder, tree) = store();
    let mut old = opened(&tree, DAY - 48 * HOUR, 1);
    old.append(&rows(1, 3, DAY - 48 * HOUR)).unwrap();
    old.seal(Rule::Day).unwrap();
    let covered = Some(frame::Position {
        segment: 1,
        frame: 5,
    });
    let log = begin(&tree, DAY - 24 * HOUR, covered);
    assert_eq!(log.open.number(), 2);
    assert_eq!(log.report.gaps.len(), 1);
    drop(log);
    let log = begin(&tree, DAY + HOUR, covered);
    assert_eq!(shape_of(&log, "log/2026/12/02/001.seg"), Shape::Sealed);
    assert_eq!(log.open.number(), 3);
    assert_eq!(log.report.gaps, []);
    drop(log);
    let mut log = begin(&tree, DAY + 2 * HOUR, covered);
    assert_eq!(log.report.gaps, []);
    // The newest is sealed, as by its writer before a cut: the start opens the next one and
    // finds the gap in 2.
    log.open.append(&rows(4, 1, DAY + 2 * HOUR)).unwrap();
    drop(log.open.seal(Rule::Size).unwrap());
    let log = begin(&tree, DAY + 3 * HOUR, covered);
    assert_eq!(log.open.number(), 4);
    assert_eq!(log.report.gaps, []);
    // A seal that covers a later frame of segment 2 owes a gap of its own.
    let past = Some(frame::Position {
        segment: 2,
        frame: 9,
    });
    drop(log);
    let log = begin(&tree, DAY + 4 * HOUR, past);
    assert_eq!(
        log.report
            .gaps
            .iter()
            .map(|gap| gap.cause)
            .collect::<Vec<_>>(),
        [GapCause::Lost]
    );
}

#[test]
fn a_segment_that_a_seal_names_and_no_file_holds_is_lost_where_an_older_segment_stands() {
    let (_root, _recorder, tree) = store();
    let mut old = opened(&tree, DAY - 24 * HOUR, 1);
    old.append(&rows(1, 3, DAY - 24 * HOUR)).unwrap();
    old.seal(Rule::Day).unwrap();
    // As a cut after the head of segment 7 leaves it, before its gap.
    opened(&tree, DAY, 7);
    let covered = Some(frame::Position {
        segment: 6,
        frame: 0,
    });
    let log = begin(&tree, DAY + HOUR, covered);
    assert_eq!(
        log.report
            .gaps
            .iter()
            .map(|gap| gap.cause)
            .collect::<Vec<_>>(),
        [GapCause::Lost]
    );
    assert_eq!(log.report.gaps[0].from_at, DAY - 24 * HOUR + 2_000);
    drop(log);
    let again = begin(&tree, DAY + 2 * HOUR, covered);
    assert_eq!(again.report.gaps, []);
}

#[test]
fn a_gap_of_an_earlier_tear_in_the_torn_segment_itself_does_not_stand_for_the_new_one() {
    // Segment 1 holds the gap of an earlier tear, from its last row on, as a start wrote it while
    // 1 was the newest. Then a frame of rows tore again, with no row synced after the gap.
    let (root, _recorder, tree) = store();
    let mut old = opened(&tree, DAY - 24 * HOUR, 1);
    old.append(&rows(1, 3, DAY - 24 * HOUR)).unwrap();
    let last = DAY - 24 * HOUR + 2_000;
    old.append(&Body::Gap(frame::Gap {
        from_at: last,
        to_at: last + HOUR,
        rows: None,
        cause: GapCause::Torn,
    }))
    .unwrap();
    old.sync().unwrap();
    drop(old);
    let torn = frame::write(3, &rows(4, 2, DAY - 24 * HOUR)).unwrap();
    append_raw(root.path(), OLD, &torn[..torn.len() / 2]);
    opened(&tree, DAY, 2);
    let log = begin(&tree, DAY + HOUR, None);
    assert_eq!(log.report.gaps.len(), 1, "{:?}", log.report.gaps);
    assert_eq!(
        (log.report.gaps[0].cause, log.report.gaps[0].from_at),
        (GapCause::Torn, last)
    );
    assert_eq!(log.report.resealed, [OLD]);
    assert_eq!(ids(&tree), (1..=3).collect());
}
