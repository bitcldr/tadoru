//! The hours of a segment that a job of a redaction deletes, as the record of the job takes them.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use super::HOUR_MS;
use super::gone::{hooks, question_hours};
use super::hour_tests::{DAY, row};
use crate::durable::Tree;
use crate::flow::testing::free;
use crate::frame::{self, Body, CountGroup, Counters, Gone, Head, HeadBound};

/// The path of the segment of each case.
const PATH: &str = "log/2026/12/03/002.seg";

fn store() -> (tempfile::TempDir, Tree) {
    let root = tempfile::tempdir().unwrap();
    let tree = Tree::make(root.path(), "telemetry", free()).unwrap();
    (root, tree)
}

fn put(tree: &Tree, frames: &[Vec<u8>]) {
    let file = tree.path().join(PATH);
    std::fs::create_dir_all(file.parent().unwrap()).unwrap();
    std::fs::write(&file, frames.concat()).unwrap();
}

fn head() -> Vec<u8> {
    let head = Body::Head(Head {
        store: [9; 16],
        segment: 2,
        opened_at: DAY,
        bound: HeadBound::Unknown,
    });
    frame::write(0, &head).unwrap()
}

/// A frame of a later version, number `number`: version 2, with its CRC written again.
fn later_frame(number: u32, at: i64) -> Vec<u8> {
    let gap = Body::Gap(frame::Gap {
        from_at: at,
        to_at: at + 1_000,
        rows: Some(3),
        cause: frame::GapCause::Dropped,
    });
    let mut bytes = frame::write(number, &gap).unwrap();
    bytes[6] = 2;
    let crc = frame::crc_for(&bytes).unwrap();
    bytes[frame::CRC_AT..frame::CRC_AT + 4].copy_from_slice(&crc.to_le_bytes());
    bytes
}

fn counts(number: u32, groups: &[(i64, u64)]) -> Vec<u8> {
    let groups = groups
        .iter()
        .map(|&(hour, queries)| CountGroup {
            hour,
            counters: Counters {
                queries,
                ..Counters::default()
            },
        })
        .collect();
    frame::write(number, &Body::Counts(groups)).unwrap()
}

/// The hours are those of the questions up to the frame of a later version: the rows of a query,
/// and the groups of the counts that hold a question. A row of an update, a group with no
/// question, and a row past the frame of a later version give none. Breaks: read past the frame
/// of a later version, and take the rows alone.
#[test]
fn the_hours_of_a_segment_are_those_of_its_questions_before_a_later_frame() {
    let (_root, tree) = store();
    let mut update = row(3, DAY + 5 * HOUR_MS, None, 1);
    update.kind = crate::Kind::Update;
    let rows = Body::Rows(vec![
        row(1, DAY + 600_000, None, 1),
        row(2, DAY + HOUR_MS + 300_000, None, 1),
        update,
    ]);
    let late = Body::Rows(vec![row(4, DAY + 10 * HOUR_MS, None, 1)]);
    put(
        &tree,
        &[
            head(),
            frame::write(1, &rows).unwrap(),
            counts(2, &[(DAY - 2 * HOUR_MS, 0), (DAY + 3 * HOUR_MS, 2)]),
            later_frame(3, DAY),
            frame::write(4, &late).unwrap(),
        ],
    );
    let read = question_hours(&tree, PATH);
    assert_eq!(read.hours, Some((DAY, DAY + 3 * HOUR_MS)));
    assert!(!read.past_bound && read.error.is_none());
    assert_eq!(
        read.entry(2),
        Some(Gone::of(2, Some((DAY, DAY + 3 * HOUR_MS)), false))
    );
}

/// A damaged frame between two valid frames is passed over, and the rows after it count: their
/// hour is the latest. Break: end the read at the damaged frame.
#[test]
fn a_damaged_frame_between_valid_frames_keeps_the_hours_after_it() {
    let (_root, tree) = store();
    let first = Body::Rows(vec![row(1, DAY + 600_000, None, 1)]);
    let mut damaged = frame::write(2, &Body::Rows(vec![row(2, DAY + HOUR_MS, None, 1)])).unwrap();
    let middle = damaged.len() - 3;
    damaged[middle] ^= 0xff;
    let after = Body::Rows(vec![row(3, DAY + 4 * HOUR_MS, None, 1)]);
    put(
        &tree,
        &[
            head(),
            frame::write(1, &first).unwrap(),
            damaged,
            frame::write(3, &after).unwrap(),
        ],
    );
    let read = question_hours(&tree, PATH);
    assert_eq!(read.hours, Some((DAY, DAY + 4 * HOUR_MS)));
    assert!(read.error.is_none());
}

/// A read that fails after a frame keeps the hours of the frames before it, and its entry has
/// `unknown`. A question of an hour past the bound of an entry gives `unknown` too, with the
/// hours of the other frames. Breaks: drop the hours before the error, and take the hour past the
/// bound.
#[test]
fn a_read_that_fails_keeps_the_hours_before_it_and_an_hour_past_the_bound_is_unknown() {
    let (_root, tree) = store();
    let first = frame::write(1, &Body::Rows(vec![row(1, DAY + 600_000, None, 1)])).unwrap();
    let second = frame::write(2, &Body::Rows(vec![row(2, DAY + 5 * HOUR_MS, None, 1)])).unwrap();
    let at = head().len() + first.len();
    put(&tree, &[head(), first.clone(), second]);
    let fails = crate::segment::read_hooks::fail_reads_past(tree.path().join(PATH), at + 1);
    let read = question_hours(&tree, PATH);
    drop(fails);
    assert_eq!(read.hours, Some((DAY, DAY)));
    assert!(read.error.is_some());
    assert_eq!(read.entry(2), Some(Gone::of(2, Some((DAY, DAY)), true)));
    let far = crate::frame::GONE_HOUR_BOUND + HOUR_MS;
    put(&tree, &[head(), first, counts(2, &[(far, 1)])]);
    let read = question_hours(&tree, PATH);
    assert!(read.past_bound);
    assert_eq!(read.entry(2), Some(Gone::of(2, Some((DAY, DAY)), true)));
}

/// A segment whose frames hold no question, and a file that is not there, give no hours. A read
/// that fails gives an entry with `unknown` and no hours. Break: give the hours of the head.
#[test]
fn no_question_gives_no_hours_and_a_failed_read_its_error() {
    let (_root, tree) = store();
    assert_eq!(question_hours(&tree, PATH).entry(2), None);
    put(
        &tree,
        &[head(), counts(1, &[(DAY, 0)]), later_frame(2, DAY)],
    );
    let read = question_hours(&tree, PATH);
    assert_eq!((read.hours, read.entry(2)), (None, None));
    hooks::fail_once(&tree.path().join(PATH));
    assert_eq!(
        question_hours(&tree, PATH).entry(2),
        Some(Gone::of(2, None, true))
    );
    assert_eq!(question_hours(&tree, PATH).entry(2), None);
}
