//! The head of a segment that step 4 of a redaction writes again: the clear copies it as it is,
//! with its bound, and gives the bound to the summary of the segment in memory.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::BTreeMap;

use super::fault_tests::step_until_job;
use super::rewrite_tests::{cleared, sealed, with_flushes};
use crate::Column;
use crate::durable::Tree;
use crate::flow::redact::clear::clear_segment;
use crate::flow::testing::{NOW, PATIENCE, free};
use crate::frame::{self, Before, Body, Head, HeadBound};
use crate::segment::survey;

/// The head of the segment file `bytes`, and the length of its frame.
fn head_of(bytes: &[u8]) -> (Head, usize) {
    let mut unpacked = Vec::new();
    match frame::read(bytes, 0, Before::default(), &mut unpacked) {
        Ok(frame::Read::Valid {
            header,
            body: Body::Head(head),
        }) => (head, header.frame_len()),
        _ => panic!("no head"),
    }
}

/// The bound of the head of each segment under `root`, by the survey, by its number.
fn bounds(root: &std::path::Path) -> BTreeMap<u64, HeadBound> {
    let tree = Tree::make(root, "telemetry", free()).unwrap();
    survey(&tree)
        .unwrap()
        .iter()
        .filter_map(|known| known.number.zip(known.bound))
        .collect()
}

/// The clear of a segment gives the bound of its head, and its bytes begin with the bytes of that
/// head: `Empty` for the first segment, and `Open` for each later one, which the writer opened
/// with the rollups on. Break: the clear gives `Unknown`, or writes the head again with it.
#[test]
fn the_clear_of_a_segment_copies_its_head_and_gives_its_bound() {
    let run = with_flushes(free(), 8);
    let segments = sealed(&run);
    assert!(segments.len() >= 3, "{segments:?}");
    for (number, (path, _, _)) in &segments {
        let bytes = std::fs::read(run.telemetry().join(path)).unwrap();
        let (head, len) = head_of(&bytes);
        let expected = match number {
            1 => HeadBound::Empty,
            _ => HeadBound::Open {
                hour: NOW,
                policy: false,
            },
        };
        assert_eq!(head.bound, expected, "{path}");
        let of = (head.store, head.segment);
        let cleared = clear_segment(path, &bytes, of, u64::MAX, &[Column::Name], &[]).unwrap();
        assert_eq!(cleared.bound, head.bound, "{path}");
        assert_eq!(cleared.opened_at, head.opened_at, "{path}");
        assert_eq!(&cleared.bytes[..len], &bytes[..len], "{path}");
    }
}

/// Step 4 writes each segment up to the boundary again, and each keeps the bound of its head on
/// the disk. Break: the file written again takes a head with `Unknown`.
#[test]
fn step_4_keeps_the_bound_of_each_head() {
    let run = with_flushes(free(), 8);
    let before = bounds(run.root.path());
    assert!(before.len() >= 3, "{before:?}");
    run.flow()
        .redact(Column::Name, false, "admin", NOW, PATIENCE)
        .unwrap();
    let job = step_until_job(&run, "the end of step 4", cleared);
    let boundary = job.boundary.unwrap().segment;
    let after = bounds(run.root.path());
    for (number, bound) in before.iter().filter(|(number, _)| **number <= boundary) {
        assert_eq!(after.get(number), Some(bound), "segment {number}");
    }
}
