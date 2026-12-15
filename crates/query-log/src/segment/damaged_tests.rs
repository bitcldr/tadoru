//! The sink of damage: one entry for each piece of evidence, its bounds, and the records of a
//! start into it, also of a start that tries again on the same sink.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::Path;
use std::sync::Arc;

use super::damaged::{Damage, Damaged, Evidence, More};
use super::start_tests::read_file;
use super::tests::{DAY, HOUR, STORE, opened, rows, store};
use super::*;
use crate::durable::Tree;
use crate::frame::{HEADER_BYTES, Kind};

fn config(now: i64) -> Start {
    Start {
        store: STORE,
        now,
        covered: None,
        size_bound: segment_bytes(1024),
        bound: crate::frame::HeadBound::Unknown,
    }
}

/// Five frames of rows in a segment, with 16 bytes of the second overwritten. The path and the
/// range of the damage.
fn five_frames(root: &Path, tree: &Tree, at: i64, number: u64) -> (String, (u64, u64)) {
    let mut segment = opened(tree, at, number);
    for frame in 0..5 {
        segment
            .append(&rows(frame * 4 + 1, 4, at + frame as i64 * 10_000))
            .unwrap();
    }
    segment.sync().unwrap();
    let path = segment.place().path();
    drop(segment);
    let file = read_file(root, &path);
    let frames: Vec<_> = read::scan(&file)
        .entries
        .into_iter()
        .filter(|entry| entry.kind == Kind::Rows)
        .collect();
    let (hit, next) = (frames[1].offset, frames[2].offset);
    let full = root.join("telemetry").join(&path);
    let mut bytes = std::fs::read(&full).unwrap();
    for byte in &mut bytes[hit as usize + HEADER_BYTES + 4..][..16] {
        *byte ^= 0xa5;
    }
    std::fs::write(&full, bytes).unwrap();
    (path, (hit, next))
}

/// Damaged bytes in the newest segment: the sink lists the path with the range, and no
/// count of rows. Break: drop the record of `newest_segment`.
#[test]
fn damaged_bytes_of_the_newest_segment_are_listed_with_rows_unknown() {
    let (root, _recorder, tree) = store();
    let (path, (from, to)) = five_frames(root.path(), &tree, DAY, 1);
    let sink = Damaged::new();
    start_into(&tree, &config(DAY + HOUR), &sink).unwrap();
    assert_eq!(
        sink.listed(),
        [Damage {
            path,
            evidence: Evidence::Bytes { from, to },
            rows: None,
        }]
    );
    assert_eq!(sink.more(), None);
}

/// Damaged bytes in a segment that is not the newest: the first start lists them and seals
/// the segment again with its mark. A second start on the same sink, as a try again does, reads
/// the mark of that seal, and lists no footer, as the sink holds an entry of that file. A start on
/// a new sink lists the footer. Break: record the footer of every sealed segment with a mark.
#[test]
fn a_start_that_tries_again_on_the_same_sink_lists_nothing_twice() {
    let (root, _recorder, tree) = store();
    let (path, (from, to)) = five_frames(root.path(), &tree, DAY - 24 * HOUR, 1);
    opened(&tree, DAY, 2);
    let sink = Damaged::new();
    let first = start_into(&tree, &config(DAY + HOUR), &sink).unwrap();
    assert_eq!(first.report.resealed, std::slice::from_ref(&path));
    drop(first);
    let again = start_into(&tree, &config(DAY + HOUR), &sink).unwrap();
    assert!(again.report.resealed.is_empty());
    let evidence: Vec<Evidence> = sink.listed().iter().map(|damage| damage.evidence).collect();
    assert_eq!(evidence, [Evidence::Bytes { from, to }]);
    drop(again);
    let fresh = Damaged::new();
    start_into(&tree, &config(DAY + 2 * HOUR), &fresh).unwrap();
    assert_eq!(
        fresh.listed(),
        [Damage {
            path,
            evidence: Evidence::Footer,
            rows: None,
        }]
    );
}

/// A later segment that takes the path of one that went is a new file to a sink that stays: its
/// damage at the same place as the damage of the first is listed again, and so is its footer
/// mark. Break: key each file by its path alone.
#[test]
fn a_later_segment_on_the_path_of_one_that_went_is_listed_again() {
    let (root, _recorder, tree) = store();
    let (path, (from, to)) = five_frames(root.path(), &tree, DAY - 24 * HOUR, 1);
    opened(&tree, DAY, 3);
    // The bytes of segment 2 on the same path, with the same damage, from a store of their own.
    let (other_root, _other_recorder, other) = store();
    let (other_path, range) = five_frames(other_root.path(), &other, DAY - 24 * HOUR, 2);
    assert_eq!((other_path.as_str(), range), (path.as_str(), (from, to)));
    let later = read_file(other_root.path(), &other_path);
    let sink = Damaged::new();
    drop(start_into(&tree, &config(DAY + HOUR), &sink).unwrap());
    std::fs::write(root.path().join("telemetry").join(&path), &later).unwrap();
    let again = start_into(&tree, &config(DAY + 2 * HOUR), &sink).unwrap();
    assert_eq!(again.report.resealed, std::slice::from_ref(&path));
    drop(again);
    let bytes = Damage {
        path: path.clone(),
        evidence: Evidence::Bytes { from, to },
        rows: None,
    };
    assert_eq!(sink.listed(), [bytes.clone(), bytes]);
    // A start of segment 2 sealed with its mark lists no footer, as the sink holds its bytes.
    drop(start_into(&tree, &config(DAY + 3 * HOUR), &sink).unwrap());
    assert_eq!(sink.listed().len(), 2);
}

/// A sink of 4 entries and 8 keys: 20 frames, each read twice. The list holds 4, the first 8
/// keys count once each, and each sighting past the keys counts, so the count past the list can
/// repeat. One frame recorded from four threads at once counts once. Break: keep a key past the
/// bound and drop the oldest.
#[test]
fn the_sink_counts_each_key_once_within_its_bounds_and_each_sighting_past_them() {
    let sink = Damaged::with_bounds(4, 8);
    let path = "log/2026/12/02/001.seg";
    let mut counted = 0;
    for _ in 0..2 {
        for frame in 0..20u64 {
            let evidence = Evidence::Frame { at: 1_000 + frame };
            counted += u64::from(sink.record(path, Some(1), evidence, Some(3)));
        }
    }
    // 8 keys once each, then 12 keys twice each.
    assert_eq!(counted, 8 + 24);
    let listed = sink.listed();
    assert_eq!(listed.len(), 4);
    assert_eq!(listed[3].evidence, Evidence::Frame { at: 1_003 });
    assert_eq!(listed[3].rows, Some(3));
    assert_eq!(
        sink.more(),
        Some(More {
            count: 4 + 24,
            may_repeat: true,
        })
    );
    // A key of the list counts no more.
    assert!(!sink.record(path, Some(1), Evidence::Frame { at: 1_000 }, Some(3)));
    // The same key from four threads at once.
    let sink = Arc::new(Damaged::new());
    let threads: Vec<_> = (0..4)
        .map(|_| {
            let sink = Arc::clone(&sink);
            std::thread::spawn(move || sink.record(path, Some(1), Evidence::Frame { at: 7 }, None))
        })
        .collect();
    let counts: u64 = threads
        .into_iter()
        .map(|thread| u64::from(thread.join().unwrap()))
        .sum();
    assert_eq!(counts, 1);
    assert_eq!(sink.listed().len(), 1);
    assert_eq!(sink.more(), None);
}

/// The key holds the file, the kind and the place: the same place in two files, or of two kinds,
/// is two entries, and a footer of a file with an entry is none. A segment is its number, so two
/// segments of one path are two files, and one segment under two paths is one. A file with no
/// number is its path, apart from each number. The list of set asides keeps one entry for each
/// path, the last record of it, within its bound. Break: key each file by its path alone.
#[test]
fn a_key_is_the_file_the_kind_and_the_place() {
    let sink = Damaged::new();
    assert!(sink.record("a", Some(1), Evidence::Frame { at: 5 }, None));
    assert!(sink.record("b", Some(2), Evidence::Frame { at: 5 }, None));
    assert!(sink.record("a", Some(1), Evidence::Bytes { from: 5, to: 9 }, None));
    assert!(!sink.record("a", Some(1), Evidence::Bytes { from: 5, to: 12 }, None));
    assert!(!sink.record_footer("a", Some(1)));
    assert!(sink.record_footer("c", Some(3)));
    assert!(!sink.record_footer("c", Some(3)));
    assert_eq!(sink.listed().len(), 4);
    // A later segment that took the path `a`, and segment 1 under a new path.
    assert!(sink.record("a", Some(9), Evidence::Frame { at: 5 }, None));
    assert!(sink.record_footer("a", Some(10)));
    assert!(!sink.record("moved", Some(1), Evidence::Frame { at: 5 }, None));
    // Files with no number, by their path.
    assert!(sink.record("a", None, Evidence::Frame { at: 5 }, None));
    assert!(!sink.record("a", None, Evidence::Frame { at: 5 }, None));
    assert!(sink.record_footer("m", None));
    assert!(!sink.record_footer("a", None));
    assert_eq!(sink.listed().len(), 8);
    for n in 0..ASIDES_LISTED + 3 {
        sink.aside(Aside {
            path: format!("log/{n}"),
            to: None,
            stayed: Some(Stayed::Unfinished),
        });
    }
    sink.aside(Aside {
        path: "log/0".to_owned(),
        to: Some("set-aside/x".to_owned()),
        stayed: None,
    });
    let asides = sink.asides();
    assert_eq!(asides.len(), ASIDES_LISTED);
    assert!(asides[0].moved());
    assert_eq!(asides[0].path, "log/0");
}
