//! What a restore says of the segments of a staged archive (`staged_segments`).

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::io::Write as _;
use std::path::Path;

use super::{
    PendingJob, PendingNext, PendingRequest, StagedSegments, TREE, TargetRedactions,
    staged_segments,
};
use crate::Column;
use crate::frame::{self, Body, CRC_AT, Gap, GapCause, crc_for};
use crate::part::Redaction;

/// 2025-12-10 21:33:20 UTC, in milliseconds.
const NOW: i64 = 1_765_400_000_000;

/// A frame of version 2 of the number `number`: this build reads its envelope and no more.
fn later_frame(number: u32) -> Vec<u8> {
    let gap = Body::Gap(Gap {
        from_at: NOW,
        to_at: NOW + 1_000,
        rows: Some(3),
        cause: GapCause::Dropped,
    });
    let mut bytes = frame::write(number, &gap).unwrap();
    bytes[6] = 2;
    let crc = crc_for(&bytes).unwrap();
    bytes[CRC_AT..CRC_AT + 4].copy_from_slice(&crc.to_le_bytes());
    bytes
}

/// Append `bytes` at the end of the file at `path`.
fn append(path: &Path, bytes: &[u8]) {
    let mut file = std::fs::OpenOptions::new().append(true).open(path).unwrap();
    file.write_all(bytes).unwrap();
}

/// The path of the segment at `path` below the tree of `root`.
fn below_tree(root: &Path, path: &Path) -> String {
    let tree = root.join(TREE);
    path.strip_prefix(&tree)
        .unwrap()
        .to_string_lossy()
        .into_owned()
}

/// A newest segment cut in the middle of its last frame ends in a torn tail. Break: `torn_newest`
/// always false.
#[test]
fn a_torn_newest_segment_is_said() {
    let root = tempfile::tempdir().unwrap();
    let path = crate::testing::write_starts(root.path(), NOW);
    let length = std::fs::metadata(&path).unwrap().len();
    std::fs::OpenOptions::new()
        .write(true)
        .open(&path)
        .unwrap()
        .set_len(length - 3)
        .unwrap();
    let staged = staged_segments(root.path()).unwrap();
    assert!(staged.torn_newest, "{staged:?}");
    assert!(staged.later.is_empty(), "{staged:?}");
}

/// A segment with a frame of a later version is named by its path below the tree, and is no torn
/// tail. Break: `later` left empty.
#[test]
fn a_segment_of_a_later_version_is_named() {
    let root = tempfile::tempdir().unwrap();
    let path = crate::testing::write_starts(root.path(), NOW);
    append(&path, &later_frame(3));
    let staged = staged_segments(root.path()).unwrap();
    assert_eq!(staged.later, [below_tree(root.path(), &path)]);
    assert!(!staged.torn_newest, "{staged:?}");
}

/// A clean log says neither, and a staged root with no tree gives an empty answer.
#[test]
fn a_clean_log_and_no_tree_say_nothing() {
    let root = tempfile::tempdir().unwrap();
    crate::testing::write_starts(root.path(), NOW);
    assert_eq!(
        staged_segments(root.path()).unwrap(),
        StagedSegments::default()
    );
    let empty = tempfile::tempdir().unwrap();
    assert_eq!(
        staged_segments(empty.path()).unwrap(),
        StagedSegments::default()
    );
}

/// The `Debug` of a pending request, of its job and of the redactions of a target gives the
/// length of who asked, and never the text. Breaks: `#[derive(Debug)]` on `PendingRequest`, and on
/// `TargetRedactions` with a `Debug` of `Redaction` that holds `who`.
#[test]
fn the_debug_of_the_lists_of_a_restore_names_no_asker() {
    let request = PendingRequest {
        who: "asker-secret-7".to_owned(),
        at: NOW,
        number: 1,
        column: Column::Client,
        purge: false,
    };
    let job = PendingJob {
        id: 7,
        requests: vec![request.clone()],
        next: Some(PendingNext {
            id: 8,
            requests: vec![request.clone()],
        }),
    };
    let text = format!("{request:?} {job:?}");
    assert!(!text.contains("asker-secret-7"), "{text}");
    assert_eq!(text.matches("who_bytes: 14").count(), 3, "{text}");
    let record = Redaction {
        job: 7,
        request: 1,
        at_ms: NOW,
        column: Column::Client,
        rows: 3,
        who: "asker-secret-7".to_owned(),
        deleted: None,
    };
    let found = TargetRedactions {
        records: Ok(vec![(record, true)]),
        no_mark: None,
        job: Ok(Some(job)),
    };
    let text = format!("{found:?}");
    assert!(!text.contains("asker-secret-7"), "{text}");
    assert!(text.contains("records: Ok(1), marked: Ok(1)"), "{text}");
}
