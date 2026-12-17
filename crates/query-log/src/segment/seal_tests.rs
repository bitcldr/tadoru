//! The seal of a segment: its trailer parts and its footer read back and hold together, at the
//! bounds of the parts too, the room of `fallocate` is cut, and a failure takes no more writes.
//! The delete of a segment and the removal of empty folders, with their recorded steps and their
//! crash images.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::os::unix::fs::MetadataExt;

use rustix::io::Errno;

use super::seal::trailer;
use super::tests::{DAY, HOUR, NAMES, gap, opened, out, rows, store};
use super::*;
use crate::durable::{Step, Tree};
use crate::frame::{self, Before, Body, FOOTER_BYTES, Footer, IndexEntry, Read, Trailer};

/// The trailer of a sealed file: its parts read as frames and joined, each part with its number.
fn trailer_of(file: &[u8]) -> (Vec<IndexEntry>, Vec<String>, Vec<u32>) {
    let footer = Footer::read(file).unwrap();
    let mut at = footer.offset as usize;
    let mut parts = Vec::new();
    let mut numbers = Vec::new();
    let mut bodies = Vec::new();
    for _ in 0..footer.parts {
        let mut unpacked = Vec::new();
        let Ok(Read::Valid { header, .. }) =
            frame::read(file, at, Before::default(), &mut unpacked)
        else {
            panic!("a part at {at} does not read");
        };
        numbers.push(header.number);
        at += header.frame_len();
        bodies.push((header, unpacked));
    }
    assert_eq!(at, file.len() - FOOTER_BYTES, "the parts end at the footer");
    for (header, unpacked) in &bodies {
        match frame::decode_body(header, unpacked).unwrap() {
            Body::TrailerPart(part) => parts.push(part),
            other => panic!("{other:?}"),
        }
    }
    let trailer = Trailer::join(&footer, parts).unwrap();
    let names = trailer
        .names
        .iter()
        .map(|name| (*name).to_owned())
        .collect();
    (trailer.entries, names, numbers)
}

#[test]
fn a_sealed_segment_ends_with_its_trailer_and_its_footer_and_each_entry_names_its_frame() {
    let (root, _recorder, tree) = store();
    let mut segment = opened(&tree, DAY, 3);
    segment.append(&rows(1, 10, DAY)).unwrap();
    segment.append(&gap(DAY)).unwrap();
    segment.sync().unwrap();
    segment.append(&rows(11, 4, DAY + HOUR)).unwrap();
    let entries = segment.entries().to_vec();
    let sealed = segment.seal(Rule::Size).unwrap();
    assert_eq!(sealed.entries, entries);
    // Its frames follow each other from the first byte, so its footer marks no damage.
    assert!(!sealed.damaged);
    let path = root.path().join("telemetry/log/2026/12/03/001.seg");
    let file = std::fs::read(&path).unwrap();
    assert_eq!(file.len() as u64, sealed.size);
    let at = file.len() - frame::FOOTER_BYTES;
    assert!(
        !frame::Footer::parse(file[at..].try_into().unwrap())
            .unwrap()
            .damaged
    );
    let (read, names, numbers) = trailer_of(&file);
    assert_eq!(read, entries);
    assert_eq!(names, NAMES.map(str::to_owned));
    assert_eq!(numbers, [4]);
    for entry in &read {
        let mut unpacked = Vec::new();
        let at = entry.offset as usize;
        let Ok(Read::Valid { header, .. }) =
            frame::read(&file, at, Before::default(), &mut unpacked)
        else {
            panic!("the frame of {entry:?} does not read");
        };
        assert_eq!((header.kind, header.number), (entry.kind, entry.number));
        assert_eq!(header.frame_len() as u32, entry.length);
    }
    // The room of fallocate is cut: the file holds its size in blocks, and no 8 MiB past it.
    let blocks = std::fs::metadata(&path).unwrap().blocks() * 512;
    assert!(
        blocks < file.len() as u64 + (1 << 20),
        "{blocks} bytes of blocks"
    );
}

#[test]
fn the_seal_syncs_its_frames_then_writes_the_trailer_syncs_cuts_the_room_and_syncs() {
    let (_root, recorder, tree) = store();
    let mut segment = opened(&tree, DAY, 1);
    segment.append(&rows(1, 3, DAY)).unwrap();
    let start = recorder.mark();
    segment.seal(Rule::Day).unwrap();
    let steps: Vec<String> = recorder
        .lines(start)
        .iter()
        .map(|line| line.split(' ').next().unwrap().to_owned())
        .collect();
    assert_eq!(
        steps,
        ["fdatasync", "write", "fdatasync", "ftruncate", "fdatasync"]
    );
}

#[test]
fn a_trailer_splits_its_entries_and_names_into_parts_that_hold_together() {
    // Entries at the bound of a segment, and names at the bound of its dictionary of bytes.
    let (_root, _recorder, tree) = store();
    let mut segment = opened(&tree, DAY, 1);
    for _ in 1..crate::frame::MAX_ENTRIES.min(MAX_INDEX_BYTES / std::mem::size_of::<IndexEntry>()) {
        segment.append(&gap(DAY)).unwrap();
    }
    let long: Vec<String> = (0..16_000).map(|n| format!("{n:0>240}.example")).collect();
    let names: Vec<&str> = {
        let mut names: Vec<&str> = long.iter().map(String::as_str).collect();
        names.sort_unstable();
        names
    };
    let bytes = trailer(
        "x",
        segment.entries(),
        &names,
        9_000,
        (segment.written_end, false),
    )
    .unwrap();
    let mut file = vec![0; segment.written_end as usize];
    file.extend_from_slice(&bytes);
    let (entries, read, numbers) = trailer_of(&file);
    assert_eq!(entries, segment.entries());
    assert_eq!(read, names);
    assert!(numbers.len() >= 2, "{} parts", numbers.len());
    assert_eq!(
        numbers,
        (9_000..9_000 + numbers.len() as u32).collect::<Vec<_>>()
    );
    // No names and the head alone: one part.
    let one = trailer("x", &segment.entries()[..1], &[], 1, (500, false)).unwrap();
    let mut file = vec![0; 500];
    file.extend_from_slice(&one);
    assert_eq!(trailer_of(&file).2, [1]);
}

#[test]
fn a_trailer_that_does_not_hold_is_refused_before_a_byte_is_written() {
    let (_root, _recorder, tree) = store();
    let mut segment = opened(&tree, DAY, 1);
    segment.append(&rows(1, 2, DAY)).unwrap();
    // Names out of their order: the part does not read back.
    let refused = trailer(
        "x",
        segment.entries(),
        &["b", "a"],
        2,
        (segment.written_end, false),
    );
    assert!(
        matches!(refused, Err(SegmentError::Unwritable(_))),
        "{refused:?}"
    );
    // A first part before the end of the frames.
    let refused = trailer("x", segment.entries(), &[], 2, (10, false));
    assert!(
        matches!(refused, Err(SegmentError::Trailer { .. })),
        "{refused:?}"
    );
}

#[test]
fn a_failed_write_or_sync_leaves_the_segment_taking_no_more_writes() {
    for step in [Step::Write, Step::SyncData] {
        let (_root, recorder, tree) = store();
        let mut segment = opened(&tree, DAY, 1);
        recorder.fail(step, "telemetry/log/2026/12/03/001.seg", Errno::IO);
        let first = segment
            .append(&rows(1, 1, DAY))
            .map(drop)
            .and_then(|()| segment.sync().map_err(AppendError::from));
        assert!(first.is_err(), "{step:?}");
        let mark = recorder.mark();
        let again = segment.append(&rows(2, 1, DAY));
        assert!(
            matches!(again, Err(AppendError::Segment(SegmentError::Broken(_)))),
            "{again:?}"
        );
        assert!(matches!(segment.sync(), Err(SegmentError::Broken(_))));
        assert!(matches!(
            segment.seal(Rule::Day),
            Err(SegmentError::Broken(_))
        ));
        assert_eq!(recorder.lines(mark), [] as [&str; 0], "{step:?}");
    }
}

/// A `fallocate` that the file system refuses for room writes nothing, leaves the segment live,
/// and is a refusal for room, so the writer waits for room and repairs nothing. Break: count only
/// a refusal of the account as no room.
#[test]
fn a_failed_fallocate_writes_nothing_and_the_segment_goes_on() {
    let (_root, recorder, tree) = store();
    let mut segment = opened(&tree, DAY, 1);
    if segment.room_end.is_none() {
        return;
    }
    segment.written_end = ROOM_STEP - 1;
    segment.durable_end = segment.written_end;
    recorder.fail(
        Step::Allocate,
        "telemetry/log/2026/12/03/001.seg",
        Errno::NOSPC,
    );
    let mark = recorder.mark();
    let refused = segment.append(&rows(1, 1, DAY));
    assert!(
        matches!(refused, Err(AppendError::Segment(SegmentError::Durable(_)))),
        "{refused:?}"
    );
    // A refusal of the room of the file system wrote nothing, so the writer waits for room.
    assert!(
        matches!(&refused, Err(AppendError::Segment(error)) if error.is_no_room()),
        "{refused:?}"
    );
    assert_eq!(segment.written_end, ROOM_STEP - 1);
    assert!(
        recorder
            .lines(mark)
            .iter()
            .all(|line| !line.starts_with("write"))
    );
    assert!(!segment.broken);
}

/// A write whose own `fallocate` the file system refuses for room, where the segment takes no
/// step of room and the frame passes the room that the file holds: it writes nothing, leaves the
/// segment live, and is a refusal for room by the same rule as the writer's, so neither layer
/// repairs it. Break: mark the segment broken by the rule of a refusal of the account alone.
#[test]
fn a_failed_write_fallocate_leaves_the_segment_live() {
    let (_root, recorder, tree) = store();
    let _account =
        crate::retention::bind(&tree, crate::retention::Policy::of(1 << 40, ROOM_STEP)).unwrap();
    let mut segment = opened(&tree, DAY, 1);
    if segment.room_end.is_none() {
        return;
    }
    // No step of room: the write allocates its frame alone, past the room of the file.
    segment.room_end = None;
    segment.written_end = ROOM_STEP;
    segment.durable_end = segment.written_end;
    recorder.fail(
        Step::Allocate,
        "telemetry/log/2026/12/03/001.seg",
        Errno::NOSPC,
    );
    let refused = segment.append(&rows(1, 1, DAY));
    assert!(
        matches!(&refused, Err(AppendError::Segment(error)) if error.is_no_room()),
        "{refused:?}"
    );
    assert!(!segment.broken, "the refusal broke the segment");
    assert_eq!(segment.written_end, ROOM_STEP);
}

/// The paths of the folders of a model of a tree, below `telemetry/log`.
fn folders(
    tree: &std::collections::BTreeMap<String, crate::durable::images::Entry>,
) -> Vec<String> {
    tree.iter()
        .filter(|(path, entry)| {
            path.starts_with("telemetry/log/") && **entry == crate::durable::images::Entry::Folder
        })
        .map(|(path, _)| path.clone())
        .collect()
}

#[test]
fn the_delete_of_the_last_segment_of_a_year_removes_its_day_month_and_year_folders_in_order() {
    let (_root, recorder, tree) = store();
    let old = opened(&tree, DAY - 365 * 24 * HOUR, 1)
        .seal(Rule::Day)
        .unwrap();
    let open = opened(&tree, DAY, 2);
    let start = recorder.mark();
    remove_segment(&tree, &out(&tree), old.place, Some(open.place())).unwrap();
    assert_eq!(
        recorder.lines(start),
        [
            "unlink telemetry/log/2025/12/03/001.seg",
            "fsync telemetry/log/2025/12/03",
            "rmdir telemetry/log/2025/12/03",
            "fsync telemetry/log/2025/12",
            "rmdir telemetry/log/2025/12",
            "fsync telemetry/log/2025",
            "rmdir telemetry/log/2025",
            "fsync telemetry/log",
        ]
    );
    assert_eq!(
        folders(&recorder.on_disk()),
        [
            "telemetry/log/2026",
            "telemetry/log/2026/12",
            "telemetry/log/2026/12/03"
        ]
    );
    // At each cut, the open segment and its folders stay, and every folder that stays empty goes
    // at the next turn of the prune.
    for image in recorder.images(start) {
        assert!(
            image.file("telemetry/log/2026/12/03/001.seg").is_some(),
            "{}",
            image.describe()
        );
        let copy = tempfile::tempdir().unwrap();
        image.write_to(copy.path()).unwrap();
        let tree = Tree::make(copy.path(), "telemetry", super::tests::free()).unwrap();
        let segment_left = image.file("telemetry/log/2025/12/03/001.seg").is_some();
        remove_empty_folders(&tree, &out(&tree), Some(open.place())).unwrap();
        let left = super::files::list(&tree, "log").unwrap();
        let years: Vec<&str> = left.iter().map(|(name, _)| name.as_str()).collect();
        match segment_left {
            true => assert!(years.contains(&"2025"), "{}", image.describe()),
            false => assert_eq!(years, ["2026"], "{}", image.describe()),
        }
    }
}

#[test]
fn a_removal_stops_at_a_folder_that_holds_another_segment_and_never_takes_the_open_path() {
    let (root, recorder, tree) = store();
    let first = opened(&tree, DAY - 3 * 24 * HOUR, 1)
        .seal(Rule::Day)
        .unwrap();
    let second = opened(&tree, DAY - 2 * 24 * HOUR, 2)
        .seal(Rule::Day)
        .unwrap();
    let open = opened(&tree, DAY, 3);
    let start = recorder.mark();
    remove_segment(&tree, &out(&tree), first.place, Some(open.place())).unwrap();
    assert_eq!(
        recorder.lines(start),
        [
            "unlink telemetry/log/2026/11/30/001.seg",
            "fsync telemetry/log/2026/11/30",
            "rmdir telemetry/log/2026/11/30",
            "fsync telemetry/log/2026/11",
            "rmdir telemetry/log/2026/11",
            "fsync telemetry/log/2026",
        ]
    );
    // The month of the open segment stays, though the day of the second empties.
    let start = recorder.mark();
    remove_segment(&tree, &out(&tree), second.place, Some(open.place())).unwrap();
    assert_eq!(
        recorder.lines(start),
        [
            "unlink telemetry/log/2026/12/01/001.seg",
            "fsync telemetry/log/2026/12/01",
            "rmdir telemetry/log/2026/12/01",
            "fsync telemetry/log/2026/12",
        ]
    );
    let refused = remove_segment(&tree, &out(&tree), open.place(), Some(open.place()));
    assert!(matches!(
        refused,
        Err(crate::durable::DurableError::BadPath { .. })
    ));
    // The day of the open segment stays, even where its file is gone and the day empties.
    let beside = Place {
        number: 2,
        ..open.place()
    };
    OpenSegment::open(
        &tree,
        beside,
        5,
        super::tests::STORE,
        DAY,
        segment_bytes(1024),
    )
    .unwrap()
    .seal(Rule::Size)
    .unwrap();
    std::fs::remove_file(root.path().join("telemetry").join(open.place().path())).unwrap();
    let start = recorder.mark();
    remove_segment(&tree, &out(&tree), beside, Some(open.place())).unwrap();
    assert_eq!(
        recorder.lines(start),
        [
            "unlink telemetry/log/2026/12/03/002.seg",
            "fsync telemetry/log/2026/12/03",
        ]
    );
    assert_eq!(
        folders(&recorder.on_disk()),
        [
            "telemetry/log/2026",
            "telemetry/log/2026/12",
            "telemetry/log/2026/12/03"
        ]
    );
}

#[test]
fn the_prune_removes_each_empty_folder_from_the_day_up_and_leaves_the_rest() {
    let (root, recorder, tree) = store();
    let open = opened(&tree, DAY, 1);
    for folder in [
        "log/2024/01/05",
        "log/2024/02",
        "log/2025",
        "log/2026/11/30",
        "log/2026/02/30",
        "log/odd/01/01",
        "log/2026/13",
    ] {
        tree.make_folders(folder).unwrap();
    }
    let kept = opened(&tree, DAY - 2 * 24 * HOUR, 9);
    let note = root.path().join("telemetry/log/2026/11/30/notes.txt");
    std::fs::write(&note, b"a file of the operator").unwrap();
    let removed = remove_empty_folders(&tree, &out(&tree), Some(open.place())).unwrap();
    assert_eq!(removed, 5);
    assert_eq!(
        folders(&recorder.on_disk()),
        [
            "telemetry/log/2026",
            "telemetry/log/2026/02",
            "telemetry/log/2026/02/30",
            "telemetry/log/2026/11",
            "telemetry/log/2026/11/30",
            "telemetry/log/2026/12",
            "telemetry/log/2026/12/01",
            "telemetry/log/2026/12/03",
            "telemetry/log/2026/13",
            "telemetry/log/odd",
            "telemetry/log/odd/01",
            "telemetry/log/odd/01/01",
        ]
    );
    assert_eq!(kept.place().folder(), "log/2026/12/01");
    // A folder on the path of the open segment stays even where the prune finds it empty.
    std::fs::remove_file(root.path().join("telemetry/log/2026/12/03/001.seg")).unwrap();
    std::fs::remove_file(root.path().join("telemetry/log/2026/12/01/001.seg")).unwrap();
    assert_eq!(
        remove_empty_folders(&tree, &out(&tree), Some(open.place())).unwrap(),
        1
    );
    assert!(root.path().join("telemetry/log/2026/12/03").is_dir());
    assert!(!root.path().join("telemetry/log/2026/12/01").exists());
}
