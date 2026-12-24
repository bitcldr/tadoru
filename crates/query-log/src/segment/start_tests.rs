//! The start of the log, by each rule of a start: a sealed segment read by its trailer alone, a
//! scan and its reseal by form 2, a torn tail cut with its gap, the frames that are never cut, a
//! seal that covers frames past the end, a head that does not read, and the names under `log/`
//! that are no segment.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::BTreeSet;
use std::io::Write as _;
use std::path::Path;

use super::read::{self, Footing, Reading, Trailing};
use super::tests::{DAY, HOUR, STORE, held, opened, rows, store};
use super::*;
use crate::durable::Tree;
use crate::frame::{
    self, Before, Body, CRC_AT, FOOTER_BYTES, HEADER_BYTES, Kind, MAX_BODY, Position, Read, crc_for,
};

/// Start the log of `tree` at `now`, with `covered` as the position of the last seal.
pub(super) fn begin(tree: &Tree, now: i64, covered: Option<Position>) -> Log {
    start(
        tree,
        &Start {
            store: STORE,
            now,
            covered,
            size_bound: segment_bytes(1024),
            bound: crate::frame::HeadBound::Unknown,
        },
    )
    .unwrap()
}

/// The paths of the segments of `tree`, by the list of the start.
pub(super) fn segment_paths(tree: &Tree) -> Vec<String> {
    let mut paths = Vec::new();
    for (year, _) in files::list(tree, "log").unwrap() {
        for (month, _) in files::list(tree, &format!("log/{year}")).unwrap() {
            for (day, _) in files::list(tree, &format!("log/{year}/{month}")).unwrap() {
                let at = format!("log/{year}/{month}/{day}");
                for (name, kind) in files::list(tree, &at).unwrap() {
                    let path = format!("{at}/{name}");
                    if kind == files::FolderEntry::File && Place::parse(&path).is_some() {
                        paths.push(path);
                    }
                }
            }
        }
    }
    paths.sort();
    paths
}

/// The ids of the rows of each segment of `tree`, read as a reader of this build reads them: by
/// the trailer of a sealed segment, each frame that it names valid, and else by a scan. Each id
/// once, or the test fails.
pub(super) fn ids(tree: &Tree) -> BTreeSet<u64> {
    let mut ids = BTreeSet::new();
    for path in segment_paths(tree) {
        let reading = Reading::open(tree, &path).unwrap().unwrap();
        let file = reading.all().unwrap();
        let first = read::first(&reading).unwrap();
        let mut found = Vec::new();
        let sealed = match read::footing(&reading).unwrap() {
            Footing::Valid(footer) => match read::trailing(&reading, footer, first).unwrap() {
                Trailing::Sealed(sealed) => Some(sealed.entries),
                _ => None,
            },
            _ => None,
        };
        match sealed {
            Some(entries) => {
                for entry in entries.iter().filter(|entry| entry.kind == Kind::Rows) {
                    let mut unpacked = Vec::new();
                    let at = entry.offset as usize;
                    match frame::read(&file, at, Before::default(), &mut unpacked) {
                        Ok(Read::Valid {
                            body: Body::Rows(rows),
                            ..
                        }) => found.extend(rows.iter().map(|row| row.id)),
                        other => panic!("{path}: the trailer names {entry:?}, which is {other:?}"),
                    }
                }
            }
            None => {
                let scan = read::scan(&file);
                for entry in scan.entries.iter().filter(|entry| entry.kind == Kind::Rows) {
                    found.extend(entry.first_id..=entry.last_id);
                }
            }
        }
        for id in found {
            assert!(ids.insert(id), "{path}: the row {id} comes twice");
        }
    }
    ids
}

/// Append `bytes` to the file at `path` below the root of `root`, as a cut or a damage leaves them.
pub(super) fn append_raw(root: &Path, path: &str, bytes: &[u8]) {
    let mut file = std::fs::OpenOptions::new()
        .append(true)
        .open(root.join("telemetry").join(path))
        .unwrap();
    file.write_all(bytes).unwrap();
}

pub(super) fn read_file(root: &Path, path: &str) -> Vec<u8> {
    std::fs::read(root.join("telemetry").join(path)).unwrap()
}

/// A frame of a later version: version 2, with its CRC written again.
pub(super) fn later(number: u32) -> Vec<u8> {
    let mut frame = frame::write(number, &super::tests::gap(DAY)).unwrap();
    frame[6] = 2;
    let crc = crc_for(&frame).unwrap();
    frame[CRC_AT..CRC_AT + 4].copy_from_slice(&crc.to_le_bytes());
    frame
}

/// The shape of the segment at `path` among the segments of `log`.
pub(super) fn shape_of(log: &Log, path: &str) -> Shape {
    log.segments
        .iter()
        .find(|known| known.place.path() == path)
        .map_or_else(
            || panic!("{path} is not in {:?}", log.segments),
            |known| known.shape,
        )
}

pub(super) const FIRST: &str = "log/2026/12/03/001.seg";

#[test]
fn a_start_with_no_segment_opens_the_first_of_the_day_and_writes_no_gap() {
    let (_root, _recorder, tree) = store();
    let log = begin(&tree, DAY + HOUR, None);
    assert_eq!(log.open.place().path(), FIRST);
    assert_eq!(log.open.number(), 1);
    assert!(log.segments.is_empty());
    assert_eq!(log.report, Report::default());
    assert_eq!(log.open.entries().len(), 1);
}

#[test]
fn an_unsupported_frame_is_never_cut_and_its_segment_takes_no_write() {
    let (root, _recorder, tree) = store();
    let mut segment = opened(&tree, DAY, 1);
    segment.append(&rows(1, 3, DAY)).unwrap();
    segment.sync().unwrap();
    drop(segment);
    append_raw(root.path(), FIRST, &later(2));
    append_raw(root.path(), FIRST, &[1, 2, 3]);
    let before = read_file(root.path(), FIRST);
    let log = begin(&tree, DAY + HOUR, None);
    assert_eq!(read_file(root.path(), FIRST), before);
    assert_eq!(shape_of(&log, FIRST), Shape::Kept(Kept::Later));
    assert_eq!(log.open.place().path(), "log/2026/12/03/002.seg");
    assert_eq!(log.open.number(), 2);
    assert!(log.report.cut.is_empty());
    // And again at the next start.
    begin(&tree, DAY + 2 * HOUR, None);
    assert_eq!(read_file(root.path(), FIRST), before);
}

#[test]
fn a_corrupt_frame_with_an_intact_unsupported_frame_after_it_keeps_it_and_every_byte_after() {
    let (root, _recorder, tree) = store();
    let mut segment = opened(&tree, DAY, 1);
    segment.append(&rows(1, 3, DAY)).unwrap();
    segment.sync().unwrap();
    drop(segment);
    let mut damaged = frame::write(2, &rows(4, 2, DAY)).unwrap();
    damaged[HEADER_BYTES + 2] ^= 0xff;
    append_raw(root.path(), FIRST, &damaged);
    append_raw(root.path(), FIRST, &later(3));
    append_raw(root.path(), FIRST, &[0; 50]);
    let before = read_file(root.path(), FIRST);
    let log = begin(&tree, DAY + HOUR, None);
    assert_eq!(read_file(root.path(), FIRST), before);
    assert_eq!(shape_of(&log, FIRST), Shape::Kept(Kept::Later));
    assert!(log.report.cut.is_empty());
    assert_eq!(log.open.number(), 2);
}

#[test]
fn a_scan_whose_budget_runs_out_cuts_nothing_and_the_segment_takes_no_write() {
    let (root, _recorder, tree) = store();
    let mut segment = opened(&tree, DAY, 1);
    segment.append(&rows(1, 3, DAY)).unwrap();
    segment.sync().unwrap();
    drop(segment);
    // Candidates every 32 bytes, each a header whose lengths reach the end of the file and whose
    // CRC fails: each costs the look ahead its whole length.
    let candidates: usize = 40_000;
    let template = frame::write(2, &rows(4, 1, DAY)).unwrap();
    let mut tail = Vec::new();
    for n in 0..candidates {
        let mut header = template[..32].to_vec();
        let left = ((candidates - n) * 32).saturating_sub(HEADER_BYTES) as u32;
        header[8..12].copy_from_slice(&(HEADER_BYTES as u32).to_le_bytes());
        header[12..16].copy_from_slice(&left.min(MAX_BODY as u32).to_le_bytes());
        header[16..20].copy_from_slice(&0u32.to_le_bytes());
        tail.extend_from_slice(&header);
    }
    append_raw(root.path(), FIRST, &tail);
    let before = read_file(root.path(), FIRST);
    let log = begin(&tree, DAY + HOUR, None);
    assert_eq!(read_file(root.path(), FIRST), before);
    assert_eq!(shape_of(&log, FIRST), Shape::Kept(Kept::Unknown));
    assert!(log.report.cut.is_empty());
    assert_eq!(log.open.number(), 2);
}

#[test]
fn a_sealed_segment_gives_its_index_from_its_trailer_and_no_frame_is_read() {
    let (root, _recorder, tree) = store();
    let mut segment = opened(&tree, DAY, 1);
    segment.append(&rows(1, 3, DAY)).unwrap();
    segment.append(&rows(4, 3, DAY)).unwrap();
    let damage_at = segment.entries()[1].offset as usize + HEADER_BYTES + 3;
    segment.seal(Rule::Size).unwrap();
    // A damage inside a frame that the trailer names: a scan would see it, the trailer does not.
    let mut file = read_file(root.path(), FIRST);
    file[damage_at] ^= 0xff;
    std::fs::write(root.path().join("telemetry").join(FIRST), &file).unwrap();
    let log = begin(&tree, DAY + HOUR, None);
    let known = &log.segments[0];
    assert_eq!(
        (known.shape, known.number, known.rows),
        (Shape::Sealed, Some(1), 6)
    );
    assert_eq!((known.first_id, known.last_id), (Some(1), Some(6)));
    assert!(log.report.damaged.is_empty());
    assert_eq!(read_file(root.path(), FIRST), file);
    assert_eq!(log.open.number(), 2);
    assert_eq!(log.open.place().path(), "log/2026/12/03/002.seg");
    assert_eq!(log.report.last_id, Some(6));
}

#[test]
fn a_valid_footer_with_a_part_that_does_not_read_is_not_trusted_for_its_offset() {
    let (root, _recorder, tree) = store();
    let mut old = opened(&tree, DAY - 24 * HOUR, 1);
    old.append(&rows(1, 3, DAY - 24 * HOUR)).unwrap();
    old.sync().unwrap();
    let garbage_at = old.written_end;
    drop(old);
    let old_path = "log/2026/12/02/001.seg";
    append_raw(root.path(), old_path, &[0x33; 300]);
    append_raw(
        root.path(),
        old_path,
        &frame::write(2, &rows(4, 2, DAY - 24 * HOUR)).unwrap(),
    );
    // A footer whose CRC holds, and whose first part is the garbage before the frame of rows.
    let footer = frame::Footer {
        offset: garbage_at,
        parts: 1,
        damaged: false,
    };
    append_raw(root.path(), old_path, &footer.encode());
    opened(&tree, DAY, 2);
    let log = begin(&tree, DAY + HOUR, None);
    assert_eq!(shape_of(&log, old_path), Shape::Sealed);
    assert_eq!(ids(&tree), (1..=5).collect());
    // With a frame of a later version after it, the segment stays as it is.
    let (root, _recorder, tree) = store();
    let mut old = opened(&tree, DAY - 24 * HOUR, 1);
    old.append(&rows(1, 3, DAY - 24 * HOUR)).unwrap();
    old.sync().unwrap();
    let garbage_at = old.written_end;
    drop(old);
    append_raw(root.path(), old_path, &[0x33; 300]);
    append_raw(root.path(), old_path, &later(2));
    let footer = frame::Footer {
        offset: garbage_at,
        parts: 1,
        damaged: false,
    };
    append_raw(root.path(), old_path, &footer.encode());
    let before = read_file(root.path(), old_path);
    opened(&tree, DAY, 2);
    let log = begin(&tree, DAY + HOUR, None);
    assert_eq!(shape_of(&log, old_path), Shape::Kept(Kept::Later));
    assert_eq!(read_file(root.path(), old_path), before);
}

#[test]
fn a_head_that_does_not_read_gives_no_number_and_no_write_and_the_next_number_passes_it() {
    let (root, _recorder, tree) = store();
    let mut first = opened(&tree, DAY - 24 * HOUR, 1);
    first.append(&rows(1, 2, DAY - 24 * HOUR)).unwrap();
    first.seal(Rule::Day).unwrap();
    // A sealed segment whose head is damaged.
    let place = Place::of_day(DAY - 12 * HOUR, 2).unwrap();
    let mut sealed =
        OpenSegment::open(&tree, place, 2, STORE, DAY - 12 * HOUR, segment_bytes(1024)).unwrap();
    sealed.append(&rows(3, 2, DAY - 12 * HOUR)).unwrap();
    sealed.seal(Rule::Size).unwrap();
    let sealed_path = "log/2026/12/02/002.seg";
    let mut file = read_file(root.path(), sealed_path);
    file[HEADER_BYTES + 1] ^= 0xff;
    std::fs::write(root.path().join("telemetry").join(sealed_path), &file).unwrap();
    // An open segment whose head is damaged.
    let mut open = opened(&tree, DAY, 3);
    open.append(&rows(5, 2, DAY)).unwrap();
    open.sync().unwrap();
    drop(open);
    let mut file_open = read_file(root.path(), FIRST);
    file_open[HEADER_BYTES + 1] ^= 0xff;
    std::fs::write(root.path().join("telemetry").join(FIRST), &file_open).unwrap();
    let log = begin(&tree, DAY + HOUR, None);
    assert_eq!(shape_of(&log, sealed_path), Shape::Sealed);
    assert_eq!(shape_of(&log, FIRST), Shape::Kept(Kept::NoHead));
    assert_eq!(read_file(root.path(), sealed_path), file);
    assert_eq!(read_file(root.path(), FIRST), file_open);
    // The newest head is 1, and two files have no number: the next is 4.
    assert_eq!(log.open.number(), 4);
    assert_eq!(log.open.place().path(), "log/2026/12/03/002.seg");
    assert_eq!(ids(&tree), [1, 2, 3, 4, 5, 6].into());
    // The rows of a newer segment with no head count, and the segments with no number come last.
    assert_eq!(log.report.last_id, Some(6));
    let order: Vec<(Option<u64>, String)> = log
        .segments
        .iter()
        .map(|known| (known.number, known.place.path()))
        .collect();
    assert_eq!(
        order,
        [
            (Some(1), "log/2026/12/02/001.seg".to_owned()),
            (None, "log/2026/12/02/002.seg".to_owned()),
            (None, FIRST.to_owned()),
        ]
    );
}

#[test]
fn a_new_file_of_a_rewrite_is_deleted_before_any_read_or_left_while_a_backup_holds_the_lock() {
    let (root, _recorder, tree) = store();
    opened(&tree, DAY, 1);
    let new = "telemetry/log/2026/12/03/001.seg.new";
    std::fs::write(root.path().join(new), b"half a rewrite").unwrap();
    let busy = Tree::make(root.path(), "telemetry", held()).unwrap();
    let log = begin(&busy, DAY + HOUR, None);
    assert_eq!(log.report.new_files_left, ["log/2026/12/03/001.seg.new"]);
    assert!(root.path().join(new).exists());
    drop(log);
    let log = begin(&tree, DAY + HOUR, None);
    assert_eq!(log.report.new_files_deleted, ["log/2026/12/03/001.seg.new"]);
    assert!(!root.path().join(new).exists());
}

#[test]
fn a_folder_of_the_log_that_another_user_can_write_refuses_the_start() {
    use std::os::unix::fs::PermissionsExt;
    let (root, _recorder, tree) = store();
    opened(&tree, DAY, 1);
    let day = root.path().join("telemetry/log/2026/12/03");
    std::fs::set_permissions(&day, std::fs::Permissions::from_mode(0o770)).unwrap();
    let refused = start(
        &tree,
        &Start {
            store: STORE,
            now: DAY + HOUR,
            covered: None,
            size_bound: segment_bytes(1024),
            bound: crate::frame::HeadBound::Unknown,
        },
    );
    assert!(
        matches!(
            refused,
            Err(SegmentError::Durable(
                crate::durable::DurableError::Untrusted { .. }
            ))
        ),
        "{refused:?}"
    );
}

#[test]
fn a_reseal_keeps_a_corrupt_frame_that_whole_trailer_parts_follow() {
    let (root, _recorder, tree) = store();
    let mut old = opened(&tree, DAY - 24 * HOUR, 1);
    old.append(&rows(1, 3, DAY - 24 * HOUR)).unwrap();
    old.sync().unwrap();
    let entries = old.entries().to_vec();
    drop(old);
    let old_path = "log/2026/12/02/001.seg";
    let mut damaged = frame::write(2, &rows(4, 2, DAY - 24 * HOUR)).unwrap();
    damaged[HEADER_BYTES + 2] ^= 0xff;
    let before = read_file(root.path(), old_path);
    let part_at = (before.len() + damaged.len()) as u64;
    append_raw(root.path(), old_path, &damaged);
    let tail = super::seal::trailer("x", &entries, &[], 3, (part_at, false)).unwrap();
    append_raw(root.path(), old_path, &tail[..tail.len() - FOOTER_BYTES]);
    opened(&tree, DAY, 2);
    let log = begin(&tree, DAY + HOUR, None);
    assert_eq!(shape_of(&log, old_path), Shape::Sealed);
    let span = (before.len() as u64, part_at);
    assert_eq!(log.report.damaged, [(old_path.to_owned(), span.0, span.1)]);
    let file = read_file(root.path(), old_path);
    assert_eq!(
        file[..part_at as usize],
        [&before[..], &damaged[..]].concat()[..]
    );
    assert_eq!(ids(&tree), (1..=3).collect());
}

#[test]
fn a_new_head_takes_the_store_of_the_newest_head_and_not_that_of_the_caller() {
    let (_root, _recorder, tree) = store();
    drop(begin(&tree, DAY + HOUR, None));
    let other = Start {
        store: [9; 16],
        now: DAY + 25 * HOUR,
        covered: None,
        size_bound: segment_bytes(1024),
        bound: crate::frame::HeadBound::Unknown,
    };
    // A start on the next day opens a segment with a new head.
    let next = start(&tree, &other).unwrap();
    assert_eq!(next.report.store, Some(STORE));
    drop(next);
    let last = start(
        &tree,
        &Start {
            now: DAY + 26 * HOUR,
            ..other
        },
    )
    .unwrap();
    assert_eq!(last.report.store, Some(STORE), "the head of the next day");
    let stores: Vec<Option<[u8; 16]>> = last.segments.iter().map(|known| known.store).collect();
    assert!(!stores.is_empty());
    assert!(
        stores.iter().all(|store| *store == Some(STORE)),
        "{stores:?}"
    );
}
