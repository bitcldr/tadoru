//! The newest segment at a start: a clean restart that goes on in it, a torn tail cut with its
//! gap in one sync, a seal that a cut stopped, a newest segment of an earlier day, a seal that
//! covers frames past the end with its gap, a gap that the newest segment cannot take, a damaged
//! trailer, and the torn tails of the other segments.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::Path;

use super::read::{self, Footing, Reading, Trailing};
use super::start_tests::{FIRST, append_raw, begin, ids, read_file, segment_paths, shape_of};
use super::tests::{DAY, HOUR, held, opened, rows, store};
use super::*;
use crate::durable::Tree;
use crate::frame::{
    self, Before, Body, FOOTER_BYTES, GapCause, HEADER_BYTES, Kind, MAX_BODY, Position, Read,
};

#[test]
fn a_clean_restart_goes_on_in_the_newest_segment_with_no_cut_and_no_gap() {
    let (root, _recorder, tree) = store();
    let mut segment = opened(&tree, DAY, 4);
    segment.append(&rows(1, 5, DAY)).unwrap();
    segment.sync().unwrap();
    drop(segment);
    let before = read_file(root.path(), FIRST);
    let mut log = begin(&tree, DAY + HOUR, None);
    assert_eq!(
        (log.open.place().path(), log.open.number()),
        (FIRST.to_owned(), 4)
    );
    assert_eq!(log.report.gaps, []);
    assert!(log.report.cut.is_empty());
    assert_eq!(log.report.last_id, Some(5));
    assert_eq!(read_file(root.path(), FIRST), before);
    let at = log.open.append(&rows(6, 1, DAY + HOUR)).unwrap();
    assert_eq!(
        at,
        Position {
            segment: 4,
            frame: 2
        }
    );
    log.open.sync().unwrap();
    assert_eq!(ids(&tree), (1..=6).collect());
}

#[test]
fn a_torn_tail_of_the_newest_segment_is_cut_and_a_gap_takes_its_place_in_one_sync() {
    let (root, recorder, tree) = store();
    let mut segment = opened(&tree, DAY, 1);
    segment.append(&rows(1, 3, DAY)).unwrap();
    segment.sync().unwrap();
    let end = segment.written_end;
    drop(segment);
    let torn = frame::write(2, &rows(4, 2, DAY)).unwrap();
    append_raw(root.path(), FIRST, &torn[..torn.len() - 7]);
    let mark = recorder.mark();
    let log = begin(&tree, DAY + 2 * HOUR, None);
    assert_eq!(
        log.report.cut,
        [(FIRST.to_owned(), end, torn.len() as u64 - 7)]
    );
    let gap = log.report.gaps[0];
    assert_eq!((gap.cause, gap.rows), (GapCause::Torn, None));
    assert_eq!((gap.from_at, gap.to_at), (DAY + 2_000, DAY + 2 * HOUR));
    let steps: Vec<String> = recorder
        .lines(mark)
        .into_iter()
        .filter(|line| line.contains("001.seg"))
        .map(|line| line.split(' ').next().unwrap().to_owned())
        .collect();
    assert!(
        steps.ends_with(&["write", "ftruncate", "fdatasync"].map(str::to_owned)),
        "{steps:?}"
    );
    let file = read_file(root.path(), FIRST);
    let mut unpacked = Vec::new();
    let read = frame::read(&file, end as usize, Before::default(), &mut unpacked);
    assert!(
        matches!(
            read,
            Ok(Read::Valid {
                body: Body::Gap(_),
                ..
            })
        ),
        "{read:?}"
    );
    assert_eq!(
        file.len() as u64,
        end + frame::write(2, &Body::Gap(gap)).unwrap().len() as u64
    );
    assert_eq!(ids(&tree), (1..=3).collect());
    // A second start finds a clean end, and writes no second gap.
    let again = begin(&tree, DAY + 3 * HOUR, None);
    assert_eq!(again.report.gaps, []);
}

#[test]
fn a_header_of_zeros_with_frames_after_it_is_corrupt_and_the_frames_after_it_stay() {
    let (root, _recorder, tree) = store();
    let mut segment = opened(&tree, DAY, 1);
    segment.append(&rows(1, 3, DAY)).unwrap();
    segment.sync().unwrap();
    let end = segment.written_end;
    drop(segment);
    append_raw(root.path(), FIRST, &[0; HEADER_BYTES + 40]);
    append_raw(
        root.path(),
        FIRST,
        &frame::write(2, &rows(4, 2, DAY)).unwrap(),
    );
    let before = read_file(root.path(), FIRST);
    let log = begin(&tree, DAY + HOUR, None);
    assert!(log.report.cut.is_empty());
    let zeros = (end, end + HEADER_BYTES as u64 + 40);
    assert_eq!(log.report.damaged, [(FIRST.to_owned(), zeros.0, zeros.1)]);
    assert_eq!(log.open.place().path(), FIRST);
    assert!(read_file(root.path(), FIRST).starts_with(&before));
    assert_eq!(ids(&tree), (1..=5).collect());
}

#[test]
fn a_corrupt_frame_of_the_largest_size_before_an_intact_frame_is_never_cut() {
    let (root, _recorder, tree) = store();
    let mut segment = opened(&tree, DAY, 1);
    segment.append(&rows(1, 3, DAY)).unwrap();
    segment.sync().unwrap();
    drop(segment);
    // A frame of the largest size whose CRC fails: its envelope holds at every bound.
    let mut big = frame::write(2, &rows(4, 1, DAY)).unwrap()[..HEADER_BYTES].to_vec();
    big[12..16].copy_from_slice(&(MAX_BODY as u32).to_le_bytes());
    big.resize(HEADER_BYTES + MAX_BODY, 0x5a);
    append_raw(root.path(), FIRST, &big);
    append_raw(
        root.path(),
        FIRST,
        &frame::write(3, &rows(5, 2, DAY)).unwrap(),
    );
    let before = read_file(root.path(), FIRST);
    let log = begin(&tree, DAY + HOUR, None);
    assert!(log.report.cut.is_empty());
    assert_eq!(log.report.damaged.len(), 1);
    assert!(read_file(root.path(), FIRST).starts_with(&before));
    assert_eq!(ids(&tree), [1, 2, 3, 5, 6].into());
}

#[test]
fn a_segment_that_is_not_the_newest_with_no_footer_is_sealed_again_by_form_two() {
    let (root, _recorder, tree) = store();
    let mut old = opened(&tree, DAY - 24 * HOUR, 1);
    old.append(&rows(1, 3, DAY - 24 * HOUR)).unwrap();
    old.sync().unwrap();
    drop(old);
    let torn = frame::write(2, &rows(4, 2, DAY)).unwrap();
    let old_path = "log/2026/12/02/001.seg";
    append_raw(root.path(), old_path, &torn[..30]);
    let mut newest = opened(&tree, DAY, 2);
    newest.append(&rows(10, 2, DAY)).unwrap();
    newest.sync().unwrap();
    drop(newest);
    // A backup holds the lock: the segment stays as it is, and the next start seals it.
    let before = read_file(root.path(), old_path);
    let busy = Tree::make(root.path(), "telemetry", held()).unwrap();
    let log = begin(&busy, DAY + HOUR, None);
    assert_eq!(shape_of(&log, old_path), Shape::Unsealed);
    assert_eq!(read_file(root.path(), old_path), before);
    drop(log);
    let log = begin(&tree, DAY + HOUR, None);
    assert_eq!(shape_of(&log, old_path), Shape::Sealed);
    assert_eq!(log.report.resealed, [old_path]);
    let file = read_file(root.path(), old_path);
    assert!(matches!(
        read::footing_of(
            &file[file.len() - FOOTER_BYTES..],
            (file.len() - FOOTER_BYTES) as u64
        ),
        Footing::Valid(_)
    ));
    assert_eq!(ids(&tree), [1, 2, 3, 10, 11].into());
    assert_eq!(log.open.number(), 2);
}

#[test]
fn a_seal_that_a_cut_stopped_is_finished_and_a_sealed_newest_gets_its_room_cut() {
    let (root, _recorder, tree) = store();
    let mut segment = opened(&tree, DAY, 1);
    segment.append(&rows(1, 3, DAY)).unwrap();
    let entries = segment.entries().to_vec();
    segment.seal(Rule::Day).unwrap();
    // The footer is lost: the parts stand with nothing after them.
    let file = read_file(root.path(), FIRST);
    std::fs::write(
        root.path().join("telemetry").join(FIRST),
        &file[..file.len() - FOOTER_BYTES],
    )
    .unwrap();
    let log = begin(&tree, DAY + HOUR, None);
    assert_eq!(shape_of(&log, FIRST), Shape::Sealed);
    assert_eq!(log.open.number(), 2);
    let reading = Reading::open(&tree, FIRST).unwrap().unwrap();
    let Footing::Valid(footer) = read::footing(&reading).unwrap() else {
        panic!("no footer");
    };
    let first = read::first(&reading).unwrap();
    let Trailing::Sealed(sealed) = read::trailing(&reading, footer, first).unwrap() else {
        panic!("no trailer");
    };
    assert_eq!(sealed.entries, entries);
    assert_eq!(ids(&tree), (1..=3).collect());
}

#[test]
fn a_seal_that_covers_frames_past_the_end_seals_the_segment_and_numbers_past_them() {
    let (root, _recorder, tree) = store();
    let mut segment = opened(&tree, DAY, 3);
    segment.append(&rows(1, 3, DAY)).unwrap();
    segment.sync().unwrap();
    drop(segment);
    let covered = Position {
        segment: 3,
        frame: 5,
    };
    let log = begin(&tree, DAY + HOUR, Some(covered));
    assert_eq!(shape_of(&log, FIRST), Shape::Sealed);
    let gap = log.report.gaps[0];
    assert_eq!(gap.cause, GapCause::Lost);
    assert_eq!((gap.from_at, gap.to_at), (DAY + 2_000, DAY + HOUR));
    assert_eq!(log.open.number(), 4);
    assert_eq!(log.report.last_id, Some(3));
    let file = read_file(root.path(), FIRST);
    let mut numbers = Vec::new();
    let mut at = 0;
    while at < file.len() - FOOTER_BYTES {
        let mut unpacked = Vec::new();
        let Ok(Read::Valid { header, .. }) =
            frame::read(&file, at, Before::default(), &mut unpacked)
        else {
            panic!("at {at}");
        };
        numbers.push(header.number);
        at += header.frame_len();
    }
    // The head and the rows, then the trailer past the frames that the seal covers. The gap is in
    // the next segment, which opened first.
    assert_eq!(numbers, [0, 1, 6]);
    let kinds: Vec<Kind> = log.open.entries().iter().map(|entry| entry.kind).collect();
    assert_eq!(kinds, [Kind::Head, Kind::Gap]);
    // A seal of a later segment: the newest one takes no row again.
    let (_root, _recorder, tree) = store();
    let mut segment = opened(&tree, DAY, 3);
    segment.append(&rows(1, 3, DAY)).unwrap();
    segment.sync().unwrap();
    drop(segment);
    let log = begin(
        &tree,
        DAY + HOUR,
        Some(Position {
            segment: 6,
            frame: 0,
        }),
    );
    assert_eq!(shape_of(&log, FIRST), Shape::Sealed);
    assert_eq!(log.open.number(), 7);
    assert_eq!(log.report.last_id, Some(3));
    assert_eq!(
        log.report.gaps.first().map(|gap| gap.to_at),
        Some(DAY + HOUR)
    );
    // No number left past the seal: the segment stays as it is.
    let (root, _recorder, tree) = store();
    let mut segment = opened(&tree, DAY, 3);
    segment.append(&rows(1, 3, DAY)).unwrap();
    segment.sync().unwrap();
    drop(segment);
    let before = read_file(root.path(), FIRST);
    let log = begin(
        &tree,
        DAY + HOUR,
        Some(Position {
            segment: 3,
            frame: u32::MAX,
        }),
    );
    assert_eq!(shape_of(&log, FIRST), Shape::Kept(Kept::Covered));
    assert_eq!(read_file(root.path(), FIRST), before);
    assert_eq!(log.open.number(), 4);
    assert_eq!(log.report.last_id, Some(3));
    // The gap and the most parts of a trailer must fit past the seal.
    for (edge, shape) in [
        (
            u32::MAX - 1 - crate::frame::MAX_PARTS,
            Shape::Kept(Kept::Covered),
        ),
        (u32::MAX - 2 - crate::frame::MAX_PARTS, Shape::Sealed),
    ] {
        let (_root, _recorder, tree) = store();
        let mut segment = opened(&tree, DAY, 3);
        segment.append(&rows(1, 3, DAY)).unwrap();
        segment.sync().unwrap();
        drop(segment);
        let covered = Position {
            segment: 3,
            frame: edge,
        };
        let log = begin(&tree, DAY + HOUR, Some(covered));
        assert_eq!(shape_of(&log, FIRST), shape, "{edge}");
        assert_eq!(ids(&tree), (1..=3).collect(), "{edge}");
    }
}

#[test]
fn a_seal_at_the_last_frame_of_the_newest_segment_lets_it_go_on() {
    let (_root, _recorder, tree) = store();
    let mut segment = opened(&tree, DAY, 3);
    segment.append(&rows(1, 3, DAY)).unwrap();
    segment.sync().unwrap();
    drop(segment);
    let log = begin(
        &tree,
        DAY + HOUR,
        Some(Position {
            segment: 3,
            frame: 1,
        }),
    );
    assert_eq!((log.open.number(), log.report.gaps.len()), (3, 0));
}

/// An empty file and a file shorter than the least head are cuts before a head, and go. A file of
/// bytes with no frame that is longer moves into `set-aside/` with its bytes. Break: keep a file
/// shorter than the least head.
#[test]
fn an_empty_segment_and_a_cut_head_are_deleted_and_a_file_of_bytes_with_no_frame_is_set_aside() {
    let (root, _recorder, tree) = store();
    let segment = opened(&tree, DAY, 1);
    drop(segment);
    let day = root.path().join("telemetry/log/2026/12/03");
    std::fs::write(day.join("002.seg"), b"").unwrap();
    std::fs::write(day.join("003.seg"), [9; 70]).unwrap();
    std::fs::write(day.join("004.seg"), [9; 4096]).unwrap();
    let log = begin(&tree, DAY + HOUR, None);
    assert_eq!(
        log.report.empty_deleted,
        ["log/2026/12/03/002.seg", "log/2026/12/03/003.seg"]
    );
    assert!(!day.join("002.seg").exists());
    assert!(!day.join("003.seg").exists());
    assert!(!day.join("004.seg").exists());
    let to = "set-aside/log-2026-12-03-004.seg.damaged-20261203T010000Z";
    assert_eq!(
        log.report.set_aside,
        [("log/2026/12/03/004.seg".to_owned(), to.to_owned())]
    );
    assert_eq!(
        std::fs::read(root.path().join("telemetry").join(to)).unwrap(),
        [9; 4096]
    );
    assert!(log.segments.is_empty());
    assert_eq!(log.open.number(), 1);
}

#[test]
fn a_newest_segment_of_an_earlier_day_is_sealed_and_the_next_opens_in_the_day_of_the_clock() {
    let (_root, _recorder, tree) = store();
    let mut segment = opened(&tree, DAY - 24 * HOUR, 1);
    segment.append(&rows(1, 2, DAY - 24 * HOUR)).unwrap();
    segment.sync().unwrap();
    drop(segment);
    let log = begin(&tree, DAY + HOUR, None);
    assert_eq!(shape_of(&log, "log/2026/12/02/001.seg"), Shape::Sealed);
    assert_eq!(log.open.place().path(), FIRST);
    assert_eq!(log.open.number(), 2);
    assert_eq!(log.report.last_id, Some(2));
    // A step of the clock back keeps the newest open.
    let back = begin(&tree, DAY - 40 * 24 * HOUR, None);
    assert_eq!(back.open.place().path(), FIRST);
}

#[test]
fn names_under_log_that_are_no_segment_are_never_touched() {
    let (root, _recorder, tree) = store();
    opened(&tree, DAY, 1);
    let base = root.path().join("telemetry/log");
    std::fs::write(base.join("2026/12/03/notes.txt"), b"kept").unwrap();
    std::fs::write(base.join("2026/12/03/0002.seg"), b"kept").unwrap();
    std::fs::write(base.join("readme"), b"kept").unwrap();
    std::fs::create_dir(base.join("odd")).unwrap();
    std::os::unix::fs::symlink(
        base.join("2026/12/03/notes.txt"),
        base.join("2026/12/03/004.seg"),
    )
    .unwrap();
    let mode = rustix::fs::Mode::RUSR | rustix::fs::Mode::WUSR;
    rustix::fs::mkfifoat(rustix::fs::CWD, base.join("2026/12/03/005.seg"), mode).unwrap();
    std::os::unix::fs::symlink(base.join("2026/12"), base.join("2026/11")).unwrap();
    let log = begin(&tree, DAY + HOUR, None);
    let mut odd = log.report.not_segments.clone();
    odd.sort();
    assert_eq!(
        odd,
        [
            "log/2026/11",
            "log/2026/12/03/0002.seg",
            "log/2026/12/03/004.seg",
            "log/2026/12/03/005.seg",
            "log/2026/12/03/notes.txt",
            "log/odd",
            "log/readme",
        ]
    );
    assert!(base.join("2026/12/03/004.seg").is_symlink());
    assert_eq!(
        std::fs::read(base.join("2026/12/03/notes.txt")).unwrap(),
        b"kept"
    );
    assert_eq!(log.open.number(), 1);
}

#[test]
fn a_torn_tail_of_a_segment_whose_index_is_full_gets_its_gap_in_the_next_segment() {
    let (root, _recorder, tree) = store();
    let mut segment = opened(&tree, DAY, 1);
    segment.append(&rows(1, 2, DAY)).unwrap();
    while segment.append(&super::tests::gap(DAY)).is_ok() {}
    segment.sync().unwrap();
    let end = segment.written_end;
    drop(segment);
    let torn = frame::write(5_000, &rows(3, 2, DAY)).unwrap();
    append_raw(root.path(), FIRST, &torn[..40]);
    let log = begin(&tree, DAY + HOUR, None);
    assert_eq!(log.report.cut, [(FIRST.to_owned(), end, 40)]);
    assert_eq!(shape_of(&log, FIRST), Shape::Sealed);
    let gap = log.report.gaps[0];
    assert_eq!(gap.cause, GapCause::Torn);
    // From the last row that the log holds to the start, though it lands in the next segment.
    assert_eq!((gap.from_at, gap.to_at), (DAY + 1_000, DAY + HOUR));
    let kinds: Vec<Kind> = log.open.entries().iter().map(|entry| entry.kind).collect();
    assert_eq!(kinds, [Kind::Head, Kind::Gap]);
    assert_eq!(log.open.number(), 2);
    assert_eq!(ids(&tree), [1, 2].into());
    assert_eq!(log.report.last_id, Some(2));
}

/// Each gap frame of each segment of `tree`, by the index of a sealed segment or a scan.
pub(super) fn gaps(tree: &Tree) -> Vec<frame::Gap> {
    let mut gaps = Vec::new();
    for path in segment_paths(tree) {
        let reading = Reading::open(tree, &path).unwrap().unwrap();
        let file = reading.all().unwrap();
        let first = read::first(&reading).unwrap();
        let entries = match read::footing(&reading).unwrap() {
            Footing::Valid(footer) => match read::trailing(&reading, footer, first).unwrap() {
                Trailing::Sealed(sealed) => sealed.entries,
                _ => read::scan(&file).entries,
            },
            _ => read::scan(&file).entries,
        };
        for entry in entries.iter().filter(|entry| entry.kind == Kind::Gap) {
            let mut unpacked = Vec::new();
            if let Ok(Read::Valid {
                body: Body::Gap(gap),
                ..
            }) = frame::read(
                &file,
                entry.offset as usize,
                Before::default(),
                &mut unpacked,
            ) {
                gaps.push(gap);
            }
        }
    }
    gaps
}

/// A sealed segment whose trailer part is damaged, with its footer whole: its bytes.
fn broken_trailer(root: &Path, tree: &Tree) -> Vec<u8> {
    let mut segment = opened(tree, DAY, 1);
    segment.append(&rows(1, 3, DAY)).unwrap();
    segment.seal(Rule::Size).unwrap();
    let mut file = read_file(root, FIRST);
    let footer = frame::Footer::read(&file).unwrap();
    file[footer.offset as usize + HEADER_BYTES + 2] ^= 0xff;
    std::fs::write(root.join("telemetry").join(FIRST), &file).unwrap();
    file
}

#[test]
fn a_newest_segment_with_a_damaged_trailer_is_sealed_again_by_form_two_and_takes_no_append() {
    let (root, _recorder, tree) = store();
    let file = broken_trailer(root.path(), &tree);
    // A backup holds the lock: the segment stays as it is, and takes no append.
    let busy = Tree::make(root.path(), "telemetry", held()).unwrap();
    let log = begin(&busy, DAY + HOUR, None);
    assert_eq!(shape_of(&log, FIRST), Shape::Unsealed);
    assert_eq!(read_file(root.path(), FIRST), file);
    assert_eq!((log.open.number(), log.report.gaps.len()), (2, 0));
    assert!(log.report.cut.is_empty());
    drop(log);
    // The next start seals it, as a segment that is not the newest.
    let log = begin(&tree, DAY + HOUR, None);
    assert_eq!(shape_of(&log, FIRST), Shape::Sealed);
    assert_eq!(log.report.resealed, [FIRST]);
    // And as the newest, with the lock free.
    let (root, _recorder, tree) = store();
    broken_trailer(root.path(), &tree);
    let log = begin(&tree, DAY + HOUR, None);
    assert_eq!(shape_of(&log, FIRST), Shape::Sealed);
    assert_eq!(log.report.resealed, [FIRST]);
    assert_eq!((log.open.number(), log.report.gaps.len()), (2, 0));
    assert!(log.report.damaged.is_empty());
    assert_eq!(ids(&tree), (1..=3).collect());
    assert_eq!(log.report.last_id, Some(3));
}

#[test]
fn a_seal_that_a_cut_stopped_writes_no_gap_and_counts_no_damage() {
    // The parts whole and the footer gone.
    let (root, _recorder, tree) = store();
    let mut segment = opened(&tree, DAY, 1);
    segment.append(&rows(1, 3, DAY)).unwrap();
    segment.seal(Rule::Day).unwrap();
    let file = read_file(root.path(), FIRST);
    let mut zeros = file.clone();
    let footer_at = file.len() - FOOTER_BYTES;
    zeros[footer_at..].fill(0);
    std::fs::write(root.path().join("telemetry").join(FIRST), &zeros).unwrap();
    let log = begin(&tree, DAY + HOUR, None);
    assert_eq!(log.report.gaps, []);
    assert!(log.report.damaged.is_empty());
    assert_eq!(shape_of(&log, FIRST), Shape::Sealed);
    // A footer whole with its first part damaged and its second part whole.
    let (root, _recorder, tree) = store();
    let mut segment = opened(&tree, DAY, 1);
    segment.append(&rows(1, 3, DAY)).unwrap();
    segment.sync().unwrap();
    let entries = segment.entries().to_vec();
    let end = segment.written_end;
    drop(segment);
    let long: Vec<String> = (0..17_000).map(|n| format!("{n:0>240}.x")).collect();
    let mut names: Vec<&str> = long.iter().map(String::as_str).collect();
    names.sort_unstable();
    let tail = super::seal::trailer("x", &entries, &names, 2, (end, false)).unwrap();
    let footer: [u8; FOOTER_BYTES] = tail[tail.len() - FOOTER_BYTES..].try_into().unwrap();
    assert_eq!(frame::Footer::parse(&footer).unwrap().parts, 2);
    let mut file = read_file(root.path(), FIRST);
    file.extend_from_slice(&tail);
    file[end as usize + HEADER_BYTES + 5] ^= 0xff;
    std::fs::write(root.path().join("telemetry").join(FIRST), &file).unwrap();
    let log = begin(&tree, DAY + HOUR, None);
    assert_eq!(log.report.gaps, []);
    assert!(log.report.damaged.is_empty(), "{:?}", log.report.damaged);
    assert_eq!(shape_of(&log, FIRST), Shape::Sealed);
    assert_eq!(ids(&tree), (1..=3).collect());
}

#[test]
fn the_room_of_fallocate_starts_again_at_the_cut_of_a_torn_tail() {
    let (root, _recorder, tree) = store();
    let mut segment = opened(&tree, DAY, 1);
    segment.append(&rows(1, 3, DAY)).unwrap();
    segment.sync().unwrap();
    drop(segment);
    let torn = frame::write(2, &rows(4, 2, DAY)).unwrap();
    append_raw(root.path(), FIRST, &torn[..torn.len() - 7]);
    let mut log = begin(&tree, DAY + HOUR, None);
    if log.open.room_end.is_none() {
        return;
    }
    let end = log.open.written_end;
    assert_eq!(log.open.room_end, Some(end));
    log.open.append(&rows(4, 1, DAY + HOUR)).unwrap();
    assert_eq!(log.open.room_end, Some(end + ROOM_STEP));
}

#[test]
fn a_lost_gap_is_checked_against_the_segment_that_the_seal_names_and_written_once() {
    // A seal covers frame 5 of segment 1, which ends at frame 1, and segment 2 holds no gap, as a
    // cut after the head of segment 2 leaves it.
    let (_root, _recorder, tree) = store();
    let mut old = opened(&tree, DAY - 24 * HOUR, 1);
    old.append(&rows(1, 3, DAY - 24 * HOUR)).unwrap();
    old.seal(Rule::Day).unwrap();
    opened(&tree, DAY, 2);
    let covered = Some(Position {
        segment: 1,
        frame: 5,
    });
    let log = begin(&tree, DAY + HOUR, covered);
    let gap = log.report.gaps[0];
    assert_eq!(gap.cause, GapCause::Lost);
    assert_eq!(
        (gap.from_at, gap.to_at),
        (DAY - 24 * HOUR + 2_000, DAY + HOUR)
    );
    assert_eq!(log.open.number(), 2);
    drop(log);
    // The next start finds the gap, and writes no second one.
    let again = begin(&tree, DAY + 2 * HOUR, covered);
    assert_eq!(again.report.gaps, []);
    let lost = gaps(&tree)
        .iter()
        .filter(|gap| gap.cause == GapCause::Lost)
        .count();
    assert_eq!(lost, 1);
    // A seal of a segment that retention took, before the newest one: nothing is lost.
    let (_root, _recorder, tree) = store();
    opened(&tree, DAY, 9);
    let log = begin(
        &tree,
        DAY + HOUR,
        Some(Position {
            segment: 4,
            frame: 3,
        }),
    );
    assert_eq!(log.report.gaps, []);
}
