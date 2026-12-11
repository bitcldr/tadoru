//! The reads of a segment: the footer that holds, of a later version or not at all, the head, the
//! trailer of a sealed file, and the scan with each way that it ends.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use super::read::{self, End, First, Footing, Reading, Trailing};
use super::tests::{DAY, HOUR, STORE, gap, opened, rows, store};
use super::*;
use crate::frame::{self, CRC_AT, FOOTER_BYTES, Footer, HEADER_BYTES, crc_for};

const FIRST: &str = "log/2026/12/03/001.seg";

/// A sealed segment of a head and two frames of rows, and its bytes.
fn sealed() -> (tempfile::TempDir, crate::durable::Tree, Vec<u8>) {
    let (root, _recorder, tree) = store();
    let mut segment = opened(&tree, DAY, 1);
    segment.append(&rows(1, 3, DAY)).unwrap();
    segment.append(&rows(4, 3, DAY + HOUR)).unwrap();
    segment.seal(Rule::Size).unwrap();
    let file = std::fs::read(root.path().join("telemetry").join(FIRST)).unwrap();
    (root, tree, file)
}

#[test]
fn a_footer_holds_only_with_its_crc_and_a_first_part_before_it() {
    let footer = Footer {
        offset: 500,
        parts: 2,
        damaged: false,
    };
    let bytes = footer.encode();
    assert_eq!(read::footing_of(&bytes, 501), Footing::Valid(footer));
    // The first part at the footer, or past it, does not hold.
    assert_eq!(read::footing_of(&bytes, 500), Footing::None);
    let mut damaged = bytes;
    damaged[3] ^= 1;
    assert_eq!(read::footing_of(&damaged, 10_000), Footing::None);
    let mut crc = bytes;
    crc[24] ^= 1;
    assert_eq!(read::footing_of(&crc, 10_000), Footing::None);
    // A footer of version 2 is of a later build, and so is one whose CRC does not hold, since the
    // version is read first: nothing of either is ever written.
    let mut later = bytes;
    later[12] = 2;
    assert_eq!(read::footing_of(&later, 10_000), Footing::Later);
    let mut zero = bytes;
    zero[12] = 0;
    assert_eq!(read::footing_of(&zero, 10_000), Footing::None);
    assert_eq!(read::footing_of(&[0; FOOTER_BYTES], 10_000), Footing::None);
    assert_eq!(read::footing_of(&bytes[..31], 10_000), Footing::None);
}

#[test]
fn the_trailer_of_a_sealed_file_gives_its_index_and_a_damaged_part_or_head_does_not() {
    let (root, tree, file) = sealed();
    let reading = Reading::open(&tree, FIRST).unwrap().unwrap();
    assert_eq!(reading.all().unwrap(), file);
    assert_eq!(reading.size(), file.len() as u64);
    let first = read::first(&reading).unwrap();
    assert!(matches!(first, First::Head(head, _) if head.segment == 1 && head.store == STORE));
    let Footing::Valid(footer) = read::footing(&reading).unwrap() else {
        panic!("no footer");
    };
    let Trailing::Sealed(trailer) = read::trailing(&reading, footer, first).unwrap() else {
        panic!("no trailer");
    };
    assert_eq!(trailer.entries.len(), 3);
    // A byte of the part.
    let mut part = file.clone();
    part[footer.offset as usize + HEADER_BYTES + 1] ^= 0xff;
    std::fs::write(root.path().join("telemetry").join(FIRST), &part).unwrap();
    let reading = Reading::open(&tree, FIRST).unwrap().unwrap();
    let broken = read::trailing(&reading, footer, first).unwrap();
    assert!(matches!(broken, Trailing::Broken), "{broken:?}");
    // A head of another length than the trailer names.
    let other = First::Head(
        frame::Head {
            store: STORE,
            segment: 1,
            opened_at: DAY,
            bound: frame::HeadBound::Unknown,
        },
        7,
    );
    std::fs::write(root.path().join("telemetry").join(FIRST), &file).unwrap();
    let reading = Reading::open(&tree, FIRST).unwrap().unwrap();
    let broken = read::trailing(&reading, footer, other).unwrap();
    assert!(matches!(broken, Trailing::Broken), "{broken:?}");
    // A head of a later build.
    let later = read::trailing(&reading, footer, First::Later).unwrap();
    assert!(matches!(later, Trailing::Later), "{later:?}");
}

#[test]
fn a_scan_ends_at_the_end_at_a_torn_tail_at_a_later_frame_or_where_its_budget_runs_out() {
    let (_root, _tree, file) = sealed();
    let footer = Footer::read(&file).unwrap();
    // The whole sealed file: its frames, then the parts, then the footer as a torn tail.
    let scan = read::scan(&file);
    assert_eq!(scan.end, End::Torn((file.len() - FOOTER_BYTES) as u64));
    assert_eq!(scan.entries.len(), 3);
    assert_eq!(scan.trailer_start, Some(footer.offset));
    assert_eq!(scan.torn_rows(), None);
    assert_eq!(scan.kept_end(), footer.offset);
    assert_eq!(scan.keep_end, footer.offset);
    assert_eq!(scan.next_frame, 4);
    assert_eq!(scan.rows.last_id, Some(6));
    assert_eq!(scan.names.len(), 4);
    // The frames alone end at the end.
    let frames = &file[..footer.offset as usize];
    let scan = read::scan(frames);
    assert_eq!((scan.end, scan.trailer_start), (End::File, None));
    // A frame of a later version stops it.
    let mut later = frames.to_vec();
    let mut next = frame::write(3, &gap(DAY)).unwrap();
    next[6] = 2;
    let crc = crc_for(&next).unwrap();
    next[CRC_AT..CRC_AT + 4].copy_from_slice(&crc.to_le_bytes());
    later.extend_from_slice(&next);
    later.extend_from_slice(&frame::write(4, &gap(DAY)).unwrap());
    let scan = read::scan(&later);
    assert_eq!(scan.end, End::Later(frames.len() as u64));
    assert!(scan.intact);
    // An empty file holds nothing, and no intact frame.
    let scan = read::scan(&[]);
    assert_eq!(
        (scan.end, scan.intact, scan.next_frame),
        (End::File, false, 0)
    );
    let scan = read::scan(&[9; 70]);
    assert_eq!((scan.end, scan.intact), (End::Torn(0), false));
}
