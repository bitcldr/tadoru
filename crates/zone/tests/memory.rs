//! How much memory the readers of a journal hold at once.
//!
//! `Frames` reads each record of a frame, checks it and drops it, so it holds the frame, one
//! decoded record and that record written again. `journal::read` keeps each record that it decodes,
//! and no second copy of the frame. `journal::outline` keeps no record and no copy. A short record
//! decodes to several times its octets, and a record of SVCB or APL of the worst shape to many
//! times, which is why a reader that keeps them shows.
//!
//! How each case is measured, with its control, is in `tests/support/peak.rs`, which `config`
//! includes too. Each control holds what its case must not. So a measure that cannot see it fails
//! the case rather than passing it. Each threshold leaves room for the buffer of the frame to move
//! when it grows, and stays far below what the reader held before. Linux with glibc only, because
//! `/proc` and the threshold of `malloc` are.
#![cfg(all(target_os = "linux", target_env = "gnu"))]
#![allow(clippy::unwrap_used, clippy::expect_used)]

#[path = "support/peak.rs"]
mod peak;
use peak::{can_measure, child_step, control_reaches, in_a_child, note, peak_of, report};

use dns_proto::{RData, Record, SvcParam};
use zone::ZoneId;
use zone::journal::{Frames, Header, JournalId, outline, read};

/// The octets of the header of every journal of this file.
const HEADER: usize = 162;

/// An address of `a.` in wire form: 17 octets.
fn short() -> Vec<u8> {
    let mut record = vec![1, b'a', 0, 0, 1, 0, 1, 0, 0, 1, 44, 0, 4];
    record.extend_from_slice(&[192, 0, 2, 1]);
    record
}

/// A record of `a.` of an unknown type with 65,535 octets of data.
fn large() -> Vec<u8> {
    let mut record = vec![1, b'a', 0, 0xff, 0x00, 0, 1, 0, 0, 1, 44, 0xff, 0xff];
    record.resize(record.len() + 65_535, 7);
    record
}

/// An SVCB record of `a.` that names 32,764 protocols of one octet, the most that its data holds:
/// a list of 32,764 entries once decoded.
fn svcb() -> Vec<u8> {
    let mut record = vec![1, b'a', 0, 0, 64, 0, 1, 0, 0, 1, 44, 0xff, 0xff];
    record.extend_from_slice(&[0, 1, 0, 0, 1, 0xff, 0xf8]);
    for _ in 0..32_764 {
        record.extend_from_slice(&[1, b'h']);
    }
    record
}

/// An APL record of `a.` of 16,383 prefixes of no octet, the most that its data holds: a list of
/// 16,383 items once decoded.
fn apl() -> Vec<u8> {
    let mut record = vec![1, b'a', 0, 0, 42, 0, 1, 0, 0, 1, 44, 0xff, 0xfc];
    for _ in 0..16_383 {
        record.extend_from_slice(&[0, 1, 0, 0]);
    }
    record
}

/// A journal of one change after a header of base 41, which removes each record of `records` the
/// number of times given. Written as octets, so the child decodes no record before its step, and
/// the step finds no freed block of records to use again unseen.
fn journal(records: &[(Vec<u8>, usize)]) -> Vec<u8> {
    let mut bytes = Vec::new();
    Header {
        zone: ZoneId::new("home-arpa").unwrap(),
        id: JournalId::new([7; 16]),
        base: 41,
        base_checksum: [9; 32],
        replacement: None,
    }
    .write(&mut bytes);
    assert_eq!(bytes.len(), HEADER);
    let entries: usize = records
        .iter()
        .map(|(record, times)| (record.len() + 1) * times)
        .sum();
    let removed: usize = records.iter().map(|(_, times)| times).sum();
    // The kind, the sequence, the two serials, the time, the command, two counts and the checksum.
    let length = u32::try_from(1 + 8 + 4 + 4 + 8 + 16 + 4 + entries + 4 + 32).unwrap();
    bytes.reserve(8 + usize::try_from(length).unwrap());
    bytes.extend_from_slice(&length.to_be_bytes());
    bytes.extend_from_slice(&blake3::hash(&length.to_be_bytes()).as_bytes()[..4]);
    bytes.push(0);
    bytes.extend_from_slice(&42u64.to_be_bytes());
    bytes.extend_from_slice(&7u32.to_be_bytes());
    bytes.extend_from_slice(&8u32.to_be_bytes());
    bytes.extend_from_slice(&1_791_374_400u64.to_be_bytes());
    bytes.extend_from_slice(&[5; 16]);
    bytes.extend_from_slice(&u32::try_from(removed).unwrap().to_be_bytes());
    for (record, times) in records {
        for _ in 0..*times {
            bytes.extend_from_slice(record);
            bytes.push(0);
        }
    }
    bytes.extend_from_slice(&0u32.to_be_bytes());
    let checksum = *blake3::hash(&bytes[HEADER..]).as_bytes();
    bytes.extend_from_slice(&checksum);
    bytes
}

/// The octets of the one frame of `journal`.
fn frame_octets(journal: &[u8]) -> u64 {
    u64::try_from(journal.len() - HEADER).unwrap()
}

/// The journal that a case names: 500,000 short records, 256 records of 65,535 octets, or 64
/// records of SVCB and 64 of APL of the worst shape.
fn journal_named(name: &str) -> Vec<u8> {
    match name {
        "short" => journal(&[(short(), 500_000)]),
        "large" => journal(&[(large(), 256)]),
        "worst" => journal(&[(svcb(), 64), (apl(), 64)]),
        _ => panic!("no journal {name}"),
    }
}

/// Whether this process is the child of a case, after it ran its step, `<journal>:<reader>`. Every
/// case reads the steps of all, so a parent can start any case that is not ignored as its child.
fn ran_as_child() -> bool {
    let Some((step, _)) = child_step() else {
        return false;
    };
    let (name, reader) = step.split_once(':').unwrap();
    run(reader, &journal_named(name));
    true
}

/// Run `step` of a case in this child over `journal`: the reader of frames, the reading of the
/// whole journal, its outline, or two copies of it. Each checks what it read, so no step measures
/// nothing.
fn run(step: &str, journal: &[u8]) {
    match step {
        "frames" => report(peak_of(|| {
            let mut frames = Frames::new(&journal[HEADER..], HEADER as u64, 41);
            let mut read = 0;
            while frames.next_frame().unwrap().is_some() {
                read += 1;
            }
            assert_eq!((read, frames.sequence()), (1, 42));
        })),
        "read" => report(peak_of(|| {
            let reading = read(journal).unwrap();
            assert_eq!(reading.transactions.len(), 1);
        })),
        "outline" => report(peak_of(|| {
            let outlined = outline(journal).unwrap();
            assert_eq!((outlined.frames.len(), outlined.sequence()), (1, 42));
        })),
        "two copies" => report(peak_of(|| {
            let copies = std::hint::black_box([journal.to_vec(), journal.to_vec()]);
            assert!(copies.iter().all(|copy| copy.len() == journal.len()));
        })),
        _ => panic!("no step {step}"),
    }
}

/// The reader of frames holds a frame of 500,000 short records, about 9 MiB, and not the records:
/// at most twice the frame and 4 MiB, where it held about ten times the frame before. The control,
/// the reading of the whole journal, keeps the records and reaches four times the frame.
#[test]
fn frames_of_many_short_records_hold_the_frame_alone() {
    const TEST: &str = "frames_of_many_short_records_hold_the_frame_alone";
    if ran_as_child() || !can_measure() {
        return;
    }
    let frame = frame_octets(&journal_named("short"));
    let directory = std::env::temp_dir();
    let Some(control) = in_a_child(TEST, "short:read", &directory) else {
        return;
    };
    assert!(
        control >= 4 * frame,
        "the reading of {frame} octets of short records raised the peak by {control}, so the \
         measure does not see the records it keeps"
    );
    let Some(peak) = in_a_child(TEST, "short:frames", &directory) else {
        return;
    };
    assert!(
        peak <= 2 * frame + 4 * 1024 * 1024,
        "the reader of frames held {peak} octets for a frame of {frame}"
    );
}

/// The reading of a frame of 256 records of 65,535 octets, about 16 MiB, holds the data of its
/// records once and no second copy of the frame: below one and a half times the frame, where it
/// held two frames before. The control, two copies of the journal, reaches two frames.
#[test]
fn a_reading_of_large_records_holds_no_second_copy() {
    const TEST: &str = "a_reading_of_large_records_holds_no_second_copy";
    if ran_as_child() || !can_measure() {
        return;
    }
    let frame = frame_octets(&journal_named("large"));
    let directory = std::env::temp_dir();
    let Some(control) = in_a_child(TEST, "large:two copies", &directory) else {
        return;
    };
    let Some(reaches) = control_reaches(control, 2 * frame) else {
        return;
    };
    assert!(
        reaches,
        "two copies of {frame} octets raised the peak by {control}, so the measure does not see \
         a second copy{}",
        note()
    );
    let Some(peak) = in_a_child(TEST, "large:read", &directory) else {
        return;
    };
    assert!(
        peak < frame * 3 / 2,
        "the reading held {peak} octets for a frame of {frame}{}",
        note()
    );
}

/// The reader of frames holds one decoded record of the worst shape at a time: over a frame of 64
/// records of SVCB with 32,764 protocols each and 64 of APL with 16,383 prefixes each, about
/// 8 MiB, it holds at most twice the frame and 4 MiB, where it held every decoded list before. The
/// control, the reading of the whole journal, keeps every list and reaches four times the frame.
#[test]
fn frames_of_records_of_the_worst_shape_hold_one_record() {
    const TEST: &str = "frames_of_records_of_the_worst_shape_hold_one_record";
    if ran_as_child() || !can_measure() {
        return;
    }
    // The records decode to the lists that make them the worst shape.
    let svcb = svcb();
    let RData::Svcb(binding) = Record::parse(&svcb, 0).unwrap().0.rdata else {
        panic!("not SVCB");
    };
    assert!(matches!(binding.params(), [SvcParam::Alpn(ids)] if ids.len() == 32_764));
    let apl = apl();
    let RData::Apl(prefixes) = Record::parse(&apl, 0).unwrap().0.rdata else {
        panic!("not APL");
    };
    assert_eq!(prefixes.items().len(), 16_383);
    let frame = frame_octets(&journal_named("worst"));
    let directory = std::env::temp_dir();
    let Some(control) = in_a_child(TEST, "worst:read", &directory) else {
        return;
    };
    assert!(
        control >= 4 * frame,
        "the reading of {frame} octets of SVCB and APL raised the peak by {control}, so the \
         measure does not see the lists it keeps"
    );
    let Some(peak) = in_a_child(TEST, "worst:frames", &directory) else {
        return;
    };
    assert!(
        peak <= 2 * frame + 4 * 1024 * 1024,
        "the reader of frames held {peak} octets for a frame of {frame}"
    );
}

/// The outline holds no record and no copy of the frame: over a frame of 500,000 short records, and
/// over one of records of SVCB and APL of the worst shape, it holds below a quarter of the frame. One
/// decoded record of the worst shape takes about a megabyte. The control of each, the reading of the
/// whole journal, keeps the records and reaches four times the frame.
#[test]
fn the_outline_of_a_frame_holds_no_record() {
    const TEST: &str = "the_outline_of_a_frame_holds_no_record";
    if ran_as_child() || !can_measure() {
        return;
    }
    let directory = std::env::temp_dir();
    for name in ["short", "worst"] {
        let frame = frame_octets(&journal_named(name));
        let Some(control) = in_a_child(TEST, &format!("{name}:read"), &directory) else {
            return;
        };
        assert!(
            control >= 4 * frame,
            "the reading of {frame} octets of {name} records raised the peak by {control}, so \
             the measure does not see the records it keeps"
        );
        let Some(peak) = in_a_child(TEST, &format!("{name}:outline"), &directory) else {
            return;
        };
        assert!(
            peak < frame / 4,
            "the outline held {peak} octets for a frame of {frame} of {name} records"
        );
    }
}

/// The peaks of the readers over the journals of the three cases above, for the benchmarks. It
/// prints them, and each step checks what it read, so an earlier build runs it too. Its children
/// run as the first case, because the harness starts a child without `--ignored`. Run by hand, in a
/// release build: `cargo test -p zone --release --test memory -- --ignored --nocapture
/// measure_the_peaks`.
#[test]
#[ignore = "a measure for the benchmark page, run by hand"]
fn measure_the_peaks_of_the_readers() {
    const TEST: &str = "frames_of_many_short_records_hold_the_frame_alone";
    if ran_as_child() || !can_measure() {
        return;
    }
    for name in ["short", "large", "worst"] {
        let frame = frame_octets(&journal_named(name));
        for reader in ["frames", "read", "outline"] {
            let step = format!("{name}:{reader}");
            if let Some(peak) = in_a_child(TEST, &step, &std::env::temp_dir()) {
                println!("MEASURE {step} frame {frame} peak {peak}");
            }
        }
    }
}
