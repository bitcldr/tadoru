//! The seeds of `tsig_find`, the replay of its inputs, and the outcome that each seed reaches.

use std::path::Path;

use super::tsig_find_for_fuzzing;
use crate::Section;
use crate::tsig::{TsigFault, find};

/// The question `example.com. A IN`.
const QUESTION: &[u8] = b"\x07example\x03com\x00\x00\x01\x00\x01";

/// The data of a TSIG record of `hmac-sha256` with a MAC of 4 octets, after its RDLENGTH.
const DATA: &[u8] = b"\x0Bhmac-sha256\x00\
    \x00\x00\x65\x53\xF1\x00\x01\x2C\x00\x04\xDE\xAD\xBE\xEF\x12\x34\x00\x00\x00\x00";

/// TYPE TSIG, CLASS ANY, TTL 0 and RDLENGTH 33.
const FIXED: &[u8] = b"\x00\xFA\x00\xFF\x00\x00\x00\x00\x00\x21";

const A: &[u8] = b"\xC0\x0C\x00\x01\x00\x01\x00\x00\x0E\x10\x00\x04\xC0\x00\x02\x01";
const OPT: &[u8] = b"\x00\x00\x29\x04\xD0\x00\x00\x00\x00\x00\x00";

fn tsig(owner: &[u8]) -> Vec<u8> {
    [owner, FIXED, DATA].concat()
}

/// A query with these records in its three sections.
fn message(answers: &[&[u8]], authorities: &[&[u8]], additionals: &[&[u8]]) -> Vec<u8> {
    let count = |records: &[&[u8]]| u16::try_from(records.len()).unwrap().to_be_bytes();
    let mut wire = vec![0x12, 0x34, 0x01, 0x00, 0, 1];
    wire.extend_from_slice(&count(answers));
    wire.extend_from_slice(&count(authorities));
    wire.extend_from_slice(&count(additionals));
    wire.extend_from_slice(QUESTION);
    for record in answers.iter().chain(authorities).chain(additionals) {
        wire.extend_from_slice(record);
    }
    wire
}

/// Each seed, and whether `find` gives a record or which fault.
type Seed = (&'static str, Vec<u8>, Result<bool, TsigFault>);

fn seeds() -> Vec<Seed> {
    let full = tsig(b"\x03key\x07example\x03com\x00");
    let pointer = tsig(b"\x03key\xC0\x0C");
    let mixed = tsig(b"\x03KeY\x07ExAmPlE\x03CoM\x00");
    let badtime = [
        &b"\x03key\xC0\x0C\x00\xFA\x00\xFF\x00\x00\x00\x00\x00\x27"[..],
        &DATA[..DATA.len() - 4],
        b"\x00\x12\x00\x06\x00\x00\x65\x53\xF2\x00",
    ]
    .concat();
    let compressed = [
        &b"\x03key\xC0\x0C\x00\xFA\x00\xFF\x00\x00\x00\x00\x00\x22\x0Bhmac-sha256\xC0\x0C"[..],
        &DATA[13..],
    ]
    .concat();
    let mut in_class = full.clone();
    in_class[19..21].copy_from_slice(b"\x00\x01");
    let mut with_ttl = full.clone();
    with_ttl[21..25].copy_from_slice(b"\x00\x00\x00\x3C");
    let mut both = in_class.clone();
    both[21..25].copy_from_slice(b"\x00\x00\x00\x3C");
    let mut longer = full.clone();
    longer[25..27].copy_from_slice(b"\x00\x22");
    longer.push(0);
    let mut trailing = message(&[], &[], &[&full]);
    trailing.push(0);
    vec![
        ("signed", message(&[], &[], &[&full]), Ok(true)),
        ("signed-pointer", message(&[], &[], &[&pointer]), Ok(true)),
        ("signed-mixed-case", message(&[], &[], &[&mixed]), Ok(true)),
        (
            "signed-opt-answer",
            message(&[A], &[], &[OPT, &pointer]),
            Ok(true),
        ),
        ("badtime", message(&[], &[], &[&badtime]), Ok(true)),
        ("unsigned", message(&[A], &[A], &[OPT]), Ok(false)),
        ("no-records", message(&[], &[], &[]), Ok(false)),
        (
            "in-answer",
            message(&[&full], &[], &[]),
            Err(TsigFault::Section(Section::Answer)),
        ),
        (
            "in-authority",
            message(&[A], &[&full], &[OPT]),
            Err(TsigFault::Section(Section::Authority)),
        ),
        (
            "not-last",
            message(&[], &[], &[&full, OPT]),
            Err(TsigFault::NotLast),
        ),
        (
            "repeated",
            message(&[], &[], &[&pointer, &full]),
            Err(TsigFault::Repeated),
        ),
        (
            "compressed-algorithm",
            message(&[], &[], &[&compressed]),
            Err(TsigFault::CompressedAlgorithm),
        ),
        (
            "class-in",
            message(&[], &[], &[&in_class]),
            Err(TsigFault::Class(crate::Class::IN)),
        ),
        (
            "ttl",
            message(&[], &[], &[&with_ttl]),
            Err(TsigFault::Ttl(60)),
        ),
        (
            "class-and-ttl",
            message(&[], &[], &[&both]),
            Err(TsigFault::Class(crate::Class::IN)),
        ),
        (
            "longer-data",
            message(&[], &[], &[&longer]),
            Err(TsigFault::Data(crate::ProtoError::RdataLengthMismatch {
                offset: 56,
                declared: 34,
                used: 33,
            })),
        ),
        (
            "trailing",
            trailing,
            Err(TsigFault::Malformed(crate::ProtoError::TrailingBytes {
                offset: 89,
                len: 1,
            })),
        ),
    ]
}

/// The seeds of `tsig_find`, which each pass through it:
/// `TADORU_WRITE_FUZZ_SEEDS=1 cargo test -p dns-proto seeds`.
#[test]
fn seeds_for_the_tsig_find_target() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("fuzz/seeds/tsig_find");
    let write = std::env::var_os("TADORU_WRITE_FUZZ_SEEDS").is_some();
    if write {
        std::fs::create_dir_all(&dir).unwrap();
    }
    for (label, bytes, _) in seeds() {
        let path = dir.join(label);
        if write {
            std::fs::write(&path, &bytes).unwrap();
        }
        assert!(
            std::fs::read(&path).unwrap_or_default() == bytes,
            "{label} is stale: TADORU_WRITE_FUZZ_SEEDS=1 cargo test -p dns-proto seeds"
        );
    }
}

/// Each seed reaches the outcome it is named for, so the seeds cover a record found in each form
/// and each fault.
#[test]
fn the_seeds_reach_each_outcome() {
    for (label, bytes, outcome) in seeds() {
        assert_eq!(
            find(&bytes).map(|found| found.is_some()),
            outcome,
            "{label}"
        );
    }
}

/// A crash of the first fuzz run: the owner of the answer points at the header, and its labels
/// read on through the next record into the TSIG record, whose key name is a pointer to the root,
/// the name of the question. The record is found. Its key name written again in full is one octet
/// shorter, so the owner of the answer reads other octets, and the message written again does not
/// walk. The target now holds `find` of the message written again only where it is the same
/// octets, and `find` of the record behind a bare header always.
#[test]
fn an_owner_that_reads_through_the_tsig_record_passes() {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("fuzz/regressions/tsig_find/owner-reads-through-the-record");
    let bytes = std::fs::read(path).unwrap();
    let found = find(&bytes).unwrap().unwrap();
    assert!(found.record().name().is_root());
    assert_eq!(found.offset(), 45);
    assert_eq!(tsig_find_for_fuzzing(&bytes), Ok(()));
}

/// Every seed and every regression of `tsig_find` passes the target.
#[test]
fn every_tsig_find_input_passes() {
    let mut count = 0;
    for (path, bytes) in crate::transfer::fuzzing::inputs("tsig_find") {
        assert_eq!(tsig_find_for_fuzzing(&bytes), Ok(()), "{}", path.display());
        count += 1;
    }
    assert!(count >= seeds().len(), "only {count} inputs");
}

/// Every cut of each seed, and each seed with one octet changed, passes the target, so the error
/// paths of the walk and of the record meet the checks.
#[test]
fn every_cut_and_change_of_each_seed_passes() {
    for (label, bytes, _) in seeds() {
        for end in 0..=bytes.len() {
            assert_eq!(
                tsig_find_for_fuzzing(&bytes[..end]),
                Ok(()),
                "{label} cut at {end}"
            );
        }
        for at in 0..bytes.len() {
            for octet in [0x00, 0x01, 0x3F, 0xC0, 0xFA, 0xFF] {
                let mut changed = bytes.clone();
                changed[at] = octet;
                assert_eq!(
                    tsig_find_for_fuzzing(&changed),
                    Ok(()),
                    "{label} with {octet:#04x} at {at}"
                );
            }
        }
    }
}
