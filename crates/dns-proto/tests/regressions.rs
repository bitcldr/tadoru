//! Every input the fuzzer ever crashed on, replayed under `cargo test`.
//!
//! A crash file is only useful while somebody remembers to fuzz. These run on
//! every build instead, so a bug we have already fixed once cannot come back
//! quietly.
//!
//! A target with no crash yet replays its seeds instead, so its assertions still
//! run on every build.
//!
//! There are two layers, and both are needed:
//!
//! - **A named test per fixture**, stating what that input must do now. This is
//!   the layer that means something. A generic round trip would stay green if
//!   the parser started rejecting everything, because a rejected input is
//!   skipped rather than checked.
//! - **A replay of every file in `fuzz/regressions/<target>/`**, mirroring what
//!   that fuzz target asserts. This layer catches what nobody thought to name,
//!   and a new crash file joins it by being copied in.
//!
//! The files are read at run time from `CARGO_MANIFEST_DIR` rather than through
//! `include_bytes!`, so copying a file in is the whole job. That happens while
//! somebody is busy chasing a bug, which is exactly when a second step gets
//! skipped. The cost is that a missing or empty directory would prove nothing,
//! so the loader fails on a directory it cannot read, on a file it cannot read,
//! and on reading nothing at all.

// Tests panic on purpose: a fixture that will not load, or an assertion that
// does not hold, is a failure and not something to recover from. The workspace
// warns on `expect` for production code, where it would be a crash on network
// input.
#![allow(clippy::expect_used)]

use std::path::{Path, PathBuf};

use std::net::Ipv4Addr;

use dns_proto::{
    Class, Edns, ExtendedError, InfoCode, Kept, Message, Name, PADDING, Padded, Padding,
    ProtoError, RData, Record, RecordType, ServiceBinding, Ttl,
};

/// The targets that have a replay below. A regression directory for anything
/// else would sit there untested, so `every_regression_directory_is_replayed`
/// fails on one.
///
/// `name_offsets` is replayed in `src/compress/fuzzing.rs`, `transfer_pack` and `transfer_read`
/// in `src/transfer/fuzzing/`, `notify_read` in `src/notify/fuzzing/`, and `message_parse_keeping`
/// in `src/message/keeping/tests.rs`, because their drivers are private to the crate outside fuzz
/// builds.
const REPLAYED: &[&str] = &[
    "name_parse",
    "rdata_parse",
    "message_parse",
    "write_within",
    "name_offsets",
    "transfer_pack",
    "transfer_read",
    "notify_read",
    "message_parse_keeping",
];

fn regressions_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("fuzz")
        .join("regressions")
}

/// Every file in `fuzz/regressions/<target>/`, in a stable order.
fn inputs(target: &str) -> Vec<(String, Vec<u8>)> {
    files_in(&regressions_root().join(target))
}

/// Every file in `fuzz/seeds/<target>/`, in a stable order.
///
/// A target with no crash yet has no regression directory. Its seeds then run here, so the
/// assertions of the target hold under `cargo test` between fuzz runs.
fn seeds(target: &str) -> Vec<(String, Vec<u8>)> {
    files_in(
        &PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("fuzz")
            .join("seeds")
            .join(target),
    )
}

/// Every file in `dir`, in a stable order.
///
/// Every failure is loud. A directory that cannot be read, a file that cannot
/// be read, and a directory holding nothing are all ways for this to test less
/// than it looks like it tests.
fn files_in(dir: &Path) -> Vec<(String, Vec<u8>)> {
    let entries =
        std::fs::read_dir(dir).unwrap_or_else(|error| panic!("reading {}: {error}", dir.display()));

    let mut found = Vec::new();
    for entry in entries {
        let path = entry
            .unwrap_or_else(|error| panic!("reading an entry of {}: {error}", dir.display()))
            .path();
        if !path.is_file() {
            continue;
        }
        let bytes = std::fs::read(&path)
            .unwrap_or_else(|error| panic!("reading {}: {error}", path.display()));
        assert!(!bytes.is_empty(), "{} is empty", path.display());
        found.push((file_name(&path), bytes));
    }

    assert!(
        !found.is_empty(),
        "no inputs in {}; an empty directory tests nothing",
        dir.display()
    );
    found.sort_by(|a, b| a.0.cmp(&b.0));
    found
}

fn file_name(path: &Path) -> String {
    path.file_name()
        .unwrap_or_else(|| panic!("{} has no file name", path.display()))
        .to_string_lossy()
        .into_owned()
}

fn input(target: &str, name: &str) -> Vec<u8> {
    let path = regressions_root().join(target).join(name);
    std::fs::read(&path).unwrap_or_else(|error| panic!("reading {}: {error}", path.display()))
}

/// The four control bytes of a `write_within` input, as the fuzz target reads them: the limit, a
/// block byte (0 is the response block of 468) and a ceiling byte (0 is 65535, any other is its
/// value times 256 and 255). The rest is the message.
fn controls(bytes: &[u8]) -> (usize, Padding, &[u8]) {
    let limit = usize::from(u16::from_be_bytes([bytes[0], bytes[1]]));
    let block = match bytes[2] {
        0 => Padding::RESPONSE_BLOCK,
        byte => u16::from(byte),
    };
    let ceiling = match bytes[3] {
        0 => u16::MAX,
        byte => (u16::from(byte) << 8) | 0xff,
    };
    let block = std::num::NonZeroU16::new(block).expect("a block of zero is mapped above");
    (limit, Padding::new(block, ceiling), &bytes[4..])
}

// ---------------------------------------------------------------------------
// One named test per fixture: what this input must do, not merely that it does
// something self-consistent.
// ---------------------------------------------------------------------------

/// The exits of step 5 of the padded writer, from their regression inputs. Each message keeps its
/// OPT record before two additional records, and the second names the first, which sits near offset
/// 16383. Padding moves the first past that offset, so the second loses its pointer and the write
/// grows by 7 octets more than the padding (`08-encrypted-transports/05-padding.md`).
///
/// A correction then reaches the padded length, or asks for fewer than zero octets, or overflows
/// the message limit, or swings between two lengths. Each unpadded exit writes the baseline, with
/// every record and its TC bit.
#[test]
fn the_exits_of_step_five_of_the_padded_writer() {
    let cases = [
        ("padded-step-5-corrects-a-lost-pointer", Padded::Yes, 16848),
        ("padded-step-5-below-zero", Padded::BelowZero, 16427),
        ("padded-step-5-overflow", Padded::Overflow, 65518),
        ("padded-step-5-missed", Padded::Missed, 16395),
    ];
    for (name, exit, len) in cases {
        let bytes = input("write_within", name);
        let (limit, padding, message) = controls(&bytes);
        let message = Message::parse(message).expect(name);
        let mut baseline = Vec::new();
        message
            .write_within(&mut baseline, limit)
            .expect("the baseline writes");
        let mut out = Vec::new();
        let written = message
            .write_within_padded(&mut out, limit, padding)
            .expect("the padded write");
        assert_eq!(written.padded, exit, "{name}");
        assert_eq!(out.len(), len, "{name}");
        assert!(!written.truncated, "{name}: padding set TC");
        let parsed = Message::parse(&out).expect("the answer parses");
        let reference = Message::parse(&baseline).expect("the baseline parses");
        assert_eq!(parsed.additionals.len(), 2, "{name}: a record went");
        assert_eq!(parsed.questions, reference.questions, "{name}");
        assert_eq!(parsed.answers, reference.answers, "{name}");
        assert_eq!(parsed.authorities, reference.authorities, "{name}");
        assert_eq!(parsed.additionals, reference.additionals, "{name}");
        assert_eq!(
            parsed.edns.as_ref().map(Edns::without_padding),
            reference.edns.as_ref().map(Edns::without_padding),
            "{name}"
        );
        assert!(!parsed.flags.truncated(), "{name}");
        if exit != Padded::Yes {
            assert_eq!(out, baseline, "{name}: an unpadded exit is the baseline");
        }
    }
}

/// Two DNAME payloads with a pointer that do not read as one name. The first pointer aims into the
/// header of its message, where it does not read. The second reads, with a byte after the name.
/// Each was kept as opaque bytes, and written into a new message the same pointer aimed at other
/// bytes: the first then read as a typed DNAME, and the second did not parse at all. Found by the
/// fuzz target `write_within`. A DNAME payload with a pointer now reads as one name or refuses
/// the message.
#[test]
fn a_dname_pointer_that_is_not_one_name_refuses_the_message() {
    for name in [
        "dname-pointer-that-reads-elsewhere",
        "dname-pointer-with-a-byte-after",
    ] {
        let bytes = input("write_within", name);
        let (_, _, message) = controls(&bytes);
        assert!(Message::parse(message).is_err(), "{name}");
    }
}

/// Each shape the NSEC, NSEC3 and NSEC3PARAM reader refuses, from its regression input, fails with
/// its own error and does not panic (`07-dnssec-validation/03-denial-of-existence.md`). A malformed
/// denial passed through as opaque bytes before these types were typed. Now it fails the record.
#[test]
fn each_refused_denial_shape_fails_to_parse() {
    let kind = |error: &ProtoError| match error {
        ProtoError::MalformedTypeBitmap { .. } => "bitmap",
        ProtoError::PointerInPayload { .. } => "pointer",
        ProtoError::EmptyNsec3Hash { .. } => "hash",
        ProtoError::RdataLengthMismatch { .. } => "length",
        _ => "other",
    };
    let cases = [
        ("nsec-bitmap-window-of-no-octets", "bitmap"),
        ("nsec-bitmap-window-past-32", "bitmap"),
        ("nsec-bitmap-windows-out-of-order", "bitmap"),
        ("nsec-bitmap-header-cut-short", "bitmap"),
        ("nsec-bitmap-window-cut-short", "bitmap"),
        ("nsec-next-name-compressed", "pointer"),
        ("nsec3-empty-hash", "hash"),
        ("nsec3param-bytes-after-the-salt", "length"),
    ];
    for (name, expected) in cases {
        let bytes = input("rdata_parse", name);
        let rtype = RecordType::new(u16::from_be_bytes([bytes[0], bytes[1]]));
        let message = &bytes[4..];
        let start = usize::from(bytes[2]);
        let len = usize::from(bytes[3]);
        let error = RData::parse(message, rtype, start..start + len).expect_err(name);
        assert_eq!(kind(&error), expected, "{name}: {error:?}");
    }
}

/// An RP payload whose second name is a pointer that resolves to nothing is
/// refused, not kept.
///
/// RP is one of the types RFC 3597 section 4 asks a receiver to decompress. The
/// first fix fell back to the raw bytes when the layout would not parse, and
/// those bytes carry a pointer that means one thing in the packet that arrived
/// and something else in the packet we write. The payload then parsed to one
/// value and reparsed to another.
#[test]
fn an_unreadable_legacy_payload_is_refused_rather_than_kept() {
    let bytes = input("rdata_parse", "rp-payload-with-unresolvable-pointer");

    // The control bytes the fuzz harness reads: type, then a start and a length.
    const RP: u16 = 17;
    assert_eq!(u16::from_be_bytes([bytes[0], bytes[1]]), RP);
    let message = &bytes[4..];
    let span = message.len() + 4;
    let start = usize::from(bytes[2]) % span;
    let len = usize::from(bytes[3]) % span;

    let error = RData::parse(message, RecordType::new(RP), start..start + len)
        .expect_err("a payload we cannot read is malformed, not opaque");
    // The exact error is whichever guard the bad pointer trips first. What
    // matters is that the payload is refused rather than carried onward.
    assert!(
        matches!(
            error,
            ProtoError::ForwardPointer { .. }
                | ProtoError::PointerOutOfRange { .. }
                | ProtoError::ReservedLabelType { .. }
                | ProtoError::UnexpectedEnd { .. }
        ),
        "unexpected error: {error:?}"
    );
}

/// A message carrying a legacy payload with a compression pointer keeps the
/// same value through a write and a parse. The pointer is resolved when the
/// message is read, so the payload no longer depends on offsets that move.
#[test]
fn a_legacy_payload_survives_being_written_somewhere_else() {
    let bytes = input("message_parse", "legacy-payload-pointer-round-trip");
    let Ok(message) = Message::parse(&bytes) else {
        return; // The fixture is a crash input, not necessarily a valid message.
    };

    let mut written = Vec::new();
    if message.write(&mut written).is_err() {
        return;
    }
    let reparsed = Message::parse(&written).expect("a message we wrote must parse");
    assert_eq!(reparsed, message, "the round trip changed the message");
}

/// A SIG record whose signer name arrived compressed can grow past the 65535
/// byte RDLENGTH field when that name is written in full. The writer must say
/// so rather than truncate the length into a smaller, valid-looking number.
#[test]
fn a_payload_that_grows_past_rdlength_is_refused() {
    let bytes = input("message_parse", "sig-signer-name-expands-past-rdlength");
    let message = Message::parse(&bytes).expect("the fixture is a parsable message");

    let mut written = Vec::new();
    let error = message
        .write(&mut written)
        .expect_err("this payload cannot be written, and the writer must say so");
    assert!(
        matches!(error, ProtoError::RdataTooLong { .. }),
        "unexpected error: {error:?}"
    );
}

/// A later step of the truncating writer can fail where an earlier one succeeded. Here step 1
/// drops a record to make room for a long error text, and so never reaches the SIG record that
/// cannot be written. Step 2 cuts the text, keeps that record, and reaches the SIG. The answer
/// is step 1, not a failure. Found by review.
#[test]
fn a_later_step_that_fails_leaves_the_earlier_answer() {
    let bytes = input("message_parse", "sig-signer-name-expands-past-rdlength");
    let mut message = Message::parse(&bytes).expect("the fixture is a parsable message");
    let small = Record::new(
        Name::from_text("a.example.").expect("a valid name"),
        Class::IN,
        Ttl::new(300).expect("a valid time to live"),
        RData::A(Ipv4Addr::new(192, 0, 2, 1)),
    );
    message.answers.insert(0, small);
    let long = ExtendedError::new(InfoCode::DNSSEC_BOGUS).with_text("x".repeat(100));
    message.edns = Some(Edns::new(1232).with_extended_errors(&[long]));

    // Room for the whole text alone, and for the small record beside the code alone, and not
    // for the small record beside the whole text.
    let mut bare = message.clone();
    bare.answers.clear();
    let mut fits = Vec::new();
    bare.write(&mut fits)
        .expect("the header and the OPT record write");
    let limit = fits.len() + 10;

    let mut out = b"prefix".to_vec();
    let written = message
        .write_within(&mut out, limit)
        .expect("step 1 wrote an answer");
    assert_eq!(written.extended_errors, Kept::Whole);
    assert!(written.truncated);
    assert!(
        out.starts_with(b"prefix"),
        "the bytes before the message stay"
    );
    let parsed = Message::parse(&out[6..]).expect("the answer is step 1, written whole");
    assert!(parsed.answers.is_empty(), "step 1 dropped both records");
    assert!(parsed.flags.truncated());
    let texts: Vec<usize> = parsed
        .edns
        .expect("the OPT record stays")
        .extended_errors()
        .map(|error| error.expect("the error reads").text().len())
        .collect();
    assert_eq!(texts, [100], "step 1 keeps the whole text");
}

/// Every `write_within` input, written padded: the message fits its limit, parses, and holds one
/// padding option at most. A padded write fails only where the baseline fails, and then leaves the
/// buffer as it was. The fuzz target holds the rest of the rules against the baseline.
#[test]
fn every_write_within_regression_keeps_the_rules_of_the_padded_writer() {
    for (name, bytes) in inputs("write_within") {
        let (limit, padding, message) = controls(&bytes);
        let Ok(message) = Message::parse(message) else {
            continue;
        };
        let mut stripped = message.clone();
        stripped.edns = stripped.edns.as_ref().map(Edns::without_padding);
        let base = stripped.write_within(&mut Vec::new(), limit);
        let mut out = b"prefix".to_vec();
        let padded = message.write_within_padded(&mut out, limit, padding);
        assert_eq!(
            base.is_ok(),
            padded.is_ok(),
            "{name}: {base:?} and {padded:?}"
        );
        let Ok(written) = padded else {
            assert_eq!(out, b"prefix", "{name}: a failed write left bytes");
            continue;
        };
        let out = &out[6..];
        assert!(out.len() <= limit, "{name}: past the limit");
        let parsed = Message::parse(out).expect("a padded message parses");
        let paddings = parsed
            .edns
            .iter()
            .flat_map(|edns| edns.options())
            .filter(|(code, _)| *code == PADDING)
            .count();
        assert!(paddings <= 1, "{name}: two padding options");
        assert_ne!(written.padded, Padded::NotRequested, "{name}");
    }
}

/// A name of exactly the wire limit is accepted, and one byte more is not.
///
/// This fixture comes from the calibration experiment rather than a real bug.
/// It guards the assertion that experiment added: a relaxed limit is invisible
/// to a round trip, because the parse and the reparse run the same code.
#[test]
fn a_name_at_the_wire_limit_is_accepted_and_no_larger_one_is() {
    let bytes = input("name_parse", "name-at-the-255-byte-limit");
    let mut longest = 0;
    for start in 0..=bytes.len() {
        if let Ok((name, _)) = Name::parse(&bytes, start) {
            // 255 is the literal from RFC 1035 section 2.3.4, not our constant.
            assert!(name.wire_len() <= 255, "name of {} bytes", name.wire_len());
            longest = longest.max(name.wire_len());
        }
    }
    assert!(longest > 0, "the fixture holds no parsable name");
}

// ---------------------------------------------------------------------------
// Generic replay: what the fuzz targets assert, over every file.
// ---------------------------------------------------------------------------

/// A regression directory with no replay would sit there testing nothing.
#[test]
fn every_regression_directory_is_replayed() {
    let root = regressions_root();
    let entries = std::fs::read_dir(&root)
        .unwrap_or_else(|error| panic!("reading {}: {error}", root.display()));

    for entry in entries {
        let path = entry
            .unwrap_or_else(|error| panic!("reading an entry of {}: {error}", root.display()))
            .path();
        if !path.is_dir() {
            continue;
        }
        let target = file_name(&path);
        assert!(
            REPLAYED.contains(&target.as_str()),
            "{target} has regression inputs and no replay in this file"
        );
    }
}

/// Mirrors `name_parse`: parse at every offset, and hold the wire limits
/// against their literals rather than against the parser.
#[test]
fn every_name_regression_parses_within_the_wire_limits() {
    for (file, bytes) in inputs("name_parse") {
        for start in 0..=bytes.len() {
            let Ok((name, end)) = Name::parse(&bytes, start) else {
                continue;
            };
            assert!(end <= bytes.len(), "{file}: end {end} past the buffer");
            assert!(end > start, "{file}: a name must consume bytes");
            assert!(name.wire_len() <= 255, "{file}: {} bytes", name.wire_len());
            for label in name.labels() {
                assert!(
                    !label.is_empty() && label.len() <= 63,
                    "{file}: label of {} bytes",
                    label.len()
                );
            }

            let mut written = Vec::new();
            name.write(&mut written);
            let (reparsed, reparsed_end) =
                Name::parse(&written, 0).expect("a name we wrote must parse");
            assert_eq!(reparsed, name, "{file}: round trip changed the name");
            assert_eq!(reparsed_end, written.len(), "{file}");
            assert_eq!(name.wire_len(), written.len(), "{file}");
        }
    }
}

/// Mirrors `rdata_parse`, including its handling of inputs shorter than the
/// four control bytes: those are parsed with zeroes, not skipped.
#[test]
fn every_rdata_regression_round_trips() {
    for (file, bytes) in inputs("rdata_parse") {
        let (control, message): (&[u8], &[u8]) = if bytes.len() >= 4 {
            (&bytes[..4], &bytes[4..])
        } else {
            (&[0, 0, 0, 0], &bytes)
        };
        let rtype = RecordType::new(u16::from_be_bytes([control[0], control[1]]));
        let span = message.len() + 4;
        let start = usize::from(control[2]) % span.max(1);
        let len = usize::from(control[3]) % span.max(1);

        let Ok(rdata) = RData::parse(message, rtype, start..start.saturating_add(len)) else {
            continue;
        };
        assert_eq!(rdata.record_type(), rtype, "{file}");

        let mut written = Vec::new();
        rdata.write(&mut written);
        let reparsed = RData::parse(&written, rtype, 0..written.len())
            .unwrap_or_else(|error| panic!("{file}: a payload we wrote must parse: {error:?}"));
        assert_eq!(reparsed, rdata, "{file}: round trip changed the payload");
    }
}

/// Mirrors `message_parse`: a parse, a write, a parse, and a write that is
/// byte-identical to the first.
#[test]
fn every_message_regression_round_trips_and_writes_the_same_bytes_twice() {
    for (file, bytes) in inputs("message_parse") {
        let Ok(message) = Message::parse(&bytes) else {
            continue;
        };

        let mut written = Vec::new();
        match message.write(&mut written) {
            Ok(()) => {}
            // Both are legitimate: the writer emits some names in full that the
            // sender compressed, so a record or a whole message can grow past
            // its limit on the way out.
            Err(ProtoError::MessageTooLong { .. } | ProtoError::RdataTooLong { .. }) => continue,
            Err(other) => panic!("{file}: a parsed message must be writable: {other:?}"),
        }

        let reparsed = Message::parse(&written)
            .unwrap_or_else(|error| panic!("{file}: a message we wrote must parse: {error:?}"));
        assert_eq!(reparsed, message, "{file}: round trip changed the message");

        let mut again = Vec::new();
        reparsed
            .write(&mut again)
            .unwrap_or_else(|error| panic!("{file}: rewriting must succeed: {error:?}"));
        assert_eq!(again, written, "{file}: writing is not idempotent");
    }
}

/// Mirrors `svcb_parse` over its seeds, the vectors of RFC 9460 Appendix D: data that reads writes
/// back unchanged, and its parameters build the same value.
#[test]
fn every_svcb_seed_writes_back_unchanged_and_builds_the_same_value() {
    for (file, bytes) in seeds("svcb_parse") {
        let binding = ServiceBinding::parse(&bytes)
            .unwrap_or_else(|error| panic!("{file}: a seed must read: {error}"));
        let mut written = Vec::new();
        binding.write(&mut written);
        assert_eq!(written, bytes, "{file}: the data changed on the way back");
        let built = ServiceBinding::new(
            binding.priority(),
            binding.target().clone(),
            binding.params().to_vec(),
        )
        .unwrap_or_else(|error| panic!("{file}: the parameters must build: {error}"));
        assert_eq!(built, binding, "{file}");
    }
}
