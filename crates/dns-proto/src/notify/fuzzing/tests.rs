//! The seeds of `notify_read`, the replay of its inputs, and the outcome that each seed reaches.

use std::path::Path;

use super::{APEX, ID, notify_read_for_fuzzing};
use crate::notify::{Notify, NotifyError, Received};
use crate::{Class, Name, Opcode, ProtoError, RData, Rcode, Record, Soa, Ttl};

fn apex() -> Name<'static> {
    Name::from_text("example.com.").unwrap()
}

fn soa(serial: u32) -> Record<'static> {
    Record::new(
        apex(),
        Class::IN,
        Ttl::new(3600).unwrap(),
        RData::Soa(Soa {
            mname: Name::from_text("ns.example.com.").unwrap(),
            rname: Name::from_text("admin.example.com.").unwrap(),
            serial: crate::Serial::new(serial),
            refresh: 3600,
            retry: 900,
            expire: 604_800,
            minimum: 300,
        }),
    )
}

/// `wire` with its flags word replaced.
fn flagged(mut wire: Vec<u8>, flags: u16) -> Vec<u8> {
    wire[2..4].copy_from_slice(&flags.to_be_bytes());
    wire
}

/// `wire` with `records` added to its additional section.
fn with_additionals(mut wire: Vec<u8>, records: &[&[u8]]) -> Vec<u8> {
    let count = u16::from_be_bytes([wire[10], wire[11]]) + records.len() as u16;
    wire[10..12].copy_from_slice(&count.to_be_bytes());
    for record in records {
        wire.extend_from_slice(record);
    }
    wire
}

/// An OPT record of 1232 octets, and a TSIG record of class ANY.
const OPT: &[u8] = &[0, 0, 41, 0x04, 0xD0, 0, 0, 0, 0, 0, 0];
const TSIG: &[u8] = b"\x03key\x00\x00\xFA\x00\xFF\x00\x00\x00\x00\x00\x02\xAA\xBB";

/// The fixed request of the target with `id`, with no answer, and `flags` as its flags word.
fn reply(id: u16, flags: u16) -> Vec<u8> {
    let mut wire = Notify::new(id, &apex(), None, 0).wire().to_vec();
    wire[2..4].copy_from_slice(&flags.to_be_bytes());
    wire
}

/// Each seed with the outcome it reaches: as a request, and as a reply to the fixed request.
type Seed = (
    &'static str,
    Vec<u8>,
    Result<Option<crate::Serial>, NotifyError>,
    Result<Rcode, NotifyError>,
);

fn seeds() -> Vec<Seed> {
    let hinted = Notify::new(ID, &apex(), Some(&soa(7)), 0).wire().to_vec();
    let bare = Notify::new(ID, &apex(), None, 0).wire().to_vec();
    let no_question = {
        let mut wire = reply(ID, 0xA004);
        wire.truncate(12);
        wire[4..6].copy_from_slice(&[0, 0]);
        wire
    };
    // The class of the SOA in the answer section: after the header, the question, the owner
    // pointer and the type.
    let chaos = {
        let mut wire = hinted.clone();
        let at = 12 + APEX.len() + 4 + 2 + 2;
        wire[at..at + 2].copy_from_slice(&3u16.to_be_bytes());
        wire
    };
    let badvers = {
        let mut high = OPT.to_vec();
        high[5] = 1;
        with_additionals(reply(ID, 0xA400), &[&high])
    };
    vec![
        (
            "request-hint-chaos",
            chaos,
            Ok(None),
            Err(NotifyError::NotAReply),
        ),
        (
            "reply-damaged-additional",
            with_additionals(reply(ID, 0xA400), &[b"\xC0\x0C\x00\x01"]),
            Err(NotifyError::Malformed(ProtoError::UnexpectedEnd {
                offset: 31,
                needed: 10,
                available: 2,
            })),
            Ok(Rcode::NOERROR),
        ),
        (
            "reply-opt-badvers",
            badvers,
            Err(NotifyError::NotARequest),
            Err(NotifyError::Profile),
        ),
        (
            "request-hinted",
            hinted.clone(),
            Ok(Some(crate::Serial::new(7))),
            Err(NotifyError::NotAReply),
        ),
        (
            "request-bare",
            bare.clone(),
            Ok(None),
            Err(NotifyError::NotAReply),
        ),
        (
            "request-opt-tsig",
            with_additionals(hinted.clone(), &[OPT, TSIG]),
            Ok(Some(crate::Serial::new(7))),
            Err(NotifyError::NotAReply),
        ),
        (
            "request-rd",
            flagged(hinted.clone(), 0x2500),
            Err(NotifyError::Profile),
            Err(NotifyError::NotAReply),
        ),
        (
            "request-query",
            flagged(bare.clone(), 0x0400),
            Err(NotifyError::Opcode(Opcode::QUERY)),
            Err(NotifyError::NotAReply),
        ),
        (
            "reply-noerror",
            reply(ID, 0xA400),
            Err(NotifyError::NotARequest),
            Ok(Rcode::NOERROR),
        ),
        (
            "reply-hinted",
            flagged(hinted, 0xA400),
            Err(NotifyError::NotARequest),
            Ok(Rcode::NOERROR),
        ),
        (
            "reply-refused",
            reply(ID, 0xA005),
            Err(NotifyError::NotARequest),
            Ok(Rcode::REFUSED),
        ),
        (
            "reply-notimp-no-question",
            no_question,
            Err(NotifyError::NotARequest),
            Err(NotifyError::Question),
        ),
        (
            "reply-aa-clear",
            reply(ID, 0xA000),
            Err(NotifyError::NotARequest),
            Err(NotifyError::Profile),
        ),
        (
            "reply-other-id",
            reply(ID ^ 1, 0xA400),
            Err(NotifyError::NotARequest),
            Err(NotifyError::Id {
                expected: ID,
                got: ID ^ 1,
            }),
        ),
    ]
}

/// The seeds of `notify_read`, which each pass through it:
/// `TADORU_WRITE_FUZZ_SEEDS=1 cargo test -p dns-proto seeds`.
#[test]
fn seeds_for_the_notify_read_target() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("fuzz/seeds/notify_read");
    let write = std::env::var_os("TADORU_WRITE_FUZZ_SEEDS").is_some();
    if write {
        std::fs::create_dir_all(&dir).unwrap();
    }
    for (label, bytes, _, _) in seeds() {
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

/// Each seed reaches the outcome it is named for, so the seeds cover a request that reads with
/// and without its hint, signed, each refusal of a request, and each exit of `check_reply`.
#[test]
fn the_seeds_reach_each_outcome() {
    let (fixed, _) = Name::parse(APEX, 0).unwrap();
    let fixed = Notify::new(ID, &fixed, None, 0);
    for (label, bytes, request, reply) in seeds() {
        let read = Received::read(&bytes);
        assert_eq!(
            read.as_ref().map(Received::serial).map_err(Clone::clone),
            request,
            "{label}"
        );
        assert_eq!(fixed.check_reply(&bytes), reply, "{label}");
    }
    let signed = seeds()
        .into_iter()
        .find(|seed| seed.0 == "request-opt-tsig")
        .unwrap();
    let read = Received::read(&signed.1).unwrap();
    assert!(read.signed() && read.edns().is_some());
}

/// Every seed and every regression of `notify_read` passes the target. The replay is here and not
/// in `tests/regressions.rs`, because the driver is private to the crate outside fuzz builds.
#[test]
fn every_notify_read_input_passes() {
    let mut count = 0;
    for (path, bytes) in crate::transfer::fuzzing::inputs("notify_read") {
        assert_eq!(
            notify_read_for_fuzzing(&bytes),
            Ok(()),
            "{}",
            path.display()
        );
        count += 1;
    }
    assert!(count >= seeds().len(), "only {count} inputs");
}

/// Every cut of each seed passes the target, so the error paths of both readers meet the model.
#[test]
fn every_cut_of_each_seed_passes() {
    for (label, bytes, _, _) in seeds() {
        for end in 0..=bytes.len() {
            assert_eq!(
                notify_read_for_fuzzing(&bytes[..end]),
                Ok(()),
                "{label} cut at {end}"
            );
        }
    }
}

/// Every flags word on the hinted request and on the reply of the fixed request passes the target,
/// so each bit of the profile of both readers meets the model.
#[test]
fn every_flags_word_passes() {
    let hinted = Notify::new(ID, &apex(), Some(&soa(7)), 0).wire().to_vec();
    for word in 0..=u16::MAX {
        for bytes in [flagged(hinted.clone(), word), reply(ID, word)] {
            assert_eq!(notify_read_for_fuzzing(&bytes), Ok(()), "{word:#06x}");
        }
    }
}
