//! Fuzz the truncating writer.
//!
//! This is the writer the UDP path uses on every answer
//! (`crates/pipeline/src/lib.rs`), and the only writer that drops records. Its
//! rules are not visible in its output, so each one is asserted here:
//!
//! - The message fits the limit it was given.
//! - The message parses.
//! - No record set is split. A client that uses a truncated answer instead of
//!   asking again must not get a set with records missing.
//! - Nothing is reordered. What survives is a subsequence of what went in.
//! - A message that arrived truncated stays truncated.
//!
//! The input is a limit and a message, because the bugs live in the pair. A
//! limit that lands one byte inside a record, or exactly on a set boundary, is
//! what the writer gets wrong.

#![no_main]

use dns_proto::{Message, Record};
use libfuzzer_sys::fuzz_target;

/// Two records belong to one set when they share a name, a type, and a class
/// (RFC 2181 section 5).
fn same_set(a: &Record<'_>, b: &Record<'_>) -> bool {
    a.record_type() == b.record_type() && a.class == b.class && a.name == b.name
}

/// Are the records of `kept` a subsequence of `all`, in order?
fn is_subsequence(kept: &[Record<'_>], all: &[Record<'_>]) -> bool {
    let mut next = 0;
    for record in kept {
        match all[next..].iter().position(|other| other == record) {
            Some(found) => next += found + 1,
            None => return false,
        }
    }
    true
}

fuzz_target!(|data: &[u8]| {
    // Two control bytes choose the limit, the rest is the message.
    if data.len() < 2 {
        return;
    }
    let limit = usize::from(u16::from_be_bytes([data[0], data[1]]));
    let Ok(message) = Message::parse(&data[2..]) else {
        return;
    };

    let mut out = Vec::new();
    let truncated = match message.write_within(&mut out, limit) {
        Ok(truncated) => truncated,
        // Two refusals are legitimate, and both are named rather than waved
        // through. The header and the question cannot be dropped, so a limit
        // below them fails. And a payload can leave the 65535 byte RDLENGTH
        // field, because the writer emits some names in full that the sender
        // compressed.
        Err(dns_proto::ProtoError::MessageTooLong { .. }) => return,
        Err(dns_proto::ProtoError::RdataTooLong { .. }) => return,
        Err(other) => panic!("a parsed message must be writable, got {other:?}"),
    };

    assert!(
        out.len() <= limit,
        "wrote {} bytes into a limit of {limit}",
        out.len()
    );

    let parsed = Message::parse(&out).expect("a message we wrote must parse");
    assert_eq!(
        parsed.flags.truncated(),
        truncated || message.flags.truncated(),
        "the TC bit does not match what was dropped"
    );
    assert_eq!(parsed.id, message.id);
    assert_eq!(parsed.questions, message.questions, "the question is never dropped");
    assert_eq!(
        parsed.edns.is_some(),
        message.edns.is_some(),
        "the OPT record is never dropped"
    );

    for (kept, all) in [
        (&parsed.answers, &message.answers),
        (&parsed.authorities, &message.authorities),
        (&parsed.additionals, &message.additionals),
    ] {
        assert!(is_subsequence(kept, all), "records were reordered or invented");

        for original in all {
            let written = kept.iter().filter(|r| same_set(r, original)).count();
            let total = all.iter().filter(|r| same_set(r, original)).count();
            assert!(
                written == 0 || written == total,
                "a record set was split: {written} of {total} written"
            );
        }
    }
});
