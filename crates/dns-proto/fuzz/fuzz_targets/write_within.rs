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
//! - No record is dropped while an Extended DNS Error remains (RFC 8914
//!   section 3).
//! - An Extended DNS Error dropped means TC set.
//! - What `Written::extended_errors` says matches the options that went out,
//!   down to the bytes of each cut text.
//! - The writer takes the first step that fits whole, and a step that dropped
//!   records is taken only where no step fits whole.
//! - The bytes already in the buffer stay, and a failed write adds none.
//!
//! An odd message id gives each Extended DNS Error a kept part, taken from the
//! rest of the id, so the second step has text to keep.
//!
//! The input is a limit and a message, because the bugs live in the pair. A
//! limit that lands one byte inside a record, or exactly on a set boundary, is
//! what the writer gets wrong.

#![no_main]

use dns_proto::{EXTENDED_ERROR, Edns, ExtendedError, Kept, Message, Record};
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

/// The options of a record, in order, as code and value pairs.
fn options<'a>(edns: Option<&'a Edns<'_>>) -> Vec<(u16, &'a [u8])> {
    edns.map(|edns| edns.options().collect())
        .unwrap_or_default()
}

/// The message with a kept part on each of its Extended DNS Errors, where its id is odd, each
/// error reads, and the errors already come last. A parsed error keeps nothing, so without this the
/// second step of the writer only ever cuts a text to nothing. Each error gets a different length,
/// so a writer that uses the kept part of another error fails.
fn with_kept_parts(mut message: Message<'_>) -> Message<'_> {
    if message.id % 2 == 0 {
        return message;
    }
    let kept = message.id >> 1;
    let rebuilt = {
        let Some(edns) = message.edns.as_ref() else {
            return message;
        };
        let Ok(errors) = edns
            .extended_errors()
            .enumerate()
            .map(|(index, error)| {
                let shift = u32::try_from(index * 4).unwrap_or(u32::MAX);
                let kept = usize::from(kept.checked_shr(shift).unwrap_or(0));
                error.map(|error| error.with_kept(kept))
            })
            .collect::<Result<Vec<_>, _>>()
        else {
            return message;
        };
        if errors.is_empty() {
            return message;
        }
        let rebuilt = edns.clone().with_extended_errors(&errors);
        // The rebuilt record puts the errors last. Where that moves an option, the oracle would
        // compare against the order the writer was given, and miss a writer that reorders.
        let order = |edns: &Edns<'_>| edns.options().map(|(code, _)| code).collect::<Vec<_>>();
        if order(&rebuilt) != order(edns) {
            return message;
        }
        rebuilt
    };
    message.edns = Some(rebuilt);
    message
}

/// The record of step 2, built apart from the writer, or `None` where an error does not read. The
/// errors go last, which changes no length.
fn codes_only(edns: &Edns<'_>) -> Option<Edns<'static>> {
    let errors = edns
        .extended_errors()
        .map(|error| {
            let error = error.ok()?;
            Some(ExtendedError::new(error.code()).with_text(error.kept().to_owned()))
        })
        .collect::<Option<Vec<_>>>()?;
    Some(edns.clone().with_extended_errors(&errors))
}

/// Does the message, with this OPT record, write whole within the limit?
fn fits<'a>(message: &Message<'a>, edns: Edns<'a>, limit: usize) -> bool {
    let mut message = message.clone();
    message.edns = Some(edns);
    let mut out = Vec::new();
    message.write(&mut out).is_ok() && out.len() <= limit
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
    let message = with_kept_parts(message);

    // The writer appends, so it must leave what the buffer already holds.
    const PREFIX: &[u8] = b"prefix";
    let mut out = PREFIX.to_vec();
    let result = message.write_within(&mut out, limit);
    assert!(
        out.starts_with(PREFIX),
        "the writer changed the bytes before it"
    );
    if result.is_err() {
        assert_eq!(
            out, PREFIX,
            "a failed write must leave the buffer as it was"
        );
    }
    let written = match result {
        Ok(written) => written,
        // Two refusals are legitimate, and both are named rather than waved
        // through. The header and the question cannot be dropped, so a limit
        // below them fails. And a payload can leave the 65535 byte RDLENGTH
        // field, because the writer emits some names in full that the sender
        // compressed.
        Err(dns_proto::ProtoError::MessageTooLong { .. }) => return,
        Err(dns_proto::ProtoError::RdataTooLong { .. }) => return,
        Err(other) => panic!("a parsed message must be writable, got {other:?}"),
    };

    let out = &out[PREFIX.len()..];
    assert!(
        out.len() <= limit,
        "wrote {} bytes into a limit of {limit}",
        out.len()
    );

    let parsed = Message::parse(out).expect("a message we wrote must parse");
    assert_eq!(
        parsed.flags.truncated(),
        written.truncated || message.flags.truncated(),
        "the TC bit does not match what was dropped"
    );
    assert_eq!(parsed.id, message.id);
    assert_eq!(
        parsed.questions, message.questions,
        "the question is never dropped"
    );
    assert_eq!(
        parsed.edns.is_some(),
        message.edns.is_some(),
        "the OPT record is never dropped"
    );

    // Each step changes the options of code 15 alone, and in place.
    let sent = options(parsed.edns.as_ref());
    let asked = options(message.edns.as_ref());
    let kept: Vec<usize> = message
        .edns
        .iter()
        .flat_map(Edns::extended_errors)
        .map(|error| error.map_or(0, |error| error.kept().len()))
        .collect();
    let mut index = 0;
    let expected: Vec<(u16, &[u8])> = asked
        .iter()
        .filter_map(|&(code, value)| {
            if code != EXTENDED_ERROR {
                return Some((code, value));
            }
            let end = value.len().min(2 + kept[index]);
            index += 1;
            match written.extended_errors {
                Kept::Whole => Some((code, value)),
                Kept::Codes => Some((code, &value[..end])),
                Kept::Nothing => None,
            }
        })
        .collect();
    assert_eq!(
        sent, expected,
        "the options do not match {:?}",
        written.extended_errors
    );
    if written.extended_errors == Kept::Nothing {
        assert!(written.truncated, "an error dropped means TC set");
    }
    // The writer takes the first step that fits whole. Where the step it took still dropped
    // records, no other step fits whole either.
    let dropped = (
        parsed.answers.len(),
        parsed.authorities.len(),
        parsed.additionals.len(),
    ) != (
        message.answers.len(),
        message.authorities.len(),
        message.additionals.len(),
    );
    let taken = match written.extended_errors {
        Kept::Whole => 0,
        Kept::Codes => 1,
        Kept::Nothing => 2,
    };
    if let Some(edns) = message.edns.as_ref() {
        let steps = [
            Some(edns.clone()),
            codes_only(edns),
            Some(edns.clone().with_extended_errors(&[])),
        ];
        for (step, record) in steps.into_iter().enumerate() {
            if step == taken || (step > taken && !dropped) {
                continue;
            }
            if let Some(record) = record {
                assert!(
                    !fits(&message, record, limit),
                    "step {} fits whole, but the writer took step {}",
                    step + 1,
                    taken + 1
                );
            }
        }
    }

    if sent.iter().any(|(code, _)| *code == EXTENDED_ERROR) {
        assert_eq!(
            (
                parsed.answers.len(),
                parsed.authorities.len(),
                parsed.additionals.len(),
            ),
            (
                message.answers.len(),
                message.authorities.len(),
                message.additionals.len(),
            ),
            "a record was dropped while an Extended DNS Error remains"
        );
    }

    for (kept, all) in [
        (&parsed.answers, &message.answers),
        (&parsed.authorities, &message.authorities),
        (&parsed.additionals, &message.additionals),
    ] {
        assert!(
            is_subsequence(kept, all),
            "records were reordered or invented"
        );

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
