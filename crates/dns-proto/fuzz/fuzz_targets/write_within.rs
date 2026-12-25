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
//! - TC is set where a record of the answer or the authority section, a TSIG
//!   record, or an Extended DNS Error went, and only there. An additional record
//!   that the answer does not need goes without TC (RFC 2181 section 9).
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
//!
//! The same message also goes through `write_within_padded`, with a block and a ceiling from two
//! more control bytes, and these rules hold for it:
//!
//! - The padded message fits the limit, parses, and holds one padding option at
//!   most, last among the options, with only zero octets in it.
//! - It carries the records, the EDE step and the TC bit of the baseline, which
//!   is `write_within` of the message with its padding options removed.
//! - Padded, it fits the ceiling, at a multiple of the block or at the ceiling.
//!   Unpadded, it is the baseline octet for octet, and its exit matches it.

#![no_main]

use std::num::NonZeroU16;

use dns_proto::{
    EXTENDED_ERROR, Edns, ExtendedError, Kept, Message, PADDING, Padded, Padding, RData,
    Record, RecordType,
};
use libfuzzer_sys::fuzz_target;

/// Two records belong to one set when they share a name, a type, and a class
/// (RFC 2181 section 5), and signatures the type that they cover too.
fn same_set(a: &Record<'_>, b: &Record<'_>) -> bool {
    a.record_type() == b.record_type()
        && a.class == b.class
        && a.name == b.name
        && match (&a.rdata, &b.rdata) {
            (RData::Rrsig(a), RData::Rrsig(b)) => a.type_covered() == b.type_covered(),
            _ => true,
        }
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

/// The padded write of `message`, held to its rules against the baseline.
fn check_padded(message: &Message<'_>, limit: usize, padding: Padding) {
    const PREFIX: &[u8] = b"prefix";
    let mut stripped = message.clone();
    stripped.edns = stripped.edns.as_ref().map(Edns::without_padding);
    let mut baseline = Vec::new();
    let base = stripped.write_within(&mut baseline, limit);
    let mut out = PREFIX.to_vec();
    let padded = message.write_within_padded(&mut out, limit, padding);
    assert!(
        out.starts_with(PREFIX),
        "the padded writer changed the bytes before it"
    );
    let (base, written) = match (base, padded) {
        (Ok(base), Ok(written)) => (base, written),
        (Err(_), Err(_)) => {
            assert_eq!(
                out, PREFIX,
                "a failed padded write must leave the buffer as it was"
            );
            return;
        }
        (base, padded) => panic!("the baseline gave {base:?} and the padded write {padded:?}"),
    };
    let out = &out[PREFIX.len()..];
    assert_ne!(written.padded, Padded::NotRequested);
    assert_eq!(written.truncated, base.truncated, "padding changed TC");
    assert_eq!(
        written.extended_errors, base.extended_errors,
        "padding changed the EDE step"
    );
    assert!(
        out.len() <= limit,
        "padded to {} past a limit of {limit}",
        out.len()
    );

    let parsed = Message::parse(out).expect("a padded message parses");
    let reference = Message::parse(&baseline).expect("the baseline parses");
    assert_eq!(parsed.flags.truncated(), reference.flags.truncated());
    assert_eq!(
        parsed.questions, reference.questions,
        "padding changed the question"
    );
    assert_eq!(
        parsed.answers, reference.answers,
        "padding changed the answers"
    );
    assert_eq!(parsed.authorities, reference.authorities);
    assert_eq!(parsed.additionals, reference.additionals);
    assert_eq!(
        parsed.edns.as_ref().map(Edns::without_padding),
        reference.edns.as_ref().map(Edns::without_padding),
        "padding changed the OPT record past its padding option"
    );
    let options = options(parsed.edns.as_ref());
    let paddings: Vec<usize> = options
        .iter()
        .enumerate()
        .filter(|(_, (code, _))| *code == PADDING)
        .map(|(index, _)| index)
        .collect();
    assert!(paddings.len() <= 1, "two padding options");
    if let Some(&index) = paddings.first() {
        assert_eq!(index + 1, options.len(), "the padding option is not last");
        assert!(
            options[index].1.iter().all(|byte| *byte == 0),
            "padding of other octets"
        );
    }

    let ceiling = limit.min(usize::from(padding.ceiling()));
    let block = usize::from(padding.block());
    match written.padded {
        Padded::Yes => {
            assert_eq!(paddings.len(), 1, "padded with no option");
            assert!(out.len() <= ceiling, "padded past the ceiling");
            assert!(
                out.len() % block == 0 || out.len() == ceiling,
                "padded to {}, which is neither a block nor the ceiling",
                out.len()
            );
        }
        exit => {
            assert_eq!(
                out,
                baseline.as_slice(),
                "the unpadded exit {exit:?} is not the baseline"
            );
            let target = (baseline.len() + 4)
                .div_ceil(block)
                .saturating_mul(block)
                .min(ceiling);
            match exit {
                Padded::NoOptRecord => assert!(parsed.edns.is_none()),
                Padded::NoRoom => assert!(baseline.len() + 4 > ceiling),
                Padded::Missed | Padded::BelowZero | Padded::Overflow => assert!(
                    target > 16383,
                    "the exit {exit:?} needs a padded length past 16383, got {target}"
                ),
                Padded::Yes | Padded::NotRequested => unreachable!(),
            }
        }
    }
}

fuzz_target!(|data: &[u8]| {
    // Four control bytes: the limit, the block (0 is 468) and the ceiling (0 is
    // 65535, any other is that byte times 256 and 255). The rest is the message.
    if data.len() < 4 {
        return;
    }
    let limit = usize::from(u16::from_be_bytes([data[0], data[1]]));
    let block = match data[2] {
        0 => Padding::RESPONSE_BLOCK,
        byte => u16::from(byte),
    };
    let ceiling = match data[3] {
        0 => u16::MAX,
        byte => (u16::from(byte) << 8) | 0xff,
    };
    let Some(block) = NonZeroU16::new(block) else {
        return;
    };
    let padding = Padding::new(block, ceiling);
    let Ok(message) = Message::parse(&data[4..]) else {
        return;
    };
    let message = with_kept_parts(message);
    check_padded(&message, limit, padding);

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
        Ok(written) => {
            assert_eq!(written.padded, Padded::NotRequested);
            written
        }
        // Two refusals are legitimate, and both are named rather than waved
        // through. The header and the question cannot be dropped, so a limit
        // below them fails. And a payload can leave the 65535 byte RDLENGTH
        // field, because the writer emits some names in full that the sender
        // compressed.
        Err(dns_proto::ProtoError::MessageTooLong { .. }) => {
            // The first refusal is the only reason for this error. The last attempt of the
            // writer keeps nothing from the section that overflowed, so it fits whenever the
            // header, the question and the OPT record, with no Extended DNS Error, fit. If they
            // fit and the writer still refused, the bound of three attempts is wrong.
            let mut bare = message.clone();
            bare.answers.clear();
            bare.authorities.clear();
            bare.additionals.clear();
            bare.edns = bare.edns.map(|edns| edns.with_extended_errors(&[]));
            let mut bytes = Vec::new();
            if bare.write(&mut bytes).is_ok() {
                assert!(
                    bytes.len() > limit,
                    "refused a limit of {limit} that the {} bytes of the header, the question and \
                     the OPT record fit",
                    bytes.len()
                );
            }
            return;
        }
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
    // A parsed message requires no additional record, so only these set TC.
    let needed_went = parsed.answers.len() != message.answers.len()
        || parsed.authorities.len() != message.authorities.len()
        || parsed
            .additionals
            .iter()
            .filter(|record| record.record_type() == RecordType::TSIG)
            .count()
            != message
                .additionals
                .iter()
                .filter(|record| record.record_type() == RecordType::TSIG)
                .count();
    assert_eq!(
        written.truncated,
        needed_went || written.extended_errors == Kept::Nothing,
        "TC does not follow what went"
    );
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
