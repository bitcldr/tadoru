//! Fuzz the reader of one line of a change of records through the API: any text in, a record, an
//! ANAME, a type that a signer makes or a refusal out, and never a panic (ADR-095 Decision 2).
//!
//! The line comes from a client of the API, so it is not under this code's control. What this
//! target holds `zone::read_line` and `zone::read_owner` to:
//!
//! - It answers, and a line with a line end, a byte of a comment or a parenthesis outside a word
//!   never reads as a record. The check of a comment and a parenthesis is the target's own: it
//!   reads the escapes and the quotes of the text itself.
//! - A record that reads is held to its master line: `Zone::master_line` of the record reads back
//!   into the same owner, in its case, the same lifetime and the same octets of the data. A line
//!   that states no lifetime is written with one, and reads back with it.
//! - `zone::record_line` of a record that reads is its master line, or `soa` for a SOA: a line that
//!   a client can send gives a line for a zone.
//! - An owner that reads is one name, and reads back from its text.
//! - Where the text names no `invalid`, no name of a record that reads ends in `a.invalid.` or
//!   `b.invalid.`, the two origins of the reader: an origin never completes a name.
//!
//! The seeds hold a line of about 100 KiB, so libFuzzer takes inputs of that length. A campaign on
//! the longest lines of the route runs with `-max_len=1048576`.
//!
//! The seeds come from `TADORU_WRITE_FUZZ_SEEDS=1 cargo test -p zone seeds`.

#![no_main]

use dns_proto::{Class, RData, Record, RecordType, Ttl};
use libfuzzer_sys::fuzz_target;
use zone::{Line, NotAddable, Zone, read_line, read_owner, record_line};

/// The octets of data with every name in full and in its case.
fn wire(rdata: &RData<'_>) -> Vec<u8> {
    let mut out = Vec::new();
    rdata.write(&mut out);
    out
}

/// Whether `text` holds a `;`, `(` or `)` that no backslash escapes and no quote holds, as the
/// target reads it: a backslash escapes the byte after it, and a quote opens a string to the next
/// quote that no backslash escapes.
fn bare_syntax(text: &str) -> bool {
    let (mut quoted, mut escaped) = (false, false);
    for byte in text.bytes() {
        match (escaped, quoted, byte) {
            (true, _, _) => escaped = false,
            (false, _, b'\\') => escaped = true,
            (false, _, b'"') => quoted = !quoted,
            (false, false, b';' | b'(' | b')') => return true,
            _ => {}
        }
    }
    false
}

fuzz_target!(|bytes: &[u8]| {
    let Ok(text) = std::str::from_utf8(bytes) else {
        return;
    };
    let read = read_line(text);
    if read.is_ok() {
        assert!(
            !text.contains(['\n', '\r']),
            "{text:?} read with a line end"
        );
        assert!(
            !bare_syntax(text),
            "{text:?} read with a comment or a parenthesis"
        );
    }
    if let Ok(Line::Record {
        owner,
        lifetime,
        rdata,
    }) = read
    {
        let ttl = lifetime.unwrap_or(Ttl::new(300).unwrap_or(Ttl::ZERO));
        let record = Record::new(owner, Class::IN, ttl, rdata);
        let line = Zone::master_line(&record);
        // A name that an origin completed never reads: where the text names no `invalid`, no name
        // of the record ends in either origin of the reader (review of task 10, R10AA-007).
        if !text.to_ascii_lowercase().contains("invalid") {
            let written = line.to_ascii_lowercase();
            assert!(
                !written.contains("a.invalid.") && !written.contains("b.invalid."),
                "{text:?} read with a name that an origin completed: {line}"
            );
        }
        match read_line(&line) {
            Ok(Line::Record {
                owner,
                lifetime,
                rdata,
            }) => {
                assert!(owner.eq_exact(&record.name), "{line}");
                assert_eq!(lifetime, Some(ttl), "{line}");
                // Octets, because the data compares a name without case (review RL-P-004).
                assert_eq!(wire(&rdata), wire(&record.rdata), "{line}");
            }
            other => panic!("{line} of {text:?} reads as {other:?}"),
        }
        // The line of the record for a zone is the same line, but for a SOA, which the change of
        // records takes through a freeze alone.
        let expected = match record.record_type() {
            RecordType::SOA => Err(NotAddable::Soa),
            _ => Ok(line),
        };
        assert_eq!(record_line(&record), expected, "{text:?}");
    }
    if let Ok(owner) = read_owner(text) {
        let again = read_owner(&owner.to_string());
        assert!(
            again.as_ref().is_ok_and(|name| name.eq_exact(&owner)),
            "{owner} of {text:?} reads back as {again:?}"
        );
    }
});
