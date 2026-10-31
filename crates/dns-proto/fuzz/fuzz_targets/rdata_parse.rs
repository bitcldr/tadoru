//! Fuzz record payload parsing.
//!
//! The interesting inputs are not just bytes: a payload is parsed with a record
//! type and a declared range, and the bugs live in the interaction. The first
//! four bytes of each input therefore choose the type and the range, and the
//! rest is the message.
//!
//! Checks that parsing never panics for any combination, that a payload we
//! wrote ourselves parses back to an equal value, that `RData::wire_len`
//! is the length of what the writer writes, and that `RData::heap_bound` of the
//! owned payload is never below its `RData::heap_size`.

#![no_main]

use dns_proto::{RData, RecordType};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    // Four control bytes, then the message. Short inputs still exercise the
    // empty-message paths.
    let (control, message) = if data.len() >= 4 {
        (&data[..4], &data[4..])
    } else {
        (&[0u8, 0, 0, 0][..], data)
    };

    let rtype = RecordType::new(u16::from_be_bytes([control[0], control[1]]));

    // Derive a range that is usually inside the message but sometimes past its
    // end, so the range validation is exercised too.
    let span = message.len() + 4;
    let start = (control[2] as usize) % span.max(1);
    let len = (control[3] as usize) % span.max(1);
    let end = start.saturating_add(len);

    let Ok(rdata) = RData::parse(message, rtype, start..end) else {
        return;
    };

    assert_eq!(
        rdata.record_type(),
        rtype,
        "a parsed payload must report the type it was parsed as"
    );

    // What we write must parse back to the same value. Writing expands any
    // compressed name, so the length may differ from the declared range.
    let mut written = Vec::new();
    rdata.write(&mut written);
    assert_eq!(
        rdata.wire_len(),
        written.len(),
        "the length in full is the length the writer writes"
    );

    // The heap bound of the owned payload never falls below the octets that it points at, which
    // a budget of retained zones relies on (`12-zone-replication/02-axfr.md`).
    let owned = rdata.clone().into_owned();
    assert!(
        owned.heap_bound() >= owned.heap_size(),
        "the heap bound is below the heap size"
    );

    let reparsed = RData::parse(&written, rtype, 0..written.len())
        .expect("a payload we wrote ourselves must parse");
    assert_eq!(reparsed, rdata, "round trip changed the payload");
});
