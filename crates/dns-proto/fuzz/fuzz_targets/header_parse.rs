//! Fuzz header parsing.
//!
//! The header is fixed size, so this is the least likely of the three to hide a
//! crash. It earns its place by checking the round trip: the reserved Z bit must
//! be cleared, every other bit must survive, and the encoding must be exactly
//! twelve bytes. A mistyped mask in the flags word shows up here.

#![no_main]

use dns_proto::Header;
use libfuzzer_sys::fuzz_target;

/// The reserved bit, written out rather than taken from the implementation so a
/// wrong constant cannot agree with itself.
const Z: u8 = 0x40;

fuzz_target!(|data: &[u8]| {
    let Ok(header) = Header::parse(data) else {
        // Anything shorter than twelve bytes must be refused.
        assert!(data.len() < Header::LEN, "a full header must parse");
        return;
    };

    let mut written = Vec::new();
    header.write(&mut written);
    assert_eq!(written.len(), Header::LEN);

    // Every byte matches the input except the reserved bit, which is dropped.
    let mut expected = data[..Header::LEN].to_vec();
    expected[3] &= !Z;
    assert_eq!(written, expected, "header round trip changed a byte");

    // And reading our own output gives the same header back.
    let reparsed = Header::parse(&written).expect("a header we wrote must parse");
    assert_eq!(reparsed, header);
});
