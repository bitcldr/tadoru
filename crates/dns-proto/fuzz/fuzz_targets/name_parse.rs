//! Fuzz domain name parsing, the most attacked parser in a DNS server.
//!
//! Checks three properties:
//! - parsing never panics, loops forever, or reads out of bounds, for any input
//!   at any starting offset;
//! - the returned end offset never runs past the buffer, since the rest of the
//!   message is parsed from there;
//! - a parsed name survives being written and read back, which catches silent
//!   misparses that a crash-only target would miss.

#![no_main]

use dns_proto::Name;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    // Every offset, not just zero: a name is parsed from wherever the previous
    // field ended, and compression makes mid-buffer starts normal.
    for start in 0..=data.len() {
        let Ok((name, end)) = Name::parse(data, start) else {
            continue;
        };

        assert!(
            end <= data.len(),
            "end offset {end} past the {} byte buffer, start {start}",
            data.len()
        );
        assert!(end > start, "a name must consume at least one byte");

        // Writing produces the decompressed form, which must parse back equal.
        let mut written = Vec::new();
        name.write(&mut written);

        let (reparsed, reparsed_end) = Name::parse(&written, 0)
            .expect("a name we wrote ourselves must parse");
        assert_eq!(reparsed, name, "round trip changed the name");
        assert_eq!(
            reparsed_end,
            written.len(),
            "a written name must consume exactly what was written"
        );
        assert_eq!(name.wire_len(), written.len());
    }
});
