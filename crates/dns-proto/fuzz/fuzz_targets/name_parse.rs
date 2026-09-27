//! Fuzz domain name parsing, the most attacked parser in a DNS server.
//!
//! Checks three properties:
//! - parsing never panics, loops forever, or reads out of bounds, for any input
//!   at any starting offset;
//! - the returned end offset never runs past the buffer, since the rest of the
//!   message is parsed from there;
//! - a parsed name survives being written and read back, which catches silent
//!   misparses that a crash-only target would miss;
//! - its text form reads back as the same name.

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

        // The wire limits, checked against the numbers rather than against the
        // parser. A round trip cannot see a relaxed limit: the parse and the
        // reparse run the same code, so a name that is too long survives both
        // and every other assertion here still holds. Found by planting a
        // one-byte relaxation of the label limit, which 5.7 million executions
        // did not notice. See `08-fuzzing.md`.
        assert!(
            name.wire_len() <= 255,
            "name of {} bytes, over the RFC 1035 section 2.3.4 limit of 255",
            name.wire_len()
        );
        for label in name.labels() {
            assert!(
                !label.is_empty() && label.len() <= 63,
                "label of {} bytes, outside the RFC 1035 section 2.3.4 range of 1 to 63",
                label.len()
            );
        }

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

        // The text form reads back as the same name, byte for byte and case for case. A zone
        // file and the cache browse both depend on it, and a byte the text form forgot to
        // escape reads back as something else.
        let text = name.to_string();
        let read = Name::from_text(&text).expect("a name we wrote as text must read back");
        assert!(read.eq_exact(&name), "the text {text} read back as another name");
    }
});
