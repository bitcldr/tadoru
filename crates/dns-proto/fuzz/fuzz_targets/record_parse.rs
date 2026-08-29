//! Fuzz the question and record parsers.
//!
//! Both walk a name and then fixed fields, and a record then parses a payload
//! over a length it read from the wire. Parsing at every offset exercises the
//! case that matters in a real message: sections are parsed from wherever the
//! previous one ended, so a wrong end offset feeds garbage to the next parser.

#![no_main]

use dns_proto::{Question, Record};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    for start in 0..=data.len() {
        if let Ok((question, end)) = Question::parse(data, start) {
            assert!(end <= data.len(), "question end {end} past the buffer");
            assert!(end > start, "a question must consume bytes");

            let mut written = Vec::new();
            question.write(&mut written);
            assert_eq!(written.len(), question.wire_len());

            let (reparsed, reparsed_end) =
                Question::parse(&written, 0).expect("a question we wrote must parse");
            assert_eq!(reparsed, question, "question round trip changed the value");
            assert_eq!(reparsed_end, written.len());
        }

        if let Ok((record, end)) = Record::parse(data, start) {
            assert!(end <= data.len(), "record end {end} past the buffer");
            assert!(end > start, "a record must consume bytes");

            // A record whose payload does not fit RDLENGTH cannot be written;
            // that is a reported error, not a panic.
            let mut written = Vec::new();
            if record.write(&mut written).is_err() {
                continue;
            }

            let (reparsed, reparsed_end) =
                Record::parse(&written, 0).expect("a record we wrote must parse");
            assert_eq!(reparsed, record, "record round trip changed the value");
            assert_eq!(reparsed_end, written.len());
            assert_eq!(reparsed.record_type(), record.record_type());
        }
    }
});
