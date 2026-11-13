//! Fuzz the reader that keeps the data of classes other than IN as octets,
//! `Message::parse_keeping_classes` (11.03 task 11b).
//!
//! The driver lives in the crate, in `src/message/keeping.rs`, because it reads the layouts of the
//! well-known types, which are private to the crate. Its module doc lists what it holds the reader
//! to: the two readers agree where every record is of class IN, a record of another class keeps its
//! type and the octets of its payload, with each name of a well-known type written out in full, and
//! a message that reads writes and reads again as itself.

#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Err(failure) = dns_proto::message_parse_keeping_for_fuzzing(data) {
        panic!("{failure}");
    }
});
