//! Fuzz the writer of the messages of a zone transfer, `dns_proto::transfer::Pack`.
//!
//! The input is nine octets of choices, a question and records. Each message must read, keep the
//! header of RFC 5936 section 2.2.1, the question of the first message and the OPT record of its
//! place, stay inside the aim unpadded and inside 65,535 octets, be what `Message::write` writes
//! for its parts with the padding that the choices ask, and hold the records given in their order. The checks live in
//! `crates/dns-proto/src/transfer/fuzzing/pack.rs`, so that `cargo test` runs the seeds through
//! them.

#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Err(failure) = dns_proto::transfer_pack_for_fuzzing(data) {
        panic!("{failure}");
    }
});
