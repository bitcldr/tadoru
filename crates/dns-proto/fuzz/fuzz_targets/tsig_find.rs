//! Fuzz the walk of TSIG (RFC 8945 section 5.2): `dns_proto::tsig::find` on any octets.
//!
//! Where `Message::parse` reads the octets, the TSIG records that it holds decide the outcome. A
//! record found writes back to the same octets through `tsig::without` and `tsig::append`, and the
//! input of its MAC holds the message and the key name in lower case. The checks live in
//! `crates/dns-proto/src/tsig/fuzzing.rs`, so that `cargo test` runs the seeds through them.

#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Err(failure) = dns_proto::tsig_find_for_fuzzing(data) {
        panic!("{failure}");
    }
});
