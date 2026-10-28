//! Fuzz the table of offsets of the name writer against the scan it replaced.
//!
//! The input is an origin and a list of steps: names written with and without
//! pointers, octets that are not names, checkpoints, rewinds, and cuts of the
//! buffer anywhere. Until a cut, the table and the scan must write the same
//! bytes and record the same count after every step. Every name written must
//! read back as itself, case included. The decoder and the checks live in
//! `crates/dns-proto/src/compress/fuzzing.rs`, because the table is private to
//! the crate.

#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Err(failure) = dns_proto::name_offsets_for_fuzzing(data) {
        panic!("{failure}");
    }
});
