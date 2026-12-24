//! Fuzz a signed stream of TSIG (RFC 8945 section 5.3.1): a request that `TsigAsked` signs, and an
//! AXFR that answers it, made from the octets of the input, with at most one changed octet.
//!
//! A stream signed here always checks. A change of one octet fails it, but a change of the TSIG
//! owner or of the algorithm name that leaves the same names in any case. The checks live in
//! `crates/core/src/tsig/fuzzing.rs`, so that `cargo test` runs the seeds through them.

#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Err(failure) = tadoru_core::tsig_stream_for_fuzzing(data) {
        panic!("{failure}");
    }
});
