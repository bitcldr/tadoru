//! Fuzz the reader of the answer to a zone transfer, `dns_proto::transfer::Reader`.
//!
//! The input is a mode, whether the stream reads padded, the serial of the client, the ID, the
//! limits, an apex and a stream of whole frames. A model of its own predicts the outcome to the
//! variant, in the form of AXFR and in the incremental form of IXFR, and a whole answer must hold
//! each rule of the reader on its own. The checks live in
//! `crates/dns-proto/src/transfer/fuzzing/read.rs`, so that `cargo test` runs the seeds through
//! them.

#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Err(failure) = dns_proto::transfer_read_for_fuzzing(data) {
        panic!("{failure}");
    }
});
