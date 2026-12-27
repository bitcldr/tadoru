//! Fuzz the reader of the answer of a userinfo endpoint. The checks live in
//! `crates/identity/src/fuzzing.rs`, so that `cargo test` runs the seeds through them.

#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Err(failure) = identity::fuzzing::oidc_userinfo(data) {
        panic!("{failure}");
    }
});
