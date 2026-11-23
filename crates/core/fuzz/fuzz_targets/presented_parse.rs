//! Fuzz the reader of a presented token: `tadoru_core::Presented::parse`, which reads the cookie
//! of a session and the token of `Authorization: Bearer`. It never panics, and its answer holds
//! the oracle of `tests/support/presented_parse.rs`: where the text is split, what it refuses, and
//! that the secret goes nowhere but the verifier.

#![no_main]

use libfuzzer_sys::fuzz_target;

#[path = "../../tests/support/presented_parse.rs"]
mod presented_parse;

fuzz_target!(|data: &[u8]| {
    if let Err(error) = presented_parse::check(data) {
        panic!("{error}");
    }
});
