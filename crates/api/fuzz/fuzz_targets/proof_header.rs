//! Fuzz the reader of the header `Tadoru-Proof`, `api::proof_header::read`: it gives a proof or a refusal that
//! holds nothing of the value, and it never panics. Which values read is the oracle of
//! `tests/support/proof_header.rs`.

#![no_main]

use libfuzzer_sys::fuzz_target;

#[path = "../../tests/support/proof_header.rs"]
mod proof_header;

fuzz_target!(|data: &[u8]| {
    if let Err(error) = proof_header::check(data) {
        panic!("{error}");
    }
});
