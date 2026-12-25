//! Fuzz the copy of a zone that another server signs. The octets of the input draw two versions of a
//! small zone, their chains, some faults and some questions.
//!
//! The rules are those of `tests/support/signed_copy.rs`, which the property of
//! `tests/signed_copies.rs` holds too: what loads, the proof of each question, the text of the copy, and
//! the differences of an incremental transfer. The wire form of an answer is the work of the target
//! `signed_answer` of the crate `pipeline`.
//!
//! The seeds come from `TADORU_WRITE_FUZZ_SEEDS=1 cargo test -p zone --test signed_copies seeds`.

#![no_main]

use libfuzzer_sys::fuzz_target;

#[path = "../../tests/support/signed_copy.rs"]
mod signed_copy;

fuzz_target!(|octets: &[u8]| {
    signed_copy::hold_drawn_transfers(&mut signed_copy::draws(octets));
});
