//! Fuzz the answers of a signed zone. The octets of the input draw a small zone, one or two keys, and
//! some questions, each with its CD bit and the size that the client takes.
//!
//! The rules are those of `tests/support/signed_zone.rs`, which the property of
//! `tests/signed_answers.rs` holds too:
//!
//! - A whole answer validates: each signature by the keys of the zone, and each denial and each
//!   wildcard by the records of denial beside it, with no record too many.
//! - An answer that does not fit holds whole sets in their order, and TC says whether a needed record
//!   is missing.
//! - With DO clear the answer has the octets of the same zone with no signature.
//! - An alias that leads into the second signed zone is judged part by part, each by its keys.
//!
//! A positive answer to ANY, an answer to ANY behind an alias, the type RRSIG, and DS at the apex are
//! not judged by the validator.

#![no_main]

use libfuzzer_sys::fuzz_target;

#[path = "../../tests/support/signed_zone.rs"]
mod signed_zone;

fuzz_target!(|octets: &[u8]| {
    let mut draw = signed_zone::draws(octets);
    signed_zone::hold_a_drawn_zone(&mut draw, signed_zone::QUESTIONS);
});
