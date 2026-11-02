//! Fuzz the readers of NOTIFY (RFC 1996): `dns_proto::notify::Received::read` on any octets as a
//! request, and `Notify::check_reply` on the same octets as a reply to a fixed request.
//!
//! A model of its own predicts each outcome to the variant. A request that reads holds the profile
//! of RFC 1996 section 4.5 and its hint, and it reads back after `Notify::new` writes it again. A
//! reply that passes holds the question and the profile of section 4.7, and no OPT record among
//! the records after the question that read. The checks live in
//! `crates/dns-proto/src/notify/fuzzing.rs`, so that `cargo test` runs the seeds through them.

#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Err(failure) = dns_proto::notify_read_for_fuzzing(data) {
        panic!("{failure}");
    }
});
