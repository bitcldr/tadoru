//! Fuzz the reader of the head of a request of HTTP/3, `http3_quic::head`, which reads the names of
//! a field section of QPACK before `h3` folds them (ADR-369). It never panics, always reads a
//! whole HEADERS frame and never one cut short, and the Huffman code goes both ways, as
//! `tests/support/head_read.rs` checks.

#![no_main]

use libfuzzer_sys::fuzz_target;

#[path = "../../tests/support/head_read.rs"]
mod head_read;

fuzz_target!(|data: &[u8]| {
    if let Err(error) = head_read::check(data) {
        panic!("{error}");
    }
});
