//! Fuzz the reader of the heads of frames of HTTP/3, `http3_quic::frames::Reader`, which sees each
//! octet of a stream of the peer before `h3` does. It never panics, never asks for a read past the
//! end of a frame, hands each frame but DATA whole, and breaches where the oracle of
//! `tests/support/frame_read.rs` does.

#![no_main]

use libfuzzer_sys::fuzz_target;

#[path = "../../tests/support/frame_read.rs"]
mod frame_read;

fuzz_target!(|data: &[u8]| {
    if let Err(error) = frame_read::check(data) {
        panic!("{error}");
    }
});
