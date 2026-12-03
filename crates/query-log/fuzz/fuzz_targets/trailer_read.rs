//! Fuzz the reader of the trailer of a sealed segment, with no CRC and no zstd: the footer at the
//! end, each trailer part as a header and its unpacked body, and the join of the parts.
//!
//! A start reads the index of a sealed segment from its trailer, and no frame, so the trailer
//! must hold together on its own. The input is the tail of a segment with plain bodies: bytes of
//! frames, then the parts, then the footer of 32 bytes.
//!
//! What it holds the reader to:
//!
//! - It answers, for every input, and never a panic.
//! - A trailer that joins has its names rising across the parts, the frames of its index rising
//!   and apart, and each of them before the first part.

#![no_main]

use libfuzzer_sys::fuzz_target;
use query_log::frame::{self, Body, FOOTER_BYTES, Footer, HEADER_BYTES, Header, Trailer};

fuzz_target!(|data: &[u8]| {
    let Some(start) = data.len().checked_sub(FOOTER_BYTES) else {
        return;
    };
    let mut bytes = [0; FOOTER_BYTES];
    bytes.copy_from_slice(&data[start..]);
    let Ok(footer) = Footer::parse(&bytes) else {
        return;
    };
    let Ok(mut at) = usize::try_from(footer.offset) else {
        return;
    };
    let mut parts = Vec::new();
    for _ in 0..footer.parts {
        let Some(rest) = data.get(at..start) else {
            return;
        };
        let Ok(header) = Header::parse(rest) else {
            return;
        };
        let end = HEADER_BYTES + header.unpacked_len as usize;
        let Some(unpacked) = rest.get(HEADER_BYTES..end) else {
            return;
        };
        match frame::decode_body(&header, unpacked) {
            Ok(Body::TrailerPart(part)) => parts.push(part),
            _ => return,
        }
        at += end;
    }
    let names: usize = parts.iter().map(|part| part.names.len()).sum();
    let Ok(trailer) = Trailer::join(&footer, parts) else {
        return;
    };
    assert_eq!(trailer.names.len(), names);
    assert!(trailer.names.windows(2).all(|pair| pair[0] < pair[1]));
    for pair in trailer.entries.windows(2) {
        assert!(pair[0].number < pair[1].number);
        assert!(pair[0].offset + u64::from(pair[0].length) <= pair[1].offset);
    }
    if let Some(last) = trailer.entries.last() {
        assert!(last.offset + u64::from(last.length) <= footer.offset);
    }
});
