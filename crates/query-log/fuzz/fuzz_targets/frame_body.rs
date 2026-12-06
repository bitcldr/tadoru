//! Fuzz the decoder of the body of a frame, with no CRC and no zstd: a header of version 1, then
//! the unpacked body, and never a panic.
//!
//! A CRC and a frame of zstd stand in front of every body in a file, so a fuzzer that mutates a
//! whole frame seldom reaches the body. This target hands the body over as it is unpacked, so each
//! rule of the table of streams, of the dictionaries, of the codes and of the ranges of the header
//! meets its inputs.
//!
//! What it holds the decoder to:
//!
//! - It answers, for every input: a body or a refusal that names its rule.
//! - A body that it took writes as a frame, and the frame reads back to the same body. Only a body
//!   past a bound of the frame can fail to write.
//! - The dictionary of clients that a read takes before the rows decode answers for every input,
//!   and for a body of rows that decoded it holds the client of each row.

#![no_main]

use libfuzzer_sys::fuzz_target;
use query_log::frame::{self, Before, Body, HEADER_BYTES, Header, Read, Refusal, Unwritable};

fuzz_target!(|data: &[u8]| {
    let Ok(header) = Header::parse(data) else {
        return;
    };
    let Some(unpacked) = data.get(HEADER_BYTES..) else {
        return;
    };
    let clients = frame::clients_of(&header, unpacked);
    let Ok(body) = frame::decode_body(&header, unpacked) else {
        return;
    };
    if let Body::Rows(rows) = &body {
        let clients = clients.expect("the clients of rows that decoded read");
        for client in rows.iter().filter_map(|row| row.client) {
            assert!(
                clients.contains(&client),
                "{client:?} is not in the dictionary"
            );
        }
    }
    let frame = match frame::write(header.number, &body) {
        Ok(frame) => frame,
        Err(Unwritable::Refused(Refusal::UnpackedLength(_) | Refusal::BodyLength(_))) => return,
        Err(error) => panic!("a body that decoded does not write: {error}"),
    };
    let mut again = Vec::new();
    match frame::read(&frame, 0, Before::default(), &mut again) {
        Ok(Read::Valid { body: back, .. }) => assert_eq!(back, body),
        other => panic!("a frame that write gave does not read: {other:?}"),
    }
});
