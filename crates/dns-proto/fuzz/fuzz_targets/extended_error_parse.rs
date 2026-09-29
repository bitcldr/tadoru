//! Fuzz the Extended DNS Error option (RFC 8914 section 2).
//!
//! The option arrives in any reply from an upstream, so its reader is network input. A value that
//! reads must write back to exactly the bytes it came from, because the reader keeps every byte:
//! the code, and the text up to the length, a NUL at its end included. The same bytes inside an
//! OPT record read through `Edns::extended_errors` as they read alone.

#![no_main]

use dns_proto::{ExtendedError, MAX_MESSAGE_LEN, Message};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let alone = ExtendedError::parse(data);
    if let Ok(error) = &alone {
        assert_eq!(
            error.to_value(),
            data,
            "an option that reads writes back unchanged"
        );
        let again = ExtendedError::parse(data).expect("an option we wrote must read");
        assert_eq!(&again, error);
    }

    // A response with one OPT record, whose one option is the input: a header, the OPT record
    // with no RDATA, and the option header. An input too long for one message is not tried.
    const AROUND: usize = 12 + 11 + 4;
    if data.len() > MAX_MESSAGE_LEN - AROUND {
        return;
    }
    let Ok(len) = u16::try_from(data.len()) else {
        return;
    };
    let Some(rdlength) = len.checked_add(4) else {
        return;
    };
    let mut message = vec![0x12, 0x34, 0x81, 0x80, 0, 0, 0, 0, 0, 0, 0, 1];
    message.extend_from_slice(&[0, 0, 41, 0x04, 0xd0, 0, 0, 0, 0]);
    message.extend_from_slice(&rdlength.to_be_bytes());
    message.extend_from_slice(&[0, 15]);
    message.extend_from_slice(&len.to_be_bytes());
    message.extend_from_slice(data);
    let parsed = Message::parse(&message)
        .expect("an option of code 15 whose value does not read leaves the message readable");
    let edns = parsed.edns.expect("the OPT record is there");
    let read: Vec<_> = edns.extended_errors().collect();
    assert_eq!(read, [alone], "the option reads the same inside a message");
});
