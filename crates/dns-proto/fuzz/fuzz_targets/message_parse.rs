//! Fuzz whole-message parsing, the outermost entry point.
//!
//! This is the target that matters most: it is the exact call the UDP and TCP
//! transports will make on bytes straight off the network. Everything the other
//! targets cover is reachable from here, but only here in the combination a real
//! attacker controls - counts, section boundaries, and compression together.

#![no_main]

use dns_proto::Message;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Ok(message) = Message::parse(data) else {
        return;
    };

    // A message we parsed must be writable, with two legitimate exceptions.
    // Both come from the same fact: the writer emits some names in full that the
    // sender compressed, so a record can be larger going out than coming in.
    //
    // - `MessageTooLong`: the whole message leaves the 65535 byte limit. A
    //   pointer inside an SRV payload is the clear case, because we must write
    //   that name in full.
    // - `RdataTooLong`: one payload leaves the 65535 byte RDLENGTH field. A SIG
    //   record whose signer name arrived compressed can do this, because we
    //   write that name in full and the signature already fills the record.
    //
    // Accepting any error here would hide a real regression, so both exceptions
    // are named rather than waved through.
    let mut written = Vec::new();
    match message.write(&mut written) {
        Ok(()) => {}
        Err(dns_proto::ProtoError::MessageTooLong { .. }) => return,
        Err(dns_proto::ProtoError::RdataTooLong { .. }) => return,
        Err(other) => panic!("a parsed message must be writable, got {other:?}"),
    }

    let reparsed = Message::parse(&written).expect("a message we wrote must parse");
    assert_eq!(reparsed, message, "message round trip changed the value");

    // Writing derives the counts, so the second pass must be byte-stable even
    // though the first may differ from the input when names were compressed.
    let mut again = Vec::new();
    reparsed.write(&mut again).expect("rewriting must succeed");
    assert_eq!(again, written, "writing is not idempotent");
});
