//! The check of each message of an answer over DoQ, before its TSIG record and before the reader
//! of a transfer (RFC 9250 sections 4.2.1, 4.3.3 and 5.5.2): its ID is 0, and its OPT record
//! carries no option of TCP keepalive. A message that breaks either rule is a protocol error,
//! which closes the connection with `DOQ_PROTOCOL_ERROR`.

use dns_proto::{Header, Message};

/// The code of the option of TCP keepalive (RFC 7828), which DoQ forbids.
const TCP_KEEPALIVE: u16 = 11;

/// Why a message over DoQ breaks the protocol, in fixed words, or `Ok` where it keeps it. A message
/// that does not read otherwise goes on to the reader, which says why.
pub(crate) fn check(message: &[u8]) -> Result<(), &'static str> {
    match Header::parse(message) {
        Ok(header) if header.id != 0 => return Err("a message with an ID other than 0"),
        Ok(_) => {}
        Err(_) => return Err("a message too short for its header"),
    }
    let keepalive = Message::parse(message).ok().is_some_and(|message| {
        message
            .edns
            .as_ref()
            .is_some_and(|edns| edns.options().any(|(code, _)| code == TCP_KEEPALIVE))
    });
    match keepalive {
        true => Err("a message with the option edns-tcp-keepalive"),
        false => Ok(()),
    }
}
