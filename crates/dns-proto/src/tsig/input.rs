//! The octets that the MAC of a TSIG record covers (RFC 8945 sections 4.3 and 5.3.1), fed in order
//! to a sink, as an HMAC takes them: one stream with no separator between its parts.
//!
//! Each function takes the message that the record signs without the record: the message before a
//! signer appends it, or [`super::without`] of a message that a receiver got. Its header goes in with
//! the ID replaced by Original ID of the record (section 4.3.2), so a forwarded update with a new
//! ID still checks. Each name of the variables goes in canonical form: in full, every ASCII letter
//! in lower case (RFC 4034 section 6.2).
//!
//! | Message                                    | The input                                                       |
//! | ------------------------------------------ | --------------------------------------------------------------- |
//! | A request                                  | [`request_input`]: the message, the TSIG variables              |
//! | An answer, or the first message of a stream | [`answer_input`]: the request MAC, the message, the variables   |
//! | A later message of a stream                | [`prior_mac_input`], each unsigned message since it whole, then [`later_input`]: the message and the TSIG timers |
//!
//! Each function checks its inputs before it feeds an octet, so a refusal feeds nothing.

use super::{Tsig, wire};
use crate::{Class, Header, Name, ProtoError};

/// The input of the MAC of a request: the message, then the TSIG variables (RFC 8945 section
/// 5.1).
pub fn request_input(
    message: &[u8],
    record: &Tsig<'_>,
    mut feed: impl FnMut(&[u8]),
) -> Result<(), ProtoError> {
    check_message(message)?;
    let other_len = other_len(record)?;
    message_octets(message, record, &mut feed);
    variables(record, other_len, &mut feed);
    Ok(())
}

/// The input of the MAC of an answer, and of the first message of a stream: the request MAC, then
/// as [`request_input`] (RFC 8945 sections 4.3.1 and 5.3). `request_mac` is the MAC of the request
/// exactly as it came, so a truncated MAC goes in truncated.
pub fn answer_input(
    request_mac: &[u8],
    message: &[u8],
    record: &Tsig<'_>,
    mut feed: impl FnMut(&[u8]),
) -> Result<(), ProtoError> {
    let mac_size = mac_size(request_mac)?;
    check_message(message)?;
    let other_len = other_len(record)?;
    feed(&mac_size.to_be_bytes());
    feed(request_mac);
    message_octets(message, record, &mut feed);
    variables(record, other_len, &mut feed);
    Ok(())
}

/// The first part of the input of a later message of a stream: the prior MAC, the MAC of the last
/// message that carried a TSIG record, as its MAC Size then its octets (RFC 8945 section 5.3.1).
/// Each message with no TSIG record since that one follows, whole, then [`later_input`].
pub fn prior_mac_input(prior_mac: &[u8], mut feed: impl FnMut(&[u8])) -> Result<(), ProtoError> {
    let mac_size = mac_size(prior_mac)?;
    feed(&mac_size.to_be_bytes());
    feed(prior_mac);
    Ok(())
}

/// The last part of the input of a later message of a stream: the message, then the TSIG timers,
/// Time Signed and Fudge, and no other variable (RFC 8945 section 5.3.1).
pub fn later_input(
    message: &[u8],
    record: &Tsig<'_>,
    mut feed: impl FnMut(&[u8]),
) -> Result<(), ProtoError> {
    check_message(message)?;
    message_octets(message, record, &mut feed);
    timers(record, &mut feed);
    Ok(())
}

fn check_message(message: &[u8]) -> Result<(), ProtoError> {
    if message.len() < Header::LEN {
        return Err(ProtoError::UnexpectedEnd {
            offset: 0,
            needed: Header::LEN,
            available: message.len(),
        });
    }
    Ok(())
}

fn mac_size(mac: &[u8]) -> Result<u16, ProtoError> {
    u16::try_from(mac.len()).map_err(|_| ProtoError::RdataTooLong { len: mac.len() })
}

fn other_len(record: &Tsig<'_>) -> Result<u16, ProtoError> {
    u16::try_from(record.other_data.len()).map_err(|_| ProtoError::RdataTooLong {
        len: record.rdata_len(),
    })
}

/// The message with Original ID in place of its ID. `message` holds a header.
fn message_octets(message: &[u8], record: &Tsig<'_>, feed: &mut impl FnMut(&[u8])) {
    feed(&record.original_id.to_be_bytes());
    feed(message.get(wire::ID.end..).unwrap_or_default());
}

/// The TSIG variables (RFC 8945 section 4.3.3): the key name, the class ANY, the TTL 0, the
/// algorithm name, Time Signed, Fudge, Error, Other Len and Other Data. Not RDLENGTH, MAC Size, the
/// MAC or Original ID.
fn variables(record: &Tsig<'_>, other_len: u16, feed: &mut impl FnMut(&[u8])) {
    canonical(&record.name, feed);
    feed(&Class::ANY.value().to_be_bytes());
    feed(&0u32.to_be_bytes());
    canonical(&record.algorithm, feed);
    timers(record, feed);
    feed(&record.error.value().to_be_bytes());
    feed(&other_len.to_be_bytes());
    feed(&record.other_data);
}

/// The TSIG timers (RFC 8945 section 4.3.3.1): Time Signed, 48 bits, then Fudge.
fn timers(record: &Tsig<'_>, feed: &mut impl FnMut(&[u8])) {
    feed(&record.time_signed.to_be_bytes()[8 - wire::TIME..]);
    feed(&record.fudge.to_be_bytes());
}

/// `name` in canonical form, folded on the stack: a name holds at most 255 octets.
fn canonical(name: &Name<'_>, feed: &mut impl FnMut(&[u8])) {
    let mut folded = [0u8; Name::MAX_WIRE];
    let wire = name.wire();
    let len = wire.len().min(folded.len());
    for (to, from) in folded.iter_mut().zip(wire) {
        *to = from.to_ascii_lowercase();
    }
    feed(&folded[..len]);
}
