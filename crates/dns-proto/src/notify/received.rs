//! [`Received`]: the reader of a NOTIFY request that this server gets (RFC 1996 sections 3.7 to
//! 3.9 and 4.5).
//!
//! The pipeline answers a request, and judges its sender and its zone. This reader holds the
//! request to its profile alone, in this order:
//!
//! 1. The message reads whole. Else `Malformed`.
//! 2. QR is 0. A response is `NotARequest`.
//! 3. OPCODE is 4. Else `Opcode`.
//! 4. AA is 1, TC, RD, RA and Z are 0, and the code is NOERROR. Else `Profile`: section 3.2 asks a
//!    reader to ignore such a message, and section 4.5 gives a request AA and NOERROR. AD and CD
//!    are read as 0, because they came after RFC 1996.
//! 5. Exactly one question, of type SOA and class IN. Else `Question`.
//! 6. The answer section is the hint. Where it holds exactly one record, an SOA of class IN at the
//!    apex in any case, [`Received::serial`] gives its serial. An SOA of another class is no SOA of
//!    the zone that the question names. Any other answer section gives no hint, and the
//!    request still reads (section 3.7).
//! 7. The authority section is not read (section 3.9). Of the additional section, an OPT record
//!    reads as in any query, and a TSIG record sets [`Received::signed`], which nothing outside the
//!    tests and the fuzz target reads. The rest is not read.

use crate::message::MAX_MESSAGE_LEN;
use crate::notify::{NotifyError, stray_bits};
use crate::{
    Class, Edns, Message, MessageKind, Name, Opcode, ProtoError, RData, Rcode, RecordType, Serial,
};

/// A NOTIFY request that this server got: its ID, its apex, the serial of its hint, its OPT record,
/// and whether it carries a TSIG record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Received {
    id: u16,
    apex: Name<'static>,
    serial: Option<Serial>,
    edns: Option<Edns<'static>>,
    signed: bool,
}

impl Received {
    /// Read `message` as a request, in the order of the module documentation.
    pub fn read(message: &[u8]) -> Result<Self, NotifyError> {
        if message.len() > MAX_MESSAGE_LEN {
            return Err(NotifyError::Malformed(ProtoError::MessageTooLong {
                len: message.len(),
            }));
        }
        let parsed = Message::parse(message).map_err(NotifyError::Malformed)?;
        let flags = parsed.flags;
        if flags.kind() != MessageKind::Query {
            return Err(NotifyError::NotARequest);
        }
        if flags.opcode() != Opcode::NOTIFY {
            return Err(NotifyError::Opcode(flags.opcode()));
        }
        if !flags.authoritative() || stray_bits(flags, message) || parsed.rcode() != Rcode::NOERROR
        {
            return Err(NotifyError::Profile);
        }
        let [question] = parsed.questions.as_slice() else {
            return Err(NotifyError::Question);
        };
        if question.qtype != RecordType::SOA || question.qclass != Class::IN {
            return Err(NotifyError::Question);
        }
        let serial = match parsed.answers.as_slice() {
            [record] if record.name == question.name && record.class == question.qclass => {
                match &record.rdata {
                    RData::Soa(soa) => Some(soa.serial),
                    _ => None,
                }
            }
            _ => None,
        };
        let signed = parsed
            .additionals
            .iter()
            .any(|record| record.record_type() == RecordType::TSIG);
        Ok(Self {
            id: parsed.id,
            apex: question.name.clone().into_owned(),
            serial,
            edns: parsed.edns.map(Edns::into_owned),
            signed,
        })
    }

    pub fn id(&self) -> u16 {
        self.id
    }

    /// The name of the question, in the case of the request.
    pub fn apex(&self) -> &Name<'static> {
        &self.apex
    }

    /// The serial of the SOA in the answer section, where it holds exactly one SOA of class IN at
    /// the apex.
    /// An unsecure hint (RFC 1996 section 3.7): it never changes data or timers (section 3.8).
    pub fn serial(&self) -> Option<Serial> {
        self.serial
    }

    pub fn edns(&self) -> Option<&Edns<'static>> {
        self.edns.as_ref()
    }

    /// Whether the additional section holds a TSIG record. Nothing outside the tests and the fuzz
    /// target reads it.
    pub fn signed(&self) -> bool {
        self.signed
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests;
