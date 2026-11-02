//! NOTIFY (RFC 1996): the request that a primary sends to tell a secondary that a zone changed,
//! the check of its reply, and the reader of a request.
//!
//! [`Notify`] is the request that this server writes, and [`Notify::check_reply`] holds a reply to
//! it to the profile of RFC 1996 section 4.7. [`Received`] reads a request that this server gets,
//! and holds it to the profile of section 4.5. The round, its socket and its retries belong to
//! `resolver`, the plan of the rounds to `tadoru`, and the answer to a request to `pipeline`. No IO
//! here, as in the rest of the crate (`docs/12-zone-replication/04-notify.md`).
//!
//! The order of the checks of [`Notify::check_reply`]:
//!
//! 1. The header and the question section read. Else `Malformed`.
//! 2. QR is 1, else `NotAReply`, and OPCODE is 4, else `Opcode`.
//! 3. The ID is the ID of the request. Else `Id`.
//! 4. TC, RD, RA and Z are 0, there is no OPT record, and AA is 1 where the code is NOERROR. Else
//!    `Profile`. The request carries no OPT record, so its reply must carry none (RFC 6891 section
//!    7), and the code of a reply is the four bits of its header. The check walks the records after
//!    the question only to find an OPT record, in any section. The first record that does not read
//!    ends the walk, and the reply keeps the code of its header. An error reply, such as the
//!    NOTIMP of section 3.12, comes from a server that does not serve the zone, so its AA is not
//!    checked. AD and CD are not read.
//! 5. One question, the apex in any case, type SOA, class IN, whatever the code. A reply with no
//!    question cannot show that it answers this request (section 3.6). Else `Question`.
//! 6. The answer, authority and additional sections are not read past that walk. A damaged record
//!    there does not fail a reply that matches (RFC 1996 sections 3.3 and 3.9).

#[cfg(any(test, fuzzing))]
pub(crate) mod fuzzing;
mod received;

pub use received::Received;

use crate::message::MAX_MESSAGE_LEN;
use crate::{
    Class, Flags, Header, Message, MessageKind, Name, Opcode, ProtoError, Question, Rcode, Record,
    RecordType,
};

/// The most octets of a request: every receiver takes a message of this size without EDNS.
pub const NOTIFY_LIMIT: usize = 512;

/// Why a NOTIFY message, a request or a reply, failed. Each variant is a check of the order of the
/// module documentation.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum NotifyError {
    #[error("a NOTIFY message does not read: {0}")]
    Malformed(ProtoError),
    #[error("a NOTIFY request is a response")]
    NotARequest,
    #[error("a reply to a NOTIFY is not a response")]
    NotAReply,
    #[error("a NOTIFY message has the opcode {0}")]
    Opcode(Opcode),
    #[error(
        "a NOTIFY message is outside the profile of RFC 1996: a header bit, its code, or an OPT \
         record in a reply"
    )]
    Profile,
    #[error("a reply to a NOTIFY has the ID {got}, and the request had {expected}")]
    Id { expected: u16, got: u16 },
    #[error("a NOTIFY message does not hold one question of type SOA and class IN at its zone")]
    Question,
}

/// A NOTIFY request that this server sends: its ID, the apex of its zone, and its octets.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Notify {
    id: u16,
    apex: Name<'static>,
    wire: Vec<u8>,
}

impl Notify {
    /// The NOTIFY of the zone at `apex`, with `soa` in the answer section where the whole message
    /// fits in [`NOTIFY_LIMIT`] octets less `room`.
    ///
    /// The header is QR 0, OPCODE 4 and AA 1, with every other bit and the code 0: the flags word
    /// `0x2400`. The question is the apex as the caller writes it, type SOA, class IN. The question
    /// and the SOA share one table of compression. There is no OPT record, and nothing in the
    /// authority or additional sections (RFC 1996 section 3.9). `room` is the seam of TSIG: the
    /// octets that `05-tsig.md` keeps for its record.
    ///
    /// The answer section is empty where `soa` is `None`, where the message with it passes the
    /// limit, and where it is no record that a reader takes as the hint: an SOA of class IN at the
    /// apex, in any case.
    pub fn new(id: u16, apex: &Name<'_>, soa: Option<&Record<'_>>, room: usize) -> Self {
        let question = Question {
            name: apex.clone().into_owned(),
            qtype: RecordType::SOA,
            qclass: Class::IN,
        };
        let flags = Flags::query(Opcode::NOTIFY).with_authoritative(true);
        let limit = NOTIFY_LIMIT.saturating_sub(room);
        let hinted = soa
            .filter(|record| {
                record.record_type() == RecordType::SOA
                    && record.class == Class::IN
                    && record.name == *apex
            })
            .and_then(|record| {
                let mut message = Message::query(id, Opcode::NOTIFY, question.clone());
                message.flags = flags;
                message.answers.push(record.clone());
                let mut wire = Vec::new();
                message.write(&mut wire).ok()?;
                (wire.len() <= limit).then_some(wire)
            });
        let wire = hinted.unwrap_or_else(|| bare(id, flags, &question));
        Self {
            id,
            apex: question.name,
            wire,
        }
    }

    pub fn id(&self) -> u16 {
        self.id
    }

    pub fn wire(&self) -> &[u8] {
        &self.wire
    }

    /// The code of `reply`, where it is the reply to this request, in the order of the module
    /// documentation.
    pub fn check_reply(&self, reply: &[u8]) -> Result<Rcode, NotifyError> {
        if reply.len() > MAX_MESSAGE_LEN {
            return Err(NotifyError::Malformed(ProtoError::MessageTooLong {
                len: reply.len(),
            }));
        }
        let header = Header::parse(reply).map_err(NotifyError::Malformed)?;
        let mut at = Header::LEN;
        let mut first = None;
        for _ in 0..header.qdcount() {
            let (question, next) = Question::parse(reply, at).map_err(NotifyError::Malformed)?;
            first.get_or_insert(question);
            at = next;
        }

        let flags = header.flags;
        if flags.kind() != MessageKind::Response {
            return Err(NotifyError::NotAReply);
        }
        if flags.opcode() != Opcode::NOTIFY {
            return Err(NotifyError::Opcode(flags.opcode()));
        }
        if header.id != self.id {
            return Err(NotifyError::Id {
                expected: self.id,
                got: header.id,
            });
        }
        let records = usize::from(header.ancount())
            + usize::from(header.nscount())
            + usize::from(header.arcount());
        let rcode = Rcode::from_parts(flags.rcode_low4(), 0);
        if stray_bits(flags, reply)
            || holds_opt(reply, at, records)
            || (rcode == Rcode::NOERROR && !flags.authoritative())
        {
            return Err(NotifyError::Profile);
        }
        match first {
            Some(question) if header.qdcount() == 1 && self.asks(&question) => Ok(rcode),
            _ => Err(NotifyError::Question),
        }
    }

    /// Whether `question` is the question of this request: the apex in any case, SOA, IN.
    fn asks(&self, question: &Question<'_>) -> bool {
        question.name == self.apex
            && question.qtype == RecordType::SOA
            && question.qclass == Class::IN
    }
}

/// A request with its question alone. Written by hand, so it cannot fail.
fn bare(id: u16, flags: Flags, question: &Question<'_>) -> Vec<u8> {
    let mut header = Header::from_parts(id, flags);
    header.set_counts(1, 0, 0, 0);
    let mut wire = Vec::with_capacity(Header::LEN + question.wire_len());
    header.write(&mut wire);
    question.write(&mut wire);
    wire
}

/// Whether one of the `count` records from `at` on is an OPT record. The walk reads the owner, the
/// fixed fields and the data length of each record alone, and never its data. It ends at the
/// first record that does not read, because RFC 1996 sections 3.3 and 3.9 give the sections after
/// the question no use, so a damaged record there must not fail a reply that matches. Each record
/// takes at least 11 octets, so the walk ends within the length of `message`.
fn holds_opt(message: &[u8], mut at: usize, count: usize) -> bool {
    for _ in 0..count {
        let Ok((_, after)) = Name::parse(message, at) else {
            return false;
        };
        let Some(&[type_high, type_low, _, _, _, _, _, _, len_high, len_low]) =
            message.get(after..after + 10)
        else {
            return false;
        };
        let end = after + 10 + usize::from(u16::from_be_bytes([len_high, len_low]));
        if end > message.len() {
            return false;
        }
        if RecordType::new(u16::from_be_bytes([type_high, type_low])) == RecordType::OPT {
            return true;
        }
        at = end;
    }
    false
}

/// Whether TC, RD, RA or Z is set: the bits that RFC 1996 leaves clear in a request (section 4.5)
/// and in its reply (section 4.7). Z is read from the octets of `message`, whose header has read,
/// because [`Flags`] clears it.
fn stray_bits(flags: Flags, message: &[u8]) -> bool {
    let reserved = match message.get(2..4) {
        Some(&[high, low]) => Flags::reserved_on_wire(u16::from_be_bytes([high, low])),
        _ => false,
    };
    flags.truncated() || flags.recursion_desired() || flags.recursion_available() || reserved
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests;
