//! [`Reader`]: the reader of the answer to a transfer, one message at a time (RFC 5936 section 2.2,
//! ADR-196).
//!
//! A secondary reads a stream it cannot trust, so the reader checks each message in one fixed
//! order, and gives the records only once the answer is whole. It holds no rule of a zone: a name
//! below a cut, or a CNAME beside other data, passes it. `09-secondary-zone-types.md` compiles the
//! records into a zone and decides what such a zone does there.
//!
//! The order of the checks of [`Reader::read`], for one message:
//!
//! 1. The limits of messages and of octets, before the message is read.
//! 2. A message over 65,535 octets, or one that does not read: `Malformed`.
//! 3. QR 0 or an OPCODE other than 0: `NotAnAnswer`.
//! 4. Another ID: `WrongId`.
//! 5. A code other than NOERROR: `Rcode`.
//! 6. In the mode `Ixfr` over UDP, a message with TC set: `Truncated`. The caller asks again
//!    over TCP. Over TCP the bit means nothing (RFC 5936 section 2.2.1), and is left alone.
//! 7. The question. The first message holds one, the apex in any case, class IN, the type of the
//!    mode. A later one holds none or that one: `Question`.
//! 8. A record in the authority section: `Authority`.
//! 9. No answer record: `FirstNotSoa` in the first message, `Empty` in a later one.
//! 10. For each answer record, in order:
//!     1. The answer ended before it in this message: `AfterEnd`.
//!     2. The first record of the answer is the SOA of the apex, of class IN: `FirstNotSoa`. Every
//!        other record has class IN (`Class`), an owner at the apex or below it (`OutOfZone`), a
//!        type that holds data (`NotData`: not 0, 65535, OPT or 128 to 255, RFC 6895 section 3.1),
//!        and an SOA there is at the apex (`SoaMismatch`).
//!     3. The record counts against the limit of records: `TooLarge`.
//!     4. In the mode `Ixfr`, the record after the first SOA decides the form, and the first row
//!        that matches wins: the first SOA again, equal in full, ends a zone of one SOA; any other
//!        SOA of the apex is `Sequence` (`03-ixfr.md` reads the incremental form there); any other
//!        record begins the whole zone.
//!     5. An SOA of the apex ends the answer where it equals the first in full, owner, class, TTL
//!        and data, and else is `SoaMismatch`. Any other record is kept, or merged into the copy
//!        of it that came first.
//! 11. In the mode `Ixfr`, a first message that holds its SOA alone: `Current` where the serial of
//!     the server is the one of the client or behind it, `OverTcp` over UDP where it is ahead or
//!     2^31 away, and else the next message decides.
//! 12. Over UDP, an answer that its one message did not finish: `Unfinished`.
//!
//! Two records are one where their owner, type, class and data match in canonical form (RFC 4034
//! section 6.2), without the TTL, which is no part of what a record is (RFC 2181 section 5). The
//! first copy stays, in its case and its place, with the lowest TTL of its copies. That rule is for
//! copies of one record alone: the records of one set with other data keep each their own TTL. The
//! one TTL of a set (RFC 2181 section 5.2) is the work of whoever compiles the records into a zone.
//!
//! The AA bit, the TC bit over TCP, and the additional section are left alone (RFC 5936 sections
//! 2 and 2.2.1). `finish` ends a stream that stopped before its end, with `Unfinished`.

use core::fmt;
use std::collections::HashMap;

use crate::message::MAX_MESSAGE_LEN;
use crate::{
    Class, Message, MessageKind, Name, Opcode, ProtoError, Question, RData, Rcode, Record,
    RecordType, is_ahead,
};

/// What the query asked for, which decides the form of the answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    /// An AXFR: SOA, records, the same SOA.
    Axfr,
    /// An IXFR from `serial`, the serial of the client. `datagram` is true where the answer came
    /// over UDP, in one message. The reader finds the form in the answer (RFC 1995 section 4).
    Ixfr { serial: u32, datagram: bool },
}

/// The most that a reader takes. Each bound is inclusive, and counts what arrives: every message
/// whole, every answer record, duplicates and both SOA records included. A caller that takes a
/// zone of `n` records passes at least `n + 1` records, for the closing SOA.
///
/// Memory follows both the records and the octets: a name of two octets on the wire, a pointer,
/// is up to 255 octets once read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    pub records: usize,
    pub messages: usize,
    pub octets: usize,
}

/// The limit of [`Limits`] that an answer passed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Bound {
    Records,
    Messages,
    Octets,
}

impl fmt::Display for Bound {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Records => "records",
            Self::Messages => "messages",
            Self::Octets => "octets",
        })
    }
}

/// Where a reader stands after a message.
#[derive(Debug)]
pub enum Step {
    /// The answer goes on. Read the next message with this reader.
    More(Reader),
    /// The answer is whole.
    Done(Transferred),
}

/// A whole answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Transferred {
    /// The whole zone: the SOA record, and every other record once, in the order its first copy
    /// came, without the closing SOA.
    Whole {
        soa: Record<'static>,
        records: Vec<Record<'static>>,
    },
    /// The server holds the serial of the client, or one behind it: its SOA record alone.
    Current { soa: Record<'static> },
    /// RFC 1995 section 2: an answer over UDP that did not fit, the SOA of the server alone. Ask
    /// again over TCP.
    OverTcp { soa: Record<'static> },
}

/// Why an answer failed. Each variant is a check of the order in the module documentation.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum TransferError {
    #[error("a message of the transfer does not read: {0}")]
    Malformed(ProtoError),
    #[error("a message of the transfer is not the answer to a standard query")]
    NotAnAnswer,
    #[error("a message of the transfer has the ID {got}, and the query had {expected}")]
    WrongId { expected: u16, got: u16 },
    #[error("the transfer ended with the code {0}")]
    Rcode(Rcode),
    #[error("the answer over UDP was truncated; ask again over TCP")]
    Truncated,
    #[error("a message of the transfer holds a question other than the one of the query")]
    Question,
    #[error("a message of the transfer holds a record in its authority section")]
    Authority,
    #[error("the transfer does not begin with the SOA record of its zone")]
    FirstNotSoa,
    #[error("a record of the transfer has the class {0}")]
    Class(Class),
    #[error("a record of the transfer is at {0}, outside its zone")]
    OutOfZone(Name<'static>),
    #[error("a record of the transfer has the type {0}, which holds no data of a zone")]
    NotData(RecordType),
    #[error("an SOA record of the transfer is not the SOA record it began with")]
    SoaMismatch,
    #[error("an IXFR answer takes no form that this reader reads")]
    Sequence,
    #[error("a message after the first of the transfer holds no record")]
    Empty,
    #[error("a record follows the closing SOA record in its message")]
    AfterEnd,
    #[error("the transfer stopped before its closing SOA record")]
    Unfinished,
    #[error("the transfer passed its limit of {0}")]
    TooLarge(Bound),
}

/// The reader of one answer. It exists only while the answer is not whole: [`Reader::read`] gives
/// it back with [`Step::More`], and a finished or failed reader is gone.
#[derive(Debug)]
pub struct Reader {
    id: u16,
    apex: Name<'static>,
    mode: Mode,
    limits: Limits,
    received: Limits,
    state: State,
}

#[derive(Debug)]
enum State {
    /// No record read yet.
    Start,
    /// The mode `Ixfr`, after the first SOA: the next record decides the form.
    Deciding { soa: Record<'static>, serial: u32 },
    /// The form of AXFR: records until the SOA again.
    Whole(Box<Whole>),
}

#[derive(Debug)]
struct Whole {
    soa: Record<'static>,
    records: Vec<Record<'static>>,
    /// The place in `records` of each record, by its [`identity`].
    kept: HashMap<Box<[u8]>, usize>,
}

impl Reader {
    /// A reader of the answer to the query `id` for the zone at `apex`.
    pub fn new(id: u16, apex: Name<'static>, mode: Mode, limits: Limits) -> Self {
        Self {
            id,
            apex,
            mode,
            limits,
            received: Limits {
                records: 0,
                messages: 0,
                octets: 0,
            },
            state: State::Start,
        }
    }

    /// Read the next message of the answer, in the order of the module documentation.
    pub fn read(mut self, message: &[u8]) -> Result<Step, TransferError> {
        self.received.messages = counted(
            self.received.messages,
            1,
            self.limits.messages,
            Bound::Messages,
        )?;
        self.received.octets = counted(
            self.received.octets,
            message.len(),
            self.limits.octets,
            Bound::Octets,
        )?;
        if message.len() > MAX_MESSAGE_LEN {
            return Err(TransferError::Malformed(ProtoError::MessageTooLong {
                len: message.len(),
            }));
        }
        let parsed = Message::parse(message).map_err(TransferError::Malformed)?;
        if parsed.flags.kind() != MessageKind::Response || parsed.flags.opcode() != Opcode::QUERY {
            return Err(TransferError::NotAnAnswer);
        }
        if parsed.id != self.id {
            return Err(TransferError::WrongId {
                expected: self.id,
                got: parsed.id,
            });
        }
        if parsed.rcode() != Rcode::NOERROR {
            return Err(TransferError::Rcode(parsed.rcode()));
        }
        let datagram = matches!(self.mode, Mode::Ixfr { datagram: true, .. });
        if datagram && parsed.flags.truncated() {
            return Err(TransferError::Truncated);
        }
        let first = matches!(self.state, State::Start);
        if !self.holds_question(&parsed.questions, first) {
            return Err(TransferError::Question);
        }
        if !parsed.authorities.is_empty() {
            return Err(TransferError::Authority);
        }
        if parsed.answers.is_empty() {
            return Err(if first {
                TransferError::FirstNotSoa
            } else {
                TransferError::Empty
            });
        }

        let mut ended = false;
        for record in parsed.answers {
            if ended {
                return Err(TransferError::AfterEnd);
            }
            self.check_shape(&record)?;
            self.received.records = counted(
                self.received.records,
                1,
                self.limits.records,
                Bound::Records,
            )?;
            ended = self.take(record)?;
        }
        match (ended, self.state) {
            (true, State::Whole(whole)) => Ok(Step::Done(Transferred::Whole {
                soa: whole.soa,
                records: whole.records,
            })),
            (false, State::Deciding { soa, serial }) if first => {
                let Mode::Ixfr { serial: client, .. } = self.mode else {
                    return Err(TransferError::Sequence);
                };
                if serial == client || is_ahead(client, serial) {
                    Ok(Step::Done(Transferred::Current { soa }))
                } else if datagram {
                    Ok(Step::Done(Transferred::OverTcp { soa }))
                } else {
                    self.state = State::Deciding { soa, serial };
                    Ok(Step::More(self))
                }
            }
            (_, _) if datagram => Err(TransferError::Unfinished),
            (_, state) => {
                self.state = state;
                Ok(Step::More(self))
            }
        }
    }

    /// The end of the stream, where the transport has no more messages. A reader exists only while
    /// its answer is not whole, so this is always `Unfinished`.
    pub fn finish(self) -> TransferError {
        TransferError::Unfinished
    }

    /// Whether `questions` is the question section that a message of this answer may hold.
    fn holds_question(&self, questions: &[Question<'_>], first: bool) -> bool {
        let qtype = match self.mode {
            Mode::Axfr => RecordType::AXFR,
            Mode::Ixfr { .. } => RecordType::IXFR,
        };
        match questions {
            [question] => {
                question.name == self.apex
                    && question.qclass == Class::IN
                    && question.qtype == qtype
            }
            [] => !first,
            _ => false,
        }
    }

    /// Check 10.2 of the order: the first record is the SOA of the apex, and every other record
    /// sits in the zone with class IN and a type that holds data, and an SOA only at the apex.
    fn check_shape(&self, record: &Record<'_>) -> Result<(), TransferError> {
        let soa = record.record_type() == RecordType::SOA;
        if matches!(self.state, State::Start) {
            return match soa && record.name == self.apex && record.class == Class::IN {
                true => Ok(()),
                false => Err(TransferError::FirstNotSoa),
            };
        }
        if record.class != Class::IN {
            return Err(TransferError::Class(record.class));
        }
        if !record.name.is_subdomain_of(&self.apex) {
            return Err(TransferError::OutOfZone(record.name.clone().into_owned()));
        }
        if !record.record_type().is_data() {
            return Err(TransferError::NotData(record.record_type()));
        }
        if soa && record.name != self.apex {
            return Err(TransferError::SoaMismatch);
        }
        Ok(())
    }

    /// Checks 10.4 and 10.5 of the order: take a record that passed its shape. True where it ends
    /// the answer. On an error the state does not matter, because the reader is gone.
    fn take(&mut self, record: Record<'_>) -> Result<bool, TransferError> {
        match core::mem::replace(&mut self.state, State::Start) {
            State::Start => {
                self.state = match (self.mode, &record.rdata) {
                    (Mode::Ixfr { .. }, RData::Soa(data)) => State::Deciding {
                        serial: data.serial,
                        soa: record.into_owned(),
                    },
                    _ => State::Whole(Box::new(Whole::new(record.into_owned()))),
                };
                Ok(false)
            }
            State::Deciding { soa, .. } => {
                let ends = record == soa;
                if !ends && record.record_type() == RecordType::SOA {
                    return Err(TransferError::Sequence);
                }
                let mut whole = Whole::new(soa);
                if !ends {
                    whole.keep(record);
                }
                self.state = State::Whole(Box::new(whole));
                Ok(ends)
            }
            State::Whole(mut whole) => {
                let ends = if record.record_type() != RecordType::SOA {
                    whole.keep(record);
                    false
                } else if record == whole.soa {
                    true
                } else {
                    return Err(TransferError::SoaMismatch);
                };
                self.state = State::Whole(whole);
                Ok(ends)
            }
        }
    }
}

impl Whole {
    fn new(soa: Record<'static>) -> Self {
        Self {
            soa,
            records: Vec::new(),
            kept: HashMap::new(),
        }
    }

    /// Keep `record`, or lower the TTL of its first copy to the lower of the two.
    fn keep(&mut self, record: Record<'_>) {
        let key = identity(&record);
        match self.kept.get(&key).and_then(|&at| self.records.get_mut(at)) {
            Some(first) => first.ttl = first.ttl.min(record.ttl),
            None => {
                self.kept.insert(key, self.records.len());
                self.records.push(record.into_owned());
            }
        }
    }
}

/// What makes two records one: the owner in lowercase, the type, the class, and the data in
/// canonical form, each in full, without the TTL. Data whose canonical form does not write, which a
/// record that read never holds, keeps its bytes in full: two copies of it are still one, and no
/// record is lost to the fallback.
fn identity(record: &Record<'_>) -> Box<[u8]> {
    let mut key = Vec::with_capacity(record.wire_len());
    record.name.write_canonical(&mut key);
    key.extend_from_slice(&record.record_type().value().to_be_bytes());
    key.extend_from_slice(&record.class.value().to_be_bytes());
    let at = key.len();
    if record.rdata.write_canonical(&mut key).is_err() {
        key.truncate(at);
        record.rdata.write(&mut key);
    }
    key.into_boxed_slice()
}

/// `received` and `incoming` more, where that stays inside `limit`. `received` never passes
/// `limit`, so the sum cannot overflow.
fn counted(
    received: usize,
    incoming: usize,
    limit: usize,
    bound: Bound,
) -> Result<usize, TransferError> {
    if incoming > limit.saturating_sub(received) {
        return Err(TransferError::TooLarge(bound));
    }
    Ok(received + incoming)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests;
