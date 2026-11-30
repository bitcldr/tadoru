//! [`Reader`]: the reader of the answer to a transfer, one message at a time (RFC 5936 section
//! 2.2).
//!
//! A secondary reads a stream it cannot trust, so the reader checks each message in one fixed
//! order, and gives the records only once the answer is whole. It holds no rule of a zone: a name
//! below a cut, or a CNAME beside other data, passes it. The secondary zone code compiles the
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
//! 9. No answer record: `FirstNotSoa` in the first message, `Empty` in a later one. A reader of
//!    a padded stream ([`Reader::padded`]) takes a later one, and it changes nothing but the counts
//!    of check 1 (RFC 9103 sections 7.9.1 and 7.10.3). The OPT record with the padding option of
//!    such a message is in its additional section, which the reader leaves alone in every message.
//! 10. For each answer record, in order:
//!     1. The answer ended before it in this message: `AfterEnd`.
//!     2. The first record of the answer is the SOA of the apex, of class IN: `FirstNotSoa`. Every
//!        other record has class IN (`Class`), an owner at the apex or below it (`OutOfZone`), a
//!        type that holds data (`NotData`: not 0, 65535, OPT or 128 to 255, RFC 6895 section 3.1),
//!        and an SOA there is at the apex (`SoaMismatch`).
//!     3. The record counts against the limit of records: `TooLarge`.
//!     4. In the mode `Ixfr`, the record after the first SOA decides the form, and the first row
//!        that matches wins. Z is the serial of the first SOA, and C the serial of the client:
//!        1. The first SOA again, equal in full, ends a zone of one SOA.
//!        2. An SOA of the apex at C begins the incremental form where Z is ahead of C, and is
//!           `SerialOrder` where it is not.
//!        3. Any other SOA of the apex is `Sequence`.
//!        4. Any other record begins the whole zone.
//!     5. In the form of AXFR, an SOA of the apex ends the answer where it equals the first in
//!        full, and else is `SoaMismatch`. Any other record is kept, or merged into the copy of it
//!        that came first.
//!     6. In the incremental form, every SOA of the apex ends a part of a difference:
//!        1. The SOA after the deleted records is the newer SOA. It is ahead of the older SOA and
//!           not past Z, or `SerialOrder`. At Z it equals the first SOA in full, or `SoaMismatch`.
//!        2. The SOA after the added records of a difference below Z begins the next difference,
//!           and equals the newer SOA before it in full, or `Sequence`.
//!        3. The SOA after the added records of the difference at Z ends the answer, and equals
//!           the first SOA in full, or `SoaMismatch`.
//!
//!        Any other record is kept in the list of its part, or merged into the copy of it that
//!        came first there.
//! 11. In the mode `Ixfr`, a first message that holds its SOA alone: `Current` where the serial of
//!     the server is the one of the client or behind it, `OverTcp` over UDP where it is ahead or
//!     2^31 away, and else the next message decides.
//! 12. Over UDP, an answer that its one message did not finish: `Unfinished`.
//!
//! Two SOA records are equal in full where their class, TTL and data are the same octets, every
//! name of the data in its case. The owner is the apex, in any case. `Record ==` folds the case of
//! the names of the data, so it does not decide there.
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
use crate::transfer::{Difference, identity, same_in_full};
use crate::{
    Class, Message, MessageKind, Name, Opcode, ProtoError, Question, RData, Rcode, Record,
    RecordType, Serial,
};

/// What the query asked for, which decides the form of the answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    /// An AXFR: SOA, records, the same SOA.
    Axfr,
    /// An IXFR from `serial`, the serial of the client. `datagram` is true where the answer came
    /// over UDP, in one message. The reader finds the form in the answer (RFC 1995 section 4).
    Ixfr { serial: Serial, datagram: bool },
}

/// The most that a reader takes. Each bound is inclusive, and counts what arrives: every message
/// whole, every answer record, duplicates and both SOA records included. A caller that takes a
/// zone of `n` records passes at least `n + 1` records, for the closing SOA. An incremental
/// answer counts its two SOA records and the two of each difference.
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
    /// The changes since the serial of the client, oldest first (RFC 1995 section 4). `soa` is the
    /// SOA of the server, the first and the last record of the answer. The first difference starts
    /// at the serial of the client, each next one starts with the newer SOA of the one before, in
    /// full, and the newer SOA of the last one is `soa`, in full.
    Incremental {
        soa: Record<'static>,
        differences: Vec<Difference>,
    },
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
    #[error(
        "the serials of an IXFR answer do not climb from the serial of the client to the serial of \
         the server"
    )]
    SerialOrder,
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
    /// Whether a later message may hold no answer record, as on a stream over TLS or QUIC.
    padded: bool,
    state: State,
}

#[derive(Debug)]
enum State {
    /// No record read yet.
    Start,
    /// The mode `Ixfr`, after the first SOA: the next record decides the form.
    Deciding {
        soa: Record<'static>,
        serial: Serial,
    },
    /// The form of AXFR: records until the SOA again.
    Whole(Box<Whole>),
    /// The incremental form: differences until the SOA of the server again.
    Incremental(Box<Incremental>),
}

#[derive(Debug)]
struct Whole {
    soa: Record<'static>,
    records: List,
}

#[derive(Debug)]
struct Incremental {
    /// The first SOA of the answer, the SOA of the server.
    soa: Record<'static>,
    /// Its serial, Z.
    server: Serial,
    differences: Vec<Difference>,
    part: Part,
}

/// The part of a difference that the reader reads now. Each SOA of the apex ends a part.
#[derive(Debug)]
enum Part {
    /// After the older SOA: the deleted records, until the newer SOA.
    Deleted {
        older: Record<'static>,
        deleted: List,
    },
    /// After the newer SOA: the added records, until the next SOA.
    Added {
        older: Record<'static>,
        deleted: Vec<Record<'static>>,
        newer: Record<'static>,
        newer_serial: Serial,
        added: List,
    },
}

/// Records, each once: a copy merges into the first one.
#[derive(Debug, Default)]
struct List {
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
            padded: false,
            state: State::Start,
        }
    }

    /// The same reader for a padded stream: a later message with no answer record passes check 9,
    /// in the form of AXFR and in both forms of IXFR, where a primary pads the size of its zone
    /// (RFC 9103 sections 7.9.1 and 7.10.3). Such a message still counts against the limits of
    /// messages and octets, so a stream of them ends at a bound. The first message keeps check 9,
    /// because it must begin with the SOA. A plain stream keeps `Empty`: only a caller that reads
    /// over TLS or QUIC asks for this.
    pub fn padded(self) -> Self {
        Self {
            padded: true,
            ..self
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
            return match (first, self.padded) {
                (true, _) => Err(TransferError::FirstNotSoa),
                (false, false) => Err(TransferError::Empty),
                // A later message has a reader only over TCP, TLS or QUIC: over UDP the first
                // message ends the answer. So the reader waits for the next one.
                (false, true) => Ok(Step::More(self)),
            };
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
                records: whole.records.records,
            })),
            (true, State::Incremental(incremental)) => Ok(Step::Done(Transferred::Incremental {
                soa: incremental.soa,
                differences: incremental.differences,
            })),
            (false, State::Deciding { soa, serial }) if first => {
                let Mode::Ixfr { serial: client, .. } = self.mode else {
                    return Err(TransferError::Sequence);
                };
                if serial == client || client.is_ahead_of(serial) {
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

    /// Checks 10.4 to 10.6 of the order: take a record that passed its shape. True where it ends
    /// the answer. On an error the state does not matter, because the reader is gone.
    fn take(&mut self, record: Record<'_>) -> Result<bool, TransferError> {
        match core::mem::replace(&mut self.state, State::Start) {
            State::Start => {
                self.state = match (self.mode, &record.rdata) {
                    (Mode::Ixfr { .. }, RData::Soa(data)) => State::Deciding {
                        serial: data.serial,
                        soa: record.into_owned(),
                    },
                    _ => State::Whole(Box::new(Whole {
                        soa: record.into_owned(),
                        records: List::default(),
                    })),
                };
                Ok(false)
            }
            State::Deciding { soa, serial } => self.decide(soa, serial, record),
            State::Whole(mut whole) => {
                let ends = if record.record_type() != RecordType::SOA {
                    whole.records.keep(record);
                    false
                } else if same_in_full(&record, &whole.soa) {
                    true
                } else {
                    return Err(TransferError::SoaMismatch);
                };
                self.state = State::Whole(whole);
                Ok(ends)
            }
            State::Incremental(mut incremental) => {
                let ends = incremental.take(record)?;
                self.state = State::Incremental(incremental);
                Ok(ends)
            }
        }
    }

    /// Check 10.4: the record after the first SOA `soa`, at the serial `server`, decides the form
    /// of an IXFR answer. The first row that matches wins.
    fn decide(
        &mut self,
        soa: Record<'static>,
        server: Serial,
        record: Record<'_>,
    ) -> Result<bool, TransferError> {
        let client = match self.mode {
            Mode::Ixfr { serial, .. } => serial,
            Mode::Axfr => return Err(TransferError::Sequence),
        };
        if same_in_full(&record, &soa) {
            self.state = State::Whole(Box::new(Whole {
                soa,
                records: List::default(),
            }));
            return Ok(true);
        }
        let Some(serial) = soa_serial(&record) else {
            if record.record_type() == RecordType::SOA {
                return Err(TransferError::Sequence);
            }
            let mut records = List::default();
            records.keep(record);
            self.state = State::Whole(Box::new(Whole { soa, records }));
            return Ok(false);
        };
        if serial != client {
            return Err(TransferError::Sequence);
        }
        if !server.is_ahead_of(client) {
            return Err(TransferError::SerialOrder);
        }
        self.state = State::Incremental(Box::new(Incremental {
            soa,
            server,
            differences: Vec::new(),
            part: Part::Deleted {
                older: record.into_owned(),
                deleted: List::default(),
            },
        }));
        Ok(false)
    }
}

impl Incremental {
    /// Check 10.6: take a record of the incremental form. Every SOA of the apex ends a part. True
    /// where the record is the closing SOA.
    fn take(&mut self, record: Record<'_>) -> Result<bool, TransferError> {
        let Some(serial) = soa_serial(&record) else {
            if record.record_type() == RecordType::SOA {
                return Err(TransferError::Sequence);
            }
            match &mut self.part {
                Part::Deleted { deleted: list, .. } | Part::Added { added: list, .. } => {
                    list.keep(record)
                }
            }
            return Ok(false);
        };
        let empty = Part::Deleted {
            older: self.soa.clone(),
            deleted: List::default(),
        };
        match core::mem::replace(&mut self.part, empty) {
            Part::Deleted { older, deleted } => {
                // 10.6.1: the newer SOA, ahead of the older one, and not past the server.
                let from = soa_serial(&older).unwrap_or(serial);
                let on_arc = serial == self.server || self.server.is_ahead_of(serial);
                if !serial.is_ahead_of(from) || !on_arc {
                    return Err(TransferError::SerialOrder);
                }
                if serial == self.server && !same_in_full(&record, &self.soa) {
                    return Err(TransferError::SoaMismatch);
                }
                self.part = Part::Added {
                    older,
                    deleted: deleted.records,
                    newer: record.into_owned(),
                    newer_serial: serial,
                    added: List::default(),
                };
                Ok(false)
            }
            Part::Added {
                older,
                deleted,
                newer,
                newer_serial,
                added,
            } => {
                // 10.6.2 and 10.6.3: the next older SOA is the newer one again, or the end.
                let ends = newer_serial == self.server;
                if ends && !same_in_full(&record, &self.soa) {
                    return Err(TransferError::SoaMismatch);
                }
                if !ends && !same_in_full(&record, &newer) {
                    return Err(TransferError::Sequence);
                }
                // The checks above hold every rule of `Difference::new`, so it cannot refuse here.
                let difference = Difference::new(older, newer, deleted, added.records)
                    .map_err(|_| TransferError::Sequence)?;
                self.differences.push(difference);
                if !ends {
                    self.part = Part::Deleted {
                        older: record.into_owned(),
                        deleted: List::default(),
                    };
                }
                Ok(ends)
            }
        }
    }
}

impl List {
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

/// The serial of an SOA record, and `None` for any other record.
fn soa_serial(record: &Record<'_>) -> Option<Serial> {
    match &record.rdata {
        RData::Soa(soa) => Some(soa.serial),
        _ => None,
    }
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
