//! The conversion of the octets of a reply into [`DnsClientMessage`], with its bounds
//! (`11-console-parity/03-dns-client.md`, "The size", reviews DC-P-007, DC-P-012 and CR-P-001 to
//! CR-P-003).
//!
//! The bounds, and what each one holds:
//!
//! - At most 65,535 octets come in, the most that a message holds. A longer slice is refused before
//!   it is read, so the parsed message holds names of at most 48 times the octets (a MINFO or an
//!   RP of 16 octets whose owner and two names are pointers to 255 each), about 3.1 MB.
//! - At most [`MOST_ENTRIES`] questions and records, and [`MOST_OPTIONS`] options of the OPT
//!   record, so the fixed fields of the JSON stay under 1 MiB.
//! - At most [`MOST_TEXT`] of text: question names, owners, data, zone lines and the texts of the
//!   Extended DNS Errors, counted as JSON writes them, escapes included. Each text is counted as it
//!   is written, so the one that passes the bound is dropped at once: one record holds at most about
//!   560 KB of text while it is written (review RL-001).
//!
//! The clock is read before the parse and after it, whatever the parse gave. It is read after the
//! walk of the TTLs where one runs, after each 256 entries, before and after a record of 1,024
//! octets of data or more, after each 256 options as they are counted and again as they are
//! written, and before the end. The work that cannot see it is the parse of 65,535 octets at most,
//! whose names follow a bounded number of pointers, the walk of the TTLs, which reads each name
//! once more, and the text and the zone line of one record.
//!
//! A TTL with its top bit set reads as 0 (RFC 2181 section 8), as the server reads it. The record
//! shows that 0 in `ttl` and in its zone line, and the value of the wire in `wire_ttl`, so the
//! answer shows the fault of the server. Only a reply with a TTL of 0 walks its records again to
//! find the values of the wire.

use dns_proto::{
    EXTENDED_ERROR, Edns, ExtendedError, Header, MAX_MESSAGE_LEN, Message, MessageKind, Name,
    ProtoError, Question, Record, RecordType, Ttl,
};

use super::message::{
    DnsClientCounts, DnsClientEdns, DnsClientExtendedError, DnsClientFlags, DnsClientMessage,
    DnsClientOption, DnsClientQuestion, DnsClientRecord,
};

/// The most questions and records of the three sections, together, that a reply converts.
pub const MOST_ENTRIES: usize = 4096;

/// The most options of the OPT record that a reply converts.
pub const MOST_OPTIONS: usize = 4096;

/// The most text that a reply converts, in octets of JSON: 1 MiB.
pub const MOST_TEXT: usize = 1 << 20;

/// The entries, or the options, between two reads of the clock.
const CLOCK_EVERY: usize = 256;

/// A record with this much data or more reads the clock before and after its conversion.
const LARGE_DATA: usize = 1024;

/// What a conversion gave.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Converted {
    /// The whole message.
    Message(Box<DnsClientMessage>),
    /// The message passes a bound. It holds the header part and the counts alone, with no
    /// question, no record and no `edns`.
    TooLarge {
        message: Box<DnsClientMessage>,
        bound: Bound,
    },
    /// The clock said that no time was left.
    Late,
    /// The octets do not read as a message. `ask` hands over only a reply that its judge read, so
    /// this is for the fuzz target and for a fault of the binary.
    Unread(Unread),
}

/// The bound that a reply passed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Bound {
    #[error("the reply holds more than {MOST_ENTRIES} questions and records")]
    Entries,
    #[error("the OPT record of the reply holds more than {MOST_OPTIONS} options")]
    Options,
    #[error("the text of the reply passes 1 MiB")]
    Text,
}

/// Why the octets do not read. Its text names numbers and rules alone, never text of the reply.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Unread {
    #[error("the reply has {length} octets, past the 65535 of a message")]
    TooLong { length: usize },
    #[error("the reply does not read: {0}")]
    Proto(ProtoError),
}

/// Convert `octets` within [`MOST_TEXT`]. `time_left` is the clock: `false` stops the conversion.
pub fn convert(octets: &[u8], time_left: impl FnMut() -> bool) -> Converted {
    convert_within(octets, MOST_TEXT, time_left)
}

/// Convert `octets` within `text_most` octets of text, as [`convert`] does within [`MOST_TEXT`].
/// The tests and the fuzz target give a bound of their own.
pub fn convert_within(
    octets: &[u8],
    text_most: usize,
    mut time_left: impl FnMut() -> bool,
) -> Converted {
    if octets.len() > MAX_MESSAGE_LEN {
        return Converted::Unread(Unread::TooLong {
            length: octets.len(),
        });
    }
    if !time_left() {
        return Converted::Late;
    }
    let read = Header::parse(octets)
        .and_then(|header| Message::parse_keeping_classes(octets).map(|message| (header, message)));
    // After the parse, whatever it gave, so a parse that ends late stops here (review CR-002).
    if !time_left() {
        return Converted::Late;
    }
    let (header, message) = match read {
        Ok(read) => read,
        Err(error) => return Converted::Unread(Unread::Proto(error)),
    };
    let wire_ttls = match records_of(&message).any(|record| record.ttl.seconds() == 0) {
        true => {
            let ttls = wire_ttls(octets, &header);
            if !time_left() {
                return Converted::Late;
            }
            ttls
        }
        false => Vec::new(),
    };
    let head = head_of(&header, &message);
    let mut writer = Writer {
        spent: 0,
        most: text_most,
        time_left: &mut time_left,
    };
    match writer.sections(head.clone(), &message, &wire_ttls) {
        Ok(whole) => Converted::Message(Box::new(whole)),
        Err(Stop::Late) => Converted::Late,
        Err(Stop::Past(bound)) => Converted::TooLarge {
            message: Box::new(head),
            bound,
        },
    }
}

fn records_of<'m>(message: &'m Message<'m>) -> impl Iterator<Item = &'m Record<'m>> {
    message
        .answers
        .iter()
        .chain(&message.authorities)
        .chain(&message.additionals)
}

/// The TTL fields of the records of `octets` as the wire holds them, in the order of
/// [`records_of`], with the OPT record left out. The message has read already, so the walk reads.
/// Empty where it does not, and the records then show the TTL that the reader gives.
fn wire_ttls(octets: &[u8], header: &Header) -> Vec<u32> {
    let mut ttls = Vec::new();
    let mut at = Header::LEN;
    for _ in 0..header.qdcount() {
        let Ok((_, after)) = Name::parse(octets, at) else {
            return Vec::new();
        };
        at = after + 4;
    }
    let records = usize::from(header.ancount())
        + usize::from(header.nscount())
        + usize::from(header.arcount());
    for _ in 0..records {
        let Ok((_, after)) = Name::parse(octets, at) else {
            return Vec::new();
        };
        let Some(&[t0, t1, _, _, l0, l1, l2, l3, d0, d1]) = octets.get(after..after + 10) else {
            return Vec::new();
        };
        if RecordType::new(u16::from_be_bytes([t0, t1])) != RecordType::OPT {
            ttls.push(u32::from_be_bytes([l0, l1, l2, l3]));
        }
        at = after + 10 + usize::from(u16::from_be_bytes([d0, d1]));
    }
    ttls
}

/// The header part of a message and its counts, with every section empty.
fn head_of(header: &Header, message: &Message<'_>) -> DnsClientMessage {
    let flags = message.flags;
    DnsClientMessage {
        id: message.id,
        opcode: flags.opcode().to_string(),
        rcode: message.rcode().to_string(),
        flags: DnsClientFlags {
            qr: flags.kind() == MessageKind::Response,
            aa: flags.authoritative(),
            tc: flags.truncated(),
            rd: flags.recursion_desired(),
            ra: flags.recursion_available(),
            ad: flags.authentic_data(),
            cd: flags.checking_disabled(),
        },
        question: Vec::new(),
        answer: Vec::new(),
        authority: Vec::new(),
        additional: Vec::new(),
        edns: None,
        counts: DnsClientCounts {
            question: header.qdcount(),
            answer: header.ancount(),
            authority: header.nscount(),
            additional: header.arcount(),
        },
    }
}

/// Why the writer stopped.
enum Stop {
    Late,
    Past(Bound),
}

/// The text spent so far, its bound, and the clock.
struct Writer<'c, F> {
    spent: usize,
    most: usize,
    time_left: &'c mut F,
}

impl<F: FnMut() -> bool> Writer<'_, F> {
    /// Every section of `message` into `head`, after the bounds of its counts.
    fn sections(
        &mut self,
        mut head: DnsClientMessage,
        message: &Message<'_>,
        wire_ttls: &[u32],
    ) -> Result<DnsClientMessage, Stop> {
        let entries = message.questions.len()
            + message.answers.len()
            + message.authorities.len()
            + message.additionals.len();
        if entries > MOST_ENTRIES {
            return Err(Stop::Past(Bound::Entries));
        }
        // Counted with the clock, and only up to one past the bound (review CR-003).
        if let Some(edns) = &message.edns {
            let mut counted = 0;
            for _ in edns.options().take(MOST_OPTIONS + 1) {
                self.tick(&mut counted)?;
            }
            if counted > MOST_OPTIONS {
                return Err(Stop::Past(Bound::Options));
            }
        }
        let mut done = 0;
        for question in &message.questions {
            head.question.push(self.question(question)?);
            self.tick(&mut done)?;
        }
        for (records, into) in [
            (&message.answers, &mut head.answer),
            (&message.authorities, &mut head.authority),
            (&message.additionals, &mut head.additional),
        ] {
            for record in records {
                // `done` counts the questions and the records before this one.
                let wire = wire_ttls.get(done - message.questions.len()).copied();
                into.push(self.record(record, wire)?);
                self.tick(&mut done)?;
            }
        }
        head.edns = message
            .edns
            .as_ref()
            .map(|edns| self.edns(edns))
            .transpose()?;
        self.clock()?;
        Ok(head)
    }

    fn question(&mut self, question: &Question<'_>) -> Result<DnsClientQuestion, Stop> {
        Ok(DnsClientQuestion {
            name: self.spend(question.name.to_string())?,
            rtype: question.qtype.to_string(),
            class: question.qclass.to_string(),
        })
    }

    /// One record. `wire` is its TTL as the wire holds it, where the walk of the TTLs ran.
    fn record(&mut self, record: &Record<'_>, wire: Option<u32>) -> Result<DnsClientRecord, Stop> {
        let large = record.rdata.wire_len() >= LARGE_DATA;
        if large {
            self.clock()?;
        }
        let owner = self.spend(record.name.to_string())?;
        let data = self.spend(record.rdata.to_string())?;
        let (zone_line, not_addable) = match zone::record_line(record) {
            Ok(line) => (Some(self.spend(line)?), None),
            Err(reason) => (None, Some(reason.into())),
        };
        if large {
            self.clock()?;
        }
        Ok(DnsClientRecord {
            owner,
            ttl: record.ttl.seconds(),
            wire_ttl: wire.filter(|wire| *wire > Ttl::MAX),
            class: record.class.to_string(),
            rtype: record.record_type().to_string(),
            data,
            zone_line,
            not_addable,
        })
    }

    fn edns(&mut self, edns: &Edns<'_>) -> Result<DnsClientEdns, Stop> {
        let mut extended_errors = Vec::new();
        let mut options = Vec::new();
        let mut done = 0;
        for (code, value) in edns.options() {
            let error = match code {
                EXTENDED_ERROR => ExtendedError::parse(value).ok(),
                _ => None,
            };
            match error {
                Some(error) => {
                    extended_errors.push(DnsClientExtendedError {
                        code: error.code().value(),
                        name: error.code().name().map(str::to_owned),
                        text: self.spend(error.text().to_owned())?,
                    });
                }
                None => options.push(DnsClientOption {
                    code,
                    // The reader takes options that tile a payload of at most 65535 octets.
                    length: u16::try_from(value.len()).unwrap_or(u16::MAX),
                }),
            }
            self.tick(&mut done)?;
        }
        Ok(DnsClientEdns {
            version: edns.version,
            payload_size: edns.payload_size,
            dnssec_ok: edns.dnssec_ok,
            extended_errors,
            options,
        })
    }

    /// Count `text` against the bound, and give it back where it fits.
    fn spend(&mut self, text: String) -> Result<String, Stop> {
        self.spent = self.spent.saturating_add(json_len(&text));
        match self.spent > self.most {
            true => Err(Stop::Past(Bound::Text)),
            false => Ok(text),
        }
    }

    /// One more entry or option done: the clock after each [`CLOCK_EVERY`].
    fn tick(&mut self, done: &mut usize) -> Result<(), Stop> {
        *done += 1;
        match *done % CLOCK_EVERY {
            0 => self.clock(),
            _ => Ok(()),
        }
    }

    fn clock(&mut self) -> Result<(), Stop> {
        match (self.time_left)() {
            true => Ok(()),
            false => Err(Stop::Late),
        }
    }
}

/// The octets that `serde_json` writes for `text` inside its quotes: a quote and a backslash take
/// two, as do the five control characters with a short escape, and every other control character
/// takes six (`\u001f`).
fn json_len(text: &str) -> usize {
    text.chars()
        .map(|char| match char {
            '"' | '\\' | '\u{8}' | '\u{c}' | '\n' | '\r' | '\t' => 2,
            '\0'..='\u{1f}' => 6,
            other => other.len_utf8(),
        })
        .sum()
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests;
