//! What a reply of the DNS client must be (`11-console-parity/03-dns-client.md`, "What a reply must
//! be", reviews DC-P-009, DC-A-006 and DC-A-007, decisions 493 and 495).

use std::fmt;

use dns_proto::{
    Class, Header, MAX_MESSAGE_LEN, MessageKind, Name, Opcode, ProtoError, Question, RData,
    RecordType,
};
use tadoru_core::Transport;

use super::Sent;
use crate::client::MAX_DATAGRAM;

/// The least octets of a question: the root name, the type and the class.
const LEAST_QUESTION: usize = 1 + 4;
/// The least octets of a record: the root name, the type, the class, the TTL and the length.
const LEAST_RECORD: usize = 1 + 10;
/// The type, the class, the TTL and the length of a record.
const FIXED: usize = 10;
/// The code and the length of an EDNS option.
const OPTION_HEADER: usize = 4;
/// The code of the option of TCP keepalive (RFC 7828), which DoQ forbids (RFC 9250 section 5.5.2).
const TCP_KEEPALIVE: u16 = 11;

/// A reply that answers its attempt: its octets as the server wrote them, the case included.
///
/// Only [`Sent::judge`] makes one, so the octets read as a message by the rules of the DNS client.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Answer {
    octets: Vec<u8>,
    truncated: bool,
}

impl Answer {
    /// The octets of the reply, with no length field in front.
    #[must_use]
    pub fn octets(&self) -> &[u8] {
        &self.octets
    }

    /// Whether the reply has TC set. Over UDP, the query can then ask again over TCP. Over a stream
    /// it is shown as the server sent it.
    #[must_use]
    pub fn truncated(&self) -> bool {
        self.truncated
    }
}

/// The rule of a reply that some octets broke.
///
/// Its text names numbers and the words of the rules alone, never a name or other text of the
/// reply, so a datagram that anybody sent writes nothing of its own into the answer or the log.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Broken {
    /// Longer than a reply of the transport can be: 4096 octets over UDP, 65535 in the length field
    /// of a stream, and 65537 with the length field over DoQ.
    TooLong {
        /// The octets that came: the length of the datagram or of the length field, and over DoQ
        /// the octets read when the count passed `most`, a lower bound (review DQ9-A-005).
        length: usize,
        /// The most that the transport takes.
        most: usize,
    },
    /// Shorter than the header of 12 octets.
    NoHeader(ProtoError),
    /// The ID is not the ID that went out.
    Id {
        /// The ID of the query.
        sent: u16,
        /// The ID of the reply.
        got: u16,
    },
    /// QR is clear, so it is a query.
    NotResponse,
    /// The opcode is not QUERY.
    Opcode(Opcode),
    /// The question count is not 1, or it is 0 over UDP.
    Questions(u16),
    /// The question does not read.
    QuestionUnreadable(ProtoError),
    /// The question has another type.
    QuestionType(RecordType),
    /// The question has another class.
    QuestionClass(Class),
    /// The question names another name.
    QuestionName,
    /// The message does not read as a whole.
    Unreadable(ProtoError),
    /// A reply over DoQ carries the option of TCP keepalive, which RFC 9250 sections 4.3.3 and
    /// 5.5.2 make a protocol error. The attempt gives up its connection.
    Keepalive,
    /// The length field in front of a message on a stream names another length than the stream
    /// holds.
    Framing {
        /// The octets that the length field names.
        declared: usize,
        /// The octets that the stream held.
        got: usize,
    },
    /// The server stopped the stream of the query (STOP_SENDING), which RFC 9250 section 4.3.3
    /// makes a protocol error of DoQ.
    Stopped {
        /// The code of the stop.
        code: u64,
    },
    /// The stream of a reply over DoH broke a rule of HTTP/2 that h2 found, such as a
    /// `Content-Length` that does not match the body. The text is that of h2.
    Http(String),
    /// The stream ended before a whole reply: before the length field, inside it, or inside the
    /// message that it names.
    Closed {
        /// The octets that came before the end, the 2 octets of the length field included.
        got: usize,
    },
}

impl fmt::Display for Broken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooLong { length, most } => write!(
                f,
                "the reply has at least {length} octets, past the {most} that the transport takes"
            ),
            Self::NoHeader(error) => write!(f, "the reply has no header: {error}"),
            Self::Id { sent, got } => {
                write!(
                    f,
                    "the reply has the ID {got}, and the query had the ID {sent}"
                )
            }
            Self::NotResponse => f.write_str("the message is a query, not a reply"),
            Self::Opcode(opcode) => write!(f, "the reply has the opcode {opcode}, not QUERY"),
            Self::Questions(count) => write!(f, "the reply holds {count} questions, not 1"),
            Self::QuestionUnreadable(error) => {
                write!(f, "the question of the reply does not read: {error}")
            }
            Self::QuestionType(qtype) => {
                write!(
                    f,
                    "the question of the reply is of the type {qtype}, not the type asked"
                )
            }
            Self::QuestionClass(class) => {
                write!(
                    f,
                    "the question of the reply is of the class {class}, not the class asked"
                )
            }
            Self::QuestionName => f.write_str("the question of the reply names another name"),
            Self::Unreadable(error) => write!(f, "the reply does not read: {error}"),
            Self::Keepalive => f.write_str(
                "the reply over DoQ carries the option of TCP keepalive, which RFC 9250 forbids \
                 there",
            ),
            Self::Framing { declared, got } => write!(
                f,
                "the length field names {declared} octets, and the stream held {got}"
            ),
            Self::Stopped { code } => write!(
                f,
                "the server stopped the stream of the query with the code {code}, which RFC 9250 \
                 forbids"
            ),
            Self::Http(reason) => write!(f, "the reply broke a rule of HTTP/2: {reason}"),
            Self::Closed { got } => write!(
                f,
                "the server closed the stream after {got} octets, before a whole reply"
            ),
        }
    }
}

impl Sent {
    /// Whether `octets` answer this attempt of its question, by the rules in this order. The first
    /// rule broken is the verdict.
    ///
    /// 1. The length is within the bound of the transport, before any octet is read.
    /// 2. A header of 12 octets reads.
    /// 3. The ID is the ID that went out, which is 0 over HTTPS and QUIC.
    /// 4. QR is set.
    /// 5. The opcode is QUERY.
    /// 6. The question count is 1. Over TCP, TLS, HTTPS and QUIC it can also be 0, where the ID or
    ///    the stream ties the reply to the query, such as a FORMERR (decision 493). Over UDP a reply
    ///    with no question is dropped, because only the question ties it to the query.
    /// 7. The question reads, and 8 to 10 it has the type, the class and the name asked. The name
    ///    is compared without case, and the octets keep the case of the server.
    /// 11. The message reads as a whole, with the data of a record outside class IN kept as octets
    ///     (decision 495).
    /// 12. Over QUIC, the reply carries no option of TCP keepalive (RFC 9250 section 5.5.2).
    ///
    /// [`Broken::Framing`] is the rule of the length field of a stream, which the attempt reads
    /// before it has the octets of a message.
    ///
    /// Any response code answers, and so does TC.
    pub fn judge(&self, octets: &[u8]) -> Result<Answer, Broken> {
        let question = &self.question;
        let most = match self.transport.is_datagram() {
            true => MAX_DATAGRAM,
            false => MAX_MESSAGE_LEN,
        };
        if octets.len() > most {
            return Err(Broken::TooLong {
                length: octets.len(),
                most,
            });
        }
        let header = Header::parse(octets).map_err(Broken::NoHeader)?;
        if header.id != self.id {
            return Err(Broken::Id {
                sent: self.id,
                got: header.id,
            });
        }
        if header.flags.kind() != MessageKind::Response {
            return Err(Broken::NotResponse);
        }
        if header.flags.opcode() != Opcode::QUERY {
            return Err(Broken::Opcode(header.flags.opcode()));
        }
        match header.qdcount() {
            1 => {
                let (asked, _) =
                    Question::parse(octets, Header::LEN).map_err(Broken::QuestionUnreadable)?;
                if asked.qtype != question.qtype() {
                    return Err(Broken::QuestionType(asked.qtype));
                }
                if asked.qclass != question.qclass() {
                    return Err(Broken::QuestionClass(asked.qclass));
                }
                if asked.name != *question.name() {
                    return Err(Broken::QuestionName);
                }
            }
            0 if !self.transport.is_datagram() => {}
            count => return Err(Broken::Questions(count)),
        }
        let read = reads(octets).map_err(Broken::Unreadable)?;
        if self.transport == Transport::Quic && read.tcp_keepalive {
            return Err(Broken::Keepalive);
        }
        Ok(Answer {
            octets: octets.to_vec(),
            truncated: header.flags.truncated(),
        })
    }
}

/// Whether `octets` read as one whole message, as [`dns_proto::Message::parse`] reads it, but for
/// the data of a record of a class other than IN, which is not read by its type (decision 495).
///
/// `dns-proto` reads the data of a record by its type alone, so it refuses a CH A of a name and 16
/// bits, and reads a compressed one as an IPv4 address. RFC 1035 section 4.1.3 makes the form of
/// the data depend on the class too. So the data of such a record is octets here, and only its
/// length is checked. The rest is the order and the errors of `Message::parse`: the counts that the
/// octets can hold, each question, each record with its owner, an OPT record only in the additional
/// section and once, with the root as one octet and options that fill its data, and no octet after
/// the last section. A test holds the two readers together where every class is read by its type.
/// A record of a type that only a question has, such as ANY, is refused in every class.
pub(crate) fn reads(octets: &[u8]) -> Result<Read, ProtoError> {
    walk(octets, |class| class == Class::IN)
}

/// [`reads`], where `typed` says which classes have their data read by its type. A test reads every
/// class by its type, and holds the walk to `Message::parse` for any octets.
pub(crate) fn walk(octets: &[u8], typed: fn(Class) -> bool) -> Result<Read, ProtoError> {
    let header = Header::parse(octets)?;
    let needed = LEAST_QUESTION * usize::from(header.qdcount())
        + LEAST_RECORD
            * (usize::from(header.ancount())
                + usize::from(header.nscount())
                + usize::from(header.arcount()));
    let available = octets.len() - Header::LEN;
    if needed > available {
        return Err(ProtoError::ImpossibleCounts { needed, available });
    }
    let mut at = Header::LEN;
    for _ in 0..header.qdcount() {
        at = Question::parse(octets, at)?.1;
    }
    for _ in 0..usize::from(header.ancount()) + usize::from(header.nscount()) {
        at = record(octets, at, typed)?;
    }
    let mut read = Read::default();
    for _ in 0..header.arcount() {
        at = additional(octets, at, &mut read, typed)?;
    }
    match at == octets.len() {
        true => Ok(read),
        false => Err(ProtoError::TrailingBytes {
            offset: at,
            len: octets.len() - at,
        }),
    }
}

/// Read the record of the answer or the authority section at `start`, as `Record::parse` does, and
/// give the offset past it.
fn record(octets: &[u8], start: usize, typed: fn(Class) -> bool) -> Result<usize, ProtoError> {
    let (_, after_name) = Name::parse(octets, start)?;
    let fields = within(octets, after_name, FIXED)?;
    let rtype = RecordType::new(u16::from_be_bytes([fields[0], fields[1]]));
    if rtype.is_pseudo() {
        return Err(ProtoError::MisplacedOptRecord { offset: start });
    }
    let class = Class::new(u16::from_be_bytes([fields[2], fields[3]]));
    let length = usize::from(u16::from_be_bytes([fields[8], fields[9]]));
    let data = after_name + FIXED;
    within(octets, data, length)?;
    // A question type is no type of a record in any class (RFC 1035 section 3.2.3). `RData::parse`
    // refuses it the same way where the class is typed.
    if rtype.is_query_only() {
        return Err(ProtoError::QuestionOnlyRecordType {
            offset: data,
            rtype,
        });
    }
    if typed(class) {
        RData::parse(octets, rtype, data..data + length)?;
    }
    Ok(data + length)
}

/// Read the record of the additional section at `start`, as `Message::parse` does: an OPT record by
/// the rules of RFC 6891, at most once, and any other record as [`record`] reads it.
fn additional(
    octets: &[u8],
    start: usize,
    read: &mut Read,
    typed: fn(Class) -> bool,
) -> Result<usize, ProtoError> {
    let (_, after_name) = Name::parse(octets, start)?;
    let kind = within(octets, after_name, 2)?;
    if RecordType::new(u16::from_be_bytes([kind[0], kind[1]])) != RecordType::OPT {
        return record(octets, start, typed);
    }
    if read.opt {
        return Err(ProtoError::MultipleOptRecords { offset: start });
    }
    read.opt = true;
    // RFC 6891 section 6.1.2: the owner is the root, as the one octet 0.
    if octets.get(start) != Some(&0) {
        return Err(ProtoError::OptOwnerNameNotRoot { offset: start });
    }
    let fields = within(octets, start + 1, FIXED)?;
    let length = usize::from(u16::from_be_bytes([fields[8], fields[9]]));
    let data = start + 1 + FIXED;
    let options = within(octets, data, length)?;
    let mut at = 0;
    while at < options.len() {
        let head = options
            .get(at..at + OPTION_HEADER)
            .ok_or(ProtoError::MalformedEdnsOption { offset: data + at })?;
        let option = usize::from(u16::from_be_bytes([head[2], head[3]]));
        if at + OPTION_HEADER + option > options.len() {
            return Err(ProtoError::MalformedEdnsOption { offset: data + at });
        }
        read.tcp_keepalive |= u16::from_be_bytes([head[0], head[1]]) == TCP_KEEPALIVE;
        at += OPTION_HEADER + option;
    }
    Ok(data + length)
}

/// What the walk saw beside the verdict.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Read {
    /// The message has an OPT record.
    opt: bool,
    /// The OPT record carries the option of TCP keepalive.
    pub(crate) tcp_keepalive: bool,
}

/// The `needed` octets of `octets` at `offset`, or the error of a message that ends before them.
fn within(octets: &[u8], offset: usize, needed: usize) -> Result<&[u8], ProtoError> {
    octets
        .get(offset..offset + needed)
        .ok_or(ProtoError::UnexpectedEnd {
            offset,
            needed,
            available: octets.len().saturating_sub(offset),
        })
}
