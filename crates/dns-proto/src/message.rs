//! A whole DNS message: header plus four sections (RFC 1035 section 4.1).

use crate::{Flags, Header, Opcode, ProtoError, Question, Record, Section};

/// The largest a DNS message may be. TCP frames it with a two-byte length
/// prefix, so nothing longer can be sent at all.
const MAX_MESSAGE_LEN: usize = u16::MAX as usize;

/// Smallest question on the wire: root name, QTYPE, QCLASS.
const MIN_QUESTION_LEN: usize = 1 + 4;

/// Smallest record on the wire: root name, TYPE, CLASS, TTL, RDLENGTH, and an
/// empty payload.
const MIN_RECORD_LEN: usize = 1 + 10;

/// A parsed DNS message.
///
/// The sections have no separators and no terminators. Each ends where the
/// matching header count says, which is why a wrong count does not lose a single
/// record but misplaces every byte after it.
///
/// **There are no count fields here.** A count is not data, it is the length of a
/// section, so storing one would duplicate what `questions.len()` already knows
/// and let the two disagree - the same reason [`Record`] has no type field.
/// [`Message::header`] derives a header with correct counts on demand, and
/// writing always emits derived counts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Message<'a> {
    /// Chosen by the client, echoed by the server.
    pub id: u16,
    pub flags: Flags,
    pub questions: Vec<Question<'a>>,
    pub answers: Vec<Record<'a>>,
    pub authorities: Vec<Record<'a>>,
    pub additionals: Vec<Record<'a>>,
}

impl<'a> Message<'a> {
    /// Read a whole message.
    ///
    /// Every byte must be accounted for: a tail after the last section is an
    /// error, not something to ignore.
    pub fn parse(message: &'a [u8]) -> Result<Self, ProtoError> {
        let header = Header::parse(message)?;
        let mut pos = Header::LEN;

        // Before parsing anything, check the counts could be honoured at all.
        // Without this a twelve-byte header claiming 65535 records of each kind
        // would parse until the bytes ran out, doing work proportional to a
        // promise the message cannot keep.
        let needed = MIN_QUESTION_LEN * header.qdcount() as usize
            + MIN_RECORD_LEN
                * (header.ancount() as usize
                    + header.nscount() as usize
                    + header.arcount() as usize);
        let available = message.len() - Header::LEN;
        if needed > available {
            return Err(ProtoError::ImpossibleCounts { needed, available });
        }

        let questions = parse_section(message, &mut pos, header.qdcount(), Question::parse)?;
        let answers = parse_section(message, &mut pos, header.ancount(), Record::parse)?;
        let authorities = parse_section(message, &mut pos, header.nscount(), Record::parse)?;
        let additionals = parse_section(message, &mut pos, header.arcount(), Record::parse)?;

        if pos != message.len() {
            return Err(ProtoError::TrailingBytes {
                offset: pos,
                len: message.len() - pos,
            });
        }

        Ok(Self {
            id: header.id,
            flags: header.flags,
            questions,
            answers,
            authorities,
            additionals,
        })
    }

    /// A query for one question.
    pub fn query(id: u16, opcode: Opcode, question: Question<'a>) -> Self {
        Self {
            id,
            flags: Flags::query(opcode),
            questions: vec![question],
            answers: Vec::new(),
            authorities: Vec::new(),
            additionals: Vec::new(),
        }
    }

    /// A response to `query`: same identifier, sanitized flags, and the question
    /// echoed back.
    ///
    /// This clones the questions. A zero-allocation `into_response` that moves
    /// them is possible and is the better shape once the request pipeline exists
    /// and we know whether it still needs the query afterwards, for logging.
    /// Choosing now would be guessing.
    pub fn response_to(query: &Message<'a>) -> Self {
        Self {
            id: query.id,
            flags: Flags::response_to(query.flags),
            questions: query.questions.clone(),
            answers: Vec::new(),
            authorities: Vec::new(),
            additionals: Vec::new(),
        }
    }

    /// The header for this message, with every count derived from the sections
    /// actually held.
    ///
    /// Crate-private: it exists to serialize, and it returns a `Result` only
    /// because a section could in principle hold more than 65535 entries. Making
    /// every caller handle an error that cannot arise in practice is not worth
    /// the convenience, and the things callers actually want - the identifier,
    /// the flags, a section's length - are all directly available.
    pub(crate) fn header(&self) -> Result<Header, ProtoError> {
        let mut header = Header::from_parts(self.id, self.flags);
        header.set_counts(
            section_len(Section::Question, self.questions.len())?,
            section_len(Section::Answer, self.answers.len())?,
            section_len(Section::Authority, self.authorities.len())?,
            section_len(Section::Additional, self.additionals.len())?,
        );
        Ok(header)
    }

    /// Append the whole message.
    ///
    /// Either the complete message is appended or `out` is left exactly as it was
    /// found. A half-written message whose header promises records that were
    /// never written is worse than no message: the caller might still send it.
    pub fn write(&self, out: &mut Vec<u8>) -> Result<(), ProtoError> {
        let start = out.len();
        match self.write_inner(out, start) {
            Ok(()) => Ok(()),
            Err(error) => {
                out.truncate(start);
                Err(error)
            }
        }
    }

    fn write_inner(&self, out: &mut Vec<u8>, start: usize) -> Result<(), ProtoError> {
        self.header()?.write(out);

        for question in &self.questions {
            question.write(out);
        }
        for section in [&self.answers, &self.authorities, &self.additionals] {
            for record in section {
                record.write(out)?;
            }
        }

        // Names expand when written, so a message that arrived inside the limit
        // can leave it.
        let len = out.len() - start;
        if len > MAX_MESSAGE_LEN {
            return Err(ProtoError::MessageTooLong { len });
        }
        Ok(())
    }
}

/// Reads one item of a section, returning it and the offset just past it. Both
/// `Question::parse` and `Record::parse` have this shape, which is what lets the
/// four sections share one loop.
type ParseOne<'a, T> = fn(&'a [u8], usize) -> Result<(T, usize), ProtoError>;

/// Read `count` items with `parse_one`, advancing `pos`.
///
/// One function for all four sections so the rule below lives in one place
/// rather than four: the count is a claim by the sender, used only as a loop
/// bound and never to reserve memory. Pre-allocating for a claimed count is how
/// a parser turns a small packet into a large allocation.
fn parse_section<'a, T>(
    message: &'a [u8],
    pos: &mut usize,
    count: u16,
    parse_one: ParseOne<'a, T>,
) -> Result<Vec<T>, ProtoError> {
    let mut items = Vec::new();
    for _ in 0..count {
        let (item, next) = parse_one(message, *pos)?;
        items.push(item);
        *pos = next;
    }
    Ok(items)
}

/// A section's length as it goes on the wire.
fn section_len(section: Section, len: usize) -> Result<u16, ProtoError> {
    u16::try_from(len).map_err(|_| ProtoError::SectionTooLong { section, len })
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use crate::{Class, MessageKind, Name, RData, RecordType, Ttl};
    use std::net::Ipv4Addr;

    /// A complete response to `example.com A`: header, question, one answer whose
    /// name is compressed back to the question.
    ///
    /// Every type and class is a hand-written literal, not `RecordType::A.value()`,
    /// so a symmetric mistake in the constants and the parser cannot pass.
    fn response() -> Vec<u8> {
        let mut message = Vec::new();
        message.extend_from_slice(&[0x12, 0x34]); // id
        message.extend_from_slice(&[0x81, 0x80]); // QR, RD, RA
        message.extend_from_slice(&[0x00, 0x01]); // qdcount 1
        message.extend_from_slice(&[0x00, 0x01]); // ancount 1
        message.extend_from_slice(&[0x00, 0x00]); // nscount 0
        message.extend_from_slice(&[0x00, 0x00]); // arcount 0

        message.extend_from_slice(b"\x07example\x03com\x00"); // QNAME at 12
        message.extend_from_slice(&[0x00, 0x01]); // QTYPE A
        message.extend_from_slice(&[0x00, 0x01]); // QCLASS IN

        message.extend_from_slice(b"\xC0\x0C"); // answer name -> 12
        message.extend_from_slice(&[0x00, 0x01]); // TYPE A
        message.extend_from_slice(&[0x00, 0x01]); // CLASS IN
        message.extend_from_slice(&[0x00, 0x00, 0x01, 0x2C]); // TTL 300
        message.extend_from_slice(&[0x00, 0x04]); // RDLENGTH 4
        message.extend_from_slice(&[93, 184, 216, 34]);
        message
    }

    #[test]
    fn parses_a_whole_response() {
        let bytes = response();
        let message = Message::parse(&bytes).unwrap();

        assert_eq!(message.id, 0x1234);
        assert_eq!(message.flags.kind(), MessageKind::Response);

        assert_eq!(message.questions.len(), 1);
        assert_eq!(message.questions[0].name.to_string(), "example.com.");
        assert_eq!(message.questions[0].qtype, RecordType::A);

        assert_eq!(message.answers.len(), 1);
        assert_eq!(message.answers[0].name.to_string(), "example.com.");
        assert_eq!(
            message.answers[0].rdata,
            RData::A(Ipv4Addr::new(93, 184, 216, 34))
        );
        assert_eq!(message.answers[0].ttl(), Ttl::new(300));

        assert!(message.authorities.is_empty());
        assert!(message.additionals.is_empty());
    }

    /// Writing expands the compressed answer name, so the output is longer than
    /// the input while meaning the same thing.
    #[test]
    fn round_trips_through_write_and_parse() {
        let bytes = response();
        let message = Message::parse(&bytes).unwrap();

        let mut out = Vec::new();
        message.write(&mut out).unwrap();
        assert!(out.len() > bytes.len(), "the compressed name expands");

        assert_eq!(Message::parse(&out).unwrap(), message);
    }

    /// A message carries no counts, so a constructed one is stable under write
    /// and parse. Storing them would make this fail: `Header::response_to` zeroes
    /// every count, and the message holds a question.
    #[test]
    fn a_constructed_response_survives_a_round_trip() {
        let bytes = response();
        let query = Message::parse(&bytes).unwrap();
        let response = Message::response_to(&query);

        let mut out = Vec::new();
        response.write(&mut out).unwrap();

        assert_eq!(Message::parse(&out).unwrap(), response);
        assert_eq!(response.header().unwrap().qdcount(), 1);
    }

    #[test]
    fn counts_are_derived_from_the_sections() {
        let bytes = response();
        let mut message = Message::parse(&bytes).unwrap();
        message.answers.clear();

        assert_eq!(message.header().unwrap().ancount(), 0);

        let mut out = Vec::new();
        message.write(&mut out).unwrap();
        let written = Header::parse(&out).unwrap();
        assert_eq!(written.ancount(), 0, "the header follows the sections");
        assert_eq!(written.qdcount(), 1);
    }

    /// Counts that no message of this size could honour are refused before any
    /// section is parsed.
    #[test]
    fn rejects_counts_the_message_cannot_hold() {
        let mut bytes = response();
        bytes[6] = 0xFF; // ancount high
        bytes[7] = 0xFF; // ancount low

        let error = Message::parse(&bytes).unwrap_err();
        match error {
            ProtoError::ImpossibleCounts { needed, available } => {
                assert!(needed > available);
                assert_eq!(available, bytes.len() - Header::LEN);
            }
            other => panic!("expected ImpossibleCounts, got {other:?}"),
        }
    }

    /// A count that is merely wrong, rather than impossible, still fails - just
    /// later, on the missing bytes.
    #[test]
    fn rejects_a_count_that_outruns_the_bytes() {
        let mut bytes = response();
        bytes[7] = 0x02; // claim two answers, carry one

        assert!(matches!(
            Message::parse(&bytes).unwrap_err(),
            ProtoError::UnexpectedEnd { .. } | ProtoError::ImpossibleCounts { .. }
        ));
    }

    /// Both transports deliver an exact boundary, so anything after the last
    /// section means we and the sender disagree about the message.
    #[test]
    fn rejects_trailing_bytes() {
        let mut bytes = response();
        let good = bytes.len();
        bytes.push(0x00);

        assert_eq!(
            Message::parse(&bytes).unwrap_err(),
            ProtoError::TrailingBytes {
                offset: good,
                len: 1
            }
        );

        // The classic smuggling shape: an empty message with a payload glued on.
        let mut empty = vec![0x12, 0x34, 0x01, 0x20];
        empty.extend_from_slice(&[0x00; 8]); // all counts zero
        empty.extend_from_slice(b"smuggled");
        assert!(matches!(
            Message::parse(&empty).unwrap_err(),
            ProtoError::TrailingBytes { .. }
        ));
    }

    #[test]
    fn rejects_a_truncated_message() {
        let bytes = response();
        for len in 0..bytes.len() {
            assert!(
                Message::parse(&bytes[..len]).is_err(),
                "length {len} must be rejected"
            );
        }
    }

    #[test]
    fn builds_a_query() {
        let name = Name::parse(b"\x07example\x03com\x00", 0).unwrap().0;
        let question = Question {
            name,
            qtype: RecordType::A,
            qclass: Class::IN,
        };
        let message = Message::query(0xBEEF, Opcode::QUERY, question);

        let mut out = Vec::new();
        message.write(&mut out).unwrap();

        let reparsed = Message::parse(&out).unwrap();
        assert_eq!(reparsed.id, 0xBEEF);
        assert_eq!(reparsed.flags.kind(), MessageKind::Query);
        assert_eq!(reparsed.questions.len(), 1);
        assert_eq!(reparsed.header().unwrap().qdcount(), 1);
    }

    /// Distinct counts and distinguishable records per section, so transposing
    /// two sections cannot pass.
    #[test]
    fn keeps_the_sections_apart() {
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&[0x00, 0x01]); // id
        bytes.extend_from_slice(&[0x84, 0x00]); // response, authoritative
        bytes.extend_from_slice(&[0x00, 0x00]); // no questions
        bytes.extend_from_slice(&[0x00, 0x01]); // 1 answer
        bytes.extend_from_slice(&[0x00, 0x02]); // 2 authority
        bytes.extend_from_slice(&[0x00, 0x03]); // 3 additional

        // Each record's name says which section it belongs to.
        let mut push = |label: &str, rtype: [u8; 2], rdata: &[u8]| {
            bytes.push(label.len() as u8);
            bytes.extend_from_slice(label.as_bytes());
            bytes.push(0x00);
            bytes.extend_from_slice(&rtype);
            bytes.extend_from_slice(&[0x00, 0x01]); // IN
            bytes.extend_from_slice(&[0x00, 0x00, 0x00, 0x3C]); // TTL 60
            bytes.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
            bytes.extend_from_slice(rdata);
        };
        push("an", [0x00, 0x01], &[1, 1, 1, 1]); // answer: A
        push("ns1", [0x00, 0x02], b"\x02ns\x00"); // authority: NS
        push("ns2", [0x00, 0x02], b"\x02ns\x00");
        push("ar1", [0x00, 0x01], &[2, 2, 2, 2]); // additional: A
        push("ar2", [0x00, 0x01], &[3, 3, 3, 3]);
        push("ar3", [0x00, 0x01], &[4, 4, 4, 4]);

        let message = Message::parse(&bytes).unwrap();
        assert!(message.questions.is_empty());
        assert_eq!(message.answers.len(), 1);
        assert_eq!(message.authorities.len(), 2);
        assert_eq!(message.additionals.len(), 3);

        assert_eq!(message.answers[0].name.to_string(), "an.");
        assert_eq!(message.answers[0].record_type(), RecordType::A);
        assert_eq!(message.authorities[0].name.to_string(), "ns1.");
        assert_eq!(message.authorities[0].record_type(), RecordType::NS);
        assert_eq!(message.additionals[2].name.to_string(), "ar3.");

        let mut out = Vec::new();
        message.write(&mut out).unwrap();
        assert_eq!(out, bytes, "no compression means byte-identical output");
    }

    /// A failed write must leave the buffer exactly as it was found, not a
    /// partial message whose header promises records nobody wrote.
    #[test]
    fn a_failed_write_leaves_the_buffer_untouched() {
        // A TXT payload too large for RDLENGTH makes the record unwritable.
        let mut encoded = Vec::new();
        for _ in 0..258 {
            encoded.push(255u8);
            encoded.extend(std::iter::repeat_n(b'x', 255));
        }
        let record = Record::new(
            Name::root(),
            Class::IN,
            Ttl::new(60).expect("inside the limit"),
            RData::Txt(crate::TxtData::new(&encoded).expect("valid encoding")),
        );

        let bytes = response();
        let mut message = Message::parse(&bytes).unwrap();
        message.answers.push(record);

        let mut out = b"untouched".to_vec();
        assert!(message.write(&mut out).is_err());
        assert_eq!(out, b"untouched", "a failed write must roll back entirely");
    }

    #[test]
    fn never_panics_on_arbitrary_input() {
        let full = response();
        let corpus: &[&[u8]] = &[
            b"",
            b"\x00",
            &[0xFF; 12],
            &[0xFF; 32],
            b"\x00\x00\x00\x00\xFF\xFF\xFF\xFF\xFF\xFF\xFF\xFF",
            &full,
        ];

        for bytes in corpus {
            if let Ok(message) = Message::parse(bytes) {
                let mut out = Vec::new();
                let _ = message.write(&mut out);
            }
        }
    }
}
