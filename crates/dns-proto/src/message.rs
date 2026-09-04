//! A whole DNS message: header plus four sections (RFC 1035 section 4.1).

use crate::{
    Edns, Flags, Header, Name, Opcode, ProtoError, Question, Rcode, Record, RecordType, Section,
};

/// The largest a DNS message can be, because every length that describes one is
/// sixteen bits. TCP frames a message with a two-byte length prefix, so nothing
/// longer can be sent at all.
///
/// A stream transport uses this as its budget. A datagram transport uses the
/// EDNS payload size instead.
pub const MAX_MESSAGE_LEN: usize = u16::MAX as usize;

/// Smallest question on the wire: root name, QTYPE, QCLASS.
const MIN_QUESTION_LEN: usize = 1 + 4;

/// Smallest record on the wire: root name, TYPE, CLASS, TTL, RDLENGTH, and an
/// empty payload.
const MIN_RECORD_LEN: usize = 1 + 10;

/// A parsed DNS message.
///
/// The sections have no separators and no terminators. Each one ends where the
/// matching header count says. A wrong count does not lose one record. It
/// misplaces every byte after it.
///
/// **There are no count fields here.** A count is not data. It is the length of a
/// section, so a stored count duplicates what `questions.len()` already knows and
/// lets the two disagree. [`Record`] has no type field for the same reason.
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
    /// EDNS state, carried on the wire by an OPT pseudo-record in the additional
    /// section.
    ///
    /// Kept beside the sections rather than inside them because OPT is not a
    /// resource record: it is message metadata wearing a record's shape. Unlike
    /// the section counts, it is not derivable from anything else, so it is a
    /// field rather than a computed view. At most one can exist, which this
    /// makes structural.
    pub edns: Option<Edns<'a>>,
    /// The full twelve-bit response code, stored whole (ADR-016).
    ///
    /// The wire splits it: four bits in the header, eight more in the OPT record.
    /// Storing either half alone means dropping the EDNS state silently rewrites
    /// the code - BADVERS becoming NOERROR, because its low nibble is zero. Here
    /// the value is canonical and [`Message::write`] derives both halves, failing
    /// when an extended code has no OPT record to carry its upper bits.
    rcode: Rcode,
    /// How many ordinary additional records preceded the OPT record on the wire.
    ///
    /// OPT is lifted out of the section on parse. Without this field its position
    /// is lost, and writing appends it last.
    ///
    /// That is not cosmetic. RFC 8945 section 5.2 requires a TSIG record to be the
    /// last record in the additional section. Moving OPT behind one turns a valid
    /// signed message into an invalid one.
    ///
    /// A message we built ourselves has no position here, so OPT lands last.
    opt_position: Option<usize>,
}

impl<'a> Message<'a> {
    /// Read a whole message.
    ///
    /// Every byte must be accounted for: a tail after the last section is an
    /// error, not something to ignore.
    pub fn parse(message: &'a [u8]) -> Result<Self, ProtoError> {
        let header = Header::parse(message)?;
        let mut pos = Header::LEN;

        // Before parsing anything, check the counts can be honoured at all.
        // Without this check, a twelve-byte header claiming 65535 records of each
        // kind parses until the bytes run out. The work is proportional to a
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
        // Only the additional section can hold an OPT record. Elsewhere
        // `Record::parse` refuses it, so the other sections need no check here.
        let (additionals, edns, extended_rcode, opt_position) =
            parse_additional(message, &mut pos, header.arcount())?;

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
            edns,
            rcode: Rcode::from_parts(header.flags.rcode_low4(), extended_rcode),
            opt_position,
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
            edns: None,
            rcode: Rcode::NOERROR,
            opt_position: None,
        }
    }

    /// A response to `query`: same identifier, sanitized flags, and the question
    /// echoed back.
    ///
    /// This clones the questions. An `into_response` that moves them instead is
    /// possible, and it is the better shape once the request pipeline exists.
    /// Only then do we know whether the pipeline still needs the query
    /// afterwards, for logging. A choice now is a guess.
    pub fn response_to(query: &Message<'a>, payload_size: u16) -> Self {
        let mut response = Self {
            id: query.id,
            flags: Flags::response_to(query.flags),
            questions: query.questions.clone(),
            answers: Vec::new(),
            authorities: Vec::new(),
            additionals: Vec::new(),
            // RFC 6891 section 6.1.1: a response carries an OPT record if and
            // only if the query did. The payload size we advertise is ours, not
            // the peer's. The DO bit is copied, because RFC 3225 section 3
            // requires a response to echo it. A cleared bit tells a validating
            // resolver that we are not DNSSEC aware.
            edns: query.edns.as_ref().map(|query_edns| {
                let mut edns = Edns::new(payload_size);
                edns.dnssec_ok = query_edns.dnssec_ok;
                edns
            }),
            rcode: Rcode::NOERROR,
            // OPT goes last in a response we compose: there is no earlier record
            // whose position we are preserving.
            opt_position: None,
        };

        // RFC 6891 section 6.1.3: a version we do not implement is answered with
        // BADVERS. The response advertises the highest version we do support,
        // which the OPT record built above already carries. This code sets it so
        // that the default response to an unsupported version is correct, rather
        // than depending on every caller.
        if let Some(query_edns) = &query.edns
            && query_edns.version > Edns::SUPPORTED_VERSION
        {
            response.rcode = Rcode::BADVERS;
        }

        response
    }

    /// The largest response this message's sender will accept over UDP, bounded
    /// by what we are willing to send.
    ///
    /// A message with no OPT record is limited to 512 bytes. That is the original
    /// limit from RFC 1035 section 4.2.1. A peer that did not ask for EDNS has not
    /// told us it can take more.
    ///
    /// `Edns::effective_payload_size` answers for a peer that did ask. This method
    /// gives the other case a home, so no caller has to remember it.
    pub fn effective_payload_size(&self, server_limit: u16) -> u16 {
        match &self.edns {
            Some(edns) => edns.effective_payload_size(server_limit),
            None => Edns::MIN_PAYLOAD_SIZE,
        }
    }

    /// The full twelve-bit response code (RFC 6891 section 6.1.3).
    ///
    /// Stored whole rather than read back from the two wire halves, so it cannot
    /// change underneath a caller who edits something else.
    pub fn rcode(&self) -> Rcode {
        self.rcode
    }

    /// Set the full twelve-bit response code.
    ///
    /// Infallible, because state that can still change decides whether the code
    /// is expressible. Attaching EDNS afterwards makes an extended code writable.
    /// Removing it makes one unwritable. The check belongs to [`Message::write`],
    /// which is the moment the answer is fixed.
    pub fn set_rcode(&mut self, rcode: Rcode) {
        self.rcode = rcode;
    }

    /// Split the response code across the header and the OPT record for writing.
    ///
    /// Fails when an extended code has no OPT record to carry its upper bits. The
    /// alternative is to write the low nibble alone, which turns BADVERS into
    /// NOERROR without a word.
    fn wire_flags_and_extension(&self) -> Result<(Flags, u8), ProtoError> {
        if self.rcode.needs_opt() && self.edns.is_none() {
            return Err(ProtoError::ExtendedRcodeWithoutOpt {
                rcode: self.rcode.value(),
            });
        }
        Ok((
            self.flags.with_rcode_low4(self.rcode.low4()),
            self.rcode.high8(),
        ))
    }

    /// The header for this message, with every count derived from the sections
    /// actually held.
    ///
    /// Crate-private. It exists to serialize, and it returns a `Result` only
    /// because a section can in principle hold more than 65535 entries. Every
    /// caller otherwise handles an error that cannot arise in practice.
    ///
    /// What callers actually want is already public: the identifier, the flags,
    /// and the length of a section.
    pub(crate) fn header(&self) -> Result<Header, ProtoError> {
        let (flags, _) = self.wire_flags_and_extension()?;
        let mut header = Header::from_parts(self.id, flags);
        header.set_counts(
            section_len(Section::Question, self.questions.len())?,
            section_len(Section::Answer, self.answers.len())?,
            section_len(Section::Authority, self.authorities.len())?,
            // The OPT record occupies a slot in the additional section even
            // though it is not stored there.
            section_len(
                Section::Additional,
                self.additionals.len() + usize::from(self.edns.is_some()),
            )?,
        );
        Ok(header)
    }

    /// Append the whole message.
    ///
    /// Either the complete message is appended or `out` is left exactly as it was
    /// found. A half-written message whose header promises records that were
    /// never written is worse than no message: the caller can still send it.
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

    /// Write the OPT record, carrying the upper eight bits of the response code.
    fn write_edns(&self, out: &mut Vec<u8>) -> Result<(), ProtoError> {
        let (_, extended_rcode) = self.wire_flags_and_extension()?;
        match &self.edns {
            Some(edns) => edns.write_with_extended_rcode(out, extended_rcode),
            None => Ok(()),
        }
    }

    /// Write the message, dropping records from the end until it fits `limit`.
    ///
    /// Returns `true` when something was dropped. The written header then carries
    /// the TC bit, and the peer must retry over TCP (RFC 1035 section 4.1.1).
    ///
    /// What the writer will not do:
    ///
    /// - Drop the question. A response echoes the question it answers. If the
    ///   header and the question alone exceed the limit, the write fails.
    /// - Drop the OPT record. It carries the payload size and the DO bit, which
    ///   the peer needs to understand the truncated answer. Its space is reserved
    ///   before anything else is written.
    /// - Split a record set. RFC 2181 section 9 forbids a partial set. When a
    ///   record does not fit, the writer removes every record already written
    ///   that shares its name, type, and class.
    ///
    /// Records are dropped from the end: additional first, then authority, then
    /// answer. Nothing is reordered.
    pub fn write_within(&self, out: &mut Vec<u8>, limit: usize) -> Result<bool, ProtoError> {
        let start = out.len();
        match self.write_within_inner(out, start, limit) {
            Ok(truncated) => Ok(truncated),
            Err(error) => {
                out.truncate(start);
                Err(error)
            }
        }
    }

    fn write_within_inner(
        &self,
        out: &mut Vec<u8>,
        start: usize,
        limit: usize,
    ) -> Result<bool, ProtoError> {
        let (flags, extended_rcode) = self.wire_flags_and_extension()?;
        let opt_reserve = self.edns.as_ref().map_or(0, Edns::wire_len);

        // The header and the question are not droppable, so they decide whether a
        // truncated answer is possible at all.
        out.extend_from_slice(&[0u8; Header::LEN]);
        for question in &self.questions {
            question.write(out);
        }
        if out.len() - start + opt_reserve > limit {
            return Err(ProtoError::MessageTooLong {
                len: out.len() - start + opt_reserve,
            });
        }

        let mut counts = [0u16; 3];
        let mut truncated = false;

        for (index, section) in [&self.answers, &self.authorities, &self.additionals]
            .into_iter()
            .enumerate()
        {
            // Start of the current record set, so a set that does not fit can be
            // removed whole rather than left partial.
            let mut set_start = out.len();
            let mut set_count = 0u16;
            let mut set_key = None;

            for record in section {
                if truncated {
                    break;
                }

                let key = (&record.name, record.record_type(), record.class);
                if set_key.as_ref() != Some(&key) {
                    set_start = out.len();
                    set_count = 0;
                    set_key = Some(key);
                }

                let before = out.len();
                record.write(out)?;
                if out.len() - start + opt_reserve > limit {
                    // Remove this record and the rest of its set.
                    out.truncate(set_start.min(before));
                    counts[index] -= set_count;
                    truncated = true;
                    break;
                }
                counts[index] += 1;
                set_count += 1;
            }
        }

        // The OPT record occupies the space reserved for it, so it always fits.
        if let Some(edns) = &self.edns {
            edns.write_with_extended_rcode(out, extended_rcode)?;
        }

        let mut header = Header::from_parts(self.id, flags.with_truncated(truncated));
        header.set_counts(
            section_len(Section::Question, self.questions.len())?,
            counts[0],
            counts[1],
            counts[2] + u16::from(self.edns.is_some()),
        );
        let mut header_bytes = Vec::with_capacity(Header::LEN);
        header.write(&mut header_bytes);
        out[start..start + Header::LEN].copy_from_slice(&header_bytes);

        Ok(truncated)
    }

    fn write_inner(&self, out: &mut Vec<u8>, start: usize) -> Result<(), ProtoError> {
        self.header()?.write(out);

        for question in &self.questions {
            question.write(out);
        }
        for section in [&self.answers, &self.authorities] {
            for record in section {
                record.write(out)?;
            }
        }

        // OPT goes back where it was found. Appended last, it lands behind a
        // trailing TSIG record, which RFC 8945 section 5.2 forbids.
        //
        // A message we built ourselves has no remembered position, so OPT lands
        // last. A parsed one that gained or lost records has its position
        // clamped to what the section can still hold.
        let opt_at = self.edns.as_ref().map(|_| {
            self.opt_position
                .unwrap_or(self.additionals.len())
                .min(self.additionals.len())
        });
        for (index, record) in self.additionals.iter().enumerate() {
            if opt_at == Some(index) {
                self.write_edns(out)?;
            }
            record.write(out)?;
        }
        if opt_at == Some(self.additionals.len()) {
            self.write_edns(out)?;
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

/// What the additional section yields.
///
/// It holds four things:
///
/// - The ordinary records.
/// - The EDNS state, lifted out of the section.
/// - The upper eight bits of the response code, which rode in the OPT record.
/// - How many ordinary records preceded OPT.
type ParsedAdditional<'a> = (Vec<Record<'a>>, Option<Edns<'a>>, u8, Option<usize>);

/// Read the additional section, routing the one OPT record it can contain to
/// `Edns` instead of collecting it as a resource record.
fn parse_additional<'a>(
    message: &'a [u8],
    pos: &mut usize,
    count: u16,
) -> Result<ParsedAdditional<'a>, ProtoError> {
    let mut records = Vec::new();
    let mut edns = None;
    let mut extended_rcode = 0;
    // How many ordinary records preceded OPT, so writing can put it back there
    // instead of appending it behind a trailing TSIG record.
    let mut opt_position = None;

    for _ in 0..count {
        let start = *pos;
        if peek_record_type(message, start)? == RecordType::OPT {
            if edns.is_some() {
                return Err(ProtoError::MultipleOptRecords { offset: start });
            }
            let (parsed, parsed_rcode, next) = Edns::parse(message, start)?;
            edns = Some(parsed);
            extended_rcode = parsed_rcode;
            opt_position = Some(records.len());
            *pos = next;
        } else {
            let (record, next) = Record::parse(message, start)?;
            records.push(record);
            *pos = next;
        }
    }

    Ok((records, edns, extended_rcode, opt_position))
}

/// The TYPE of the record starting at `start`, read without parsing the rest.
///
/// The owner name is walked twice for an OPT record, once here and once in
/// `Edns::parse`. That costs a byte's worth of work: an OPT record's name is
/// always the root, and there is at most one per message.
fn peek_record_type(message: &[u8], start: usize) -> Result<RecordType, ProtoError> {
    let (_, after_name) = Name::parse(message, start)?;
    let bytes = message
        .get(after_name..after_name + 2)
        .ok_or(ProtoError::UnexpectedEnd {
            offset: after_name,
            needed: 2,
            available: message.len().saturating_sub(after_name),
        })?;
    Ok(RecordType::new(u16::from_be_bytes([bytes[0], bytes[1]])))
}

/// Reads one item of a section, returning it and the offset just past it. Both
/// `Question::parse` and `Record::parse` have this shape, which is what lets the
/// four sections share one loop.
type ParseOne<'a, T> = fn(&'a [u8], usize) -> Result<(T, usize), ProtoError>;

/// Read `count` items with `parse_one`, advancing `pos`.
///
/// One function serves all four sections, so the rule below lives in one place
/// and not in four. The count is a claim by the sender. It is used as a loop
/// bound and never to reserve memory. A parser that pre-allocates for a claimed
/// count turns a small packet into a large allocation.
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
        assert_eq!(message.answers[0].ttl, Ttl::new(300).unwrap());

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
    /// and parse. Stored counts break this test, because `Header::response_to`
    /// zeroes every count while the message still holds a question.
    #[test]
    fn a_constructed_response_survives_a_round_trip() {
        let bytes = response();
        let query = Message::parse(&bytes).unwrap();
        let response = Message::response_to(&query, Edns::DEFAULT_PAYLOAD_SIZE);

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

    /// Counts that no message of this size can honour are refused before any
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

    /// A count that is merely wrong, rather than impossible, still fails. It
    /// fails later, on the missing bytes.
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

    /// A message with EDNS: the OPT record is lifted out of the additional
    /// section, and put back when writing.
    #[test]
    fn lifts_opt_out_of_the_additional_section() {
        let mut bytes = response();
        bytes[11] = 0x01; // arcount 1
        bytes.extend_from_slice(&[0x00]); // root owner name
        bytes.extend_from_slice(&[0x00, 0x29]); // TYPE 41
        bytes.extend_from_slice(&[0x04, 0xD0]); // payload size 1232
        bytes.extend_from_slice(&[0x00, 0x00, 0x80, 0x00]); // DO set
        bytes.extend_from_slice(&[0x00, 0x00]); // RDLENGTH 0

        let message = Message::parse(&bytes).unwrap();

        let edns = message.edns.as_ref().expect("OPT record lifted out");
        assert_eq!(edns.payload_size, 1232);
        assert!(edns.dnssec_ok);
        assert!(
            message.additionals.is_empty(),
            "OPT is not a resource record"
        );

        // Written back into the additional section, and ARCOUNT counts it.
        let mut out = Vec::new();
        message.write(&mut out).unwrap();
        assert_eq!(Header::parse(&out).unwrap().arcount(), 1);
        assert_eq!(Message::parse(&out).unwrap(), message);
    }

    #[test]
    fn rejects_a_second_opt_record() {
        let mut bytes = response();
        bytes[11] = 0x02; // arcount 2
        for _ in 0..2 {
            bytes.extend_from_slice(&[0x00, 0x00, 0x29, 0x04, 0xD0, 0x00, 0x00, 0x00, 0x00]);
            bytes.extend_from_slice(&[0x00, 0x00]);
        }

        assert!(matches!(
            Message::parse(&bytes).unwrap_err(),
            ProtoError::MultipleOptRecords { .. }
        ));
    }

    /// OPT belongs only in the additional section. One in the answer section is
    /// refused by `Record::parse`, so no separate check is needed.
    #[test]
    fn rejects_an_opt_record_in_the_answer_section() {
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&[0x12, 0x34, 0x81, 0x80]);
        bytes.extend_from_slice(&[0x00, 0x00]); // no questions
        bytes.extend_from_slice(&[0x00, 0x01]); // one answer
        bytes.extend_from_slice(&[0x00, 0x00, 0x00, 0x00]);
        bytes.extend_from_slice(&[0x00, 0x00, 0x29, 0x04, 0xD0, 0x00, 0x00, 0x00, 0x00]);
        bytes.extend_from_slice(&[0x00, 0x00]);

        assert!(matches!(
            Message::parse(&bytes).unwrap_err(),
            ProtoError::MisplacedOptRecord { .. }
        ));
    }

    /// The response code spans the header and the OPT record. A value above 15
    /// needs the OPT record. Written without one, it becomes a different code
    /// that looks entirely valid.
    #[test]
    fn the_response_code_spans_the_header_and_the_opt_record() {
        let bytes = response();
        let mut message = Message::parse(&bytes).unwrap();

        // No OPT record. A small code writes. An extended one is refused at the
        // moment the answer is fixed, not when it is set, because attaching EDNS
        // afterwards makes it writable.
        assert!(message.edns.is_none());
        message.set_rcode(Rcode::NXDOMAIN);
        assert_eq!(message.rcode(), Rcode::NXDOMAIN);

        message.set_rcode(Rcode::BADVERS);
        assert_eq!(
            message.rcode(),
            Rcode::BADVERS,
            "the value is kept whole, not narrowed to what the wire can hold"
        );
        assert_eq!(
            message.write(&mut Vec::new()).unwrap_err(),
            ProtoError::ExtendedRcodeWithoutOpt { rcode: 16 },
            "writing it would silently emit NOERROR, so it fails instead"
        );

        // With an OPT record the upper bits have somewhere to live.
        message.edns = Some(Edns::new(Edns::DEFAULT_PAYLOAD_SIZE));
        message.set_rcode(Rcode::BADVERS);
        assert_eq!(message.rcode(), Rcode::BADVERS);

        // And the split survives the wire: low nibble in the header, upper eight
        // in the OPT record.
        let mut out = Vec::new();
        message.write(&mut out).unwrap();
        assert_eq!(out[3] & 0x0F, 0x00, "BADVERS is 16: nothing in the nibble");
        assert_eq!(Message::parse(&out).unwrap().rcode(), Rcode::BADVERS);
    }

    /// RFC 6891 section 6.1.1: a response carries an OPT record if and only if
    /// the query did.
    #[test]
    fn a_response_carries_opt_only_when_the_query_did() {
        let bytes = response();
        let without = Message::parse(&bytes).unwrap();
        assert!(
            Message::response_to(&without, Edns::DEFAULT_PAYLOAD_SIZE)
                .edns
                .is_none()
        );

        let mut with_opt = without.clone();
        with_opt.edns = Some(Edns::new(4096));
        let response = Message::response_to(&with_opt, Edns::DEFAULT_PAYLOAD_SIZE);
        let edns = response.edns.expect("query had OPT, so the response does");
        assert_eq!(
            edns.payload_size,
            Edns::DEFAULT_PAYLOAD_SIZE,
            "we advertise our own size, not the peer's"
        );
    }

    /// RFC 3225 section 3: the DO bit is copied from the query. A cleared bit
    /// tells a validating resolver that we are not DNSSEC aware.
    ///
    /// The bit must be set in the query for this test to mean anything. An
    /// earlier version built the query with DO already clear, and cannot fail.
    #[test]
    fn a_response_copies_the_dnssec_ok_bit() {
        let bytes = response();
        let base = Message::parse(&bytes).unwrap();

        for wanted in [true, false] {
            let mut query = base.clone();
            let mut edns = Edns::new(4096);
            edns.dnssec_ok = wanted;
            query.edns = Some(edns);

            let response = Message::response_to(&query, Edns::DEFAULT_PAYLOAD_SIZE);
            assert_eq!(
                response.edns.expect("OPT present").dnssec_ok,
                wanted,
                "DO must be echoed, not invented"
            );
        }
    }

    /// RFC 6891 section 6.1.3: a version we do not implement is answered with
    /// BADVERS, and the response advertises the highest version we support.
    #[test]
    fn an_unsupported_edns_version_is_answered_with_badvers() {
        let bytes = response();
        let base = Message::parse(&bytes).unwrap();

        let mut query = base.clone();
        let mut edns = Edns::new(4096);
        edns.version = 1;
        query.edns = Some(edns);

        let response = Message::response_to(&query, Edns::DEFAULT_PAYLOAD_SIZE);
        assert_eq!(response.rcode(), Rcode::BADVERS);
        assert_eq!(
            response.edns.as_ref().expect("OPT present").version,
            Edns::SUPPORTED_VERSION,
            "the response advertises the version we do support"
        );

        // And it survives the wire: BADVERS is 16, so the header nibble is zero
        // and the whole code lives in the OPT record.
        let mut out = Vec::new();
        response.write(&mut out).unwrap();
        assert_eq!(out[3] & 0x0F, 0x00);
        assert_eq!(Message::parse(&out).unwrap().rcode(), Rcode::BADVERS);

        // A version we do support is answered normally.
        let mut supported = base.clone();
        supported.edns = Some(Edns::new(4096));
        assert_eq!(
            Message::response_to(&supported, Edns::DEFAULT_PAYLOAD_SIZE).rcode(),
            Rcode::NOERROR
        );
    }

    /// The response code is stored whole, so dropping the EDNS state cannot
    /// quietly rewrite it.
    ///
    /// Before ADR-016 this narrowed 0x123 to NXDOMAIN. Worse, it turned BADVERS
    /// into NOERROR. That is the exact substitution `set_rcode` existed to
    /// prevent, and ordinary field assignment reached it.
    #[test]
    fn removing_edns_cannot_rewrite_the_response_code() {
        let bytes = response();
        let mut message = Message::parse(&bytes).unwrap();
        message.edns = Some(Edns::new(Edns::DEFAULT_PAYLOAD_SIZE));

        let extended = Rcode::new(0x123).expect("inside twelve bits");
        message.set_rcode(extended);
        assert_eq!(message.rcode(), extended);

        message.edns = None;
        assert_eq!(
            message.rcode(),
            extended,
            "the value is unchanged; only its writability changed"
        );
        assert_eq!(
            message.write(&mut Vec::new()).unwrap_err(),
            ProtoError::ExtendedRcodeWithoutOpt { rcode: 0x123 }
        );

        // BADVERS is the dangerous case. Its low nibble is zero, so a narrowing
        // write emits NOERROR and looks entirely valid.
        message.set_rcode(Rcode::BADVERS);
        assert_eq!(
            message.write(&mut Vec::new()).unwrap_err(),
            ProtoError::ExtendedRcodeWithoutOpt { rcode: 16 }
        );

        // Attaching EDNS again makes it writable, with no re-set required.
        message.edns = Some(Edns::new(Edns::DEFAULT_PAYLOAD_SIZE));
        let mut out = Vec::new();
        message.write(&mut out).unwrap();
        assert_eq!(Message::parse(&out).unwrap().rcode(), Rcode::BADVERS);
    }

    /// OPT must go back where it was found. Appended last, it lands behind a
    /// trailing TSIG record, and RFC 8945 section 5.2 requires TSIG to be last.
    /// A rewrite turns a valid signed message into one that every peer
    /// rejects before it checks the signature.
    ///
    /// TSIG is type 250, which parses today through the unknown-RDATA path, so
    /// this is reachable now rather than only once TSIG is implemented.
    #[test]
    fn opt_keeps_its_place_among_the_additional_records() {
        const TSIG: u16 = 250;

        // Header, one question, then additionals: OPT first, then a TSIG.
        let mut bytes = vec![0x12, 0x34, 0x81, 0x80];
        bytes.extend_from_slice(&1u16.to_be_bytes()); // qdcount
        bytes.extend_from_slice(&0u16.to_be_bytes()); // ancount
        bytes.extend_from_slice(&0u16.to_be_bytes()); // nscount
        bytes.extend_from_slice(&2u16.to_be_bytes()); // arcount: OPT + TSIG
        bytes.extend_from_slice(b"\x07example\x03com\x00\x00\x01\x00\x01");

        let opt_at = bytes.len();
        bytes.extend_from_slice(&[0, 0, 41, 0x04, 0xD0, 0, 0, 0, 0, 0, 0]);

        bytes.extend_from_slice(b"\x03key\x00");
        bytes.extend_from_slice(&TSIG.to_be_bytes());
        bytes.extend_from_slice(&Class::ANY.value().to_be_bytes());
        bytes.extend_from_slice(&0u32.to_be_bytes());
        bytes.extend_from_slice(&2u16.to_be_bytes());
        bytes.extend_from_slice(&[0xAA, 0xBB]);

        let message = Message::parse(&bytes).unwrap();
        assert_eq!(
            message.additionals.len(),
            1,
            "TSIG only; OPT was lifted out"
        );
        assert!(message.edns.is_some());

        let mut out = Vec::new();
        message.write(&mut out).unwrap();
        assert_eq!(out, bytes, "the rewrite must reproduce the original order");
        assert_eq!(
            out[opt_at], 0,
            "OPT still precedes TSIG rather than being appended after it"
        );
    }

    /// ARCOUNT counts the OPT record even though it is not stored in the
    /// section. With ordinary records on both sides of it, a count that forgot
    /// to add one, or added one twice, cannot hide.
    #[test]
    fn arcount_counts_opt_alongside_ordinary_records() {
        let mut bytes = vec![0x12, 0x34, 0x81, 0x80];
        bytes.extend_from_slice(&1u16.to_be_bytes());
        bytes.extend_from_slice(&0u16.to_be_bytes());
        bytes.extend_from_slice(&0u16.to_be_bytes());
        bytes.extend_from_slice(&3u16.to_be_bytes()); // A, OPT, A
        bytes.extend_from_slice(b"\x07example\x03com\x00\x00\x01\x00\x01");

        let address = |last: u8, out: &mut Vec<u8>| {
            out.extend_from_slice(b"\x03www\x00");
            out.extend_from_slice(&RecordType::A.value().to_be_bytes());
            out.extend_from_slice(&Class::IN.value().to_be_bytes());
            out.extend_from_slice(&300u32.to_be_bytes());
            out.extend_from_slice(&4u16.to_be_bytes());
            out.extend_from_slice(&[10, 0, 0, last]);
        };
        address(1, &mut bytes);
        bytes.extend_from_slice(&[0, 0, 41, 0x04, 0xD0, 0, 0, 0, 0, 0, 0]);
        address(2, &mut bytes);

        let message = Message::parse(&bytes).unwrap();
        assert_eq!(message.additionals.len(), 2);
        assert_eq!(
            message.header().unwrap().arcount(),
            3,
            "two ordinary records plus the OPT record"
        );

        let mut out = Vec::new();
        message.write(&mut out).unwrap();
        assert_eq!(out, bytes, "OPT goes back between the two A records");
    }

    /// The style guide asks for exhaustive coverage of a small domain and for
    /// setter locality. Twelve bits is 4096 values, so test all of them, and
    /// check that nothing else about the message moves.
    #[test]
    fn every_response_code_round_trips_without_disturbing_anything_else() {
        let bytes = response();
        let base = Message::parse(&bytes).unwrap();

        for raw in 0..=Rcode::MAX {
            let rcode = Rcode::new(raw).expect("inside twelve bits");

            let mut message = base.clone();
            message.edns = Some(Edns::new(4096));
            message.edns.as_mut().unwrap().dnssec_ok = true;
            message.set_rcode(rcode);

            let mut out = Vec::new();
            message.write(&mut out).unwrap();
            let reparsed = Message::parse(&out).unwrap();

            assert_eq!(reparsed.rcode(), rcode, "raw {raw:#05x}");

            let edns = reparsed.edns.expect("OPT record survives");
            assert_eq!(edns.payload_size, 4096, "raw {raw:#05x}");
            assert!(edns.dnssec_ok, "raw {raw:#05x}");
            assert_eq!(edns.version, 0, "raw {raw:#05x}");
            assert_eq!(reparsed.id, base.id, "raw {raw:#05x}");
            assert_eq!(reparsed.questions, base.questions, "raw {raw:#05x}");
        }
    }

    /// Setting a basic code after an extended one must clear the upper byte,
    /// not leave it behind in the OPT record.
    #[test]
    fn narrowing_the_response_code_clears_the_upper_byte() {
        let bytes = response();
        let mut message = Message::parse(&bytes).unwrap();
        message.edns = Some(Edns::new(Edns::DEFAULT_PAYLOAD_SIZE));

        message.set_rcode(Rcode::new(0xABC).expect("inside twelve bits"));
        message.set_rcode(Rcode::NXDOMAIN);

        let mut out = Vec::new();
        message.write(&mut out).unwrap();
        assert_eq!(Message::parse(&out).unwrap().rcode(), Rcode::NXDOMAIN);
    }

    /// Build a response with `count` answer records, each a distinct name so no
    /// two share a record set.
    fn response_with_answers(count: usize) -> Vec<u8> {
        let mut bytes = vec![0x12, 0x34, 0x81, 0x80];
        bytes.extend_from_slice(&1u16.to_be_bytes());
        bytes.extend_from_slice(&(count as u16).to_be_bytes());
        bytes.extend_from_slice(&0u16.to_be_bytes());
        bytes.extend_from_slice(&0u16.to_be_bytes());
        bytes.extend_from_slice(b"\x07example\x03com\x00\x00\x01\x00\x01");

        for index in 0..count {
            let label = format!("h{index}");
            bytes.push(label.len() as u8);
            bytes.extend_from_slice(label.as_bytes());
            bytes.push(0);
            bytes.extend_from_slice(&RecordType::A.value().to_be_bytes());
            bytes.extend_from_slice(&Class::IN.value().to_be_bytes());
            bytes.extend_from_slice(&300u32.to_be_bytes());
            bytes.extend_from_slice(&4u16.to_be_bytes());
            bytes.extend_from_slice(&[10, 0, 0, index as u8]);
        }
        bytes
    }

    #[test]
    fn a_message_that_fits_is_not_truncated() {
        let bytes = response_with_answers(3);
        let message = Message::parse(&bytes).unwrap();

        let mut out = Vec::new();
        let truncated = message.write_within(&mut out, 512).unwrap();

        assert!(!truncated);
        assert_eq!(out, bytes);
        assert!(!Message::parse(&out).unwrap().flags.truncated());
    }

    /// The TC bit tells the peer to retry over TCP. It must be set exactly when
    /// records were dropped, and the counts must describe what was written.
    #[test]
    fn a_message_over_the_limit_drops_records_and_sets_tc() {
        let bytes = response_with_answers(10);
        let message = Message::parse(&bytes).unwrap();

        let mut out = Vec::new();
        let truncated = message.write_within(&mut out, 80).unwrap();

        assert!(truncated);
        assert!(out.len() <= 80, "wrote {} bytes", out.len());

        let parsed = Message::parse(&out).unwrap();
        assert!(parsed.flags.truncated());
        assert_eq!(parsed.questions, message.questions, "the question survives");
        assert!(!parsed.answers.is_empty(), "some answers still fit");
        assert!(parsed.answers.len() < 10, "and some were dropped");
        assert_eq!(
            parsed.answers.len(),
            parsed.header().unwrap().ancount() as usize,
            "the count describes what was written, not what was asked for"
        );
    }

    /// RFC 2181 section 9: a record set is all or nothing. Four records share one
    /// name, type, and class, so a limit that fits three must drop all four.
    #[test]
    fn a_record_set_is_never_split() {
        let mut bytes = vec![0x12, 0x34, 0x81, 0x80];
        bytes.extend_from_slice(&1u16.to_be_bytes());
        bytes.extend_from_slice(&4u16.to_be_bytes());
        bytes.extend_from_slice(&0u16.to_be_bytes());
        bytes.extend_from_slice(&0u16.to_be_bytes());
        bytes.extend_from_slice(b"\x07example\x03com\x00\x00\x01\x00\x01");
        for last in 1..=4u8 {
            bytes.extend_from_slice(b"\x03www\x00");
            bytes.extend_from_slice(&RecordType::A.value().to_be_bytes());
            bytes.extend_from_slice(&Class::IN.value().to_be_bytes());
            bytes.extend_from_slice(&300u32.to_be_bytes());
            bytes.extend_from_slice(&4u16.to_be_bytes());
            bytes.extend_from_slice(&[10, 0, 0, last]);
        }

        let message = Message::parse(&bytes).unwrap();
        let full = bytes.len();

        // One record short of the whole set.
        let mut out = Vec::new();
        let truncated = message.write_within(&mut out, full - 1).unwrap();

        assert!(truncated);
        let parsed = Message::parse(&out).unwrap();
        assert_eq!(
            parsed.answers.len(),
            0,
            "the set does not fit whole, so none of it is written"
        );
    }

    /// The OPT record carries the payload size and the DO bit, so a truncated
    /// answer keeps it. Its space is reserved before any record is written.
    #[test]
    fn truncation_keeps_the_opt_record() {
        let bytes = response_with_answers(10);
        let mut message = Message::parse(&bytes).unwrap();
        message.edns = Some(Edns::new(1232));

        let mut out = Vec::new();
        let truncated = message.write_within(&mut out, 90).unwrap();

        assert!(truncated);
        assert!(out.len() <= 90);
        let parsed = Message::parse(&out).unwrap();
        assert!(parsed.flags.truncated());
        let edns = parsed.edns.expect("OPT survives truncation");
        assert_eq!(edns.payload_size, 1232);
    }

    /// A response echoes its question. A limit too small for the header, the
    /// question, and the OPT record fails. The alternative is a message the peer
    /// cannot match to its query.
    #[test]
    fn a_limit_below_the_question_is_an_error() {
        let bytes = response_with_answers(1);
        let message = Message::parse(&bytes).unwrap();

        let mut out = b"untouched".to_vec();
        let error = message.write_within(&mut out, 20).unwrap_err();

        assert!(matches!(error, ProtoError::MessageTooLong { .. }));
        assert_eq!(out, b"untouched", "a failed write rolls back");
    }

    /// The 512-byte floor for a peer without EDNS is the case that matters in
    /// practice: it is what makes a large answer retry over TCP.
    #[test]
    fn the_no_edns_budget_truncates_a_large_answer() {
        let bytes = response_with_answers(40);
        let message = Message::parse(&bytes).unwrap();
        assert!(message.edns.is_none());

        let limit = message.effective_payload_size(4096) as usize;
        assert_eq!(
            limit, 512,
            "no OPT record means the original 512-byte limit"
        );

        let mut out = Vec::new();
        let truncated = message.write_within(&mut out, limit).unwrap();
        assert!(truncated);
        assert!(out.len() <= 512);
        assert!(Message::parse(&out).unwrap().flags.truncated());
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
