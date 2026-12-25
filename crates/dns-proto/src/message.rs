//! A whole DNS message: header plus four sections (RFC 1035 section 4.1).

use crate::compress::NameOffsets;
use crate::edns::OPTION_HEADER_LEN;
use crate::padding::Padding;
use crate::{
    Edns, Flags, Header, Name, Opcode, ProtoError, Question, RData, Rcode, Record, RecordType,
    Section,
};

/// The largest a DNS message can be, because every length that describes one is
/// sixteen bits. TCP frames a message with a two-byte length prefix, so nothing
/// longer can be sent at all.
///
/// A stream transport uses this as its budget. A datagram transport uses the
/// EDNS payload size instead.
pub const MAX_MESSAGE_LEN: usize = u16::MAX as usize;

/// Record sections in a message: answer, authority, and additional.
const SECTIONS: usize = 3;

/// Index of the additional section among those three.
const ADDITIONAL: usize = 2;

/// How many times the truncating writer measures the message.
///
/// The first attempt writes everything. The second drops the set that did not
/// fit and everything after it. The third keeps nothing at all from the section
/// that overflowed, and cannot overflow in turn: the header, the question, the
/// OPT record, and the sections before that one all fit on the first attempt.
///
/// A second attempt is needed because dropping a set can take away the pointer
/// target of a record that stays, which then writes its name in full and grows.
///
/// A third is reachable too, by way of the size of the table of offsets
/// ([`NameOffsets`] holds 256 entries and then records nothing). The record
/// that is dropped held entries in the first attempt, so entries further on went
/// unrecorded. Without it the table fills up in another order: a record that
/// stays and pointed at the dropped one finds the table full, cannot record the
/// name it now writes in full, and neither can the records after it. Every one
/// of them writes the name in full, not only the first, so the plan can grow past
/// the limit that the whole message was measured against.
/// `a_full_table_of_offsets_makes_the_second_attempt_overflow` builds one: four
/// records of a ten label name, whose only holder is the dropped record, behind
/// 300 records that fill the table. 55 minutes of fuzzing and 188 million
/// messages had found no such message, because it needs 256 entries and a
/// limit chosen against them.
///
/// The third attempt cannot overflow in turn, so three is the bound. It keeps
/// nothing from the section that overflowed, and what is left is the header,
/// the question, the OPT record, and the sections before that one, which all
/// fit on the first attempt.
const MAX_ATTEMPTS: usize = 3;

/// The most padded writes of step 5 of [`Message::write_within_padded`]. Each write after the first
/// corrects the padding by what the one before missed, and two corrections reach the padded length
/// in every case the review probed.
const MAX_PADDED_WRITES: usize = 3;

/// What one attempt at writing the sections produced.
enum Body {
    /// Everything the plan asked for fit. One count per section.
    Fits([u16; 3]),
    /// The record at `index` of `section` did not fit.
    Overflowed { section: usize, index: usize },
}

/// What the truncating writer did ([`Message::write_within`]).
///
/// A struct rather than a second `bool`, so a call site reads what it tests.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Written {
    /// This call set the TC bit, because it dropped a record that the answer
    /// needs or an Extended DNS Error. An additional record that is not required
    /// goes without it. A message that arrived with TC keeps it, and this stays
    /// `false` for it where the call dropped nothing.
    pub truncated: bool,
    /// How much of the Extended DNS Errors went out.
    pub extended_errors: Kept,
    /// Whether the writer padded the message, and the exit where it did not.
    pub padded: Padded,
}

/// Whether [`Message::write_within_padded`] padded a message, and why not where it did not.
///
/// A `bool` cannot tell a fuzz target which exit the writer took. The three exits of step 5 are a
/// deviation from RFC 7830 section 4.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Padded {
    /// The caller asked for no padding ([`Message::write_within`]).
    NotRequested,
    /// The message carries one padding option, at the padded length.
    Yes,
    /// The message has no OPT record (step 3).
    NoOptRecord,
    /// Fewer than 4 octets remain under the ceiling (step 3).
    NoRoom,
    /// Three padded writes missed the padded length (step 5).
    Missed,
    /// The correction of step 5 asked for fewer than zero octets.
    BelowZero,
    /// A padded write passed the 65535 octets of a message (step 5).
    Overflow,
}

/// A REFUSED built from the bytes of a query by [`Message::refusal_to`], with what the reader took
/// of the query.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refusal<'a> {
    /// The header and the question of the query, and the payload size, the version and the DO bit
    /// of its OPT record. No option and no other record.
    pub query: Message<'a>,
    /// REFUSED, or BADVERS where the query asked for an EDNS version above the supported one.
    pub response: Message<'a>,
}

/// The most additional records [`Message::refusal_to`] reads: an OPT record and a TSIG record,
/// which is the most that a stub query carries.
const MAX_REFUSAL_ADDITIONALS: u16 = 2;

/// What the steps of the truncating writer chose, which the padded write repeats.
struct Plan {
    /// The OPT record of the step that went out, where a later step cut it. `None` is the record
    /// the writer was given.
    edns: Option<Edns<'static>>,
    /// The sections before `stop` go in whole, section `stop` keeps its first `cut` records.
    stop: usize,
    cut: usize,
    /// The step set TC.
    truncated: bool,
}

/// How much of the Extended DNS Errors the truncating writer kept (RFC 8914
/// section 3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kept {
    /// Every code, with its text. A message with no error is this too.
    Whole,
    /// Every code, with the kept part of its text.
    Codes,
    /// No code.
    Nothing,
}

/// The plan for the attempt after the record at `index` of `section` did not
/// fit.
///
/// Every attempt but the last keeps the records before the one that overflowed.
/// The last gives up the section instead of measuring it again, which always
/// fits and ends the work.
fn next_plan(attempt: usize, section: usize, index: usize) -> (usize, usize) {
    let last = attempt + 1 == MAX_ATTEMPTS;
    (section, if last { 0 } else { index })
}

/// Do two records belong to one set?
///
/// A set is the records that share a name, a type, and a class (RFC 2181
/// section 5). The signatures of a name are one set for each type that they
/// cover, because each goes with the set that it signs (RFC 4035 section 2.2).
/// The cheap comparisons come first, because most pairs differ in type.
fn same_set(a: &Record<'_>, b: &Record<'_>) -> bool {
    a.record_type() == b.record_type()
        && a.class == b.class
        && a.name == b.name
        && match (&a.rdata, &b.rdata) {
            (RData::Rrsig(a), RData::Rrsig(b)) => a.type_covered() == b.type_covered(),
            _ => true,
        }
}

/// Smallest question on the wire: root name, QTYPE, QCLASS.
pub(crate) const MIN_QUESTION_LEN: usize = 1 + 4;

/// Smallest record on the wire: root name, TYPE, CLASS, TTL, RDLENGTH, and an
/// empty payload.
pub(crate) const MIN_RECORD_LEN: usize = 1 + 10;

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
    /// The full twelve-bit response code, stored whole.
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
    /// How many records at the front of the additional section the answer needs, such as the
    /// glue of a referral. The truncating writer drops the other additional records without
    /// setting TC, because they are extra information (RFC 2181 section 9). It sets TC rather
    /// than leave out one of these. Zero for a message read from the wire, and for one built
    /// here until [`Message::set_required_additionals`] says otherwise.
    required_additionals: usize,
}

impl<'a> Message<'a> {
    /// Read a whole message.
    ///
    /// Every byte must be accounted for: a tail after the last section is an
    /// error, not something to ignore.
    pub fn parse(message: &'a [u8]) -> Result<Self, ProtoError> {
        Self::parse_with(message, Record::parse)
    }

    /// Read a whole message as [`Message::parse`] does, but for the payload of a record of a class
    /// other than IN, which is kept opaque ([`RData::Unknown`]) and not read by its type. The DNS
    /// client reads a reply with it.
    ///
    /// - A record of class IN is read by its type, as [`Message::parse`] reads it.
    /// - A record of any other class keeps its payload opaque, because RFC 1035 section 4.1.3 makes
    ///   the form of the payload depend on the class. So a CH A that holds a name and 16 bits reads,
    ///   and a CH A of 4 bytes is not an IPv4 address.
    /// - The exceptions are the names: in the eleven types of RFC 1035 whose payload holds names
    ///   (NS, MD, MF, CNAME, SOA, MB, MG, MR, PTR, MINFO and MX), in every type of RFC 3597 section
    ///   4 (AFSDB, RT, SIG, PX, NXT, KX, SRV, RP and NAPTR), and in RRSIG, each name is read and
    ///   written out in full, so a pointer in it cannot aim into another message. Such a payload
    ///   must match its layout exactly, or the message is refused. The case and every other byte
    ///   stay as they came. A DNAME that is one name is written out in full too, and one with a
    ///   pointer that is not one name is refused, as the typed reader of DNAME refuses it.
    ///
    /// Everything else is [`Message::parse`]: the header, the counts, the questions, the one OPT
    /// record of the additional section, the trailing bytes, in the same order and with the same
    /// errors and offsets. A record of a question type or an OPT record outside the additional
    /// section is refused in every class.
    pub fn parse_keeping_classes(message: &'a [u8]) -> Result<Self, ProtoError> {
        Self::parse_with(message, Record::parse_keeping_classes)
    }

    /// The steps of [`Message::parse`], where `record` reads each record of the three sections of
    /// records. The two readers of a message differ in it alone.
    fn parse_with(message: &'a [u8], record: ParseOne<'a, Record<'a>>) -> Result<Self, ProtoError> {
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
        let answers = parse_section(message, &mut pos, header.ancount(), record)?;
        let authorities = parse_section(message, &mut pos, header.nscount(), record)?;
        // Only the additional section can hold an OPT record. Elsewhere
        // `Record::parse` refuses it, so the other sections need no check here.
        let (additionals, edns, extended_rcode, opt_position) =
            parse_additional_with(message, &mut pos, header.arcount(), record)?;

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
            required_additionals: 0,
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
            required_additionals: 0,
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
            required_additionals: 0,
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

    /// A REFUSED to `query`, read from its bytes with a bound on the work, and with `payload_size`
    /// as the size this server advertises.
    ///
    /// The reader takes the header, the one question, and the owner name and fixed fields of at
    /// most two additional records. It skips the data of each record, and so reads no EDNS option
    /// and no TSIG data. Its work does not grow with the query. A full parse walks every option
    /// and every question, and a rate limiter must not pay that for a client it refuses.
    ///
    /// `None` where QDCOUNT is not 1, where the query carries an answer or an authority record,
    /// more than two additional records or two OPT records, where an OPT owner is not the root, or
    /// where the bytes it reads do not parse.
    pub fn refusal_to(query: &'a [u8], payload_size: u16) -> Option<Refusal<'a>> {
        let header = Header::parse(query).ok()?;
        if header.qdcount() != 1
            || header.ancount() != 0
            || header.nscount() != 0
            || header.arcount() > MAX_REFUSAL_ADDITIONALS
        {
            return None;
        }
        let (question, mut pos) = Question::parse(query, Header::LEN).ok()?;
        let mut edns = None;
        for _ in 0..header.arcount() {
            let (_, after_name) = Name::parse(query, pos).ok()?;
            let fields = query.get(after_name..after_name.checked_add(10)?)?;
            let rtype = RecordType::new(u16::from_be_bytes([fields[0], fields[1]]));
            let rdlength = usize::from(u16::from_be_bytes([fields[8], fields[9]]));
            let end = after_name + 10 + rdlength;
            if end > query.len() {
                return None;
            }
            if rtype == RecordType::OPT {
                // RFC 6891 section 6.1.2: the owner is the root, as one zero octet.
                if edns.is_some() || query.get(pos) != Some(&0) {
                    return None;
                }
                let payload = u16::from_be_bytes([fields[2], fields[3]]);
                let metadata = u32::from_be_bytes([fields[4], fields[5], fields[6], fields[7]]);
                edns = Some(Edns::from_fixed(payload, metadata));
            }
            pos = end;
        }
        if pos != query.len() {
            return None;
        }
        let read = Self {
            id: header.id,
            flags: header.flags,
            questions: vec![question],
            answers: Vec::new(),
            authorities: Vec::new(),
            additionals: Vec::new(),
            edns,
            rcode: Rcode::NOERROR,
            opt_position: None,
            required_additionals: 0,
        };
        let mut response = Self::response_to(&read, payload_size);
        if response.rcode != Rcode::BADVERS {
            response.set_rcode(Rcode::REFUSED);
        }
        Some(Refusal {
            query: read,
            response,
        })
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

    /// How many records at the front of the additional section the answer needs.
    pub fn required_additionals(&self) -> usize {
        self.required_additionals
    }

    /// Mark the first `count` additional records as needed by the answer, such as the glue of
    /// a referral. The truncating writer sets TC rather than leave out one of them, and drops
    /// the rest without TC.
    pub fn set_required_additionals(&mut self, count: usize) {
        self.required_additionals = count;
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

    /// Take ownership, so the message can outlive the packet it was parsed
    /// from.
    ///
    /// This walks the whole message. A message owns its section vectors, but
    /// every name and payload inside them borrows the packet separately, so
    /// each one has to be made owned in turn. That is the cost of a borrowing
    /// parser, and it is paid once, by the caller who needs the message to
    /// outlive its buffer.
    pub fn into_owned(self) -> Message<'static> {
        fn own(records: Vec<Record<'_>>) -> Vec<Record<'static>> {
            records.into_iter().map(Record::into_owned).collect()
        }

        Message {
            id: self.id,
            flags: self.flags,
            questions: self
                .questions
                .into_iter()
                .map(Question::into_owned)
                .collect(),
            answers: own(self.answers),
            authorities: own(self.authorities),
            additionals: own(self.additionals),
            edns: self.edns.map(Edns::into_owned),
            rcode: self.rcode,
            opt_position: self.opt_position,
            required_additionals: self.required_additionals,
        }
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

    /// Write `edns` as the OPT record, carrying the upper eight bits of the
    /// response code.
    ///
    /// The record is a parameter, because a later step of the truncating writer
    /// writes a copy of `self.edns` with fewer options. It is `Some` exactly
    /// where `self.edns` is.
    fn write_edns(&self, out: &mut Vec<u8>, edns: Option<&Edns<'_>>) -> Result<(), ProtoError> {
        let (_, extended_rcode) = self.wire_flags_and_extension()?;
        match edns {
            Some(edns) => edns.write_with_extended_rcode(out, extended_rcode),
            None => Ok(()),
        }
    }

    /// Write the message, dropping what does not fit `limit`.
    ///
    /// The writer drops an explanation before it drops an answer (RFC 8914
    /// section 3). It works in three steps, and it stops at the first that
    /// drops no record and does not fail:
    ///
    /// 1. The message as it is.
    /// 2. The text of every Extended DNS Error cut to its kept part
    ///    ([`ExtendedError::with_kept`](crate::ExtendedError::with_kept)). The
    ///    codes stay, and TC stays clear.
    /// 3. No Extended DNS Error at all, and TC set. This step drops records
    ///    where they still do not fit, and it can still fail.
    ///
    /// A step that changes nothing is not tried, so a message with no error
    /// has one step. [`Written`] says which step went out.
    ///
    /// A dropped record that the answer needs sets the TC bit, and the peer must
    /// ask again over TCP (RFC 1035 section 4.1.1). That is a record of the
    /// answer or the authority section, or one of the required additional
    /// records ([`Message::set_required_additionals`]). The other additional
    /// records are extra information, and the writer drops them without TC
    /// (RFC 2181 section 9). A message that already carried TC keeps it, so a
    /// truncated answer we forward never advertises itself as complete.
    ///
    /// What the writer will not do:
    ///
    /// - Drop the question. A response echoes the question it answers. If the
    ///   header and the question alone exceed the limit, the write fails.
    /// - Drop the OPT record. It carries the payload size and the DO bit, which
    ///   the peer needs to understand the truncated answer. Its space is
    ///   reserved before anything else is written, and it goes back where it was
    ///   found, so a trailing TSIG record stays last (RFC 8945 section 5.2).
    ///   Step 3 removes options from it, and the record stays.
    /// - Split a record set. RFC 2181 section 9 permits a partial set when TC is
    ///   set, on the understanding that the client asks again over TCP. Our
    ///   policy is stricter, because a client that uses the partial answer
    ///   instead of asking again gets a set with records missing. A set that
    ///   reaches past the cut is dropped whole, wherever its records sit in the
    ///   section.
    ///
    /// Records are dropped from the end: additional first, then authority, then
    /// answer. Nothing is reordered.
    pub fn write_within(&self, out: &mut Vec<u8>, limit: usize) -> Result<Written, ProtoError> {
        let start = out.len();
        self.write_steps(out, start, limit, self.edns.as_ref())
            .map(|(written, _)| written)
    }

    /// The truncating writer of [`Message::write_within`], with a padding option at the end
    /// (RFC 7830, RFC 8467 section 4.1). Padding comes after every other decision of the write:
    ///
    /// 1. Every padding option the message carries goes. A record carries one at most, and the new
    ///    one goes last.
    /// 2. The steps of `write_within` run with that record, and keep their plan.
    /// 3. A message with no OPT record, or with fewer than 4 octets left under the ceiling, goes
    ///    out as step 2 wrote it.
    /// 4. Otherwise the plan of step 2 goes out again, with one padding option.
    /// 5. A write that misses the padded length changes the padding by the difference, three
    ///    writes at most. A compression target past offset 16383 can be lost when the padding
    ///    moves it, and the length then moves by more than the padding. Where no padding fits,
    ///    step 2 goes out unpadded.
    ///
    /// So padding never drops a record, never cuts an Extended DNS Error, and never sets TC. The
    /// ceiling is the smaller of `limit` and the ceiling of `padding`. The length excludes the TCP
    /// length field (RFC 8467 section 3), which the writer never sees.
    ///
    /// Where `padding` keeps room ([`Padding::with_room`]), the block and the ceiling of `padding`
    /// count it: the message plus the room ends on the block, and stays under that ceiling. `limit`
    /// bounds the message alone, since a caller that keeps room for a record keeps it out of its
    /// limit already. A signer then appends that many octets, and the signed message ends on the
    /// block (RFC 8467, RFC 8945).
    pub fn write_within_padded(
        &self,
        out: &mut Vec<u8>,
        limit: usize,
        padding: Padding,
    ) -> Result<Written, ProtoError> {
        let start = out.len();
        // Step 1.
        let base = self.edns.as_ref().map(Edns::without_padding);
        // Step 2.
        let (written, plan) = self.write_steps(out, start, limit, base.as_ref())?;
        // Step 3.
        let Some(base) = base.as_ref() else {
            return Ok(Written {
                padded: Padded::NoOptRecord,
                ..written
            });
        };
        let chosen = plan.edns.as_ref().unwrap_or(base);
        let len = out.len() - start;
        // The octets that come after the message count in the block and in the ceiling of the
        // padding. `limit` bounds the message alone: a caller keeps the room out of it already.
        let room = usize::from(padding.room());
        let ceiling = limit.min(usize::from(padding.ceiling()).saturating_sub(room));
        if len + OPTION_HEADER_LEN > ceiling {
            return Ok(Written {
                padded: Padded::NoRoom,
                ..written
            });
        }
        let block = usize::from(padding.block());
        let target = (len + OPTION_HEADER_LEN + room)
            .div_ceil(block)
            .saturating_mul(block)
            .saturating_sub(room)
            .min(ceiling);
        let mut pad = target - len - OPTION_HEADER_LEN;

        // Steps 4 and 5.
        let mut exit = Padded::Missed;
        for _ in 0..MAX_PADDED_WRITES {
            out.truncate(start);
            let padded = chosen.with_padding(pad);
            if !self.write_plan(out, start, Some(&padded), &plan)? {
                exit = Padded::Overflow;
                break;
            }
            let got = out.len() - start;
            if got == target {
                return Ok(Written {
                    padded: Padded::Yes,
                    ..written
                });
            }
            let Some(next) = (pad + target).checked_sub(got) else {
                exit = Padded::BelowZero;
                break;
            };
            pad = next;
        }

        // Step 2 again, unpadded. It fit once, and nothing it reads changed since.
        out.truncate(start);
        if !self.write_plan(out, start, Some(chosen), &plan)? {
            out.truncate(start);
            return Err(ProtoError::MessageTooLong { len });
        }
        Ok(Written {
            padded: exit,
            ..written
        })
    }

    /// The three steps of [`Message::write_within`], with `edns` as the OPT record they start from.
    /// Returns what went out and the plan of the step that wrote it.
    fn write_steps(
        &self,
        out: &mut Vec<u8>,
        start: usize,
        limit: usize,
        edns: Option<&Edns<'_>>,
    ) -> Result<(Written, Plan), ProtoError> {
        let mut result = self.write_within_inner(out, start, limit, edns, false).map(
            |(truncated, stop, cut)| {
                (
                    Written {
                        truncated,
                        extended_errors: Kept::Whole,
                        padded: Padded::NotRequested,
                    },
                    (stop, cut),
                )
            },
        );

        // Steps 2 and 3. An answer that fits the first time builds no copy.
        //
        // A later step can fail where an earlier one succeeded, because more
        // records fit and one of them cannot be written. The answer is then the
        // last step that succeeded, which `best` holds with its OPT record, and
        // `stale` says that the buffer holds the failed step instead.
        let mut best: Option<Edns<'static>> = None;
        let mut stale = false;
        for step in [Kept::Codes, Kept::Nothing] {
            // The next step runs where this one dropped any record, with TC or without. An
            // explanation never costs a record, and that holds for an additional record
            // that is extra information too.
            if matches!(result, Ok((_, (stop, _))) if stop == SECTIONS) {
                break;
            }
            let Some(cut) = edns.and_then(|edns| edns.cut_extended_errors(step)) else {
                continue;
            };
            let dropped_errors = step == Kept::Nothing;
            match self.write_within_inner(out, start, limit, Some(&cut), dropped_errors) {
                Ok((truncated, stop, kept)) => {
                    result = Ok((
                        Written {
                            truncated,
                            extended_errors: step,
                            padded: Padded::NotRequested,
                        },
                        (stop, kept),
                    ));
                    best = Some(cut);
                    stale = false;
                }
                Err(error) if result.is_err() => result = Err(error),
                Err(_) => stale = true,
            }
        }

        if let (true, Ok((written, _))) = (stale, &result) {
            // The same step again, so the same bytes. It succeeded once, and the
            // writer reads nothing that changed since.
            let edns = best.as_ref().or(edns);
            let dropped_errors = written.extended_errors == Kept::Nothing;
            if let Err(error) = self.write_within_inner(out, start, limit, edns, dropped_errors) {
                result = Err(error);
            }
        }
        if result.is_err() {
            out.truncate(start);
        }
        let (written, (stop, cut)) = result?;
        Ok((
            written,
            Plan {
                edns: best,
                stop,
                cut,
                truncated: written.truncated,
            },
        ))
    }

    /// Write `plan` again with `edns` as its OPT record, under the 65535 octets of a message, and
    /// with the TC bit of the step that made the plan. Returns `false` where the write passed the
    /// message limit, which a padding option can make it do. On an error, `out` keeps nothing past
    /// `start`.
    fn write_plan(
        &self,
        out: &mut Vec<u8>,
        start: usize,
        edns: Option<&Edns<'_>>,
        plan: &Plan,
    ) -> Result<bool, ProtoError> {
        let result = self.wire_flags_and_extension().and_then(|(flags, _)| {
            match self.write_body(out, start, MAX_MESSAGE_LEN, edns, plan.stop, plan.cut) {
                Ok(Body::Fits(counts)) => self
                    .write_header(out, start, flags, plan.truncated, counts)
                    .map(|()| true),
                Ok(Body::Overflowed { .. }) | Err(ProtoError::MessageTooLong { .. }) => Ok(false),
                Err(error) => Err(error),
            }
        });
        if result.is_err() {
            out.truncate(start);
        }
        result
    }

    /// One step of [`Message::write_within`], with `edns` as the OPT record.
    ///
    /// Returns whether this step set TC: it dropped a record, or the caller
    /// says with `dropped_errors` that it removed an Extended DNS Error. Then the
    /// plan of its last attempt: the section it cut and how many records of it
    /// it kept.
    fn write_within_inner(
        &self,
        out: &mut Vec<u8>,
        start: usize,
        limit: usize,
        edns: Option<&Edns<'_>>,
        dropped_errors: bool,
    ) -> Result<(bool, usize, usize), ProtoError> {
        let (flags, _) = self.wire_flags_and_extension()?;

        // How much of the message this attempt writes. Sections before `stop`
        // go in whole, section `stop` keeps its first `cut` records, and the
        // sections after it are dropped.
        //
        // Compression is what makes one attempt too few. Dropping a set can
        // take away the pointer target of a record that stays, which then grows
        // and can itself run past the limit. So the writer tries again with a
        // smaller plan.
        //
        // Each attempt asks for less than the one before: an overflow reports a
        // section at or before `stop`, so `stop` never rises, and when it is the
        // same section the overflowing record sits inside the current cut, so
        // `cut` falls.
        //
        // The number of attempts is bounded rather than open, so a message
        // cannot make the writer measure it many times over. See
        // [`MAX_ATTEMPTS`].
        let mut stop = SECTIONS;
        let mut cut = 0;
        let mut written = None;

        for attempt in 1..=MAX_ATTEMPTS {
            out.truncate(start);
            match self.write_body(out, start, limit, edns, stop, cut)? {
                Body::Fits(counts) => {
                    written = Some(counts);
                    break;
                }
                Body::Overflowed { section, index } => {
                    (stop, cut) = next_plan(attempt, section, index);
                }
            }
        }

        let Some(counts) = written else {
            // The last attempt keeps nothing from the section that overflowed,
            // so reaching here means the bytes before that section stopped
            // fitting, which they cannot. Reported rather than asserted: this
            // crate does not panic on network input.
            return Err(ProtoError::MessageTooLong {
                len: out.len() - start,
            });
        };
        // Only a dropped record that the answer needs sets TC (RFC 2181 section 9): one of the
        // answer or the authority section, or a required additional record. The rest of the
        // additional section is extra information, and a client gains nothing from asking again.
        // A TSIG record counts as needed too: without it a signed message reads as one that was
        // never signed (RFC 8945 section 5.2).
        //
        // Whether an additional record went is read from the plan as `write_body` applies it: past
        // the cut, or before it in a set that reaches past it, which goes whole.
        let went = |index: usize| match stop {
            ADDITIONAL => {
                index >= cut
                    || self.additionals.get(index).is_some_and(|record| {
                        self.additionals
                            .get(cut..)
                            .unwrap_or_default()
                            .iter()
                            .any(|later| same_set(later, record))
                    })
            }
            stop => stop < ADDITIONAL,
        };
        let needed_went = (0..self.required_additionals.min(self.additionals.len())).any(went)
            || self
                .additionals
                .iter()
                .enumerate()
                .any(|(index, record)| record.record_type() == RecordType::TSIG && went(index));
        let truncated = stop < ADDITIONAL || needed_went || dropped_errors;
        self.write_header(out, start, flags, truncated, counts)?;
        Ok((truncated, stop, cut))
    }

    /// Write the header of an attempt over the placeholder at `start`, with the counts of what
    /// went out and TC where `truncated` says the writer set it.
    fn write_header(
        &self,
        out: &mut [u8],
        start: usize,
        flags: Flags,
        truncated: bool,
        counts: [u16; 3],
    ) -> Result<(), ProtoError> {
        let mut header = Header::from_parts(
            self.id,
            // A message that arrived truncated stays truncated, whether or not
            // this writer dropped anything of its own.
            flags.with_truncated(truncated || flags.truncated()),
        );
        header.set_counts(
            section_len(Section::Question, self.questions.len())?,
            counts[0],
            counts[1],
            counts[2] + u16::from(self.edns.is_some()),
        );
        let mut header_bytes = Vec::with_capacity(Header::LEN);
        header.write(&mut header_bytes);
        out[start..start + Header::LEN].copy_from_slice(&header_bytes);
        Ok(())
    }

    /// Write one attempt at the header, the question, and the sections the plan
    /// allows.
    ///
    /// `edns` is the OPT record of this step. `stop` and `cut` are the plan: sections before `stop` go in whole,
    /// section `stop` keeps its first `cut` records, and the rest are dropped.
    fn write_body(
        &self,
        out: &mut Vec<u8>,
        start: usize,
        limit: usize,
        edns: Option<&Edns<'_>>,
        stop: usize,
        cut: usize,
    ) -> Result<Body, ProtoError> {
        let mut offsets = NameOffsets::new(start);
        // Space held back for the OPT record until it is written. It is the one
        // record the writer will not drop.
        let mut opt_reserve = edns.map_or(0, Edns::wire_len);

        // The header and the question are not droppable, so they decide whether
        // a truncated answer is possible at all.
        out.extend_from_slice(&[0u8; Header::LEN]);
        for question in &self.questions {
            question.write_compressed(out, &mut offsets);
        }
        if out.len() - start + opt_reserve > limit {
            return Err(ProtoError::MessageTooLong {
                len: out.len() - start + opt_reserve,
            });
        }

        let opt_at = self.opt_index();
        let mut counts = [0u16; 3];

        for (section_index, section) in [&self.answers, &self.authorities, &self.additionals]
            .into_iter()
            .enumerate()
        {
            if section_index > stop {
                break;
            }
            let keep = if section_index == stop {
                cut
            } else {
                section.len()
            };

            for (index, record) in section.iter().enumerate().take(keep) {
                // A set is written whole or not at all. A record whose set
                // reaches past the cut is left out, even though it sits inside
                // it.
                if section[keep..].iter().any(|later| same_set(later, record)) {
                    continue;
                }

                // OPT goes back where it was found, so a trailing TSIG record
                // stays last. Its space is already reserved, so it always fits.
                if section_index == ADDITIONAL && opt_at == Some(index) {
                    self.write_edns(out, edns)?;
                    opt_reserve = 0;
                }

                record.write_compressed(out, &mut offsets)?;
                if out.len() - start + opt_reserve > limit {
                    // The caller empties the buffer before the next attempt, so
                    // there is nothing to undo here.
                    return Ok(Body::Overflowed {
                        section: section_index,
                        index,
                    });
                }
                counts[section_index] += 1;
            }
        }

        // Anything the plan dropped took OPT's remembered position with it, so
        // it lands last instead.
        if opt_reserve > 0 {
            self.write_edns(out, edns)?;
        }

        Ok(Body::Fits(counts))
    }

    /// Where the OPT record sits among the additional records.
    ///
    /// A message we built ourselves has no remembered position, so OPT lands
    /// last. A parsed one that gained or lost records has its position clamped
    /// to what the section can still hold.
    fn opt_index(&self) -> Option<usize> {
        self.edns.as_ref().map(|_| {
            self.opt_position
                .unwrap_or(self.additionals.len())
                .min(self.additionals.len())
        })
    }

    fn write_inner(&self, out: &mut Vec<u8>, start: usize) -> Result<(), ProtoError> {
        let mut offsets = NameOffsets::new(start);
        self.header()?.write(out);

        for question in &self.questions {
            question.write_compressed(out, &mut offsets);
        }
        for section in [&self.answers, &self.authorities] {
            for record in section {
                record.write_compressed(out, &mut offsets)?;
            }
        }

        // OPT goes back where it was found. Appended last, it lands behind a
        // trailing TSIG record, which RFC 8945 section 5.2 forbids.
        let opt_at = self.opt_index();
        for (index, record) in self.additionals.iter().enumerate() {
            if opt_at == Some(index) {
                self.write_edns(out, self.edns.as_ref())?;
            }
            record.write_compressed(out, &mut offsets)?;
        }
        if opt_at == Some(self.additionals.len()) {
            self.write_edns(out, self.edns.as_ref())?;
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
pub(crate) type ParsedAdditional<'a> = (Vec<Record<'a>>, Option<Edns<'a>>, u8, Option<usize>);

/// Read the additional section, routing the one OPT record it can contain to
/// `Edns` instead of collecting it as a resource record.
pub(crate) fn parse_additional<'a>(
    message: &'a [u8],
    pos: &mut usize,
    count: u16,
) -> Result<ParsedAdditional<'a>, ProtoError> {
    parse_additional_with(message, pos, count, Record::parse)
}

/// [`parse_additional`], where `record` reads each ordinary record.
fn parse_additional_with<'a>(
    message: &'a [u8],
    pos: &mut usize,
    count: u16,
    record: ParseOne<'a, Record<'a>>,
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
            let (parsed, next) = record(message, start)?;
            records.push(parsed);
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

#[cfg(any(test, fuzzing))]
pub(crate) mod keeping;

#[cfg(test)]
mod tests;

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod refusal_tests {
    use super::*;
    use crate::{Ceiling, PADDING};

    /// `www.example.com`, uncompressed.
    const NAME: &[u8] = b"\x03www\x07example\x03com\x00";

    /// A header with these counts, and the RD bit set.
    fn header(qdcount: u16, ancount: u16, nscount: u16, arcount: u16) -> Vec<u8> {
        let mut bytes = vec![0xab, 0xcd, 0x01, 0x00];
        for count in [qdcount, ancount, nscount, arcount] {
            bytes.extend_from_slice(&count.to_be_bytes());
        }
        bytes
    }

    fn question(name: &[u8]) -> Vec<u8> {
        let mut bytes = name.to_vec();
        bytes.extend_from_slice(&[0, 1, 0, 1]);
        bytes
    }

    /// An OPT record with this owner, version, and options.
    fn opt(owner: &[u8], version: u8, options: &[u8]) -> Vec<u8> {
        let mut bytes = owner.to_vec();
        bytes.extend_from_slice(&41u16.to_be_bytes());
        bytes.extend_from_slice(&1232u16.to_be_bytes());
        bytes.extend_from_slice(&[0, version, 0x80, 0]);
        bytes.extend_from_slice(&u16::try_from(options.len()).unwrap().to_be_bytes());
        bytes.extend_from_slice(options);
        bytes
    }

    /// A record of `rtype` owned by the root, with this data.
    fn record(rtype: u16, data: &[u8]) -> Vec<u8> {
        let mut bytes = vec![0];
        bytes.extend_from_slice(&rtype.to_be_bytes());
        bytes.extend_from_slice(&[0, 255, 0, 0, 0, 0]);
        bytes.extend_from_slice(&u16::try_from(data.len()).unwrap().to_be_bytes());
        bytes.extend_from_slice(data);
        bytes
    }

    fn query(parts: &[Vec<u8>]) -> Vec<u8> {
        parts.concat()
    }

    /// The refusal, written padded as the pipeline writes it over DoH.
    fn padded(refusal: &Refusal<'_>) -> Vec<u8> {
        let padding = Padding::response_to(&refusal.query, Ceiling::MessageLimit).unwrap();
        let mut out = Vec::new();
        let written = refusal
            .response
            .write_within_padded(&mut out, MAX_MESSAGE_LEN, padding)
            .unwrap();
        assert_eq!(written.padded, Padded::Yes);
        out
    }

    /// A query with an OPT record gets a REFUSED with its question, its ID and RD, the DO bit,
    /// and an OPT record, padded to 468. One with an OPT record and a TSIG record too.
    #[test]
    fn a_query_with_an_opt_record_gets_a_padded_refused() {
        let opt = opt(b"\x00", 0, &[]);
        let tsig = record(250, &[0x5a; 40]);
        for bytes in [
            query(&[header(1, 0, 0, 1), question(NAME), opt.clone()]),
            query(&[
                header(1, 0, 0, 2),
                question(NAME),
                opt.clone(),
                tsig.clone(),
            ]),
            query(&[header(1, 0, 0, 2), question(NAME), tsig, opt]),
        ] {
            let refusal = Message::refusal_to(&bytes, 1232).expect("a refusal");
            let out = padded(&refusal);
            assert_eq!(out.len(), 468);
            let parsed = Message::parse(&out).unwrap();
            assert_eq!(parsed.rcode(), Rcode::REFUSED);
            assert_eq!(parsed.id, 0xabcd);
            assert!(parsed.flags.recursion_desired());
            assert_eq!(parsed.flags.kind(), crate::MessageKind::Response);
            assert_eq!(parsed.questions[0].name.to_string(), "www.example.com.");
            let edns = parsed.edns.unwrap();
            assert!(edns.dnssec_ok);
            assert_eq!(
                edns.options().filter(|(code, _)| *code == PADDING).count(),
                1
            );
            assert!(parsed.additionals.is_empty(), "the TSIG record went back");
        }
    }

    /// A query with no OPT record gets a REFUSED with its question and no OPT record.
    #[test]
    fn a_query_with_no_opt_record_gets_a_refused_without_one() {
        let bytes = query(&[header(1, 0, 0, 0), question(NAME)]);
        let refusal = Message::refusal_to(&bytes, 1232).unwrap();
        assert_eq!(refusal.response.rcode(), Rcode::REFUSED);
        assert!(refusal.response.edns.is_none());
        assert_eq!(
            Padding::response_to(&refusal.query, Ceiling::MessageLimit),
            None
        );
    }

    /// Every shape outside the bound of the reader gets `None`, so the transport sends the 12
    /// octets of a bare header.
    #[test]
    fn a_query_outside_the_bound_gets_none() {
        let root_opt = || opt(b"\x00", 0, &[]);
        // The second name is a pointer to the first, at offset 12.
        let compressed = [0xc0, 12, 0, 1, 0, 1];
        let mut many = header(8160, 0, 0, 0);
        for _ in 0..8160 {
            many.extend_from_slice(&question(b"\x00")[..5]);
        }
        let whole = query(&[header(1, 0, 0, 1), question(NAME), root_opt()]);
        let mut past_end = whole.clone();
        let rdlength = past_end.len() - 2;
        past_end[rdlength..].copy_from_slice(&4u16.to_be_bytes());
        let cases = [
            (
                "two questions",
                query(&[header(2, 0, 0, 0), question(NAME), compressed.to_vec()]),
            ),
            ("8160 questions", many),
            (
                "an answer record",
                query(&[header(1, 1, 0, 0), question(NAME), record(1, &[1, 2, 3, 4])]),
            ),
            (
                "an authority record",
                query(&[header(1, 0, 1, 0), question(NAME), record(1, &[1, 2, 3, 4])]),
            ),
            (
                "three additional records",
                query(&[
                    header(1, 0, 0, 3),
                    question(NAME),
                    root_opt(),
                    record(250, &[]),
                    record(250, &[]),
                ]),
            ),
            (
                "two OPT records",
                query(&[header(1, 0, 0, 2), question(NAME), root_opt(), root_opt()]),
            ),
            ("a cut question", whole[..20].to_vec()),
            ("an RDLENGTH past the end", past_end),
            (
                "an OPT owner that is not the root",
                query(&[
                    header(1, 0, 0, 1),
                    question(NAME),
                    opt(b"\x01a\x00", 0, &[]),
                ]),
            ),
            ("trailing bytes", query(&[whole.clone(), vec![0]])),
            ("a header cut short", whole[..8].to_vec()),
        ];
        for (name, bytes) in cases {
            assert_eq!(Message::refusal_to(&bytes, 1232), None, "{name}");
        }
    }

    /// A query of 65532 octets whose OPT record holds 16376 empty options gets a padded REFUSED.
    /// The reader skips the options in one step, and the refusal carries none of them.
    #[test]
    fn a_query_of_many_options_gets_a_padded_refused() {
        let options: Vec<u8> = [0u8, 3, 0, 0].repeat(16376);
        let bytes = query(&[
            header(1, 0, 0, 1),
            question(b"\x00"),
            opt(b"\x00", 0, &options),
        ]);
        assert_eq!(bytes.len(), 65532);
        let refusal = Message::refusal_to(&bytes, 1232).unwrap();
        assert_eq!(refusal.query.edns.as_ref().unwrap().options().count(), 0);
        assert_eq!(padded(&refusal).len(), 468);
    }

    /// A version above the supported one gets BADVERS, as `Message::response_to` gives it.
    #[test]
    fn a_query_of_a_later_edns_version_gets_badvers() {
        let bytes = query(&[header(1, 0, 0, 1), question(NAME), opt(b"\x00", 1, &[])]);
        let refusal = Message::refusal_to(&bytes, 1232).unwrap();
        assert_eq!(refusal.response.rcode(), Rcode::BADVERS);
        assert_eq!(padded(&refusal).len(), 468);
    }
}
