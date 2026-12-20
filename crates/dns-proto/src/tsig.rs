//! TSIG ([RFC 8945](https://datatracker.ietf.org/doc/html/rfc8945)): the record that signs one DNS
//! message, its place in the message, and the octets that its MAC covers.
//!
//! This module holds the wire alone, with no crypto, as the rest of the crate. `tadoru-core` is to
//! hold the keys and the HMAC, and to feed the octets of [`request_input`], [`answer_input`],
//! [`prior_mac_input`] and [`later_input`] to it.
//!
//! [`find`] holds a message to the rules of the place and the form of a TSIG record (RFC 8945
//! section 5.2), the step before any check of a key, in this order:
//!
//! 1. The header reads, and the message is at most 65,535 octets. Else `Malformed`.
//! 2. Where ANCOUNT, NSCOUNT and ARCOUNT are all 0, nothing more is read, and there is no record.
//! 3. Every question and every record of the three sections reads: of a record, its owner, its
//!    fixed fields and the length of its data, never its data. Else `Malformed`. The walk follows a
//!    compression pointer in an owner, as every reader of names does.
//! 4. No record of type TSIG: no TSIG record. More than one, in any sections: `Repeated`.
//! 5. The one TSIG record is in the additional section, else `Section`, and is its last record,
//!    else `NotLast`. No octet follows it, else `Malformed`: the MAC would not cover that octet.
//! 6. The record has the class ANY, else `Class`, and the TTL 0, else `Ttl` (section 4.2).
//! 7. Its algorithm name is written in full, else `CompressedAlgorithm` (section 4.2, which cites
//!    RFC 3597). The key name, the owner, can be a pointer, because some signers compress it.
//! 8. Its data reads to the octet: the algorithm name, Time Signed, Fudge, MAC Size, the MAC,
//!    Original ID, Error, Other Len and Other Data fill its RDLENGTH exactly. Else `Data`.
//!
//! RFC 8945 section 5.2 answers each fault with FORMERR. No field is checked against a key, a
//! clock or a request here: that is the work of `tadoru-core`.

#[cfg(any(test, fuzzing))]
pub(crate) mod fuzzing;
mod input;

pub use input::{answer_input, later_input, prior_mac_input, request_input};

use core::fmt;
use std::borrow::Cow;

use crate::message::MAX_MESSAGE_LEN;
use crate::{Class, Header, Name, ProtoError, Question, RecordType, Section};

/// The layout of a TSIG record.
mod wire {
    /// The octets of TYPE, CLASS, TTL and RDLENGTH after the owner.
    pub const RECORD_FIXED: usize = 10;
    /// The octets of the fields of the data after the algorithm name, with an empty MAC and empty
    /// Other Data: Time Signed 6, Fudge 2, MAC Size 2, Original ID 2, Error 2 and Other Len 2.
    pub const DATA_FIXED: usize = 16;
    /// The octets of Time Signed.
    pub const TIME: usize = 6;
    /// Where ARCOUNT sits in the header.
    pub const ARCOUNT: core::ops::Range<usize> = 10..12;
    /// Where the ID sits in the header.
    pub const ID: core::ops::Range<usize> = 0..2;
    /// The octets of a compression pointer.
    pub const POINTER: u16 = 0xC000;
}

/// The field Error of a TSIG record (RFC 8945 section 4.2): the extended code of the TSIG check in
/// an answer, and 0 in a request.
///
/// A newtype, not an enum, so that a code this crate does not name still reads and writes. The
/// codes of RFC 8945 have constants.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TsigError(u16);

impl TsigError {
    /// No error: every request, and an answer that passed its check.
    pub const NOERROR: Self = Self(0);
    /// The MAC did not check (RFC 8945 section 5.2.2).
    pub const BADSIG: Self = Self(16);
    /// The key or its algorithm is not one that the server holds (RFC 8945 section 5.2.1).
    pub const BADKEY: Self = Self(17);
    /// The time of the server is outside Time Signed and Fudge (RFC 8945 section 5.2.3).
    pub const BADTIME: Self = Self(18);
    /// The MAC is shorter than the policy of the server takes (RFC 8945 section 5.2.4).
    pub const BADTRUNC: Self = Self(22);

    pub const fn new(value: u16) -> Self {
        Self(value)
    }

    pub const fn value(self) -> u16 {
        self.0
    }
}

/// The name of the code where RFC 8945 names it, else its number.
impl fmt::Display for TsigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::NOERROR => f.write_str("NOERROR"),
            Self::BADSIG => f.write_str("BADSIG"),
            Self::BADKEY => f.write_str("BADKEY"),
            Self::BADTIME => f.write_str("BADTIME"),
            Self::BADTRUNC => f.write_str("BADTRUNC"),
            Self(other) => write!(f, "{other}"),
        }
    }
}

/// Why a message fails the place and the form of its TSIG record. Each variant is a step of the
/// order of the module documentation, and each gets FORMERR (RFC 8945 section 5.2).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum TsigFault {
    #[error("the message does not read: {0}")]
    Malformed(ProtoError),
    #[error("the message holds more than one TSIG record")]
    Repeated,
    #[error("a TSIG record is in the {0} section, and it belongs in the additional section")]
    Section(Section),
    #[error("the TSIG record is not the last record of the additional section")]
    NotLast,
    #[error("the TSIG record has the class {0}, and a TSIG record has the class ANY")]
    Class(Class),
    #[error("the TSIG record has the TTL {0}, and a TSIG record has the TTL 0")]
    Ttl(u32),
    #[error("the algorithm name of the TSIG record is compressed, and it must be in full")]
    CompressedAlgorithm,
    #[error("the data of the TSIG record does not read: {0}")]
    Data(ProtoError),
}

/// A TSIG record (RFC 8945 section 4.2): the key name, which is its owner, and the fields of its
/// data. The class is always ANY and the TTL always 0, so neither is a field.
///
/// Time Signed fits 48 bits, which [`Tsig::new`] holds. The MAC and Other Data are octets of any
/// length here. [`append`] refuses a record whose data passes the 65,535 octets of RDLENGTH.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tsig<'a> {
    name: Name<'a>,
    algorithm: Name<'a>,
    time_signed: u64,
    fudge: u16,
    mac: Cow<'a, [u8]>,
    original_id: u16,
    error: TsigError,
    other_data: Cow<'a, [u8]>,
}

impl<'a> Tsig<'a> {
    /// The largest Time Signed: 48 bits of seconds.
    pub const MAX_TIME: u64 = 0xFFFF_FFFF_FFFF;

    /// A record with no MAC, the Error NOERROR and no Other Data. `None` where `time_signed`
    /// passes [`Tsig::MAX_TIME`].
    pub fn new(
        name: Name<'a>,
        algorithm: Name<'a>,
        time_signed: u64,
        fudge: u16,
        original_id: u16,
    ) -> Option<Self> {
        (time_signed <= Self::MAX_TIME).then_some(Self {
            name,
            algorithm,
            time_signed,
            fudge,
            mac: Cow::Borrowed(&[]),
            original_id,
            error: TsigError::NOERROR,
            other_data: Cow::Borrowed(&[]),
        })
    }

    #[must_use]
    pub fn with_mac(self, mac: impl Into<Cow<'a, [u8]>>) -> Self {
        Self {
            mac: mac.into(),
            ..self
        }
    }

    #[must_use]
    pub fn with_error(self, error: TsigError) -> Self {
        Self { error, ..self }
    }

    #[must_use]
    pub fn with_other_data(self, other_data: impl Into<Cow<'a, [u8]>>) -> Self {
        Self {
            other_data: other_data.into(),
            ..self
        }
    }

    /// The key name: the owner of the record, as it came, case included.
    pub fn name(&self) -> &Name<'a> {
        &self.name
    }

    /// The algorithm name, as it came, case included.
    pub fn algorithm(&self) -> &Name<'a> {
        &self.algorithm
    }

    /// Seconds since 1970-01-01 UTC, with no leap seconds, at the signature.
    pub fn time_signed(&self) -> u64 {
        self.time_signed
    }

    pub fn fudge(&self) -> u16 {
        self.fudge
    }

    /// The MAC, possibly truncated. Its length is MAC Size.
    pub fn mac(&self) -> &[u8] {
        &self.mac
    }

    pub fn original_id(&self) -> u16 {
        self.original_id
    }

    pub fn error(&self) -> TsigError {
        self.error
    }

    /// Other Data, exactly as it came. Its length is Other Len.
    pub fn other_data(&self) -> &[u8] {
        &self.other_data
    }

    /// The octets of the whole record with the key name in full: the most that [`append`] adds to
    /// any message. A bound for the room that a budget keeps for the record, such as the budget of
    /// an answer over UDP or of a message of a transfer. Not the length to pad to: the record can
    /// add fewer octets, and [`appended_len`] is the exact count for one message.
    pub fn wire_len(&self) -> usize {
        self.name.wire_len() + wire::RECORD_FIXED + self.rdata_len()
    }

    /// Take ownership, so the record can outlive the message it was read from.
    pub fn into_owned(self) -> Tsig<'static> {
        Tsig {
            name: self.name.into_owned(),
            algorithm: self.algorithm.into_owned(),
            time_signed: self.time_signed,
            fudge: self.fudge,
            mac: Cow::Owned(self.mac.into_owned()),
            original_id: self.original_id,
            error: self.error,
            other_data: Cow::Owned(self.other_data.into_owned()),
        }
    }

    fn rdata_len(&self) -> usize {
        self.algorithm.wire_len() + wire::DATA_FIXED + self.mac.len() + self.other_data.len()
    }

    /// The record at `offset` of `message`, whose type the walk of [`find`] read as TSIG and whose
    /// data ends inside the message: steps 6 to 8 of the module documentation.
    fn read(message: &'a [u8], offset: usize) -> Result<Self, TsigFault> {
        let (name, after) = Name::parse(message, offset).map_err(TsigFault::Malformed)?;
        let fixed = take(message, after, wire::RECORD_FIXED).map_err(TsigFault::Malformed)?;
        let class = Class::new(u16::from_be_bytes([fixed[2], fixed[3]]));
        let ttl = u32::from_be_bytes([fixed[4], fixed[5], fixed[6], fixed[7]]);
        let rdlength = usize::from(u16::from_be_bytes([fixed[8], fixed[9]]));
        if class != Class::ANY {
            return Err(TsigFault::Class(class));
        }
        if ttl != 0 {
            return Err(TsigFault::Ttl(ttl));
        }
        let start = after + wire::RECORD_FIXED;
        let end = start + rdlength;
        let (algorithm, mut at) =
            Name::parse_within(message, start, end).map_err(TsigFault::Data)?;
        // A name read with no pointer takes exactly its own length in the stream. One that ends in
        // a pointer takes the octets before the pointer and the 2 of the pointer, which is never
        // its length: the rest of the name is the root, of 1 octet, or at least 3.
        if at - start != algorithm.wire_len() {
            return Err(TsigFault::CompressedAlgorithm);
        }
        // Each field is read from the data alone, so that no field runs past RDLENGTH.
        let data = message.get(..end).unwrap_or_default();
        let mut field = |len: usize| -> Result<&'a [u8], TsigFault> {
            let octets = take(data, at, len).map_err(TsigFault::Data)?;
            at += len;
            Ok(octets)
        };
        let time = field(wire::TIME)?;
        let time_signed = time
            .iter()
            .fold(0u64, |sum, &octet| (sum << 8) | u64::from(octet));
        let fudge = u16_of(field(2)?);
        let mac_size = usize::from(u16_of(field(2)?));
        let mac = field(mac_size)?;
        let original_id = u16_of(field(2)?);
        let error = TsigError::new(u16_of(field(2)?));
        let other_len = usize::from(u16_of(field(2)?));
        let other_data = field(other_len)?;
        if at != end {
            return Err(TsigFault::Data(ProtoError::RdataLengthMismatch {
                offset: start,
                declared: rdlength,
                used: at - start,
            }));
        }
        Ok(Self {
            name,
            algorithm,
            time_signed,
            fudge,
            mac: Cow::Borrowed(mac),
            original_id,
            error,
            other_data: Cow::Borrowed(other_data),
        })
    }
}

/// The TSIG record of a message, and where it starts. [`find`] gives it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Found<'a> {
    message: &'a [u8],
    offset: usize,
    record: Tsig<'a>,
}

impl<'a> Found<'a> {
    pub fn record(&self) -> &Tsig<'a> {
        &self.record
    }

    pub fn into_record(self) -> Tsig<'a> {
        self.record
    }

    /// Where the record starts in the message: the first octet of its owner. [`without`] gives the
    /// message before it with ARCOUNT less one, which the functions of the MAC input take.
    pub fn offset(&self) -> usize {
        self.offset
    }
}

/// The TSIG record of `message`, in the order of the module documentation. `None` where the
/// message holds no TSIG record.
pub fn find(message: &[u8]) -> Result<Option<Found<'_>>, TsigFault> {
    let header = Header::parse(message).map_err(TsigFault::Malformed)?;
    find_counted(message, &header)
}

/// [`find`] with the counts of `header`, which the caller read from the message as it came. The
/// octets of the header in `message` are not read, so the copy of
/// [`header_free`](crate::header_free) reads: a name that points into the header then fails. The
/// record that it gives is for the reads of its names. The strip of the record and the input of a
/// MAC read the message as it came, by [`find`].
pub fn find_counted<'m>(
    message: &'m [u8],
    header: &Header,
) -> Result<Option<Found<'m>>, TsigFault> {
    if message.len() > MAX_MESSAGE_LEN {
        return Err(TsigFault::Malformed(ProtoError::MessageTooLong {
            len: message.len(),
        }));
    }
    if message.len() < Header::LEN {
        return Err(TsigFault::Malformed(ProtoError::UnexpectedEnd {
            offset: 0,
            needed: Header::LEN,
            available: message.len(),
        }));
    }
    let answers = usize::from(header.ancount());
    let authorities = usize::from(header.nscount());
    let records = answers + authorities + usize::from(header.arcount());
    if records == 0 {
        return Ok(None);
    }
    let mut at = Header::LEN;
    for _ in 0..header.qdcount() {
        let (_, next) = Question::parse(message, at).map_err(TsigFault::Malformed)?;
        at = next;
    }
    // Each record takes at least 11 octets, so the walk ends within the length of the message.
    let mut first = None;
    let mut seen = 0usize;
    for index in 0..records {
        let (record_type, end) = walk(message, at).map_err(TsigFault::Malformed)?;
        if record_type == RecordType::TSIG {
            seen += 1;
            first.get_or_insert((index, at));
        }
        at = end;
    }
    let Some((index, offset)) = first else {
        return Ok(None);
    };
    if seen > 1 {
        return Err(TsigFault::Repeated);
    }
    if index < answers {
        return Err(TsigFault::Section(Section::Answer));
    }
    if index < answers + authorities {
        return Err(TsigFault::Section(Section::Authority));
    }
    if index + 1 != records {
        return Err(TsigFault::NotLast);
    }
    if at != message.len() {
        return Err(TsigFault::Malformed(ProtoError::TrailingBytes {
            offset: at,
            len: message.len() - at,
        }));
    }
    let record = Tsig::read(message, offset)?;
    Ok(Some(Found {
        message,
        offset,
        record,
    }))
}

/// The message of `found` without its TSIG record, and with ARCOUNT less one (RFC 8945 section
/// 5.2). The header ID stays as it came: the answer goes back with it.
pub fn without(found: &Found<'_>) -> Vec<u8> {
    let mut message = found
        .message
        .get(..found.offset)
        .unwrap_or_default()
        .to_vec();
    if let Some(count) = message.get_mut(wire::ARCOUNT) {
        let less = u16::from_be_bytes([count[0], count[1]]).saturating_sub(1);
        count.copy_from_slice(&less.to_be_bytes());
    }
    message
}

/// Add `record` as the last record of `message`, and one to its ARCOUNT (RFC 8945 sections 5.1
/// and 5.3).
///
/// The key name is written as a pointer into the name of the first question where the two end in
/// the same labels, in any case, and in full otherwise. The MAC covers the key name in its
/// canonical form, so the pointer changes no MAC. The algorithm name is always in full.
///
/// Refused, with `message` as it was: a message shorter than a header, an ARCOUNT of 65,535, data
/// past 65,535 octets, and a message that would pass 65,535 octets.
pub fn append(message: &mut Vec<u8>, record: &Tsig<'_>) -> Result<(), ProtoError> {
    let header = Header::parse(message)?;
    let arcount = header
        .arcount()
        .checked_add(1)
        .ok_or(ProtoError::SectionTooLong {
            section: Section::Additional,
            len: usize::from(u16::MAX) + 1,
        })?;
    let rdata_len = record.rdata_len();
    let rdlength =
        u16::try_from(rdata_len).map_err(|_| ProtoError::RdataTooLong { len: rdata_len })?;
    let owner = owner_octets(message, &record.name);
    let len = message.len() + owner.len() + wire::RECORD_FIXED + rdata_len;
    if len > MAX_MESSAGE_LEN {
        return Err(ProtoError::MessageTooLong { len });
    }
    let mac_size =
        u16::try_from(record.mac.len()).map_err(|_| ProtoError::RdataTooLong { len: rdata_len })?;
    let other_len = u16::try_from(record.other_data.len())
        .map_err(|_| ProtoError::RdataTooLong { len: rdata_len })?;
    message.reserve(len - message.len());
    message.extend_from_slice(&owner);
    message.extend_from_slice(&RecordType::TSIG.value().to_be_bytes());
    message.extend_from_slice(&Class::ANY.value().to_be_bytes());
    message.extend_from_slice(&[0; 4]);
    message.extend_from_slice(&rdlength.to_be_bytes());
    record.algorithm.write(message);
    message.extend_from_slice(&record.time_signed.to_be_bytes()[8 - wire::TIME..]);
    message.extend_from_slice(&record.fudge.to_be_bytes());
    message.extend_from_slice(&mac_size.to_be_bytes());
    message.extend_from_slice(&record.mac);
    message.extend_from_slice(&record.original_id.to_be_bytes());
    message.extend_from_slice(&record.error.value().to_be_bytes());
    message.extend_from_slice(&other_len.to_be_bytes());
    message.extend_from_slice(&record.other_data);
    if let Some(count) = message.get_mut(wire::ARCOUNT) {
        count.copy_from_slice(&arcount.to_be_bytes());
    }
    Ok(())
}

/// The octets that [`append`] would add to `message` for `record`: the owner, as a pointer into
/// the question or in full, the 10 octets of the type, class, TTL and RDLENGTH, and the data. The
/// count means something only where `append` takes the message. Where the header does not read, it
/// is the length with the key name in full.
///
/// The count depends on nothing of `message` but QDCOUNT of its header and the name of the first
/// question, written in full at offset 12. So a writer can count it from the header and the
/// question that an answer copies, before the answer exists. A writer that pads a message to a
/// block counts this, not [`Tsig::wire_len`], so the message with its record ends on the block.
pub fn appended_len(message: &[u8], record: &Tsig<'_>) -> usize {
    owner_octets(message, &record.name).len() + wire::RECORD_FIXED + record.rdata_len()
}

/// The octets of the key name `name` at the end of `message`: its first labels and a pointer to
/// the longest suffix that it shares with the name of the first question, or the name in full.
/// The root alone is not shared, because its pointer is longer than it.
///
/// The question name serves only where it is written in full right after the header, so that
/// each of its suffixes is a run of octets of the message.
fn owner_octets(message: &[u8], name: &Name<'_>) -> Vec<u8> {
    let key = name.wire();
    let asks = Header::parse(message).is_ok_and(|header| header.qdcount() > 0);
    let question = match Name::parse(message, Header::LEN) {
        Ok((question, end)) if asks && end - Header::LEN == question.wire_len() => question,
        _ => return key.to_vec(),
    };
    let asked = question.wire();
    for key_at in starts(key) {
        let suffix = &key[key_at..];
        if suffix.len() <= 1 || suffix.len() > asked.len() {
            continue;
        }
        let asked_at = asked.len() - suffix.len();
        if !starts(asked).any(|start| start == asked_at)
            || !asked[asked_at..].eq_ignore_ascii_case(suffix)
        {
            continue;
        }
        let target = Header::LEN + asked_at;
        let Ok(target) = u16::try_from(target) else {
            continue;
        };
        let mut octets = key[..key_at].to_vec();
        octets.extend_from_slice(&(wire::POINTER | target).to_be_bytes());
        return octets;
    }
    key.to_vec()
}

/// The offsets of the labels of a name in wire form, the root last, outermost first.
fn starts(wire: &[u8]) -> impl Iterator<Item = usize> + '_ {
    let mut at = Some(0);
    core::iter::from_fn(move || {
        let start = at?;
        at = match wire.get(start) {
            Some(&0) | None => None,
            Some(&len) => Some(start + 1 + usize::from(len)),
        };
        Some(start)
    })
}

/// The type of the record at `at` and the offset after it: its owner, its fixed fields and the
/// length of its data alone (step 3 of the module documentation).
fn walk(message: &[u8], at: usize) -> Result<(RecordType, usize), ProtoError> {
    let (_, after) = Name::parse(message, at)?;
    let fixed = take(message, after, wire::RECORD_FIXED)?;
    let record_type = RecordType::new(u16::from_be_bytes([fixed[0], fixed[1]]));
    let rdlength = usize::from(u16::from_be_bytes([fixed[8], fixed[9]]));
    let start = after + wire::RECORD_FIXED;
    take(message, start, rdlength)?;
    Ok((record_type, start + rdlength))
}

/// The `len` octets of `message` from `at`.
fn take(message: &[u8], at: usize, len: usize) -> Result<&[u8], ProtoError> {
    message.get(at..at + len).ok_or(ProtoError::UnexpectedEnd {
        offset: at,
        needed: len,
        available: message.len().saturating_sub(at),
    })
}

fn u16_of(octets: &[u8]) -> u16 {
    match octets {
        &[high, low] => u16::from_be_bytes([high, low]),
        _ => 0,
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests;
