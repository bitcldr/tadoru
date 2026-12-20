//! The reply to an update that a secondary forwarded, and the copy of a message whose names cannot
//! read its header.
//!
//! A server that forwards an update gives it a new ID, and a server that strips a TSIG record
//! changes ARCOUNT. A name that points into the header then reads another name after the change.
//! [`header_free`] makes a copy in which such a name fails, so a reader that takes the counts of the
//! real header ([`super::Update::parse_counted`], [`UpdateReply::parse_counted`] and
//! [`crate::tsig::find_counted`]) reads every other name as it reads in the message.
//!
//! RFC 2136 section 3.8 lets a primary answer with the header alone, with the zone section, or with
//! every section of the update copied back. [`UpdateReply`] reads all three, keeps the full code
//! with the upper bits of its OPT record, and keeps each record of an echo as it was read, so
//! [`UpdateReply::echoes`] compares the echo with the update before any reading of a class or a
//! lifetime can hide a difference.

use core::ops::Range;

use super::Raw;
use crate::message::{MIN_RECORD_LEN, parse_additional};
use crate::{Class, Header, Name, ProtoError, Question, RData, Rcode, RecordType};

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
#[path = "reply_tests.rs"]
mod tests;

/// The octet that takes the place of each octet of the header in a copy of [`header_free`]: the
/// label type `01`, which is no plain label and no compression pointer, so a name that reads it
/// fails.
const MASK: u8 = 0x40;

/// A copy of `message` whose first 12 octets, the header, are [`MASK`]. A message shorter than a
/// header is masked whole.
///
/// The copy is for the reads of names alone. Its header holds no count, no ID and no flags, so a
/// reader of it takes the header that the caller read from the message as it came.
pub fn header_free(message: &[u8]) -> Vec<u8> {
    let mut copy = message.to_vec();
    for octet in copy.iter_mut().take(Header::LEN) {
        *octet = MASK;
    }
    copy
}

/// The reply to an update, read from the wire (RFC 2136 section 3.8).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpdateReply<'a> {
    rcode: Rcode,
    zone: Option<Question<'a>>,
    prerequisites: Vec<Echoed<'a>>,
    updates: Vec<Echoed<'a>>,
}

/// One record of the prerequisite or the update section, as the wire holds it: the owner, the type,
/// the class, the lifetime of 32 bits as it came, and the data.
///
/// Two records are equal where their owners are equal by the comparison of DNS names, with no case,
/// and every other field is equal. Data that reads by its type compares its names the same way and
/// every other octet exactly. So does the data of a legacy type that this crate keeps opaque, such
/// as AFSDB, whose names are read by its layout. Other data compares its octets exactly.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Echoed<'a> {
    name: Name<'a>,
    rtype: RecordType,
    class: Class,
    ttl: u32,
    data: Data<'a>,
}

/// The data of an [`Echoed`] record.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Data<'a> {
    /// The data, read by its type, so a compressed name reads in full.
    Read(RData<'a>),
    /// The data of an opaque legacy type, with its names in full and in lowercase.
    Legacy(Vec<u8>),
    /// The octets as they came: no data, or data that does not read by its type.
    Octets(&'a [u8]),
}

impl<'a> UpdateReply<'a> {
    /// Read a reply to an update with the code and the counts of `header`, which the caller read
    /// from the message as it came. `message` can be the copy of [`header_free`].
    ///
    /// The zone section holds no entry or one. Every record of the two sections reads, the
    /// additional section reads with its OPT record, and no octet follows. The opcode, QR and the
    /// ID are the caller's to check: this reads the sections alone.
    pub fn parse_counted(message: &'a [u8], header: &Header) -> Result<Self, ProtoError> {
        if message.len() < Header::LEN {
            return Err(ProtoError::UnexpectedEnd {
                offset: 0,
                needed: Header::LEN,
                available: message.len(),
            });
        }
        let mut pos = Header::LEN;
        let zone = match header.qdcount() {
            0 => None,
            1 => {
                let (zone, next) = Question::parse(message, pos)?;
                pos = next;
                Some(zone)
            }
            count => return Err(ProtoError::UpdateZoneCount { count }),
        };
        let needed = MIN_RECORD_LEN
            * (usize::from(header.ancount())
                + usize::from(header.nscount())
                + usize::from(header.arcount()));
        let available = message.len() - pos;
        if needed > available {
            return Err(ProtoError::ImpossibleCounts { needed, available });
        }
        let section = |count: u16, pos: &mut usize| {
            let mut records = Vec::with_capacity(usize::from(count));
            for _ in 0..count {
                let (raw, next) = Raw::parse(message, *pos)?;
                records.push(Echoed::of(message, raw)?);
                *pos = next;
            }
            Ok::<_, ProtoError>(records)
        };
        let prerequisites = section(header.ancount(), &mut pos)?;
        let updates = section(header.nscount(), &mut pos)?;
        let (_, _, extended, _) = parse_additional(message, &mut pos, header.arcount())?;
        if pos != message.len() {
            return Err(ProtoError::TrailingBytes {
                offset: pos,
                len: message.len() - pos,
            });
        }
        Ok(Self {
            rcode: Rcode::from_parts(header.flags.rcode_low4(), extended),
            zone,
            prerequisites,
            updates,
        })
    }

    /// The code of the reply, with the upper bits of its OPT record.
    pub fn rcode(&self) -> Rcode {
        self.rcode
    }

    /// The zone section, or `None` where the reply carries none.
    pub fn zone(&self) -> Option<&Question<'a>> {
        self.zone.as_ref()
    }

    /// The prerequisite section as it came.
    pub fn prerequisites(&self) -> &[Echoed<'a>] {
        &self.prerequisites
    }

    /// The update section as it came.
    pub fn updates(&self) -> &[Echoed<'a>] {
        &self.updates
    }

    /// Whether the two sections of this reply are none, or the two sections of `update` record for
    /// record. `update` is the update that this reply answers, read by [`Self::parse_counted`] too.
    pub fn echoes(&self, update: &UpdateReply<'_>) -> bool {
        (self.prerequisites.is_empty() && self.updates.is_empty())
            || (self.prerequisites == update.prerequisites && self.updates == update.updates)
    }
}

impl<'a> Echoed<'a> {
    fn of(message: &'a [u8], raw: Raw<'a>) -> Result<Self, ProtoError> {
        let data = Data::of(message, raw.rtype, raw.data.clone())?;
        Ok(Self {
            name: raw.name,
            rtype: raw.rtype,
            class: raw.class,
            ttl: raw.ttl,
            data,
        })
    }
}

impl<'a> Data<'a> {
    /// No data as no octets. Other data reads by the reader of an answer, which keeps the octets of
    /// a type with no name in its data where they do not read, and refuses data of a type with a
    /// name that does not read. So every name of the data reads, and a name that points into the
    /// header of the copy of [`header_free`] fails.
    fn of(message: &'a [u8], rtype: RecordType, range: Range<usize>) -> Result<Self, ProtoError> {
        let octets = message.get(range.clone()).unwrap_or_default();
        if octets.is_empty() {
            return Ok(Self::Octets(octets));
        }
        match RData::parse(message, rtype, range.clone())? {
            RData::Unknown(_) => match crate::rdata::canonical_legacy(rtype, message, &range)? {
                Some(canonical) => Ok(Self::Legacy(canonical)),
                None => Ok(Self::Octets(octets)),
            },
            rdata => Ok(Self::Read(rdata)),
        }
    }
}
