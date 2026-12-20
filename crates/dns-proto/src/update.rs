//! An UPDATE message (RFC 2136 section 2): the zone, the prerequisites, and the records to add and
//! to delete.
//!
//! The prerequisite and update sections hold records whose class says what they mean, and a record
//! of class ANY carries no data. [`Message::parse`](crate::Message::parse) reads every record with
//! its data, so it refuses the empty A record of a deletion. [`Update::parse`] reads those two
//! sections by the rule of the section and the class instead.
//! Each rule it holds is a format rule of the RFC,
//! and its refusal is FORMERR. What the records mean against a zone, and every other code of the
//! answer, belong to `zone`.

use core::ops::Range;

use crate::message::{MIN_RECORD_LEN, parse_additional};
use crate::{
    Class, Edns, Flags, Header, Name, ProtoError, Question, RData, Record, RecordType, Ttl,
};

mod reply;

pub use reply::{Echoed, UpdateReply, header_free};

/// An UPDATE message, read from the wire.
///
/// Like [`Message`](crate::Message), it keeps no count: each section is as long as its list. The
/// fields are private and [`Update::parse`] is the one way to make one, so every update holds the
/// rules of its format: the class of each condition and change says what it is, and a record of
/// class ANY carries no data. Review found the fields public, which let a caller build an add of
/// class ANY that `zone` would take on trust.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Update<'a> {
    id: u16,
    flags: Flags,
    zone: Question<'a>,
    prerequisites: Vec<Prerequisite<'a>>,
    updates: Vec<UpdateRecord<'a>>,
    additionals: Vec<Record<'a>>,
    edns: Option<Edns<'a>>,
}

/// A condition of the prerequisite section (RFC 2136 section 2.4). The class of the record decides
/// which, and a condition that names no data holds none.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Prerequisite<'a> {
    /// Class ANY and type ANY: the name owns at least one record (section 2.4.4).
    InUse(Name<'a>),
    /// Class ANY and a type: a set of that type exists at the name, whatever it holds (section
    /// 2.4.1).
    Exists { name: Name<'a>, rtype: RecordType },
    /// Class NONE and type ANY: the name owns no record (section 2.4.5).
    NotInUse(Name<'a>),
    /// Class NONE and a type: no set of that type exists at the name (section 2.4.3).
    Absent { name: Name<'a>, rtype: RecordType },
    /// The class of the zone, with data: one record of a set that must be exactly the records of
    /// its name and type in this section (section 2.4.2). Its lifetime is zero. Its type is the type
    /// of a record: a condition of the zone class on a type that names no record, such as AXFR, reads
    /// as [`Prerequisite::Exists`] of that type, because no zone holds such a set.
    Holds(Record<'a>),
}

/// A change of the update section (RFC 2136 section 2.5). The class of the record decides which.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UpdateRecord<'a> {
    /// The class of the zone, with data: add the record (section 2.5.1).
    Add(Record<'a>),
    /// Class ANY and type ANY: delete every set at the name (section 2.5.3).
    DeleteName(Name<'a>),
    /// Class ANY and a type: delete the set of that type at the name (section 2.5.2).
    DeleteSet { name: Name<'a>, rtype: RecordType },
    /// Class NONE, with data: delete the one record that equals it (section 2.5.4). Its lifetime is
    /// zero.
    DeleteRecord(Record<'a>),
}

impl<'a> Update<'a> {
    /// Read an UPDATE message.
    ///
    /// The checks of the format that RFC 2136 sections 3.1, 3.2 and 3.4.1 answer with FORMERR: one
    /// entry in the zone section, of type SOA; a prerequisite with a
    /// lifetime of zero; no data where the class carries none; a deletion with a lifetime of zero; no
    /// type of a question where a record is added or deleted; and a class of a record that is the
    /// class of the zone, ANY or NONE. A name outside the zone is NOTZONE, which needs the zone, so
    /// `zone` decides it. The opcode is the caller's to read: this reads any message as an update.
    pub fn parse(message: &'a [u8]) -> Result<Self, ProtoError> {
        let header = Header::parse(message)?;
        Self::parse_counted(message, &header)
    }

    /// [`Update::parse`] with the ID, the flags and the counts of `header`, which the caller read
    /// from the message as it came. The octets of the header in `message` are not read, so a copy
    /// of [`header_free`] reads: every name that points into the header then fails, and every other
    /// name reads as it does in the message as it came.
    pub fn parse_counted(message: &'a [u8], header: &Header) -> Result<Self, ProtoError> {
        let mut pos = Header::LEN;
        if message.len() < Header::LEN {
            return Err(ProtoError::UnexpectedEnd {
                offset: 0,
                needed: Header::LEN,
                available: message.len(),
            });
        }

        // One zone, of type SOA (section 3.1.1), read first. A class of ANY or NONE names no zone,
        // and it would leave a record of the zone class with two meanings. Its error is not a
        // format error: the answer is the REFUSED of a zone this server does not hold, which RFC
        // 2136 section 3.1.1 answers with NOTAUTH. So the reader stops here, before a count or a
        // record can give FORMERR first. Review found the count bound ahead of it.
        if header.qdcount() != 1 {
            return Err(ProtoError::UpdateZoneCount {
                count: header.qdcount(),
            });
        }
        let (zone, after_zone) = Question::parse(message, pos)?;
        if zone.qtype != RecordType::SOA {
            return Err(ProtoError::UpdateZoneType { rtype: zone.qtype });
        }
        if zone.qclass == Class::ANY || zone.qclass == Class::NONE {
            return Err(ProtoError::UpdateZoneClass { class: zone.qclass });
        }
        pos = after_zone;

        // The counts of the other sections are a claim, held to what the rest of the message can
        // carry before a record is read, as `Message::parse` holds them.
        let needed = MIN_RECORD_LEN
            * (header.ancount() as usize + header.nscount() as usize + header.arcount() as usize);
        let available = message.len() - pos;
        if needed > available {
            return Err(ProtoError::ImpossibleCounts { needed, available });
        }

        let class = zone.qclass;
        let mut prerequisites = Vec::new();
        for _ in 0..header.ancount() {
            let (raw, next) = Raw::parse(message, pos)?;
            prerequisites.push(raw.into_prerequisite(message, class)?);
            pos = next;
        }
        let mut updates = Vec::new();
        for _ in 0..header.nscount() {
            let (raw, next) = Raw::parse(message, pos)?;
            updates.push(raw.into_update(message, class)?);
            pos = next;
        }
        let (additionals, edns, _, _) = parse_additional(message, &mut pos, header.arcount())?;

        if pos != message.len() {
            return Err(ProtoError::TrailingBytes {
                offset: pos,
                len: message.len() - pos,
            });
        }

        Ok(Self {
            id: header.id,
            flags: header.flags,
            zone,
            prerequisites,
            updates,
            additionals,
            edns,
        })
    }

    /// Chosen by the client, echoed by the server.
    pub fn id(&self) -> u16 {
        self.id
    }

    pub fn flags(&self) -> Flags {
        self.flags
    }

    /// The zone section: the name of the zone and its class. Its type is SOA.
    pub fn zone(&self) -> &Question<'a> {
        &self.zone
    }

    /// The prerequisite section, in the order of the message.
    pub fn prerequisites(&self) -> &[Prerequisite<'a>] {
        &self.prerequisites
    }

    /// The update section, in the order of the message, which is the order the changes apply in
    /// (RFC 2136 section 3.4.2).
    pub fn updates(&self) -> &[UpdateRecord<'a>] {
        &self.updates
    }

    /// The additional section, which this build does not read.
    pub fn additionals(&self) -> &[Record<'a>] {
        &self.additionals
    }

    /// The EDNS state of the request, which the answer echoes.
    pub fn edns(&self) -> Option<&Edns<'a>> {
        self.edns.as_ref()
    }

    /// The same update, owning every name and every record, so it outlives the packet. The query
    /// path reads an update, and the command applier applies it after the packet is gone.
    pub fn into_owned(self) -> Update<'static> {
        Update {
            id: self.id,
            flags: self.flags,
            zone: self.zone.into_owned(),
            prerequisites: self
                .prerequisites
                .into_iter()
                .map(Prerequisite::into_owned)
                .collect(),
            updates: self
                .updates
                .into_iter()
                .map(UpdateRecord::into_owned)
                .collect(),
            additionals: self
                .additionals
                .into_iter()
                .map(Record::into_owned)
                .collect(),
            edns: self.edns.map(Edns::into_owned),
        }
    }
}

impl Update<'static> {
    /// An update of the zone `zone`, of class IN, that makes `changes` in order and names no
    /// prerequisite. The server writes such an update for itself, as the record of an ACME challenge.
    ///
    /// It is written as a message of RFC 2136 and read back by [`Update::parse`], so it holds every
    /// rule of the format that an update from the wire holds. An add keeps its record. A deletion of
    /// one record is written with class NONE and a lifetime of zero, whatever its record holds, and
    /// a deletion of a set or a name with class ANY. A change that breaks a rule, such as an add of
    /// another class than IN, is the refusal of the reader. More changes than a count holds, and
    /// data longer than its length field holds, are refused before anything is read.
    pub fn build(
        id: u16,
        zone: &Name<'_>,
        changes: &[UpdateRecord<'_>],
    ) -> Result<Self, ProtoError> {
        Update::parse(&built_wire(id, zone, changes)?).map(Update::into_owned)
    }
}

/// The message of [`Update::build`], as it goes on the wire.
fn built_wire(
    id: u16,
    zone: &Name<'_>,
    changes: &[UpdateRecord<'_>],
) -> Result<Vec<u8>, ProtoError> {
    let mut out = Vec::with_capacity(Header::LEN + 64 * changes.len());
    out.extend_from_slice(&id.to_be_bytes());
    out.extend_from_slice(&Flags::query(crate::Opcode::UPDATE).to_wire().to_be_bytes());
    // RFC 2136 puts the changes in the third section, the authority section of a query.
    let count = u16::try_from(changes.len()).map_err(|_| ProtoError::SectionTooLong {
        section: crate::Section::Authority,
        len: changes.len(),
    })?;
    for section in [1, 0, count, 0] {
        out.extend_from_slice(&section.to_be_bytes());
    }
    zone.write(&mut out);
    out.extend_from_slice(&RecordType::SOA.value().to_be_bytes());
    out.extend_from_slice(&Class::IN.value().to_be_bytes());
    // The fields of a change that carries no record of its own: its owner, type, class, a
    // lifetime of zero, and its data.
    let fields =
        |out: &mut Vec<u8>, name: &Name<'_>, rtype: RecordType, class: Class, data: &[u8]| {
            let len = u16::try_from(data.len())
                .map_err(|_| ProtoError::RdataTooLong { len: data.len() })?;
            name.write(out);
            out.extend_from_slice(&rtype.value().to_be_bytes());
            out.extend_from_slice(&class.value().to_be_bytes());
            out.extend_from_slice(&0u32.to_be_bytes());
            out.extend_from_slice(&len.to_be_bytes());
            out.extend_from_slice(data);
            Ok::<(), ProtoError>(())
        };
    for change in changes {
        match change {
            UpdateRecord::Add(record) => record.write(&mut out)?,
            UpdateRecord::DeleteRecord(record) => {
                let mut data = Vec::new();
                record.rdata.write(&mut data);
                fields(
                    &mut out,
                    &record.name,
                    record.record_type(),
                    Class::NONE,
                    &data,
                )?;
            }
            UpdateRecord::DeleteSet { name, rtype } => {
                fields(&mut out, name, *rtype, Class::ANY, &[])?;
            }
            UpdateRecord::DeleteName(name) => {
                fields(&mut out, name, RecordType::ANY, Class::ANY, &[])?;
            }
        }
    }
    Ok(out)
}

impl Prerequisite<'_> {
    /// The same condition, owning its name and its record.
    pub fn into_owned(self) -> Prerequisite<'static> {
        match self {
            Self::InUse(name) => Prerequisite::InUse(name.into_owned()),
            Self::Exists { name, rtype } => Prerequisite::Exists {
                name: name.into_owned(),
                rtype,
            },
            Self::NotInUse(name) => Prerequisite::NotInUse(name.into_owned()),
            Self::Absent { name, rtype } => Prerequisite::Absent {
                name: name.into_owned(),
                rtype,
            },
            Self::Holds(record) => Prerequisite::Holds(record.into_owned()),
        }
    }
}

impl UpdateRecord<'_> {
    /// The same change, owning its name and its record.
    pub fn into_owned(self) -> UpdateRecord<'static> {
        match self {
            Self::Add(record) => UpdateRecord::Add(record.into_owned()),
            Self::DeleteName(name) => UpdateRecord::DeleteName(name.into_owned()),
            Self::DeleteSet { name, rtype } => UpdateRecord::DeleteSet {
                name: name.into_owned(),
                rtype,
            },
            Self::DeleteRecord(record) => UpdateRecord::DeleteRecord(record.into_owned()),
        }
    }
}

/// The fields of one record of the prerequisite or the update section, before its class says what
/// it is. The lifetime is the word of the wire, because a prerequisite and a deletion must carry a
/// lifetime of zero, and [`Ttl`] reads a word with its top bit set as zero (RFC 2181 section 8).
struct Raw<'a> {
    offset: usize,
    name: Name<'a>,
    rtype: RecordType,
    class: Class,
    ttl: u32,
    data: Range<usize>,
}

impl<'a> Raw<'a> {
    /// Bytes between the name and the data: TYPE, CLASS, TTL, RDLENGTH.
    const FIXED_LEN: usize = 10;

    fn parse(message: &'a [u8], start: usize) -> Result<(Self, usize), ProtoError> {
        let (name, after_name) = Name::parse(message, start)?;
        let fields = message
            .get(after_name..after_name + Self::FIXED_LEN)
            .ok_or(ProtoError::UnexpectedEnd {
                offset: after_name,
                needed: Self::FIXED_LEN,
                available: message.len().saturating_sub(after_name),
            })?;
        let rtype = RecordType::new(u16::from_be_bytes([fields[0], fields[1]]));
        // OPT is metadata of the additional section, never a record of these two.
        if rtype.is_pseudo() {
            return Err(ProtoError::MisplacedOptRecord { offset: start });
        }
        let class = Class::new(u16::from_be_bytes([fields[2], fields[3]]));
        let ttl = u32::from_be_bytes([fields[4], fields[5], fields[6], fields[7]]);
        let length = u16::from_be_bytes([fields[8], fields[9]]) as usize;
        let data_start = after_name + Self::FIXED_LEN;
        let data_end = data_start + length;
        if data_end > message.len() {
            return Err(ProtoError::UnexpectedEnd {
                offset: data_start,
                needed: length,
                available: message.len().saturating_sub(data_start),
            });
        }
        let raw = Self {
            offset: start,
            name,
            rtype,
            class,
            ttl,
            data: data_start..data_end,
        };
        Ok((raw, data_end))
    }

    /// A condition of the prerequisite section (RFC 2136 section 3.2): a lifetime of zero, no data
    /// for class ANY or NONE, and a record of the zone class read as its type.
    fn into_prerequisite(
        self,
        message: &'a [u8],
        zone: Class,
    ) -> Result<Prerequisite<'a>, ProtoError> {
        if self.ttl != 0 {
            return Err(ProtoError::PrerequisiteTtl {
                offset: self.offset,
            });
        }
        let any = self.rtype == RecordType::ANY;
        match self.class {
            Class::ANY => {
                self.empty()?;
                Ok(match any {
                    true => Prerequisite::InUse(self.name),
                    false => Prerequisite::Exists {
                        name: self.name,
                        rtype: self.rtype,
                    },
                })
            }
            Class::NONE => {
                self.empty()?;
                Ok(match any {
                    true => Prerequisite::NotInUse(self.name),
                    false => Prerequisite::Absent {
                        name: self.name,
                        rtype: self.rtype,
                    },
                })
            }
            // A type that names no record, such as AXFR, has no format of data to read. No zone
            // holds a set of it, so the condition fails as RFC 2136 section 3.2.3 has it fail, with
            // NXRRSET, which is what `Exists` of that type gives. The bytes are bound by RDLENGTH
            // and not read. Review found such a condition refused as FORMERR.
            class if class == zone && names_no_record(self.rtype) => Ok(Prerequisite::Exists {
                name: self.name,
                rtype: self.rtype,
            }),
            class if class == zone => Ok(Prerequisite::Holds(self.record(message, Ttl::ZERO)?)),
            class => Err(ProtoError::UpdateClass {
                offset: self.offset,
                class,
            }),
        }
    }

    /// A change of the update section (RFC 2136 section 3.4.1.3): an add of the zone class names a
    /// type of a record; a deletion of class ANY has no lifetime and no data, and names ANY or the
    /// type of a record; a deletion of class NONE has no lifetime, and its data is a record.
    fn into_update(self, message: &'a [u8], zone: Class) -> Result<UpdateRecord<'a>, ProtoError> {
        match self.class {
            Class::ANY => {
                self.no_lifetime()?;
                self.empty()?;
                match self.rtype {
                    RecordType::ANY => Ok(UpdateRecord::DeleteName(self.name)),
                    rtype if names_no_record(rtype) => Err(ProtoError::UpdateMetaType {
                        offset: self.offset,
                        rtype,
                    }),
                    rtype => Ok(UpdateRecord::DeleteSet {
                        name: self.name,
                        rtype,
                    }),
                }
            }
            Class::NONE => {
                self.no_lifetime()?;
                Ok(UpdateRecord::DeleteRecord(self.record(message, Ttl::ZERO)?))
            }
            class if class == zone => {
                let ttl = Ttl::from_wire(self.ttl);
                let (offset, rtype) = (self.data.start, self.rtype);
                let record = self.record(message, ttl)?;
                // The rules of the type hold for an add, as they hold in both forms of a zone file,
                // or the export of the zone would not read. The fuzz target `zone_update` found a
                // CAA with a reserved flag. A condition or a deletion that names such data matches
                // no record, so it reads, and fails or changes nothing. Review found the check on
                // every record.
                if let Some(rule) = crate::text::rules_broken(&record.rdata) {
                    return Err(ProtoError::UpdateBreaksRule {
                        offset,
                        rtype,
                        rule,
                    });
                }
                Ok(UpdateRecord::Add(record))
            }
            class => Err(ProtoError::UpdateClass {
                offset: self.offset,
                class,
            }),
        }
    }

    /// The record this raw one carries, its data read as its type. A type of a question carries no
    /// record, so it is refused by name here rather than as data that does not read.
    ///
    /// The data reads strictly, as the generic form of a zone file reads: data of a known type that
    /// does not read as that type is refused, where an answer from upstream keeps it as opaque
    /// bytes. An update writes into a zone, and a zone holds no record that its reader refuses.
    /// Review found the lenient reader taking an empty HINFO as an add.
    fn record(self, message: &'a [u8], ttl: Ttl) -> Result<Record<'a>, ProtoError> {
        if names_no_record(self.rtype) {
            return Err(ProtoError::UpdateMetaType {
                offset: self.offset,
                rtype: self.rtype,
            });
        }
        let offset = self.data.start;
        let rdata = RData::parse_as_type(message, self.rtype, self.data)?;
        // The strict reader still keeps a DNAME that is not one name as opaque bytes, which a zone
        // holds as no record. The generic form of a zone file refuses it the same way. Review found
        // it.
        if matches!(rdata, RData::Unknown(_)) && crate::rdata::is_typed(self.rtype) {
            return Err(ProtoError::UpdateDataNotOfType {
                offset,
                rtype: self.rtype,
            });
        }
        Ok(Record::new(self.name, self.class, ttl, rdata))
    }

    /// No data, which class ANY and a prerequisite of class NONE carry.
    fn empty(&self) -> Result<(), ProtoError> {
        match self.data.is_empty() {
            true => Ok(()),
            false => Err(ProtoError::UpdateDataWhereNone {
                offset: self.offset,
                class: self.class,
            }),
        }
    }

    /// A lifetime of zero, which a deletion carries.
    fn no_lifetime(&self) -> Result<(), ProtoError> {
        match self.ttl {
            0 => Ok(()),
            _ => Err(ProtoError::UpdateDeletionTtl {
                offset: self.offset,
            }),
        }
    }
}

/// Whether a type names no record that a zone can hold: a type of a question or of the metadata of a
/// message, from 128 to 255, such as TSIG, TKEY, AXFR and ANY, and the reserved 0 and 65535 (RFC 6895
/// section 3.1). OPT is refused before this. A zone file refuses the same types. Review found TKEY and
/// TSIG taken as adds.
fn names_no_record(rtype: RecordType) -> bool {
    matches!(rtype.value(), 0 | 128..=255 | 65535)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    /// `home.arpa.` on the wire.
    const ZONE: &[u8] = b"\x04home\x04arpa\x00";
    /// `laptop.home.arpa.` on the wire.
    const LAPTOP: &[u8] = b"\x06laptop\x04home\x04arpa\x00";

    /// A message of opcode 5 with the given counts, the zone section of `home.arpa SOA IN`, and the
    /// bytes after it.
    fn update(counts: [u16; 4], after: &[u8]) -> Vec<u8> {
        let mut out = vec![0x12, 0x34, 0x28, 0x00];
        for count in counts {
            out.extend_from_slice(&count.to_be_bytes());
        }
        out.extend_from_slice(ZONE);
        out.extend_from_slice(&[0x00, 0x06, 0x00, 0x01]);
        out.extend_from_slice(after);
        out
    }

    /// One record of a section: the owner, type, class, lifetime and data, each as on the wire.
    fn record(name: &[u8], rtype: u16, class: u16, ttl: u32, data: &[u8]) -> Vec<u8> {
        let mut out = name.to_vec();
        out.extend_from_slice(&rtype.to_be_bytes());
        out.extend_from_slice(&class.to_be_bytes());
        out.extend_from_slice(&ttl.to_be_bytes());
        out.extend_from_slice(&u16::try_from(data.len()).unwrap().to_be_bytes());
        out.extend_from_slice(data);
        out
    }

    fn laptop() -> Name<'static> {
        Name::from_text("laptop.home.arpa").unwrap()
    }

    /// `Update::build` writes what it is given, and the reader reads it back the same: every kind
    /// of change, in order, over many names, types and values from a seeded walk. A deletion of one
    /// record comes back with class NONE and a lifetime of zero, whatever its record held. An add of
    /// another class than IN is refused.
    #[test]
    fn a_built_update_reads_back_as_it_was_built() {
        let zone = Name::from_text("home.arpa").unwrap();
        let mut state: u64 = 0x9e37_79b9_7f4a_7c15;
        let mut next = move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        for round in 0..500 {
            let mut changes = Vec::new();
            let mut expected = Vec::new();
            for _ in 0..(next() % 6) {
                let label = format!("n{}", next() % 1000);
                let owner = Name::from_text(&format!("{label}.home.arpa")).unwrap();
                let value = format!("v{}", next());
                let ttl = Ttl::new(u32::try_from(next() % 86_400).unwrap()).unwrap();
                let rdata = match next() % 3 {
                    0 => RData::A(Ipv4Addr::from(u32::try_from(next() >> 32).unwrap())),
                    1 => {
                        let mut bytes = vec![u8::try_from(value.len()).unwrap()];
                        bytes.extend_from_slice(value.as_bytes());
                        RData::Txt(crate::rdata::TxtData::new(&bytes).unwrap().into_owned())
                    }
                    _ => RData::Ptr(
                        Name::from_text(&format!("t{}.example.net", next() % 99)).unwrap(),
                    ),
                };
                let record = Record::new(owner.clone(), Class::IN, ttl, rdata);
                match next() % 4 {
                    0 => {
                        changes.push(UpdateRecord::Add(record.clone()));
                        expected.push(UpdateRecord::Add(record));
                    }
                    1 => {
                        let mut gone = record.clone();
                        gone.class = Class::NONE;
                        gone.ttl = Ttl::ZERO;
                        changes.push(UpdateRecord::DeleteRecord(record));
                        expected.push(UpdateRecord::DeleteRecord(gone));
                    }
                    2 => {
                        let set = UpdateRecord::DeleteSet {
                            name: owner,
                            rtype: record.record_type(),
                        };
                        changes.push(set.clone());
                        expected.push(set);
                    }
                    _ => {
                        changes.push(UpdateRecord::DeleteName(owner.clone()));
                        expected.push(UpdateRecord::DeleteName(owner));
                    }
                }
            }
            let id = u16::try_from(next() % 65_536).unwrap();
            let built = Update::build(id, &zone, &changes).expect("an update that reads");
            assert_eq!(built.id(), id, "round {round}");
            assert_eq!(built.zone().name, zone);
            assert_eq!(built.zone().qclass, Class::IN);
            assert_eq!(built.flags().opcode(), crate::Opcode::UPDATE);
            assert!(built.prerequisites().is_empty());
            assert_eq!(built.updates(), expected.as_slice(), "round {round}");
        }
        let chaos = Record::new(
            laptop(),
            Class::CH,
            Ttl::new(60).unwrap(),
            RData::A(Ipv4Addr::new(192, 0, 2, 5)),
        );
        assert!(Update::build(1, &zone, &[UpdateRecord::Add(chaos)]).is_err());
    }

    /// The bytes of a built update are those of RFC 2136, written here by hand: the header of
    /// opcode 5 with one zone and four changes, the zone section, then an add as it is, one record
    /// deleted with class NONE and no lifetime, a set deleted and a name deleted with class ANY and
    /// no data. More changes than a count holds are refused.
    #[test]
    fn a_built_update_is_the_message_of_rfc_2136() {
        let zone = Name::from_text("home.arpa").unwrap();
        let address = RData::A(Ipv4Addr::new(192, 0, 2, 5));
        let added = Record::new(laptop(), Class::IN, Ttl::new(300).unwrap(), address);
        let changes = [
            UpdateRecord::Add(added.clone()),
            UpdateRecord::DeleteRecord(added),
            UpdateRecord::DeleteSet {
                name: laptop(),
                rtype: RecordType::AAAA,
            },
            UpdateRecord::DeleteName(laptop()),
        ];
        let mut after = record(LAPTOP, 1, 1, 300, &[192, 0, 2, 5]);
        after.extend(record(LAPTOP, 1, 254, 0, &[192, 0, 2, 5]));
        after.extend(record(LAPTOP, 28, 255, 0, b""));
        after.extend(record(LAPTOP, 255, 255, 0, b""));
        assert_eq!(
            built_wire(0x1234, &zone, &changes).unwrap(),
            update([1, 0, 4, 0], &after)
        );
        let many = vec![UpdateRecord::DeleteName(laptop()); 65_536];
        assert!(matches!(
            Update::build(1, &zone, &many),
            Err(ProtoError::SectionTooLong { len: 65_536, .. })
        ));
    }

    /// What a DHCP server sends for a new lease (RFC 4703 section 5.3.1): the name not in use,
    /// then the address and the DHCID added.
    #[test]
    fn the_update_of_a_dhcp_server_reads() {
        let mut after = record(LAPTOP, 255, 254, 0, b"");
        after.extend(record(LAPTOP, 1, 1, 300, &[192, 0, 2, 5]));
        after.extend(record(LAPTOP, 49, 1, 300, b"\x00\x02\x01abc"));
        let bytes = update([1, 1, 2, 0], &after);
        let read = Update::parse(&bytes).unwrap();
        assert_eq!(read.id(), 0x1234);
        assert_eq!(read.zone().name, Name::from_text("home.arpa").unwrap());
        assert_eq!(read.prerequisites(), [Prerequisite::NotInUse(laptop())]);
        let [UpdateRecord::Add(address), UpdateRecord::Add(dhcid)] = read.updates() else {
            panic!("two adds: {:?}", read.updates());
        };
        assert_eq!(address.rdata, RData::A(Ipv4Addr::new(192, 0, 2, 5)));
        assert_eq!(address.ttl, Ttl::new(300).unwrap());
        assert_eq!(dhcid.record_type(), RecordType::DHCID);
    }

    /// Each class and type of the prerequisite section gives its own condition.
    #[test]
    fn every_kind_of_prerequisite_reads() {
        let mut after = record(LAPTOP, 255, 255, 0, b"");
        after.extend(record(LAPTOP, 1, 255, 0, b""));
        after.extend(record(LAPTOP, 255, 254, 0, b""));
        after.extend(record(LAPTOP, 28, 254, 0, b""));
        after.extend(record(LAPTOP, 1, 1, 0, &[192, 0, 2, 5]));
        let bytes = update([1, 5, 0, 0], &after);
        let read = Update::parse(&bytes).unwrap();
        assert_eq!(
            read.prerequisites()[..4],
            [
                Prerequisite::InUse(laptop()),
                Prerequisite::Exists {
                    name: laptop(),
                    rtype: RecordType::A
                },
                Prerequisite::NotInUse(laptop()),
                Prerequisite::Absent {
                    name: laptop(),
                    rtype: RecordType::AAAA
                },
            ]
        );
        let Prerequisite::Holds(held) = &read.prerequisites()[4] else {
            panic!("a set to hold: {:?}", read.prerequisites()[4]);
        };
        assert_eq!(held.rdata, RData::A(Ipv4Addr::new(192, 0, 2, 5)));
        assert_eq!(held.ttl, Ttl::ZERO);
    }

    /// Each class of the update section gives its own change, and a deletion carries no lifetime.
    #[test]
    fn every_kind_of_change_reads() {
        let mut after = record(LAPTOP, 255, 255, 0, b"");
        after.extend(record(LAPTOP, 1, 255, 0, b""));
        after.extend(record(LAPTOP, 1, 254, 0, &[192, 0, 2, 5]));
        let bytes = update([1, 0, 3, 0], &after);
        let read = Update::parse(&bytes).unwrap();
        assert_eq!(read.updates()[0], UpdateRecord::DeleteName(laptop()));
        assert_eq!(
            read.updates()[1],
            UpdateRecord::DeleteSet {
                name: laptop(),
                rtype: RecordType::A
            }
        );
        let UpdateRecord::DeleteRecord(gone) = &read.updates()[2] else {
            panic!("one record to delete: {:?}", read.updates()[2]);
        };
        assert_eq!(gone.rdata, RData::A(Ipv4Addr::new(192, 0, 2, 5)));
    }

    /// An owned update equals the update it came from, every kind of condition and change with
    /// it, and outlives its packet.
    #[test]
    fn an_owned_update_is_the_same_update() {
        let bytes = || {
            let mut after = record(LAPTOP, 255, 255, 0, b"");
            after.extend(record(LAPTOP, 1, 255, 0, b""));
            after.extend(record(LAPTOP, 255, 254, 0, b""));
            after.extend(record(LAPTOP, 1, 254, 0, b""));
            after.extend(record(LAPTOP, 1, 1, 0, &[192, 0, 2, 5]));
            after.extend(record(LAPTOP, 255, 255, 0, b""));
            after.extend(record(LAPTOP, 1, 255, 0, b""));
            after.extend(record(LAPTOP, 1, 254, 0, &[192, 0, 2, 5]));
            after.extend(record(LAPTOP, 1, 1, 300, &[192, 0, 2, 6]));
            after.extend([0x00, 0x00, 0x29, 0x04, 0xd0, 0, 0, 0, 0, 0, 0]);
            update([1, 5, 4, 1], &after)
        };
        let first = bytes();
        let owned = Update::parse(&first).unwrap().into_owned();
        drop(first);
        let second = bytes();
        assert_eq!(owned, Update::parse(&second).unwrap());
        assert_eq!((owned.prerequisites().len(), owned.updates().len()), (5, 4));
        assert!(owned.edns().is_some());
    }

    /// Every format rule of RFC 2136 that this reader holds is refused with its own error.
    #[test]
    fn every_format_rule_is_refused_by_name() {
        let refused = |bytes: Vec<u8>| Update::parse(&bytes).expect_err("a format error");

        let two_zones = {
            let mut bytes = update([2, 0, 0, 0], ZONE);
            bytes.extend_from_slice(&[0x00, 0x06, 0x00, 0x01]);
            bytes
        };
        assert!(matches!(
            refused(two_zones),
            ProtoError::UpdateZoneCount { count: 2 }
        ));

        let mut of_a = update([1, 0, 0, 0], b"");
        of_a[12 + ZONE.len() + 1] = 0x01;
        assert!(matches!(refused(of_a), ProtoError::UpdateZoneType { .. }));

        let mut of_any = update([1, 0, 0, 0], b"");
        of_any[12 + ZONE.len() + 3] = 0xff;
        assert!(matches!(
            refused(of_any),
            ProtoError::UpdateZoneClass { .. }
        ));

        let with_ttl = update([1, 1, 0, 0], &record(LAPTOP, 255, 255, 1, b""));
        assert!(matches!(
            refused(with_ttl),
            ProtoError::PrerequisiteTtl { .. }
        ));
        // A lifetime that the wire reads as zero is still one the sender wrote.
        let top_bit = update([1, 1, 0, 0], &record(LAPTOP, 255, 255, 0x8000_0000, b""));
        assert!(matches!(
            refused(top_bit),
            ProtoError::PrerequisiteTtl { .. }
        ));

        let any_with_data = update([1, 1, 0, 0], &record(LAPTOP, 1, 255, 0, &[192, 0, 2, 5]));
        assert!(matches!(
            refused(any_with_data),
            ProtoError::UpdateDataWhereNone { .. }
        ));
        let none_with_data = update([1, 1, 0, 0], &record(LAPTOP, 1, 254, 0, &[192, 0, 2, 5]));
        assert!(matches!(
            refused(none_with_data),
            ProtoError::UpdateDataWhereNone { .. }
        ));
        let delete_with_data = update([1, 0, 1, 0], &record(LAPTOP, 1, 255, 0, &[192, 0, 2, 5]));
        assert!(matches!(
            refused(delete_with_data),
            ProtoError::UpdateDataWhereNone { .. }
        ));

        let delete_with_ttl = update([1, 0, 1, 0], &record(LAPTOP, 1, 255, 60, b""));
        assert!(matches!(
            refused(delete_with_ttl),
            ProtoError::UpdateDeletionTtl { .. }
        ));
        let one_with_ttl = update([1, 0, 1, 0], &record(LAPTOP, 1, 254, 60, &[192, 0, 2, 5]));
        assert!(matches!(
            refused(one_with_ttl),
            ProtoError::UpdateDeletionTtl { .. }
        ));

        let add_any = update([1, 0, 1, 0], &record(LAPTOP, 255, 1, 300, b""));
        assert!(matches!(
            refused(add_any),
            ProtoError::UpdateMetaType { .. }
        ));
        let delete_axfr = update([1, 0, 1, 0], &record(LAPTOP, 252, 255, 0, b""));
        assert!(matches!(
            refused(delete_axfr),
            ProtoError::UpdateMetaType { .. }
        ));
        let delete_one_any = update([1, 0, 1, 0], &record(LAPTOP, 255, 254, 0, b""));
        assert!(matches!(
            refused(delete_one_any),
            ProtoError::UpdateMetaType { .. }
        ));

        // TSIG and TKEY are metadata of a message, and data of a known type reads strictly.
        let tsig = update([1, 0, 1, 0], &record(LAPTOP, 250, 1, 300, b"\x00"));
        assert!(matches!(refused(tsig), ProtoError::UpdateMetaType { .. }));
        let tkey = update([1, 0, 1, 0], &record(LAPTOP, 249, 254, 0, b"\x00"));
        assert!(matches!(refused(tkey), ProtoError::UpdateMetaType { .. }));
        let empty_hinfo = update([1, 0, 1, 0], &record(LAPTOP, 13, 1, 300, b""));
        assert!(
            Update::parse(&empty_hinfo).is_err(),
            "an empty HINFO is no record"
        );
        // Data that reads as its type and breaks a rule of it, which a zone file refuses too: a CAA
        // with a reserved flag. The same CAA with the critical flag alone reads.
        let reserved = update(
            [1, 0, 1, 0],
            &record(LAPTOP, 257, 1, 300, b"\x01\x05issueca"),
        );
        assert!(matches!(
            refused(reserved),
            ProtoError::UpdateBreaksRule { rule, .. }
                if rule == "the flags set no bit but 128, the critical flag"
        ));
        let critical = update(
            [1, 0, 1, 0],
            &record(LAPTOP, 257, 1, 300, b"\x80\x05issueca"),
        );
        Update::parse(&critical).expect("a CAA with the critical flag alone");
        // A condition and a deletion that name such data read: they match no record of a zone.
        let condition = update([1, 1, 0, 0], &record(LAPTOP, 257, 1, 0, b"\x01\x05issueca"));
        Update::parse(&condition).expect("a condition on a CAA a zone cannot hold");
        let deletion = update(
            [1, 0, 1, 0],
            &record(LAPTOP, 257, 254, 0, b"\x01\x05issueca"),
        );
        Update::parse(&deletion).expect("a deletion of a CAA a zone cannot hold");

        let chaos = update([1, 0, 1, 0], &record(LAPTOP, 1, 3, 300, &[192, 0, 2, 5]));
        assert!(matches!(refused(chaos), ProtoError::UpdateClass { .. }));

        let opt = update([1, 1, 0, 0], &record(b"\x00", 41, 4096, 0, b""));
        assert!(matches!(
            refused(opt),
            ProtoError::MisplacedOptRecord { .. }
        ));

        let mut trailing = update([1, 0, 0, 0], b"");
        trailing.push(0);
        assert!(matches!(
            refused(trailing),
            ProtoError::TrailingBytes { .. }
        ));

        let promised = update([1, 4000, 0, 0], b"");
        assert!(matches!(
            refused(promised),
            ProtoError::ImpossibleCounts { .. }
        ));
        // The zone class answers first, whatever the counts promise.
        let mut of_any_promising = update([1, 4000, 0, 0], b"");
        of_any_promising[12 + ZONE.len() + 3] = 0xff;
        assert!(matches!(
            refused(of_any_promising),
            ProtoError::UpdateZoneClass { .. }
        ));
    }

    /// A condition of the zone class on a type that names no record cannot be read as a record, and
    /// no zone holds such a set, so it reads as `Exists` of that type, which fails with NXRRSET as RFC
    /// 2136 section 3.2.3 has it fail.
    #[test]
    fn a_condition_on_a_type_of_a_question_reads_as_a_set_that_must_exist() {
        let bytes = update([1, 1, 0, 0], &record(LAPTOP, 252, 1, 0, b"\x01\x02"));
        let read = Update::parse(&bytes).unwrap();
        assert_eq!(
            read.prerequisites(),
            [Prerequisite::Exists {
                name: laptop(),
                rtype: RecordType::AXFR
            }]
        );
    }

    /// EDNS in the additional section is lifted out, as `Message` lifts it, and another record there
    /// is kept and not read.
    #[test]
    fn the_additional_section_keeps_edns_and_the_rest() {
        let mut after = record(b"\x00", 41, 1232, 0, b"");
        after.extend(record(LAPTOP, 16, 1, 0, b"\x03key"));
        let bytes = update([1, 0, 0, 2], &after);
        let read = Update::parse(&bytes).unwrap();
        assert_eq!(read.edns().map(|edns| edns.payload_size), Some(1232));
        assert_eq!(read.additionals().len(), 1);
    }

    /// The seeds of the fuzz target `update_parse`: an update of each kind, one with EDNS, and two
    /// refusals. The tests above hold what each one reads as. Written by
    /// `TADORU_WRITE_FUZZ_SEEDS=1 cargo test -p dns-proto seeds`.
    #[test]
    fn seeds_for_the_update_parse_target() {
        let dhcp = {
            let mut after = record(LAPTOP, 255, 254, 0, b"");
            after.extend(record(LAPTOP, 1, 1, 300, &[192, 0, 2, 5]));
            after.extend(record(LAPTOP, 49, 1, 300, b"\x00\x02\x01abc"));
            update([1, 1, 2, 0], &after)
        };
        let conditions = {
            let mut after = record(LAPTOP, 255, 255, 0, b"");
            after.extend(record(LAPTOP, 1, 255, 0, b""));
            after.extend(record(LAPTOP, 255, 254, 0, b""));
            after.extend(record(LAPTOP, 28, 254, 0, b""));
            after.extend(record(LAPTOP, 1, 1, 0, &[192, 0, 2, 5]));
            update([1, 5, 0, 0], &after)
        };
        let changes = {
            let mut after = record(LAPTOP, 255, 255, 0, b"");
            after.extend(record(LAPTOP, 1, 255, 0, b""));
            after.extend(record(LAPTOP, 1, 254, 0, &[192, 0, 2, 5]));
            after.extend(record(LAPTOP, 1, 1, 60, &[192, 0, 2, 6]));
            update([1, 0, 4, 0], &after)
        };
        let with_edns = {
            let mut after = record(LAPTOP, 1, 1, 300, &[192, 0, 2, 5]);
            after.extend(record(b"\x00", 41, 1232, 0, b""));
            update([1, 0, 1, 1], &after)
        };
        let seeds = [
            ("dhcp-new-lease", dhcp),
            ("every-condition", conditions),
            ("every-change", changes),
            ("with-edns", with_edns),
            (
                "deletion-with-ttl",
                update([1, 0, 1, 0], &record(LAPTOP, 1, 255, 60, b"")),
            ),
            (
                "add-of-any",
                update([1, 0, 1, 0], &record(LAPTOP, 255, 1, 300, b"")),
            ),
        ];
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("fuzz/seeds/update_parse");
        for (label, bytes) in seeds {
            if std::env::var_os("TADORU_WRITE_FUZZ_SEEDS").is_some() {
                std::fs::create_dir_all(&dir).unwrap();
                std::fs::write(dir.join(label), &bytes).unwrap();
            }
            assert_eq!(
                std::fs::read(dir.join(label)).unwrap(),
                bytes,
                "{label} is stale: TADORU_WRITE_FUZZ_SEEDS=1 cargo test -p dns-proto seeds"
            );
        }
    }
}
