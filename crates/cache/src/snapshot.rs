//! The cache as bytes, and back (`06-advanced-cache/03-persistent-cache.md`).
//!
//! Bytes in and bytes out, and no file. The binary owns the file and the timer, which is the split
//! the blocklist artifact makes. The fields are little-endian, and the records inside keep DNS wire
//! form, which is network byte order.
//!
//! ```text
//! magic        4 bytes  "ARCS"
//! version      u16      5
//! written      i64      wall-clock seconds since the Unix epoch
//! identity     u32 length, then that many bytes
//! anchors      u32 length, then that many bytes
//! names        u32      how many name blocks follow
//! name block, repeated:
//!   name       the owner name in DNS wire form, uncompressed
//!   class      u16
//!   route      u8       0 the shared part, 1 the part of a `[[forward]]`
//!   suffix     for route 1 alone: the suffix of the forward in DNS wire form, uncompressed.
//!              The name need not be below it: the part of a forward holds the targets of
//!              its aliases too
//!   wanted     u8       the admission count of the name
//!   idle       u32      seconds since any type at the name was last used
//!   values     u16      how many values follow, one at least
//!   value, repeated, in ascending order of type:
//!     kind         u8   1 records, 2 no records of this type, 3 the name does not exist
//!     rtype        u16  the type the value is stored under, and 0 for kind 3
//!     ttl          u32  what the entry was stored with, after the clamp
//!     expires      i64  wall-clock seconds at which the time to live runs out
//!     validation   u8   0 Unchecked, 1 Secure, 2 to 7 Insecure with its reason
//!     records      u16  count, then each record as Record::write writes it. A set of kind 1
//!                       writes its own records and then the RRSIG records over it, because a
//!                       signature is part of the set it covers
//! checksum     32 bytes, BLAKE3 over everything in front of it
//! ```

use std::collections::HashSet;

use dns_proto::{Class, Name, Record, RecordType, Ttl};
use tadoru_core::{RecordSet, Unsigned, Validation};

/// What the file starts with, so a file that is not one is refused before anything else.
pub const MAGIC: [u8; 4] = *b"ARCS";

/// The format this build writes and reads. A file of another version is refused, and that costs
/// one cold start. A scheme of fields a reader can skip has to decide, per field, that skipping it
/// changes no answer, and one wrong decision serves a wrong answer. Version 4 gives each name the
/// part of the cache it is in: the shared part, or the part of a validating `[[forward]]`
/// (`09-authoritative-zones/07-zone-types.md`). Version 5 gives every `[[forward]]` its part. The
/// shared part of a file of version 4 holds what each forward that did not validate answered, a
/// router's answer for a public name among them, so loaded it would answer the ordinary route
/// again. Such a file is refused at each start until a write of version 5 replaces it (ADR-178,
/// `04-blocking-and-first-deploy/12-reverse-forwarding.md`).
pub const VERSION: u16 = 5;

/// The length of the trailing checksum.
const CHECKSUM: usize = 32;

/// The fewest bytes a record takes: the root name, then type, class, time to live and length.
const LEAST_RECORD: usize = 1 + 2 + 2 + 4 + 2;

/// The fewest bytes a value takes: its fixed fields and one record.
const LEAST_VALUE: usize = 1 + 2 + 4 + 8 + 1 + 2 + LEAST_RECORD;

/// The fewest bytes a block takes: the root name, its fixed fields, the route, and one value.
const LEAST_BLOCK: usize = 1 + 2 + 1 + 1 + 4 + 2 + LEAST_VALUE;

/// The whole file, read back.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Snapshot {
    /// Wall-clock seconds since the Unix epoch at the write.
    pub written: i64,
    /// The configuration identity the cache was written under, compared byte for byte at a load
    /// (ADR-040).
    pub identity: Vec<u8>,
    /// The trust anchors the cache was written under, compared byte for byte at a load. They are
    /// state rather than configuration, so they are a field of their own
    /// (`07-dnssec-validation/04-trust-anchors.md`).
    pub anchors: Vec<u8>,
    pub blocks: Vec<Block>,
}

/// One name and what the cache held at it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Block {
    pub name: Name<'static>,
    pub class: Class,
    /// The suffix of the `[[forward]]` whose part of the cache held the name, or `None` for the
    /// shared part. A load files the name in the part of the same forward at the trust epoch that
    /// runs, or leaves it out where no forward runs at that suffix.
    pub forward: Option<Name<'static>>,
    /// The admission count of the name, so a restored name keeps its place against a flood.
    pub wanted: u8,
    /// Seconds since any type at the name was last used, so eviction keeps its order.
    pub idle: u32,
    /// One at least, in ascending order of type.
    pub values: Vec<Saved>,
}

/// One value of a name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Saved {
    pub held: Held,
    /// What the entry was stored with, after the clamp.
    pub ttl: Ttl,
    /// Wall-clock seconds at which the time to live runs out.
    pub expires: i64,
    pub validation: Validation,
}

/// What one value holds. A failure has no kind, so the format cannot carry one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Held {
    /// Kind 1: the records of one type.
    Records(RecordSet),
    /// Kind 2: the name has no records of this type, with the SOA of the denial.
    NoRecords {
        rtype: RecordType,
        soa: Record<'static>,
    },
    /// Kind 3: the name does not exist, with the SOA of the denial. It stands alone in its block.
    NoName { soa: Record<'static> },
}

impl Saved {
    /// Whether this value is one the cache could hold at `name` in `class`: records owned by the
    /// name, and a denial carrying an SOA record owned by the name or an ancestor of it.
    fn belongs_to(&self, name: &Name<'_>, class: Class) -> bool {
        match &self.held {
            Held::Records(set) => set.name() == name && set.class() == class,
            Held::NoRecords { soa, .. } | Held::NoName { soa } => {
                soa.class == class
                    && matches!(soa.rdata, dns_proto::RData::Soa(_))
                    && name.is_subdomain_of(&soa.name)
            }
        }
    }
}

impl Held {
    fn kind(&self) -> u8 {
        match self {
            Self::Records(_) => 1,
            Self::NoRecords { .. } => 2,
            Self::NoName { .. } => 3,
        }
    }

    /// The type the value is stored under, and 0 for a denial of the name.
    fn rtype(&self) -> u16 {
        match self {
            Self::Records(set) => set.rtype().value(),
            Self::NoRecords { rtype, .. } => rtype.value(),
            Self::NoName { .. } => 0,
        }
    }
}

/// Why a snapshot was not read. Each one costs a cold start and a log line.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SnapshotProblem {
    /// Not a file this build writes at all.
    #[error("does not start with {:?}", MAGIC)]
    NotASnapshot,
    /// A version this build does not read.
    #[error("is version {found}, and this build reads version {VERSION}")]
    Version { found: u16 },
    /// The file ends inside a field.
    #[error("ends after {read} bytes, inside a field that needs {wanted} more")]
    Short { read: usize, wanted: usize },
    /// The trailing checksum is not the one over the bytes in front of it.
    #[error("does not match its own checksum, so it is not the file this server wrote")]
    Checksum,
    /// Bytes past the last block.
    #[error("holds {extra} bytes past its last name, and nothing describes them")]
    Trailing { extra: usize },
    /// A name or a record that does not read as DNS wire form.
    #[error("holds a name or a record that is not DNS wire form")]
    NotWire,
    /// A block that does not write back to the bytes it came from: a compressed name, a set with
    /// two lifetimes, or a type out of order or twice.
    #[error("holds a name whose block does not write back to itself")]
    NotItsOwn,
    /// A block the cache cannot hold: none of values, a denial of the name beside another value, or
    /// an alias beside another type.
    #[error("holds a name the cache cannot hold that way")]
    Unholdable,
    /// A value that claims more time than it was stored with.
    #[error("holds a value that expires later than its time to live allows")]
    MoreTimeThanStored,
    /// A kind other than 1 to 3.
    #[error("holds a value of kind {found}, which this build does not know")]
    Kind { found: u8 },
    /// A validation state this build does not know.
    #[error("holds a validation state {found}, which this build does not know")]
    Validation { found: u8 },
    /// A route other than 0 and 1.
    #[error("holds a name of route {found}, which this build does not know")]
    Route { found: u8 },
    /// Two blocks for one name in one class, which is an encoder bug.
    #[error("holds one name twice")]
    Repeated,
}

impl SnapshotProblem {
    /// The `reason` label of `dns_cache_snapshot_refused_total`.
    pub fn label(&self) -> &'static str {
        match self {
            Self::NotASnapshot => "not_a_snapshot",
            Self::Version { .. } => "version",
            Self::Short { .. } => "short",
            Self::Checksum => "checksum",
            Self::Trailing { .. } => "trailing",
            Self::NotWire => "not_wire",
            Self::NotItsOwn => "not_its_own",
            Self::Unholdable => "unholdable",
            Self::MoreTimeThanStored => "more_time_than_stored",
            Self::Kind { .. } => "kind",
            Self::Validation { .. } => "validation",
            Self::Route { .. } => "route",
            Self::Repeated => "repeated",
        }
    }
}

/// The bytes of a snapshot.
///
/// The values of each block are written in ascending order of type, which the decoder holds a
/// file to. A value whose records cannot be written as wire form is left out, and a block left
/// with no value goes with it. Every record in the cache arrived as wire form, so neither happens.
///
/// The caller owes the rest of what the decoder tests: one block per name, no value holding more
/// time than it was stored with, and blocks the cache could hold. `Cache::write_snapshot` is that
/// caller, and it reads those from the cache itself. A snapshot built by hand that breaks one
/// encodes to a file this build refuses, which costs a cold start and nothing else.
pub fn encode(snapshot: &Snapshot) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&MAGIC);
    out.extend_from_slice(&VERSION.to_le_bytes());
    out.extend_from_slice(&snapshot.written.to_le_bytes());
    for field in [&snapshot.identity, &snapshot.anchors] {
        let length = u32::try_from(field.len()).unwrap_or(u32::MAX);
        out.extend_from_slice(&length.to_le_bytes());
        out.extend_from_slice(&field[..length as usize]);
    }
    // The blocks go straight after their count, and the count is written once they are known. A
    // second buffer for the blocks would hold the file twice at the peak of a write.
    let at = out.len();
    out.extend_from_slice(&0u32.to_le_bytes());
    let mut count: u32 = 0;
    for block in &snapshot.blocks {
        if let Some(bytes) = encode_block(block) {
            out.extend_from_slice(&bytes);
            count = count.saturating_add(1);
        }
    }
    out[at..at + 4].copy_from_slice(&count.to_le_bytes());
    let checksum = blake3::hash(&out);
    out.extend_from_slice(checksum.as_bytes());
    out
}

/// One block's bytes, or `None` where a value will not write.
fn encode_block(block: &Block) -> Option<Vec<u8>> {
    let mut values: Vec<&Saved> = block.values.iter().collect();
    values.sort_by_key(|saved| saved.held.rtype());
    let mut body = Vec::new();
    let mut written: u16 = 0;
    for saved in values {
        let mut value = Vec::new();
        value.push(saved.held.kind());
        value.extend_from_slice(&saved.held.rtype().to_le_bytes());
        value.extend_from_slice(&saved.ttl.seconds().to_le_bytes());
        value.extend_from_slice(&saved.expires.to_le_bytes());
        let Some(validation) = validation_byte(saved.validation) else {
            continue;
        };
        value.push(validation);
        let records = match &saved.held {
            Held::Records(set) => {
                // The signatures go with the set, because they are part of it and they expire with
                // it (`07-dnssec-validation/01-chain-of-trust.md`).
                let mut records = set.to_records(saved.ttl);
                records.extend(set.signature_records(saved.ttl));
                records
            }
            Held::NoRecords { soa, .. } | Held::NoName { soa } => vec![soa.clone()],
        };
        let Ok(n) = u16::try_from(records.len()) else {
            continue;
        };
        value.extend_from_slice(&n.to_le_bytes());
        if records
            .iter()
            .any(|record| record.write(&mut value).is_err())
        {
            continue;
        }
        body.extend_from_slice(&value);
        written = written.saturating_add(1);
    }
    if written == 0 {
        return None;
    }
    let mut out = Vec::new();
    block.name.write(&mut out);
    out.extend_from_slice(&block.class.value().to_le_bytes());
    match &block.forward {
        None => out.push(0),
        Some(suffix) => {
            out.push(1);
            suffix.write(&mut out);
        }
    }
    out.push(block.wanted);
    out.extend_from_slice(&block.idle.to_le_bytes());
    out.extend_from_slice(&written.to_le_bytes());
    out.extend_from_slice(&body);
    Some(out)
}

/// The byte of a state, or `None` for one the file does not hold.
///
/// `Unchecked`, `Secure` and each reason of `Insecure` but one have a byte. Bogus and Indeterminate
/// have none: a Bogus answer is a failure entry, and the snapshot writes no failure, and an
/// Indeterminate one is a fact about one moment of this server
/// (`07-dnssec-validation/01-chain-of-trust.md`). `Insecure(Unsigned::Operator)` has none either.
/// A negative trust anchor gave that state, and nothing proved the data. The load drops the trees
/// of the entries in the file it reads, and an entry that the operator removed is not in that
/// file. Without this rule, a restart after the entry ended serves the data it let through, which
/// review found (`07-dnssec-validation/04-trust-anchors.md`). The byte 7 that named it is not used,
/// and a file that holds it is refused. The encoder
/// leaves out a value it cannot write, as it does for a set too large for its count.
fn validation_byte(validation: Validation) -> Option<u8> {
    let byte = match validation {
        Validation::Unchecked => 0,
        Validation::Secure => 1,
        Validation::Insecure(Unsigned::Proved) => 2,
        Validation::Insecure(Unsigned::Algorithm) => 3,
        Validation::Insecure(Unsigned::Digest) => 4,
        Validation::Insecure(Unsigned::OptOut) => 5,
        Validation::Insecure(Unsigned::Iterations) => 6,
        Validation::Insecure(Unsigned::Operator)
        | Validation::Bogus(_)
        | Validation::Indeterminate(_) => return None,
    };
    Some(byte)
}

/// The set a value of kind 1 holds: its own records, and the RRSIG records over it. `None` where
/// the records are not one set, which the caller refuses.
fn set_of(records: Vec<Record<'static>>) -> Option<RecordSet> {
    let (signatures, own): (Vec<Record<'static>>, Vec<Record<'static>>) = records
        .into_iter()
        .partition(|record| record.record_type() == RecordType::RRSIG);
    let set = RecordSet::new(own)?;
    match signatures.is_empty() {
        true => Some(set),
        false => set.with_signatures(signatures),
    }
}

/// The state a byte names, or `None` for a byte this build does not know.
fn validation_of(byte: u8) -> Option<Validation> {
    let state = match byte {
        0 => Validation::Unchecked,
        1 => Validation::Secure,
        2 => Validation::Insecure(Unsigned::Proved),
        3 => Validation::Insecure(Unsigned::Algorithm),
        4 => Validation::Insecure(Unsigned::Digest),
        5 => Validation::Insecure(Unsigned::OptOut),
        6 => Validation::Insecure(Unsigned::Iterations),
        _ => return None,
    };
    Some(state)
}

/// The bytes of a file, read back.
///
/// The caller refuses a file larger than `Cache::snapshot_limit` before it reads a byte, which is
/// the first rule. The rest are here, in this order: the checksum before any length is believed;
/// the version; every count tested against the bytes left before anything is allocated from it;
/// each block written again and compared with the bytes it came from; no value holding more time
/// than it was stored with; no kind or validation state this build does not know; no byte after
/// the last block; and no name twice.
pub fn decode(bytes: &[u8]) -> Result<Snapshot, SnapshotProblem> {
    let (body, found) = bytes
        .len()
        .checked_sub(CHECKSUM)
        .map(|at| bytes.split_at(at))
        .ok_or(SnapshotProblem::Short {
            read: bytes.len(),
            wanted: CHECKSUM - bytes.len().min(CHECKSUM),
        })?;
    if body.len() < MAGIC.len() + 2 || body[..MAGIC.len()] != MAGIC {
        return Err(SnapshotProblem::NotASnapshot);
    }
    if blake3::hash(body).as_bytes() != found {
        return Err(SnapshotProblem::Checksum);
    }

    let mut read = Reader { body, at: 0 };
    read.take(MAGIC.len())?;
    let version = u16::from_le_bytes(read.array::<2>()?);
    if version != VERSION {
        return Err(SnapshotProblem::Version { found: version });
    }
    let written = i64::from_le_bytes(read.array::<8>()?);
    let identity_len = u32::from_le_bytes(read.array::<4>()?) as usize;
    let identity = read.take(identity_len)?.to_vec();
    let anchors_len = u32::from_le_bytes(read.array::<4>()?) as usize;
    let anchors = read.take(anchors_len)?.to_vec();
    let count = u32::from_le_bytes(read.array::<4>()?) as usize;
    // A count of more blocks than the bytes left can hold at their smallest cannot be true. And
    // nothing is reserved from a count, because a count that fits the bytes still names more
    // entries than the memory they take. Found by review.
    read.room_for(count, LEAST_BLOCK)?;

    let mut blocks = Vec::new();
    let mut seen: HashSet<(Vec<u8>, u16, Option<Vec<u8>>)> = HashSet::new();
    for _ in 0..count {
        let start = read.at;
        let block = read.block(written)?;
        let mut name = Vec::new();
        block.name.write(&mut name);
        // One name of one class once in each part: the shared part and the part of a forward are
        // two entries of the cache.
        let part = block.forward.as_ref().map(|suffix| {
            let mut wire = Vec::new();
            suffix.write(&mut wire);
            wire
        });
        if !seen.insert((name, block.class.value(), part)) {
            return Err(SnapshotProblem::Repeated);
        }
        // The block written again is the block that was read. That one rule refuses a compressed
        // name, a set with two lifetimes, and a type out of order or twice.
        if encode_block(&block).as_deref() != Some(&body[start..read.at]) {
            return Err(SnapshotProblem::NotItsOwn);
        }
        blocks.push(block);
    }
    if read.left() != 0 {
        return Err(SnapshotProblem::Trailing { extra: read.left() });
    }
    Ok(Snapshot {
        written,
        identity,
        anchors,
        blocks,
    })
}

/// Whether `block` is one the cache could hold: one value at least, one per type, a denial of the
/// name and a positive alias each alone, and every value about the block's name and class.
pub(crate) fn holdable(block: &Block) -> bool {
    let mut types: Vec<u16> = Vec::new();
    for saved in &block.values {
        let rtype = saved.held.rtype();
        if types.contains(&rtype) || !saved.belongs_to(&block.name, block.class) {
            return false;
        }
        types.push(rtype);
    }
    let alone = block.values.iter().any(|saved| match &saved.held {
        Held::NoName { .. } => true,
        Held::Records(set) => set.rtype() == RecordType::CNAME,
        Held::NoRecords { .. } => false,
    });
    !block.values.is_empty() && !(alone && block.values.len() > 1)
}

/// A cursor over the checked body.
struct Reader<'a> {
    body: &'a [u8],
    at: usize,
}

impl<'a> Reader<'a> {
    fn left(&self) -> usize {
        self.body.len() - self.at
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8], SnapshotProblem> {
        if n > self.left() {
            return Err(SnapshotProblem::Short {
                read: self.body.len(),
                wanted: n - self.left(),
            });
        }
        let taken = &self.body[self.at..self.at + n];
        self.at += n;
        Ok(taken)
    }

    /// Whether the bytes left can hold `count` items of `least` bytes each.
    fn room_for(&self, count: usize, least: usize) -> Result<(), SnapshotProblem> {
        let wanted = count.saturating_mul(least);
        match wanted > self.left() {
            true => Err(SnapshotProblem::Short {
                read: self.body.len(),
                wanted: wanted - self.left(),
            }),
            false => Ok(()),
        }
    }

    fn array<const N: usize>(&mut self) -> Result<[u8; N], SnapshotProblem> {
        let mut out = [0u8; N];
        out.copy_from_slice(self.take(N)?);
        Ok(out)
    }

    fn block(&mut self, written: i64) -> Result<Block, SnapshotProblem> {
        let (name, next) = Name::parse(self.body, self.at).map_err(|_| SnapshotProblem::NotWire)?;
        self.at = next;
        let name = name.into_owned();
        let class = Class::new(u16::from_le_bytes(self.array::<2>()?));
        let forward = match self.array::<1>()?[0] {
            0 => None,
            1 => {
                let (suffix, next) =
                    Name::parse(self.body, self.at).map_err(|_| SnapshotProblem::NotWire)?;
                self.at = next;
                // No rule ties the name to the suffix: the part of a forward holds every name of
                // its answers, an alias out of its suffix and its target included. Review found
                // such a name refused, which made every start cold while it lived (FN1-001).
                Some(suffix.into_owned())
            }
            found => return Err(SnapshotProblem::Route { found }),
        };
        let wanted = self.array::<1>()?[0];
        let idle = u32::from_le_bytes(self.array::<4>()?);
        let count = u16::from_le_bytes(self.array::<2>()?) as usize;
        if count == 0 {
            return Err(SnapshotProblem::Unholdable);
        }
        self.room_for(count, LEAST_VALUE)?;
        let mut values: Vec<Saved> = Vec::new();
        for _ in 0..count {
            let saved = self.value(written)?;
            // One value per type, which is what `NameEntry` holds. Two with one type write back to
            // their own bytes, so the comparison below does not catch them. Found by review.
            if values
                .iter()
                .any(|held| held.held.rtype() == saved.held.rtype())
            {
                return Err(SnapshotProblem::Unholdable);
            }
            // Every record is about this name and this class, and a denial carries the SOA of the
            // zone: at the name or above it. A value about another name is one the cache never
            // held at this one. Found by review.
            if !saved.belongs_to(&name, class) {
                return Err(SnapshotProblem::Unholdable);
            }
            values.push(saved);
        }
        // A denial of the name clears every type, and a positive alias excludes every other type
        // (RFC 1034 section 3.6.2). A block that holds either beside something else is one the
        // cache never held.
        let alone = values.iter().any(|saved| match &saved.held {
            Held::NoName { .. } => true,
            Held::Records(set) => set.rtype() == RecordType::CNAME,
            Held::NoRecords { .. } => false,
        });
        if alone && values.len() > 1 {
            return Err(SnapshotProblem::Unholdable);
        }
        Ok(Block {
            name,
            class,
            forward,
            wanted,
            idle,
            values,
        })
    }

    fn value(&mut self, written: i64) -> Result<Saved, SnapshotProblem> {
        let kind = self.array::<1>()?[0];
        let rtype = RecordType::new(u16::from_le_bytes(self.array::<2>()?));
        let ttl_seconds = u32::from_le_bytes(self.array::<4>()?);
        let expires = i64::from_le_bytes(self.array::<8>()?);
        let found = self.array::<1>()?[0];
        let validation = validation_of(found).ok_or(SnapshotProblem::Validation { found })?;
        if !(1..=3).contains(&kind) {
            return Err(SnapshotProblem::Kind { found: kind });
        }
        let ttl = Ttl::new(ttl_seconds).ok_or(SnapshotProblem::NotWire)?;
        if expires > written.saturating_add(i64::from(ttl_seconds)) {
            return Err(SnapshotProblem::MoreTimeThanStored);
        }
        let count = u16::from_le_bytes(self.array::<2>()?) as usize;
        self.room_for(count, LEAST_RECORD)?;
        let mut records = Vec::new();
        for _ in 0..count {
            let (record, next) =
                Record::parse(self.body, self.at).map_err(|_| SnapshotProblem::NotWire)?;
            self.at = next;
            records.push(record.into_owned());
        }
        let held = match kind {
            1 => Held::Records(set_of(records).ok_or(SnapshotProblem::NotItsOwn)?),
            _ => {
                let [soa] = <[Record<'static>; 1]>::try_from(records)
                    .map_err(|_| SnapshotProblem::NotItsOwn)?;
                match kind {
                    2 => Held::NoRecords { rtype, soa },
                    _ => Held::NoName { soa },
                }
            }
        };
        Ok(Saved {
            held,
            ttl,
            expires,
            validation,
        })
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use dns_proto::RData;

    fn name(text: &str) -> Name<'static> {
        Name::from_text(text).unwrap()
    }

    fn soa() -> Record<'static> {
        Record::new(
            name("example.com"),
            Class::IN,
            Ttl::new(300).unwrap(),
            RData::Soa(dns_proto::Soa {
                mname: name("ns.example.com"),
                rname: name("root.example.com"),
                serial: 1,
                refresh: 7200,
                retry: 3600,
                expire: 604_800,
                minimum: 300,
            }),
        )
    }

    fn set(owner: &str, ttl: u32) -> RecordSet {
        RecordSet::new(vec![
            Record::new(
                name(owner),
                Class::IN,
                Ttl::new(ttl).unwrap(),
                RData::A([192, 0, 2, 1].into()),
            ),
            Record::new(
                name(owner),
                Class::IN,
                Ttl::new(ttl).unwrap(),
                RData::A([192, 0, 2, 2].into()),
            ),
        ])
        .unwrap()
    }

    fn saved(held: Held, ttl: u32, expires: i64) -> Saved {
        Saved {
            held,
            ttl: Ttl::new(ttl).unwrap(),
            expires,
            validation: Validation::Unchecked,
        }
    }

    /// A snapshot of three names: records and a NODATA at one, a denial alone at another, and an
    /// alias alone at a third.
    pub(crate) fn sample() -> Snapshot {
        let written = 1_800_000_000;
        Snapshot {
            written,
            identity: b"an identity".to_vec(),
            anchors: b"some anchors".to_vec(),
            blocks: vec![
                Block {
                    name: name("www.example.com"),
                    class: Class::IN,
                    forward: None,
                    wanted: 3,
                    idle: 12,
                    values: vec![
                        saved(
                            Held::Records(set("www.example.com", 300)),
                            300,
                            written + 200,
                        ),
                        saved(
                            Held::NoRecords {
                                rtype: RecordType::MX,
                                soa: soa(),
                            },
                            60,
                            written + 30,
                        ),
                    ],
                },
                Block {
                    name: name("gone.example.com"),
                    class: Class::IN,
                    forward: None,
                    wanted: 1,
                    idle: 0,
                    values: vec![saved(Held::NoName { soa: soa() }, 60, written + 60)],
                },
                Block {
                    name: name("alias.example.com"),
                    class: Class::IN,
                    forward: None,
                    wanted: 0,
                    idle: 5,
                    values: vec![saved(
                        Held::Records(
                            RecordSet::new(vec![Record::new(
                                name("alias.example.com"),
                                Class::IN,
                                Ttl::new(120).unwrap(),
                                RData::Cname(name("www.example.com")),
                            )])
                            .unwrap(),
                        ),
                        120,
                        written - 10,
                    )],
                },
            ],
        }
    }

    /// Seal a body with its checksum, as a file this server wrote with a bug in it would be.
    fn sealed(mut body: Vec<u8>) -> Vec<u8> {
        let checksum = blake3::hash(&body);
        body.extend_from_slice(checksum.as_bytes());
        body
    }

    fn body_of(bytes: &[u8]) -> Vec<u8> {
        bytes[..bytes.len() - CHECKSUM].to_vec()
    }

    /// Where the count of names starts: after the magic, the version, the moment of the write, and
    /// the two fields of a length and bytes.
    fn count_at(snapshot: &Snapshot) -> usize {
        4 + 2 + 8 + 4 + snapshot.identity.len() + 4 + snapshot.anchors.len()
    }

    #[test]
    fn a_snapshot_round_trips() {
        let snapshot = sample();
        let bytes = encode(&snapshot);
        let read = decode(&bytes).unwrap();
        assert_eq!(read.written, snapshot.written);
        assert_eq!(read.identity, snapshot.identity);
        assert_eq!(read.anchors, snapshot.anchors);
        assert_eq!(read, snapshot);
        assert_eq!(
            encode(&read),
            bytes,
            "what was read writes to the same bytes"
        );
    }

    #[test]
    fn the_checksum_and_the_magic_are_tested_first() {
        let mut bytes = encode(&sample());
        let last = bytes.len() - 1;
        bytes[last] ^= 1;
        assert_eq!(decode(&bytes), Err(SnapshotProblem::Checksum));
        assert_eq!(
            decode(b"short"),
            Err(SnapshotProblem::Short {
                read: 5,
                wanted: 27
            })
        );
        let mut other = body_of(&encode(&sample()));
        other[0] = b'X';
        assert_eq!(decode(&sealed(other)), Err(SnapshotProblem::NotASnapshot));
    }

    /// A file of version 4, whose shared part holds what each forward that did not validate
    /// answered, is refused (ADR-178), and so are version 3, the version before the route of each
    /// name, and version 2 (ADR-153).
    #[test]
    fn another_version_is_refused() {
        for found in [4, 3, 2] {
            let mut body = body_of(&encode(&sample()));
            body[4] = found;
            assert_eq!(
                decode(&sealed(body)),
                Err(SnapshotProblem::Version {
                    found: u16::from(found)
                })
            );
        }
    }

    #[test]
    fn a_trailing_byte_is_refused() {
        let mut body = body_of(&encode(&sample()));
        body.push(0);
        assert_eq!(
            decode(&sealed(body)),
            Err(SnapshotProblem::Trailing { extra: 1 })
        );
    }

    #[test]
    fn a_count_past_the_bytes_left_is_refused() {
        let snapshot = sample();
        let mut body = body_of(&encode(&snapshot));
        let at = count_at(&snapshot);
        body[at..at + 4].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(matches!(
            decode(&sealed(body)),
            Err(SnapshotProblem::Short { .. })
        ));
    }

    #[test]
    fn more_time_than_stored_is_refused() {
        let mut snapshot = sample();
        snapshot.blocks[0].values[0].expires = snapshot.written + 301;
        assert_eq!(
            decode(&encode(&snapshot)),
            Err(SnapshotProblem::MoreTimeThanStored)
        );
    }

    #[test]
    fn a_name_twice_is_refused() {
        let mut snapshot = sample();
        let again = snapshot.blocks[1].clone();
        snapshot.blocks.push(again);
        assert_eq!(decode(&encode(&snapshot)), Err(SnapshotProblem::Repeated));
    }

    #[test]
    fn a_denial_or_an_alias_beside_another_value_is_refused() {
        let mut snapshot = sample();
        let denial = snapshot.blocks[1].values[0].clone();
        snapshot.blocks[0].values.push(denial);
        assert_eq!(decode(&encode(&snapshot)), Err(SnapshotProblem::Unholdable));
    }

    #[test]
    fn an_unknown_kind_and_validation_are_refused() {
        let snapshot = Snapshot {
            blocks: vec![sample().blocks[1].clone()],
            ..sample()
        };
        let body = body_of(&encode(&snapshot));
        let value =
            count_at(&snapshot) + 4 + name("gone.example.com").wire_len() + 2 + 1 + 1 + 4 + 2;
        let mut kind = body.clone();
        kind[value] = 4;
        assert_eq!(
            decode(&sealed(kind)),
            Err(SnapshotProblem::Kind { found: 4 })
        );
        // Every byte through 7 is a state this build knows, and 8 is the first that is not.
        let mut validation = body;
        validation[value + 1 + 2 + 4 + 8] = 8;
        assert_eq!(
            decode(&sealed(validation)),
            Err(SnapshotProblem::Validation { found: 8 })
        );
    }

    #[test]
    fn values_out_of_order_do_not_write_back_to_themselves() {
        let snapshot = Snapshot {
            blocks: vec![sample().blocks[0].clone()],
            ..sample()
        };
        let body = body_of(&encode(&snapshot));
        // Swap the two values of the block by writing it with the MX value first.
        let block = &snapshot.blocks[0];
        let mut swapped = Vec::new();
        block.name.write(&mut swapped);
        swapped.extend_from_slice(&block.class.value().to_le_bytes());
        swapped.push(0);
        swapped.push(block.wanted);
        swapped.extend_from_slice(&block.idle.to_le_bytes());
        swapped.extend_from_slice(&2u16.to_le_bytes());
        let one = |saved: &Saved| {
            let lone = Block {
                values: vec![saved.clone()],
                ..block.clone()
            };
            let bytes = encode_block(&lone).unwrap();
            let head = block.name.wire_len() + 2 + 1 + 1 + 4 + 2;
            bytes[head..].to_vec()
        };
        swapped.extend_from_slice(&one(&block.values[1]));
        swapped.extend_from_slice(&one(&block.values[0]));
        let head = count_at(&snapshot) + 4;
        let mut file = body[..head].to_vec();
        file.extend_from_slice(&swapped);
        assert_eq!(decode(&sealed(file)), Err(SnapshotProblem::NotItsOwn));
    }

    /// The hostile inputs `tests/regressions.rs` names, written where the seeds are written,
    /// because each one needs a correct checksum and only this crate can seal one. The first byte
    /// asks the fuzz target to take the rest as it is.
    fn regression_fixtures() {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("fuzz/regressions/snapshot_decode");
        std::fs::create_dir_all(&dir).unwrap();
        let snapshot = sample();
        let head = count_at(&snapshot);
        // A count of every name a u32 holds, which a decoder that believed it would allocate.
        let mut body = body_of(&encode(&snapshot));
        body[head..head + 4].copy_from_slice(&u32::MAX.to_le_bytes());
        let mut huge = vec![0u8];
        huge.extend_from_slice(&sealed(body));
        std::fs::write(dir.join("huge-name-count"), huge).unwrap();
        // A name that is a compression pointer to itself, which a reader that followed pointers
        // without a bound would loop on.
        let mut body = body_of(&encode(&Snapshot {
            blocks: Vec::new(),
            ..snapshot
        }));
        let at = body.len() - 4;
        body[at..].copy_from_slice(&1u32.to_le_bytes());
        let pointer = u16::try_from(body.len()).unwrap() | 0xC000;
        body.extend_from_slice(&pointer.to_be_bytes());
        body.extend_from_slice(&[0u8; 16]);
        let mut looping = vec![0u8];
        looping.extend_from_slice(&sealed(body));
        std::fs::write(dir.join("name-pointer-to-itself"), looping).unwrap();
    }

    /// Two values of one type, and a value about another name or class, are blocks the cache never
    /// held. Found by review.
    #[test]
    fn a_block_the_cache_could_not_hold_is_refused() {
        let mut twice = sample();
        let again = twice.blocks[0].values[0].clone();
        twice.blocks[0].values.push(again);
        assert_eq!(decode(&encode(&twice)), Err(SnapshotProblem::Unholdable));

        let mut elsewhere = sample();
        elsewhere.blocks[0].values[0].held = Held::Records(set("mail.example.com", 300));
        assert_eq!(
            decode(&encode(&elsewhere)),
            Err(SnapshotProblem::Unholdable)
        );

        let mut not_soa = sample();
        not_soa.blocks[1].values[0].held = Held::NoName {
            soa: set("gone.example.com", 60).to_records(Ttl::new(60).unwrap())[0].clone(),
        };
        assert_eq!(decode(&encode(&not_soa)), Err(SnapshotProblem::Unholdable));
    }

    /// The sample with the name of its first block again, in the part of the forward
    /// of `example.com`.
    fn with_a_forward() -> Snapshot {
        let mut snapshot = sample();
        let mut forward = snapshot.blocks[0].clone();
        forward.forward = Some(name("example.com"));
        snapshot.blocks.push(forward);
        snapshot
    }

    /// A name in the part of a forward reads back with its suffix, beside the same name in the
    /// shared part, which is another entry. A name outside the suffix reads back too, because the
    /// part of a forward holds the alias chain of its answers (FN1-001). A route other than 0 and 1
    /// is refused (`09-authoritative-zones/07-zone-types.md`).
    #[test]
    fn a_name_of_a_forward_reads_back_with_its_suffix() {
        let snapshot = with_a_forward();
        let read = decode(&encode(&snapshot)).expect("the file this build wrote");
        assert_eq!(read, snapshot);
        assert_eq!(read.blocks[3].forward, Some(name("example.com")));
        assert_eq!(read.blocks[0].forward, None);

        // The route byte of the first block, after its name and its class.
        let lone = Snapshot {
            blocks: vec![snapshot.blocks[3].clone()],
            ..sample()
        };
        let body = body_of(&encode(&lone));
        let route = count_at(&lone) + 4 + name("www.example.com").wire_len() + 2;
        assert_eq!(body[route], 1);
        let mut unknown = body.clone();
        unknown[route] = 2;
        assert_eq!(
            decode(&sealed(unknown)),
            Err(SnapshotProblem::Route { found: 2 })
        );
        let mut elsewhere = lone;
        elsewhere.blocks[0].forward = Some(name("example.net"));
        assert_eq!(
            decode(&encode(&elsewhere)).expect("a name out of the suffix"),
            elsewhere
        );
        // Twice in one part is twice.
        let mut twice = with_a_forward();
        twice.blocks.push(twice.blocks[3].clone());
        assert_eq!(decode(&encode(&twice)), Err(SnapshotProblem::Repeated));
    }

    /// A count that fits the bytes left but not at the smallest size of a block is refused before
    /// anything is reserved. Found by review.
    #[test]
    fn a_count_that_fits_the_bytes_but_not_the_blocks_is_refused() {
        let snapshot = sample();
        let mut body = body_of(&encode(&snapshot));
        let at = count_at(&snapshot);
        let left = u32::try_from(body.len() - at - 4).unwrap();
        body[at..at + 4].copy_from_slice(&left.to_le_bytes());
        assert!(matches!(
            decode(&sealed(body)),
            Err(SnapshotProblem::Short { .. })
        ));
    }

    /// Write the fuzz seeds for the decoder, where somebody asks for them:
    /// `TADORU_WRITE_FUZZ_SEEDS=1 cargo test -p cache seeds`. A binary format cannot have
    /// hand-written seeds, so the encoder writes them. Without the variable this checks that each
    /// seed still decodes, and that it is the file the encoder writes now.
    #[test]
    fn seeds_for_the_decoder() {
        let dir =
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("fuzz/seeds/snapshot_decode");
        let seeds = [
            ("sample", encode(&sample())),
            (
                "empty",
                encode(&Snapshot {
                    blocks: Vec::new(),
                    ..sample()
                }),
            ),
            ("forward", encode(&with_a_forward())),
        ];
        if std::env::var_os("TADORU_WRITE_FUZZ_SEEDS").is_some() {
            regression_fixtures();
            std::fs::create_dir_all(&dir).unwrap();
            for (label, bytes) in &seeds {
                // The target reads its first byte as whether to seal the rest, so a seed is the
                // file behind a byte that asks for no seal.
                let mut seed = vec![0u8];
                seed.extend_from_slice(bytes);
                std::fs::write(dir.join(label), seed).unwrap();
            }
        }
        // The checked-in seeds are files of this version, so they also hold the layout. An encoder
        // and a decoder that change together pass a round trip, and they fail here.
        for (label, bytes) in &seeds {
            assert!(decode(bytes).is_ok());
            let seed = std::fs::read(dir.join(label)).unwrap();
            assert_eq!(
                &seed[1..],
                &bytes[..],
                "the seed {label} is not what the encoder writes"
            );
        }
    }
}
