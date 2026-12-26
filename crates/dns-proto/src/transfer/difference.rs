//! [`Difference`]: one difference sequence of an IXFR answer (RFC 1995 section 4), and the checks
//! that make one.

use std::collections::HashSet;

use crate::heap::{items_bound, sum};
use crate::transfer::identity;
use crate::{Class, Name, RData, Record, RecordType, Serial};

/// One difference sequence of RFC 1995 section 4: one change of a zone, from one serial to the
/// next. The older SOA record, the records that the change deleted, the newer SOA record, and the
/// records that it added.
///
/// [`Difference::new`] is the one way to make one, so each value holds its rules: two SOA records
/// of class IN at one owner, the apex, the newer one ahead of the older one (RFC 1982); in each
/// list no SOA record, each record of class IN at the apex or below it with a type that holds
/// data, and each record once.
#[derive(Debug, Eq)]
pub struct Difference {
    older: Record<'static>,
    newer: Record<'static>,
    deleted: Vec<Record<'static>>,
    added: Vec<Record<'static>>,
    older_serial: Serial,
    newer_serial: Serial,
    /// The owners below the apex of the NS and DS records of both lists, each once.
    cuts: Vec<Name<'static>>,
    /// [`Difference::wire_len`], which cannot change after the value is made.
    wire_len: usize,
    /// [`Difference::heap_size`].
    heap_size: usize,
}

/// A copy of a list has room for its records alone, so the memory of the copy is counted again.
impl Clone for Difference {
    fn clone(&self) -> Self {
        let mut made = Self {
            older: self.older.clone(),
            newer: self.newer.clone(),
            deleted: self.deleted.clone(),
            added: self.added.clone(),
            older_serial: self.older_serial,
            newer_serial: self.newer_serial,
            cuts: self.cuts.clone(),
            wire_len: self.wire_len,
            heap_size: 0,
        };
        made.heap_size = made.held();
        made
    }
}

/// Every other field follows from these four, and the memory also from the room of the lists.
impl PartialEq for Difference {
    fn eq(&self, other: &Self) -> bool {
        self.older == other.older
            && self.newer == other.newer
            && self.deleted == other.deleted
            && self.added == other.added
    }
}

/// Why [`Difference::new`] refused its parts. The variants come in the order of the checks.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SequenceError {
    #[error("a difference does not begin and end with an SOA record")]
    NotSoa,
    #[error("a record of a difference has the class {0}")]
    Class(Class),
    #[error("the two SOA records of a difference sit at two owners")]
    TwoOwners,
    #[error("the newer serial of a difference is not ahead of the older one")]
    NotAhead,
    #[error("a record of a difference is at {0}, outside its zone")]
    OutOfZone(Name<'static>),
    #[error("a record of a difference has the type {0}, which holds no data of a zone")]
    NotData(RecordType),
    #[error("a list of a difference holds an SOA record")]
    SoaInList,
    #[error("a list of a difference holds one record twice")]
    Twice,
}

impl Difference {
    /// The change from the SOA record `older` to the SOA record `newer`. The checks run in this
    /// order, and the first that fails is the error: each SOA record is one (`NotSoa`), of class
    /// IN (`Class`); both sit at one owner (`TwoOwners`); the serial of `newer` is ahead of that of
    /// `older` (`NotAhead`). Then each record of `deleted`, then of `added`: class IN (`Class`),
    /// at the apex or below it (`OutOfZone`), a type that holds data (`NotData`: not 0, 65535, OPT
    /// or 128 to 255, as the reader holds it), not an SOA record (`SoaInList`), and not twice in
    /// its list (`Twice`). Two records are one where their owner, type, class and data match in
    /// canonical form, without the TTL. One record in both lists is a change, and is legal.
    pub fn new(
        older: Record<'static>,
        newer: Record<'static>,
        deleted: Vec<Record<'static>>,
        added: Vec<Record<'static>>,
    ) -> Result<Self, SequenceError> {
        let (Some(older_serial), Some(newer_serial)) = (serial(&older), serial(&newer)) else {
            return Err(SequenceError::NotSoa);
        };
        for soa in [&older, &newer] {
            if soa.class != Class::IN {
                return Err(SequenceError::Class(soa.class));
            }
        }
        if older.name != newer.name {
            return Err(SequenceError::TwoOwners);
        }
        if !newer_serial.is_ahead_of(older_serial) {
            return Err(SequenceError::NotAhead);
        }
        let mut cuts = Vec::new();
        let mut seen_cuts = HashSet::new();
        for list in [&deleted, &added] {
            let mut seen = HashSet::new();
            for record in list {
                if record.class != Class::IN {
                    return Err(SequenceError::Class(record.class));
                }
                if !record.name.is_subdomain_of(&older.name) {
                    return Err(SequenceError::OutOfZone(record.name.clone()));
                }
                if !record.record_type().is_data() {
                    return Err(SequenceError::NotData(record.record_type()));
                }
                if record.record_type() == RecordType::SOA {
                    return Err(SequenceError::SoaInList);
                }
                if !seen.insert(identity(record)) {
                    return Err(SequenceError::Twice);
                }
                let cut = matches!(record.record_type(), RecordType::NS | RecordType::DS);
                if cut && record.name != older.name && seen_cuts.insert(&record.name) {
                    cuts.push(record.name.clone());
                }
            }
        }
        let mut made = Self {
            older,
            newer,
            deleted,
            added,
            older_serial,
            newer_serial,
            cuts,
            wire_len: 0,
            heap_size: 0,
        };
        made.wire_len = sum(made.records().map(Record::wire_len));
        made.heap_size = made.held();
        Ok(made)
    }

    /// The SOA record of the older version.
    pub fn older(&self) -> &Record<'static> {
        &self.older
    }

    /// The SOA record of the newer version.
    pub fn newer(&self) -> &Record<'static> {
        &self.newer
    }

    /// The serial of [`Difference::older`].
    pub fn older_serial(&self) -> Serial {
        self.older_serial
    }

    /// The serial of [`Difference::newer`].
    pub fn newer_serial(&self) -> Serial {
        self.newer_serial
    }

    /// The records that the change deleted.
    pub fn deleted(&self) -> &[Record<'static>] {
        &self.deleted
    }

    /// The records that the change added.
    pub fn added(&self) -> &[Record<'static>] {
        &self.added
    }

    /// The owners below the apex of the NS and DS records that the change deleted or added: the
    /// cuts that it touches. Each owner is here once, in the case and the order of its first
    /// record in [`Difference::records`].
    pub fn cuts(&self) -> &[Name<'static>] {
        &self.cuts
    }

    /// The records in the order of RFC 1995 section 4: the older SOA, the deleted records, the
    /// newer SOA, the added records.
    pub fn records(&self) -> impl Iterator<Item = &Record<'static>> + '_ {
        core::iter::once(&self.older)
            .chain(&self.deleted)
            .chain(core::iter::once(&self.newer))
            .chain(&self.added)
    }

    /// The octets of [`Difference::records`], each with every name in full
    /// ([`Record::wire_len`]). Compression can only make the answer shorter. Kept, so the list of a
    /// zone sums its differences and reads no record.
    pub fn wire_len(&self) -> usize {
        self.wire_len
    }

    /// The memory that the difference holds, by the rule of the cache: its own size, the slots of
    /// its two lists and of its cuts at their capacity, and for each record and each cut the octets
    /// of its name and what its data points at ([`RData::heap_size`]). It undercounts on purpose,
    /// as the cache does, for the budget of the lists of all zones. Kept, as [`Difference::wire_len`]
    /// is.
    pub fn heap_size(&self) -> usize {
        self.heap_size
    }

    fn held(&self) -> usize {
        let record = |record: &Record<'_>| record.name.wire_len() + record.rdata.heap_size();
        let list = |list: &Vec<Record<'static>>| {
            list.capacity() * size_of::<Record<'static>>() + list.iter().map(record).sum::<usize>()
        };
        size_of::<Self>()
            + record(&self.older)
            + record(&self.newer)
            + list(&self.deleted)
            + list(&self.added)
            + self.cuts.capacity() * size_of::<Name<'static>>()
            + self.cuts.iter().map(Name::wire_len).sum::<usize>()
    }

    /// An upper bound on the heap that the difference holds, for a budget that must not
    /// undercount, as [`Record::heap_bound`] gives one: each block at its capacity, rounded the way
    /// an allocator rounds it. Like [`Record::heap_bound`], it leaves out the value itself, which
    /// sits where its holder keeps it. A holder of a `Vec<Arc<Difference>>` charges the slots of
    /// its vector and the block of each `Arc` apart.
    pub fn heap_bound(&self) -> usize {
        let list = |list: &Vec<Record<'static>>| {
            sum([
                items_bound::<Record<'static>>(list.capacity()),
                sum(list.iter().map(Record::heap_bound)),
            ])
        };
        sum([
            self.older.heap_bound(),
            self.newer.heap_bound(),
            list(&self.deleted),
            list(&self.added),
            items_bound::<Name<'static>>(self.cuts.capacity()),
            sum(self.cuts.iter().map(Name::heap_bound)),
        ])
    }
}

/// The serial of an SOA record, and `None` for any other record.
fn serial(record: &Record<'_>) -> Option<Serial> {
    match &record.rdata {
        RData::Soa(soa) => Some(soa.serial),
        _ => None,
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests;
