//! The copy of a zone that a secondary holds, built from the records of a transfer.
//!
//! The reader of a transfer in `dns-proto` holds no rule of a zone. [`Copy::whole`] holds the rest,
//! in this order:
//!
//! 1. A copy that holds a record of another class than IN, or of a type that holds no data of a
//!    zone, is refused. The reader of a transfer holds both rules, and the copy holds them for each
//!    other caller.
//! 2. A copy that holds a record that a signer makes (RRSIG, NSEC, NSEC3, DNSKEY or NSEC3PARAM) is
//!    refused whole. This build has no answer path for the proofs of a signed zone, and a copy
//!    that served without them gives a validator answers that it reads as bogus. The reader of a
//!    master file refuses those types too, so such a copy could not be written as a master file.
//! 3. Each set, one owner and one type, takes the lowest lifetime of its records (RFC 2181 section
//!    5.2), and each record is held once by its identity: the owner in any case, the type and the
//!    data in canonical form (RFC 4034 section 6.2). A lifetime is a number of 31 bits, and
//!    `dns_proto::Ttl` reads a lifetime with the top bit set as 0 (RFC 2181 section 8), so no
//!    copy holds one.
//! 4. The rules of a zone file that decide what an answer holds refuse the copy, each with the
//!    first record that breaks it, as the compile of a zone file names it: no SOA or two, no NS at
//!    the apex, two CNAME records at a name or a CNAME beside other data, data at a cut other than
//!    its NS set, its DS set and the address of a server that a cut names, data below a cut other
//!    than such an address, data below the owner of a DNAME, a DNAME beside a CNAME, and the bounds
//!    of [`MAX_RECORDS`](crate::MAX_RECORDS) and [`MAX_NAMES`](crate::MAX_NAMES). Every other
//!    refusal of the compile of a zone file stays one too, such as two DNAME records at a name, a
//!    chain of aliases past its bound, or an address under `localhost` that is not loopback.
//! 5. A rule that only helps a person who writes a file gives a warning of the zone in place of
//!    the refusal of a zone file: a cut that no resolver can follow, an NS, MX, SRV or PTR target
//!    that is an alias of the copy or below one of its DNAME owners, a null MX beside another MX,
//!    an SVCB or HTTPS record in AliasMode beside another of its type, and a DS digest of the
//!    wrong length. Every warning of a zone file about its records stays a warning. The copy keeps
//!    the first [`Copy::MAX_WARNINGS`] and counts the rest.
//!
//! Each step takes the records in canonical order, so a refusal names the same record, and the
//! warnings come in the same order, whatever the order of the transfer.
//!
//! [`Copy::apply`] applies the differences of an incremental transfer to a copy, strictly, and the
//! records after them meet the same steps. The strict apply of the tests, `testing::apply_strict`,
//! takes each difference through the same step, `Records::apply`, so the tests of the differences
//! that this server sends and the secondary that takes them hold one rule.

use std::collections::btree_map::Entry;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::ops::ControlFlow;

use dns_proto::transfer::Difference;
use dns_proto::{Class, Name, Record, RecordType, Serial, Ttl};

use crate::master::not_record_data;
use crate::{
    RecordKey, Zone, ZoneError, ZoneId, ZoneWarning, alias_target_faults, canonical_data,
    canonical_order, key_of, made_by_a_signer, record_key,
};

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests;

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod property;

/// The rules that the compile of a zone holds its records to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Rules {
    /// The rules of a zone file, which a person writes.
    File,
    /// The rules of a copy of a transfer, which its primary decides: a rule that only helps a
    /// person who writes a file warns rather than refuses.
    Copy,
}

/// The copy of a zone that a secondary holds: the records of a transfer, built by the rules of a
/// copy (the module documentation). [`Copy::zone`] is the zone that it answers from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Copy {
    zone: Zone,
}

/// Why [`Copy::whole`] refused the records of a transfer.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum CopyError {
    /// A record that a signer makes, the first in canonical order. This build serves no signed
    /// zone yet.
    #[error(
        "zone {id}: the copy holds a {rtype} record at {name}, which a signer makes, and this \
         server serves no signed zone yet"
    )]
    Signed {
        id: ZoneId,
        name: Name<'static>,
        rtype: RecordType,
    },
    /// A record of another class than IN, the first in canonical order. A zone of this server
    /// holds class IN alone.
    #[error(
        "zone {id}: the copy holds a {rtype} record at {name} of the class {class}, and a zone \
         holds class IN alone"
    )]
    Class {
        id: ZoneId,
        name: Name<'static>,
        rtype: RecordType,
        class: Class,
    },
    /// A record of a type that holds no data of a zone, the first in canonical order: 0, 65535,
    /// OPT, or a meta type of 128 to 255.
    #[error(
        "zone {id}: the copy holds a record of the type {rtype} at {name}, which holds no data of \
         a zone"
    )]
    NotData {
        id: ZoneId,
        name: Name<'static>,
        rtype: RecordType,
    },
    /// A rule of a zone that decides what an answer holds, or a bound of a zone.
    #[error(transparent)]
    Zone(#[from] ZoneError),
}

/// Why [`Copy::apply`] refused the differences of an incremental transfer. `at` is the place of the
/// difference in the list.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum CopyApplyError {
    /// The first difference starts at another serial than the copy.
    #[error("the first difference starts at the serial {starts}, and the copy is at {serial}")]
    Start { serial: Serial, starts: Serial },
    /// A difference that starts at another serial than the one before it ended at.
    #[error(
        "difference {at} starts at the serial {starts}, and the difference before it ended at \
         {ended}"
    )]
    Gap {
        at: usize,
        ended: Serial,
        starts: Serial,
    },
    /// A deletion, the older SOA record included, of a record that the copy does not hold.
    #[error("difference {at} deletes {record}, which the copy does not hold")]
    Missing {
        at: usize,
        record: Box<Record<'static>>,
    },
    /// An addition of a record that the copy holds, where the difference did not delete it first.
    #[error("difference {at} adds {record}, which the copy holds")]
    Present {
        at: usize,
        record: Box<Record<'static>>,
    },
    /// The records after the differences break a rule of a copy.
    #[error(transparent)]
    Refused(#[from] CopyError),
}

impl Copy {
    /// The most warnings that a copy keeps. A primary can send a zone with a warning on each of its
    /// records, so the copy keeps the first ones and counts the rest in one more warning,
    /// [`ZoneWarning::More`].
    pub const MAX_WARNINGS: usize = 100;

    /// The copy of the zone `id` at `apex` that `records` hold, its SOA record among them, in any
    /// order, by the rules of the module documentation. The zone holds each warning of step 5, up
    /// to [`Copy::MAX_WARNINGS`]. The steps take the records in canonical order, so each refusal
    /// and each warning is the same whatever the order of the transfer.
    pub fn whole(
        id: ZoneId,
        apex: Name<'static>,
        records: Vec<Record<'static>>,
    ) -> Result<Self, CopyError> {
        let foreign = records
            .iter()
            .filter(|record| record.class != Class::IN || not_record_data(record.record_type()))
            .min_by(|one, other| canonical_order(one, other));
        if let Some(record) = foreign {
            let (name, rtype) = (record.name.clone(), record.record_type());
            return Err(match record.class == Class::IN {
                true => CopyError::NotData { id, name, rtype },
                false => CopyError::Class {
                    id,
                    name,
                    rtype,
                    class: record.class,
                },
            });
        }
        let signed = records
            .iter()
            .filter(|record| made_by_a_signer(record.record_type()))
            .min_by(|one, other| canonical_order(one, other));
        if let Some(record) = signed {
            return Err(CopyError::Signed {
                id,
                name: record.name.clone(),
                rtype: record.record_type(),
            });
        }
        let records = in_canonical_order(one_lifetime(records));
        let mut zone = Zone::compile_by(id, apex, records, Vec::new(), Rules::Copy)?;
        let holding = |target: &Name<'_>| target.is_subdomain_of(&zone.apex).then_some(&zone);
        let mut warnings = Vec::new();
        alias_target_faults(&zone, holding, |fault| {
            warnings.extend(ZoneWarning::of_copy(fault).ok());
            ControlFlow::Continue(())
        });
        zone.warnings.extend(warnings);
        if zone.warnings.len() > Self::MAX_WARNINGS {
            let count = zone.warnings.len() - Self::MAX_WARNINGS;
            zone.warnings.truncate(Self::MAX_WARNINGS);
            zone.warnings.push(ZoneWarning::More {
                id: zone.id.clone(),
                count,
            });
            zone.warnings.shrink_to_fit();
        }
        Ok(Self { zone })
    }

    /// The copy after `differences`, the differences of an IXFR answer, applied in order (RFC
    /// 1995 section 4), strictly as a secondary must. The first difference starts at the serial of
    /// the copy, and each next one where the one before it ended. Each difference deletes its
    /// older SOA record and its deleted records, then adds its newer SOA record and its added
    /// records. Each deleted record is in the copy, and each added record is not, by its identity:
    /// the owner in any case, the type and the data in canonical form (RFC 4034 section 6.2). The
    /// lifetime is no part of a record, so a deletion takes a record at any lifetime, and a record
    /// in both lists of one difference is a change of its lifetime or of its case. The first fault
    /// ends the apply, and the copy stays as it was. Then the records meet the rules of
    /// [`Copy::whole`], so a copy after an apply holds what a whole transfer of its records gives.
    pub fn apply<'d>(
        &self,
        differences: impl IntoIterator<Item = &'d Difference>,
    ) -> Result<Self, CopyApplyError> {
        let mut records = Records::of(&self.zone);
        for (at, difference) in differences.into_iter().enumerate() {
            records.apply(at, difference)?;
        }
        Ok(Self::whole(
            self.zone.id.clone(),
            self.zone.apex.clone(),
            records.into_records(),
        )?)
    }

    /// The zone that the copy answers from.
    pub fn zone(&self) -> &Zone {
        &self.zone
    }

    /// The zone that the copy answers from, which a set of zones takes.
    pub fn into_zone(self) -> Zone {
        self.zone
    }
}

/// The records of a copy by their identity, each in the form in which it came, and the serial of
/// its SOA record: what the strict apply of differences works on. [`Copy::apply`] and the strict
/// apply of the tests share it, so both hold one rule.
#[derive(Debug, Clone)]
pub(crate) struct Records {
    held: BTreeMap<RecordKey, Record<'static>>,
    serial: Serial,
}

impl Records {
    /// The records that `zone` serves, its SOA record among them.
    pub(crate) fn of(zone: &Zone) -> Self {
        Self {
            held: zone
                .holds()
                .map(|record| (record_key(record), record.clone()))
                .collect(),
            serial: zone.soa.serial,
        }
    }

    /// The record of `key`, in the form in which it came.
    #[cfg(any(test, all(debug_assertions, feature = "test-support")))]
    pub(crate) fn get(&self, key: &RecordKey) -> Option<&Record<'static>> {
        self.held.get(key)
    }

    /// Each record, in the order of the identities.
    #[cfg(any(test, all(debug_assertions, feature = "test-support")))]
    pub(crate) fn iter(&self) -> impl Iterator<Item = &Record<'static>> {
        self.held.values()
    }

    pub(crate) fn into_records(self) -> Vec<Record<'static>> {
        self.held.into_values().collect()
    }

    /// Apply `difference`, at the place `at` of its list, by the rules of [`Copy::apply`]. On a
    /// fault the records are left part way, and the caller drops them.
    pub(crate) fn apply(
        &mut self,
        at: usize,
        difference: &Difference,
    ) -> Result<(), CopyApplyError> {
        let starts = difference.older_serial();
        if starts != self.serial {
            return Err(match at {
                0 => CopyApplyError::Start {
                    serial: self.serial,
                    starts,
                },
                _ => CopyApplyError::Gap {
                    at,
                    ended: self.serial,
                    starts,
                },
            });
        }
        for record in std::iter::once(difference.older()).chain(difference.deleted()) {
            if self.held.remove(&record_key(record)).is_none() {
                return Err(CopyApplyError::Missing {
                    at,
                    record: Box::new(record.clone()),
                });
            }
        }
        for record in std::iter::once(difference.newer()).chain(difference.added()) {
            match self.held.entry(record_key(record)) {
                Entry::Vacant(place) => {
                    place.insert(record.clone());
                }
                Entry::Occupied(_) => {
                    return Err(CopyApplyError::Present {
                        at,
                        record: Box::new(record.clone()),
                    });
                }
            }
        }
        self.serial = difference.newer_serial();
        Ok(())
    }
}

/// `records` in canonical order (RFC 4034 section 6.3): by owner, then type, then data.
fn in_canonical_order(records: Vec<Record<'static>>) -> Vec<Record<'static>> {
    let mut keyed: Vec<(Vec<u8>, Record<'static>)> = records
        .into_iter()
        .map(|record| (canonical_data(&record.rdata), record))
        .collect();
    keyed.sort_by(|(one_data, one), (other_data, other)| {
        one.name
            .canonical_cmp(&other.name)
            .then_with(|| one.record_type().value().cmp(&other.record_type().value()))
            .then_with(|| one_data.cmp(other_data))
    });
    keyed.into_iter().map(|(_, record)| record).collect()
}

/// `records` with each record once by its identity, the first copy in its case and its place, and
/// each set at the lowest lifetime of every record of it, a copy that goes included.
fn one_lifetime(records: Vec<Record<'static>>) -> Vec<Record<'static>> {
    let mut lowest: HashMap<(Vec<u8>, RecordType), Ttl> = HashMap::new();
    for record in &records {
        lowest
            .entry((key_of(&record.name), record.record_type()))
            .and_modify(|ttl| *ttl = (*ttl).min(record.ttl))
            .or_insert(record.ttl);
    }
    let mut seen = HashSet::with_capacity(records.len());
    records
        .into_iter()
        .filter(|record| seen.insert(record_key(record)))
        .map(|mut record| {
            if let Some(ttl) = lowest.get(&(key_of(&record.name), record.record_type())) {
                record.ttl = *ttl;
            }
            record
        })
        .collect()
}
