//! The copy of the root zone that a local root holds: the records of a transfer of `.`, kept as the
//! source sent them, the records that a signer makes among them, with no zone built.
//!
//! A [`Copy`](super::Copy) refuses a signed copy, because a secondary answers clients as the
//! authority and this build has no answer path for the proofs of a signed zone. The copy of the
//! root never answers a client. It feeds the walk of the resolver, which needs the RRSIG, NSEC and
//! DNSKEY records, and the ZONEMD digest of the root covers them. So [`RootRecords::whole`] holds
//! these rules, in this order, and no others:
//!
//! 1. A record of another class than IN, or of a type that holds no data of a zone, is refused,
//!    with the error of a [`Copy`](super::Copy).
//! 2. RRSIG, NSEC and DNSKEY stay. NSEC3 and NSEC3PARAM are refused
//!    ([`CopyError::RootNsec3`]): the replies of the copy prove a denial with NSEC alone.
//! 3. Each record is held once by its identity, in the case of its first copy and at the lowest
//!    lifetime of its copies, as for a copy of a secondary. A lifetime with the top bit set reads
//!    as 0 (RFC 2181 section 8) in `dns_proto::Ttl`, so no copy holds one.
//! 4. The bound of [`MAX_RECORDS`], then one SOA at the apex: none, two, or one below the apex
//!    refuses the copy. Then the bound of [`MAX_NAMES`].
//!
//! Each step takes the records in canonical order, so a refusal names the same record whatever
//! the order of the transfer. The rules of a zone file, such as cuts and aliases, do not run here:
//! the shape of a root belongs to the index of the resolver, the one reader of these records.

use std::collections::{HashMap, HashSet};

use dns_proto::transfer::Difference;
use dns_proto::{Name, RData, Record, RecordType, Serial, Soa};

use super::{CopyApplyError, CopyError, Records, foreign, received};
use crate::{MAX_NAMES, MAX_RECORDS, ZoneError, ZoneId, canonical_order, key_of};

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests;

/// The records of a copy of the root zone, as its source sent them, by the rules of the module
/// documentation. Unlike a [`Copy`](super::Copy), it keeps the records that a signer makes and
/// builds no [`Zone`](crate::Zone), because it feeds the walk of the resolver and never answers a
/// client as the authority. Two are equal where they hold the same records in the same exact
/// forms, the case of each name and the lifetime included.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RootRecords {
    /// The zone of the local root, which each refusal names.
    id: ZoneId,
    received: Records,
    /// The fields of the one SOA record at the root, which the timers of the copy read.
    soa: Soa<'static>,
}

impl RootRecords {
    /// The copy of the root that `records` hold, its SOA record among them, in any order, by the
    /// rules of the module documentation. `id` is the zone of the local root, which a refusal
    /// names.
    pub fn whole(id: ZoneId, records: Vec<Record<'static>>) -> Result<Self, CopyError> {
        foreign(&id, &records)?;
        let hashed = records
            .iter()
            .filter(|record| {
                matches!(
                    record.record_type(),
                    RecordType::NSEC3 | RecordType::NSEC3PARAM
                )
            })
            .min_by(|one, other| canonical_order(one, other));
        if let Some(record) = hashed {
            return Err(CopyError::RootNsec3 {
                id,
                name: record.name.clone(),
                rtype: record.record_type(),
            });
        }
        let held = received(records);
        if held.len() > MAX_RECORDS {
            return Err(CopyError::Zone(ZoneError::TooManyRecords {
                id,
                records: held.len(),
                limit: MAX_RECORDS,
            }));
        }
        let soa = apex_soa(&id, held.values())?;
        bounded_names(&id, held.values())?;
        Ok(Self {
            id,
            received: Records {
                held,
                serial: soa.serial,
            },
            soa,
        })
    }

    /// The copy after `differences`, the differences of an IXFR answer, applied in order, as
    /// strictly as [`Copy::apply`](super::Copy::apply) applies them: the first starts at the
    /// serial of the copy and each next one where the one before it ended, each deleted record is
    /// in the copy and each added record is not, by its identity. The first fault ends the apply,
    /// and the copy stays as it was. The records after the differences then meet the rules of
    /// [`RootRecords::whole`], so a copy after an apply is the copy that a whole transfer of its
    /// records gives.
    pub fn apply<'d>(
        &self,
        differences: impl IntoIterator<Item = &'d Difference>,
    ) -> Result<Self, CopyApplyError> {
        let mut records = self.received.clone();
        for (at, difference) in differences.into_iter().enumerate() {
            records.apply(at, difference)?;
        }
        Ok(Self::whole(self.id.clone(), records.into_records())?)
    }

    /// Each record of the copy as its source sent it, once by its identity, at its own lifetime,
    /// in the order of the identities. The SOA record and the records that a signer makes are
    /// among them.
    pub fn received(&self) -> impl Iterator<Item = &Record<'static>> {
        self.received.held.values()
    }

    /// The serial of the SOA record of the copy.
    pub fn serial(&self) -> Serial {
        self.received.serial
    }

    /// The fields of the SOA record of the copy, which the timers of the copy read.
    pub fn soa(&self) -> &Soa<'static> {
        &self.soa
    }

    /// The zone of the local root, which each refusal names.
    pub fn id(&self) -> &ZoneId {
        &self.id
    }

    /// How many records the copy holds: each record as its source sent it, once by its identity.
    /// This is what the copy spends of the budget of a set ([`crate::MAX_SET_RECORDS`]).
    pub fn received_len(&self) -> usize {
        self.received.held.len()
    }

    /// The octets that the copy holds, as an estimate: each record as its source sent it, with its
    /// key, as [`Copy::footprint`](super::Copy::footprint) counts the records of a copy. No zone
    /// is built, so no zone counts.
    pub fn footprint(&self) -> usize {
        crate::footprint::sum([
            self.received.footprint(),
            dns_proto::heap_block(self.id.0.capacity()),
            self.soa.mname.heap_bound(),
            self.soa.rname.heap_bound(),
        ])
    }
}

/// The fields of the one SOA record at the root among `records`. Two SOA records at the root
/// refuse them, then one below the root, the first in canonical order, then none at all. The root
/// comes first in canonical order, so this is the refusal that the compile of a zone gives for the
/// same records, but `TwoSoa` holds the count of every SOA record at the root, where the compile
/// stops at the second.
fn apex_soa<'r>(
    id: &ZoneId,
    records: impl Iterator<Item = &'r Record<'static>>,
) -> Result<Soa<'static>, ZoneError> {
    let mut soas: Vec<&Record<'static>> = records
        .filter(|record| record.record_type() == RecordType::SOA)
        .collect();
    soas.sort_by(|one, other| canonical_order(one, other));
    let at_apex = soas.iter().filter(|record| record.name.is_root()).count();
    if at_apex > 1 {
        return Err(ZoneError::TwoSoa {
            id: id.clone(),
            found: at_apex,
        });
    }
    if let Some(below) = soas.iter().find(|record| !record.name.is_root()) {
        return Err(ZoneError::SoaPlace {
            id: id.clone(),
            apex: Name::root(),
            name: below.name.clone(),
        });
    }
    match soas.first().map(|record| &record.rdata) {
        Some(RData::Soa(fields)) => Ok(fields.clone()),
        _ => Err(ZoneError::NoSoa {
            id: id.clone(),
            apex: Name::root(),
        }),
    }
}

/// Refuses `records` where they name more than [`MAX_NAMES`] names: each owner, and each name
/// above an owner that holds no record and exists because the owner does. The compile of a zone
/// does not walk up from the glue below a cut. This copy knows no cut, so it walks up from every
/// owner, glue included, and its count is never lower than that of a zone of the same records.
/// The count stops at the first name past the bound, so the cost of a refusal is the bound.
fn bounded_names<'r>(
    id: &ZoneId,
    records: impl Iterator<Item = &'r Record<'static>>,
) -> Result<(), ZoneError> {
    let owners: HashMap<Vec<u8>, &Name<'static>> = records
        .map(|record| (key_of(&record.name), &record.name))
        .collect();
    let refused = |names: usize| ZoneError::TooManyNames {
        id: id.clone(),
        names,
        limit: MAX_NAMES,
    };
    if owners.len() > MAX_NAMES {
        return Err(refused(owners.len()));
    }
    let mut empty: HashSet<Vec<u8>> = HashSet::new();
    for owner in owners.values() {
        let mut at = (*owner).clone();
        while let Some(above) = at.parent().map(Name::into_owned) {
            let key = key_of(&above);
            if owners.contains_key(&key) {
                at = above;
                continue;
            }
            // A branch that an earlier owner walked is in the set already, up to the root.
            if !empty.insert(key) {
                break;
            }
            if owners.len() + empty.len() > MAX_NAMES {
                return Err(refused(owners.len() + empty.len()));
            }
            at = above;
        }
    }
    Ok(())
}
