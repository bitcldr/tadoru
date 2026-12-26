//! The local copy of the root zone, which the walk reads in place of the root servers (RFC 8806).
//!
//! [`RootIndex::build`] reads the records of a copy of the root into an index that answers as a
//! root server does. It reads no file and no clock: the records come from the copy that the binary
//! holds. It refuses a copy that it cannot answer from as a root server does, by these rules, in
//! this order:
//!
//! 1. Each record is of class IN, and of a type that holds the data of a zone.
//! 2. Each record, in canonical order (RFC 4034 section 6.1), stands where a root holds it:
//!    - no CNAME and no DNAME anywhere, and no owner whose first label is `*`
//!    - no DS set at the apex: the root has no parent to hold one
//!    - an owner one label below the apex is a cut: it holds an NS set, and NS, DS, NSEC and RRSIG
//!      sets alone. RFC 4035 makes the NSEC and RRSIG records of a cut the data of the parent
//!    - an owner below a cut holds A and AAAA sets alone: the glue of the root
//!    - no owner is under no cut
//! 3. The apex holds an SOA set of one record, an NS set and a DNSKEY set. Its other sets, such as
//!    NSEC, ZONEMD and RRSIG, can be there too.
//! 4. The SOA set and the DNSKEY set of the apex each carry at least one RRSIG record, and the
//!    expirations of those signatures have an earliest one by serial order. That end caps the
//!    expiry of the copy, so a copy that the root no longer signs never stays in force.
//! 5. The root delegation that the copy gives meets the counts of the store of delegations, as a
//!    priming reply must: [`Delegations::MAX_SERVERS`] servers at most, and
//!    [`Delegations::MAX_ADDRESSES`] addresses at most for one server.
//!
//! A refusal at step 2 names the first record in canonical order that breaks a rule, whatever the
//! order of the records given. An RRSIG record that covers no set at its own owner is kept, and no
//! reply sends it: the ZONEMD digest covers it.
//!
//! [`RootIndex::reply`] answers a question from the index, as a root server that holds the copy
//! answers a query with DO set.

use std::cmp::Ordering;
use std::collections::BTreeMap;
use std::time::Instant;

use dns_proto::{Class, Name, RData, Record, RecordType, Serial};
use tadoru_core::RecordSet;

use crate::delegation::{Delegation, Known, Source};
use crate::delegations::Delegations;
use crate::serial_time::SerialTime;
use crate::zonemd::ApexSets;

mod reply;
mod slot;
#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests;

pub(crate) use slot::Met;
#[cfg(test)]
pub(crate) use slot::test_copy;
pub use slot::{
    CopyExpiry, CopyGeneration, Installed, LocalRoot, LocalRootReport, Origin, OutSince, Revised,
    Stale, Unused, Validating, Withdrawn,
};

/// A copy of the root zone, read into an index that answers a question as a root server does.
///
/// Built once for each copy by [`RootIndex::build`], and then only read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RootIndex {
    /// The serial of the SOA record of the copy.
    serial: Serial,
    apex: Apex,
    /// Each owner below the apex, the cuts and the addresses below them, in canonical order.
    below: Box<[Owner]>,
    /// The places in `below` of the owners that hold an NSEC set, in canonical order. These are
    /// cuts alone: an owner below a cut holds no NSEC. So the NSEC that covers a name is a binary
    /// search here, where a search of `below` can land on glue, which no NSEC chain names.
    nsec_owners: Box<[usize]>,
    /// The A and AAAA sets that the copy holds for the servers of the apex NS set, one set for
    /// each name and type, in the order of the NS set.
    root_servers: Box<[RecordSet]>,
    /// The earliest expiration of the RRSIG records over the SOA set and the DNSKEY set of the
    /// apex.
    signatures_end: SerialTime,
}

/// The sets of the apex of the root. The three that each root holds have a field each, so an
/// index without one cannot be built.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Apex {
    /// The root, in the case that the copy sent.
    name: Name<'static>,
    soa: RecordSet,
    ns: RecordSet,
    dnskey: RecordSet,
    /// Its other sets, such as NSEC and ZONEMD, by type number.
    other: Box<[RecordSet]>,
    /// The RRSIG records at the apex that cover no set there.
    stray: Box<[Record<'static>]>,
}

/// One owner below the apex: a cut, or an address below a cut.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Owner {
    /// The name, in the case of its first record in canonical order.
    name: Name<'static>,
    place: Place,
    /// Its sets by type number, each with the RRSIG records that cover it.
    sets: Box<[RecordSet]>,
    /// The RRSIG records at this owner that cover no set here.
    stray: Box<[Record<'static>]>,
}

/// Where an owner below the apex stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Place {
    /// One label below the apex, with an NS set.
    Cut,
    /// Below a cut, with A and AAAA sets alone.
    Glue,
}

/// Why [`RootIndex::build`] refused a copy of the root. The words go into the reason `shape` of a
/// failed try.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum RootShapeError {
    #[error("{name} {rtype} is of class {class}, not IN")]
    Class {
        name: Name<'static>,
        rtype: RecordType,
        class: Class,
    },
    #[error("{name} {rtype} is of a type that holds no data of a zone")]
    NotData {
        name: Name<'static>,
        rtype: RecordType,
    },
    #[error("{name} {rtype} {why}")]
    Misplaced {
        name: Name<'static>,
        rtype: RecordType,
        why: Placement,
    },
    #[error("the root holds no {rtype} set at its apex")]
    NoApexSet { rtype: RecordType },
    #[error("the root holds {count} SOA records at its apex, not one")]
    ApexSoa { count: usize },
    #[error("the {rtype} set at the apex of the root carries no RRSIG record")]
    Unsigned { rtype: RecordType },
    #[error("the RRSIG records over the SOA and DNSKEY sets of the root have no earliest end")]
    NoEnd,
    #[error("the root names {count} servers at its apex, past the {limit} of a delegation")]
    Servers { count: usize, limit: usize },
    #[error("the root holds {count} addresses for {name}, past the {limit} of one server")]
    Addresses {
        name: Name<'static>,
        count: usize,
        limit: usize,
    },
    /// A guard that no copy meets, since the rules before it leave none: the records of one
    /// owner and type that do not make one set, or an SOA record that does not read as one.
    #[error("the {rtype} records at {name} do not make one record set")]
    Unset {
        name: Name<'static>,
        rtype: RecordType,
    },
}

/// The rule of where a root holds its records that a record breaks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Placement {
    #[error("is an alias, and a root holds none")]
    Alias,
    #[error("is at a wildcard owner, and a root holds none")]
    Wildcard,
    #[error("is one label below the root, at an owner with no NS set")]
    NotACut,
    #[error("is at a cut, which holds NS, DS, NSEC and RRSIG sets alone")]
    AtCut,
    #[error("is below a cut, where a root holds A and AAAA sets alone")]
    BelowCut,
    #[error("is under no cut of the root")]
    UnderNoCut,
    #[error("is at the apex, and the root has no parent to hold a DS set")]
    DsAtApex,
}

impl RootIndex {
    /// The index of the copy of the root that `records` hold, in any order, or the first rule of
    /// the module documentation that they break.
    pub fn build<'r>(
        records: impl IntoIterator<Item = &'r Record<'static>>,
    ) -> Result<Self, RootShapeError> {
        let records = in_canonical_order(records);
        if let Some(record) = records
            .iter()
            .find(|record| record.class != Class::IN || !record.record_type().is_data())
        {
            let (name, rtype) = (record.name.clone(), record.record_type());
            return Err(match record.class == Class::IN {
                true => RootShapeError::NotData { name, rtype },
                false => RootShapeError::Class {
                    name,
                    rtype,
                    class: record.class,
                },
            });
        }
        let mut apex = None;
        let mut below = Vec::new();
        let mut cut = None;
        for records in by_owner(records) {
            let Some(name) = records.first().map(|record| record.name.clone()) else {
                continue;
            };
            let place = place_of(&name, &records, &mut cut)?;
            let OwnerSets { sets, stray } = sets_of(records)?;
            match place {
                Some(place) => below.push(Owner {
                    name,
                    place,
                    sets,
                    stray,
                }),
                None => apex = Some((name, OwnerSets { sets, stray })),
            }
        }
        let apex = Apex::of(apex)?;
        let serial = match apex.soa.rdata() {
            [RData::Soa(soa)] => soa.serial,
            [_] => {
                return Err(RootShapeError::Unset {
                    name: apex.name.clone(),
                    rtype: RecordType::SOA,
                });
            }
            many => return Err(RootShapeError::ApexSoa { count: many.len() }),
        };
        let signatures_end = signatures_end(&apex)?;
        let nsec_owners = below
            .iter()
            .enumerate()
            .filter(|(_, owner)| owner.set(RecordType::NSEC).is_some())
            .map(|(at, _)| at)
            .collect();
        let root_servers = root_servers(&apex.ns, &below);
        counted(&apex.ns, &root_servers)?;
        Ok(Self {
            serial,
            apex,
            below: below.into_boxed_slice(),
            nsec_owners,
            root_servers,
            signatures_end,
        })
    }

    /// The serial of the SOA record of the copy.
    pub fn serial(&self) -> Serial {
        self.serial
    }

    /// The apex sets that the DNSSEC part of the verification of the copy reads, each with its
    /// RRSIG records.
    pub fn apex_sets(&self) -> ApexSets<'_> {
        ApexSets {
            apex: &self.apex.name,
            dnskey: Some(self.apex.dnskey.clone()),
            soa: self.apex.soa.clone(),
            zonemd: self.apex.other(RecordType::ZONEMD).cloned(),
            nsec: self.apex.other(RecordType::NSEC).cloned(),
            nsec3: None,
        }
    }

    /// The earliest expiration, by serial order, of the RRSIG records over the SOA set and the
    /// DNSKEY set of the apex. The copy is out of force past it, whatever its SOA timers say.
    pub fn signatures_end(&self) -> SerialTime {
        self.signatures_end
    }

    /// The root delegation that the copy gives, as having arrived at `at`: the apex NS set, from
    /// the answer of an authority, and the addresses that the copy holds for those servers, at the
    /// rank of glue. These are the ranks of a priming reply, and the lifetimes are those of the
    /// copy.
    ///
    /// `None` only where the store of delegations would refuse it on its counts, or where the sets
    /// do not make a delegation. [`RootIndex::build`] refuses a copy of either kind, so neither
    /// comes. The checks stay as guards, and the count of servers comes first, so a huge NS set
    /// would cost no check of each address against each name.
    pub fn root_delegation(&self, at: Instant) -> Option<Delegation> {
        if self.apex.ns.count() > Delegations::MAX_SERVERS {
            return None;
        }
        let servers = Known::arrived(self.apex.ns.clone(), at, Source::Answer);
        let addresses = self
            .root_servers
            .iter()
            .map(|set| Known::arrived(set.clone(), at, Source::Additional))
            .collect();
        let delegation = Delegation::new(self.apex.name.clone(), servers, addresses)?;
        Delegations::admits(&delegation).then_some(delegation)
    }

    /// The NSEC set that matches `name`, or the one that covers it where the copy does not hold it
    /// (RFC 4035 section 3.1.3.5): the set of the owner that holds one and is the last at or before
    /// `name` in canonical order. Only the apex and the cuts hold NSEC records, so the search never
    /// lands on glue.
    ///
    /// `None` where no such owner holds an NSEC set, or where its set is not one NSEC record that
    /// matches `name` or covers it: its owner before `name`, and its next name after it or the
    /// apex, which closes the chain. So a copy whose chain has a gap gives no NSEC for a name in
    /// the gap, in place of one that proves nothing.
    pub fn nsec_covering(&self, name: &Name<'_>) -> Option<&RecordSet> {
        let before = self.nsec_owners.partition_point(|&at| {
            self.below
                .get(at)
                .is_some_and(|owner| owner.name.canonical_cmp(name) != Ordering::Greater)
        });
        let set = match before.checked_sub(1) {
            Some(last) => self
                .nsec_owners
                .get(last)
                .and_then(|&at| self.below.get(at))
                .and_then(|owner| owner.set(RecordType::NSEC)),
            // The apex comes before every other name in canonical order.
            None => self.apex.other(RecordType::NSEC),
        }?;
        let [RData::Nsec(nsec)] = set.rdata() else {
            return None;
        };
        let next = &nsec.next_domain_name;
        let proves = match set.name().canonical_cmp(name) {
            Ordering::Equal => true,
            Ordering::Less => next.is_root() || name.canonical_cmp(next) == Ordering::Less,
            Ordering::Greater => false,
        };
        proves.then_some(set)
    }
}

impl Apex {
    /// The apex of the sets and the stray signatures of the root owner, where it holds the three
    /// sets that each root holds.
    fn of(apex: Option<(Name<'static>, OwnerSets)>) -> Result<Self, RootShapeError> {
        let (name, OwnerSets { sets, stray }) = apex.unwrap_or_else(|| {
            let empty = OwnerSets {
                sets: Box::default(),
                stray: Box::default(),
            };
            (Name::root(), empty)
        });
        let mut other = Vec::with_capacity(sets.len());
        let (mut soa, mut ns, mut dnskey) = (None, None, None);
        for set in sets {
            match set.rtype() {
                RecordType::SOA => soa = Some(set),
                RecordType::NS => ns = Some(set),
                RecordType::DNSKEY => dnskey = Some(set),
                _ => other.push(set),
            }
        }
        let missing = |rtype| RootShapeError::NoApexSet { rtype };
        Ok(Self {
            name,
            soa: soa.ok_or(missing(RecordType::SOA))?,
            ns: ns.ok_or(missing(RecordType::NS))?,
            dnskey: dnskey.ok_or(missing(RecordType::DNSKEY))?,
            other: other.into_boxed_slice(),
            stray,
        })
    }

    /// The set of `rtype` among the other sets of the apex.
    fn other(&self, rtype: RecordType) -> Option<&RecordSet> {
        self.other.iter().find(|set| set.rtype() == rtype)
    }
}

impl Owner {
    /// The set of `rtype` at this owner.
    fn set(&self, rtype: RecordType) -> Option<&RecordSet> {
        self.sets.iter().find(|set| set.rtype() == rtype)
    }
}

/// `records` in canonical order (RFC 4034 section 6): by owner, then type number, then the data in
/// its canonical form. So the index of a copy is the same whatever the order of its records, the
/// order of the records in each set included.
fn in_canonical_order<'r>(
    records: impl IntoIterator<Item = &'r Record<'static>>,
) -> Vec<Record<'static>> {
    let mut keyed: Vec<(Vec<u8>, Record<'static>)> = records
        .into_iter()
        .map(|record| {
            let mut data = Vec::new();
            if record.rdata.write_canonical(&mut data).is_err() {
                data.clear();
                record.rdata.write(&mut data);
            }
            (data, record.clone())
        })
        .collect();
    keyed.sort_by(|(one_data, one), (other_data, other)| {
        one.name
            .canonical_cmp(&other.name)
            .then_with(|| one.record_type().value().cmp(&other.record_type().value()))
            .then_with(|| one_data.cmp(other_data))
    });
    keyed.into_iter().map(|(_, record)| record).collect()
}

/// `records`, in canonical order, cut into one run for each owner.
fn by_owner(records: Vec<Record<'static>>) -> Vec<Vec<Record<'static>>> {
    let mut owners: Vec<Vec<Record<'static>>> = Vec::new();
    for record in records {
        match owners.last_mut() {
            Some(owner) if owner.first().is_some_and(|first| first.name == record.name) => {
                owner.push(record);
            }
            _ => owners.push(vec![record]),
        }
    }
    owners
}

/// The place of `name`, the owner of `records`, which are in canonical order, by step 2 of
/// the module documentation: `None` for the apex. The first record that stands where a root holds
/// none refuses the copy. `cut` is the last cut before this owner in canonical order, which the
/// owners below it follow, and a cut moves it.
fn place_of(
    name: &Name<'static>,
    records: &[Record<'static>],
    cut: &mut Option<Name<'static>>,
) -> Result<Option<Place>, RootShapeError> {
    let wildcard = name.labels().next() == Some(b"*".as_slice());
    let place = match name.label_count() {
        0 => Ok(None),
        1 => {
            let holds_ns = records
                .iter()
                .any(|record| record.record_type() == RecordType::NS);
            *cut = holds_ns.then(|| name.clone());
            match holds_ns {
                true => Ok(Some(Place::Cut)),
                false => Err(Placement::NotACut),
            }
        }
        _ => match cut.as_ref().is_some_and(|cut| name.is_subdomain_of(cut)) {
            true => Ok(Some(Place::Glue)),
            false => Err(Placement::UnderNoCut),
        },
    };
    for record in records {
        let rtype = record.record_type();
        let refusal = match (rtype, place) {
            (RecordType::CNAME | RecordType::DNAME, _) => Some(Placement::Alias),
            _ if wildcard => Some(Placement::Wildcard),
            (_, Err(refusal)) => Some(refusal),
            (RecordType::DS, Ok(None)) => Some(Placement::DsAtApex),
            (_, Ok(None)) => None,
            (
                RecordType::NS | RecordType::DS | RecordType::NSEC | RecordType::RRSIG,
                Ok(Some(Place::Cut)),
            ) => None,
            (_, Ok(Some(Place::Cut))) => Some(Placement::AtCut),
            (RecordType::A | RecordType::AAAA, Ok(Some(Place::Glue))) => None,
            (_, Ok(Some(Place::Glue))) => Some(Placement::BelowCut),
        };
        if let Some(why) = refusal {
            return Err(RootShapeError::Misplaced {
                name: record.name.clone(),
                rtype,
                why,
            });
        }
    }
    // Each record of an owner with no place got its refusal above, so this names no record.
    place.map_err(|why| RootShapeError::Misplaced {
        name: name.clone(),
        rtype: RecordType::new(0),
        why,
    })
}

/// The sets of one owner, by type number, each with the RRSIG records that cover it, and the
/// RRSIG records there that cover no set.
struct OwnerSets {
    sets: Box<[RecordSet]>,
    stray: Box<[Record<'static>]>,
}

/// The sets of the records of one owner, which are in canonical order.
fn sets_of(records: Vec<Record<'static>>) -> Result<OwnerSets, RootShapeError> {
    let (signatures, data): (Vec<Record<'static>>, Vec<Record<'static>>) = records
        .into_iter()
        .partition(|record| record.record_type() == RecordType::RRSIG);
    // The signatures by the type that each covers, grouped once, so each set takes its own in one
    // step however many types and signatures the owner holds.
    let mut by_covered: BTreeMap<u16, Vec<Record<'static>>> = BTreeMap::new();
    let mut unread = Vec::new();
    for signature in signatures {
        match covered(&signature) {
            Some(rtype) => by_covered.entry(rtype.value()).or_default().push(signature),
            None => unread.push(signature),
        }
    }
    let mut runs: Vec<Vec<Record<'static>>> = Vec::new();
    for record in data {
        match runs.last_mut() {
            Some(run)
                if run
                    .first()
                    .is_some_and(|first| first.record_type() == record.record_type()) =>
            {
                run.push(record);
            }
            _ => runs.push(vec![record]),
        }
    }
    let mut sets = Vec::with_capacity(runs.len());
    for run in runs {
        let Some((name, rtype)) = run
            .first()
            .map(|first| (first.name.clone(), first.record_type()))
        else {
            continue;
        };
        let covering = by_covered.remove(&rtype.value()).unwrap_or_default();
        let set = RecordSet::new(run)
            .and_then(|set| set.with_signatures(covering))
            .ok_or(RootShapeError::Unset { name, rtype })?;
        sets.push(set);
    }
    // What no set took: the signatures over a type that the owner does not hold.
    let stray: Vec<Record<'static>> = by_covered.into_values().flatten().chain(unread).collect();
    Ok(OwnerSets {
        sets: sets.into_boxed_slice(),
        stray: stray.into_boxed_slice(),
    })
}

/// The type that `signature` covers, where it reads as an RRSIG record.
fn covered(signature: &Record<'_>) -> Option<RecordType> {
    match &signature.rdata {
        RData::Rrsig(rrsig) => Some(rrsig.type_covered()),
        _ => None,
    }
}

/// The earliest expiration by serial order of the RRSIG records over the SOA set and the DNSKEY
/// set of `apex`. Each set must carry one. Serial order holds only over times that lie within half
/// the circle of each other, so the end must come at or before each expiration, or there is none.
fn signatures_end(apex: &Apex) -> Result<SerialTime, RootShapeError> {
    for set in [&apex.soa, &apex.dnskey] {
        if set.signatures().is_empty() {
            return Err(RootShapeError::Unsigned { rtype: set.rtype() });
        }
    }
    let expirations: Vec<SerialTime> = [&apex.soa, &apex.dnskey]
        .into_iter()
        .flat_map(|set| set.signatures())
        .map(|rrsig| SerialTime::new(rrsig.signature_expiration()))
        .collect();
    let mut end = expirations.first().copied().ok_or(RootShapeError::NoEnd)?;
    for &expiration in &expirations {
        if expiration.serial_cmp(end) == Some(Ordering::Less) {
            end = expiration;
        }
    }
    let earliest = expirations.iter().all(|&expiration| {
        matches!(
            end.serial_cmp(expiration),
            Some(Ordering::Less | Ordering::Equal)
        )
    });
    match earliest {
        true => Ok(end),
        false => Err(RootShapeError::NoEnd),
    }
}

/// Refuses a root whose delegation the store of delegations would refuse on its counts, as it
/// refuses such a priming reply: more servers than [`Delegations::MAX_SERVERS`], or more addresses
/// for one server than [`Delegations::MAX_ADDRESSES`], over both families. `root_servers` holds
/// the sets of each server side by side, so one pass counts them.
fn counted(ns: &RecordSet, root_servers: &[RecordSet]) -> Result<(), RootShapeError> {
    if ns.count() > Delegations::MAX_SERVERS {
        return Err(RootShapeError::Servers {
            count: ns.count(),
            limit: Delegations::MAX_SERVERS,
        });
    }
    for sets in root_servers.chunk_by(|one, other| one.name() == other.name()) {
        let count: usize = sets.iter().map(RecordSet::count).sum();
        if count > Delegations::MAX_ADDRESSES {
            let name = sets
                .first()
                .map_or_else(Name::root, |set| set.name().clone());
            return Err(RootShapeError::Addresses {
                name,
                count,
                limit: Delegations::MAX_ADDRESSES,
            });
        }
    }
    Ok(())
}

/// The A and AAAA sets that `below` holds for each server that `ns` names, in the order of `ns`,
/// one set for each name and type, the sets of one server side by side.
fn root_servers(ns: &RecordSet, below: &[Owner]) -> Box<[RecordSet]> {
    let mut sets = Vec::new();
    // A set holds each record once, so each server comes once.
    for rdata in ns.rdata() {
        let RData::Ns(server) = rdata else {
            continue;
        };
        let Ok(at) = below.binary_search_by(|owner| owner.name.canonical_cmp(server)) else {
            continue;
        };
        // A cut holds no address, so an NS target at a cut gives none.
        let Some(owner) = below.get(at) else {
            continue;
        };
        sets.extend(
            [RecordType::A, RecordType::AAAA]
                .into_iter()
                .filter_map(|rtype| owner.set(rtype).cloned()),
        );
    }
    sets.into_boxed_slice()
}
