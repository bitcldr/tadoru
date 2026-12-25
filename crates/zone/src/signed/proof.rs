//! The records of denial that go with an answer of a signed zone (RFC 4035 section 3.1.3, RFC 5155
//! section 7.2), the signatures of a set, and the answer to a question for the type NSEC.
//!
//! The gate of a signed form, [`Zone::with_signed`], holds the chain whole. So a record that a proof
//! needs is always there, and a proof that cannot find one fails closed.

mod nsec3;

use std::cmp::Ordering;

use dns_proto::{HashedName, Name, RData, Record, RecordType, heap_block};

pub(super) use nsec3::Hashes;

use super::Signed;
use crate::{Found, KEY, WildcardSource, Zone, key_in};

/// The index of the chain that a proof searches. Each form is in the order of its chain.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Chain {
    Nsec(Names),
    Nsec3(Hashes),
}

impl Default for Chain {
    fn default() -> Self {
        Self::Nsec(Names::default())
    }
}

impl Chain {
    pub(super) fn is_empty(&self) -> bool {
        match self {
            Self::Nsec(names) => names.len() == 0,
            Self::Nsec3(hashes) => hashes.list.is_empty(),
        }
    }

    /// The heap blocks of the index, for the footprint of the zone.
    fn heap_bound(&self) -> usize {
        match self {
            Self::Nsec(names) => {
                let starts = names.starts.capacity() * std::mem::size_of::<u32>();
                heap_block(names.keys.capacity()) + heap_block(starts)
            }
            Self::Nsec3(hashes) => {
                let list = hashes.list.capacity() * std::mem::size_of::<HashedName>();
                heap_block(list) + heap_block(hashes.salt.capacity())
            }
        }
    }
}

/// The owners of an NSEC chain by their keys, in canonical order. The first one is the apex.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(super) struct Names {
    /// The keys, one after the other.
    keys: Vec<u8>,
    /// Where each key starts in `keys`. A set holds a million records at most, and a key has 254
    /// octets at most, so an offset fits.
    starts: Vec<u32>,
}

impl Names {
    /// Take the key of the next owner in canonical order.
    pub(super) fn push(&mut self, key: &[u8]) {
        self.starts
            .push(u32::try_from(self.keys.len()).unwrap_or(u32::MAX));
        self.keys.extend_from_slice(key);
    }

    pub(super) fn shrink_to_fit(&mut self) {
        self.keys.shrink_to_fit();
        self.starts.shrink_to_fit();
    }

    fn len(&self) -> usize {
        self.starts.len()
    }

    fn key(&self, at: usize) -> &[u8] {
        let offset = |at: usize| self.starts.get(at).map(|start| *start as usize);
        let from = offset(at).unwrap_or(self.keys.len());
        let to = offset(at + 1).unwrap_or(self.keys.len());
        self.keys.get(from..to).unwrap_or_default()
    }
}

/// The records of denial of one answer, each one time.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DenialProof<'z> {
    /// Two records prove each case of NSEC, and three each case of NSEC3.
    proven: [Option<Proven<'z>>; 3],
    wildcard: Option<&'z Name<'static>>,
}

/// One record of denial and the signatures over its set.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Proven<'z> {
    pub record: &'z Record<'static>,
    pub signatures: &'z [Record<'static>],
}

impl<'z> DenialProof<'z> {
    /// The records of denial. None where the answer needs no proof.
    pub fn records(&self) -> impl Iterator<Item = &Proven<'z>> {
        self.proven.iter().flatten()
    }

    /// The owner of the wildcard that gave a positive answer. The signatures of that answer are the
    /// ones at this owner.
    pub fn wildcard(&self) -> Option<&'z Name<'static>> {
        self.wildcard
    }

    /// Put `proven` in the proof, once. `None` is a record that the zone had to hold.
    fn add(&mut self, proven: Option<Proven<'z>>) -> Result<(), ProofError> {
        let proven = proven.ok_or(ProofError::Gap)?;
        if self
            .records()
            .any(|held| std::ptr::eq(held.record, proven.record))
        {
            return Ok(());
        }
        let free = self.proven.iter_mut().find(|slot| slot.is_none());
        *free.ok_or(ProofError::Gap)? = Some(proven);
        Ok(())
    }
}

/// Why no proof can be given for an answer. The answer then is a server failure: it is never sent
/// with a part of its proof.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum ProofError {
    #[error("the zone has no chain of denial")]
    NotSigned,
    #[error("the name is not in the zone")]
    Outside,
    #[error("the chain of denial holds no record for this answer")]
    Gap,
    #[error("a name that does not exist has the NSEC3 hash of a name of the zone")]
    HashMet,
}

impl Signed {
    /// [`Chain::heap_bound`] of the index of this overlay.
    pub(crate) fn index_heap_bound(&self) -> usize {
        self.chain.heap_bound()
    }

    /// The records of `rtype` at the owner of `key`. The records of an owner are sorted by type.
    pub(super) fn set_at(&self, key: &[u8], rtype: RecordType) -> &[Record<'static>] {
        let held = self.at(key);
        let from = held.partition_point(|record| record.record_type().value() < rtype.value());
        let to = held.partition_point(|record| record.record_type().value() <= rtype.value());
        held.get(from..to).unwrap_or_default()
    }

    /// The signatures over the set of `covered` at the owner of `key`. The data of a signature
    /// starts with the type that it covers, so the signatures of one type stand together.
    pub(super) fn signatures_at(&self, key: &[u8], covered: RecordType) -> &[Record<'static>] {
        let held = self.set_at(key, RecordType::RRSIG);
        let place = |record: &Record<'_>| match &record.rdata {
            RData::Rrsig(rrsig) => rrsig.type_covered().value().cmp(&covered.value()),
            _ => Ordering::Greater,
        };
        let from = held.partition_point(|record| place(record) == Ordering::Less);
        let to = held.partition_point(|record| place(record) != Ordering::Greater);
        held.get(from..to).unwrap_or_default()
    }

    /// The record of the chain at the owner of `key`: the proof that matches that name.
    fn matching(&self, key: &[u8]) -> Option<Proven<'_>> {
        Some(Proven {
            record: self.set_at(key, RecordType::NSEC).first()?,
            signatures: self.signatures_at(key, RecordType::NSEC),
        })
    }

    /// The record of the chain whose span holds `name`, which is in the zone and has none of its
    /// own: that of the last owner before it. The last record of the chain holds every name after
    /// its owner.
    fn covering(&self, names: &Names, name: &Name<'_>) -> Option<Proven<'_>> {
        let (mut low, mut high) = (0, names.len());
        while low < high {
            let middle = low + (high - low) / 2;
            let owner = self.set_at(names.key(middle), RecordType::NSEC);
            match owner.first()?.name.canonical_cmp(name) {
                Ordering::Greater => high = middle,
                _ => low = middle + 1,
            }
        }
        self.matching(names.key(low.checked_sub(1)?))
    }
}

/// The key and the name of the wildcard at the closest encloser whose key is `encloser`.
fn wildcard_at(encloser: &[u8]) -> (Vec<u8>, Option<Name<'static>>) {
    let key = [b"\x01*", encloser].concat();
    let wire = [key.as_slice(), &[0]].concat();
    let name = Name::parse(&wire, 0)
        .ok()
        .map(|(name, _)| name.into_owned());
    (key, name)
}

impl Zone {
    /// The records of denial that go with what [`Zone::look_up`] found for `name`, and the wildcard
    /// that gave a positive answer. `found` is what this zone gave for this name.
    ///
    /// A proof with no record is an answer that needs none.
    ///
    /// # Errors
    ///
    /// [`ProofError`] where the answer needs a proof and none can be given.
    #[cold]
    pub fn proof(&self, name: &Name<'_>, found: &Found<'_>) -> Result<DenialProof<'_>, ProofError> {
        let signed = self
            .signed
            .as_deref()
            .filter(|signed| !signed.chain.is_empty())
            .ok_or(ProofError::NotSigned)?;
        if !name.is_subdomain_of(&self.apex) {
            return Err(ProofError::Outside);
        }
        let names = match &signed.chain {
            Chain::Nsec(names) => names,
            Chain::Nsec3(hashes) => return self.nsec3_proof(signed, hashes, name, found),
        };
        let mut buffer = [0u8; KEY];
        let key = key_in(name, &mut buffer);
        let encloser = || self.encloser(key).ok_or(ProofError::Gap);
        let mut proof = DenialProof::default();
        match found {
            Found::Data(_) | Found::Alias(_) | Found::Rewritten { .. } | Found::TooLong(_) => {}
            // A zone with an ANAME takes no signature.
            Found::Flattened { .. } => return Err(ProofError::Gap),
            Found::Made(_) | Found::MadeAlias(_) => {
                proof.add(signed.covering(names, name))?;
                let (wildcard, _) = wildcard_at(encloser()?);
                let held = self.names.get(&wildcard).ok_or(ProofError::Gap)?;
                proof.wildcard = Some(&held.name);
            }
            Found::NoData => {
                if self.names.contains_key(key) || self.cuts.contains_key(key) {
                    proof.add(signed.matching(key))?;
                } else if self.empty.contains(key) {
                    proof.add(signed.covering(names, name))?;
                } else {
                    let (wildcard, owner) = wildcard_at(encloser()?);
                    if self.names.contains_key(&wildcard) {
                        proof.add(signed.matching(&wildcard))?;
                    } else {
                        // An empty wildcard has no record (RFC 4592 section 2.2.2), and no zone
                        // with one takes NSEC.
                        let owner = owner.ok_or(ProofError::Gap)?;
                        proof.add(signed.covering(names, &owner))?;
                    }
                    proof.add(signed.covering(names, name))?;
                }
            }
            Found::Missing => {
                proof.add(signed.covering(names, name))?;
                let (_, wildcard) = wildcard_at(encloser()?);
                proof.add(signed.covering(names, &wildcard.ok_or(ProofError::Gap)?))?;
            }
            // Where the delegation has a DS set, that set is data and it is signed. Where it has
            // none, its NSEC record says so (RFC 4035 section 3.1.4).
            Found::Referral(cut) => {
                if cut.ds.is_empty() {
                    let mut buffer = [0u8; KEY];
                    proof.add(signed.matching(key_in(&cut.name, &mut buffer)))?;
                }
            }
        }
        Ok(proof)
    }

    /// The signatures over the set of `covered` at `owner`, which a signed zone holds beside that
    /// set. Those of a set that a wildcard gave are at the owner of the wildcard
    /// ([`DenialProof::wildcard`]).
    pub fn signatures(&self, owner: &Name<'_>, covered: RecordType) -> &[Record<'static>] {
        let mut buffer = [0u8; KEY];
        let key = key_in(owner, &mut buffer);
        self.signed
            .as_deref()
            .map_or(&[], |signed| signed.signatures_at(key, covered))
    }

    /// The answer of the overlay to `rtype` at `name`, whose key is `key`, where `name` holds
    /// records and the overlay has its own answer: the NSEC record of each name, and at the apex the
    /// served SOA, the DNSKEY set, the NSEC3PARAM record and the answer to ANY. `None` leaves the
    /// question to the source.
    #[cold]
    pub(crate) fn served_generated<'z>(
        &'z self,
        name: &Name<'_>,
        key: &[u8],
        rtype: RecordType,
    ) -> Option<Found<'z>> {
        let signed = self.signed.as_deref()?;
        let records = match rtype {
            // The signatures of the name, also at an alias name, with no chase.
            RecordType::NSEC | RecordType::RRSIG => signed.set_at(key, rtype),
            _ if *name != self.apex => return None,
            RecordType::SOA => std::slice::from_ref(&signed.soa),
            RecordType::ANY => &signed.apex_any,
            RecordType::DNSKEY | RecordType::NSEC3PARAM => signed.set_at(key, rtype),
            _ => return None,
        };
        (!records.is_empty()).then_some(Found::Data(records))
    }

    /// The NSEC record of the wildcard `owner`, made for `name` as each other set of that wildcard
    /// is (RFC 4592 section 4.7), with the lifetime of [`Zone::denial_set_ttl`]. `None` for a zone that
    /// is not signed.
    #[cold]
    pub(crate) fn made_nsec<'z>(&'z self, owner: &Name<'_>, name: &Name<'_>) -> Option<Found<'z>> {
        self.made_of_overlay(owner, name, RecordType::NSEC)
    }

    /// The signatures at the wildcard `owner`, made for `name` in the same way.
    #[cold]
    pub(crate) fn made_rrsig<'z>(&'z self, owner: &Name<'_>, name: &Name<'_>) -> Option<Found<'z>> {
        self.made_of_overlay(owner, name, RecordType::RRSIG)
    }

    /// The records of `rtype` of the overlay at the wildcard `owner`, with `name` as their owner.
    #[cold]
    fn made_of_overlay<'z>(
        &'z self,
        owner: &Name<'_>,
        name: &Name<'_>,
        rtype: RecordType,
    ) -> Option<Found<'z>> {
        let mut buffer = [0u8; KEY];
        let key = key_in(owner, &mut buffer);
        let signed = self.signed.as_deref()?;
        let records = signed.set_at(key, rtype);
        // The NSEC set takes the lifetime of a denial. A signature keeps its own.
        let denial = (rtype == RecordType::NSEC)
            .then(|| self.denial_set_ttl(records, signed.signatures_at(key, rtype)));
        let made: Vec<Record<'static>> = records
            .iter()
            .map(|record| {
                let mut copy = record.clone();
                copy.name = name.clone().into_owned();
                copy.ttl = denial.unwrap_or(copy.ttl);
                copy
            })
            .collect();
        (!made.is_empty()).then_some(Found::Made(made))
    }

    /// The name of the wildcard that made the sets of `name`. `None` for a name of the zone, and
    /// for a name that no wildcard with records covers.
    #[cold]
    pub fn synthesis_source(&self, name: &Name<'_>) -> Option<Name<'static>> {
        let mut buffer = [0u8; KEY];
        if self.names.contains_key(key_in(name, &mut buffer)) {
            return None;
        }
        match self.wildcard_source(name) {
            WildcardSource::Data(held) => Some(held.name.clone()),
            _ => None,
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests;
