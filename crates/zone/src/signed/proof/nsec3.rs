//! The records of denial of a zone with NSEC3 (RFC 5155 section 7.2).
//!
//! A proof hashes four names at most: the closest encloser, the next closer name, the name of the
//! question and the wildcard at the encloser. No hash of a question is kept.

use dns_proto::{HashedName, Name, Nsec3, RecordType};

use super::{DenialProof, ProofError, Proven, wildcard_at};
use crate::sign::nsec3::hash_by;
use crate::signed::{Signed, name_of};
use crate::{Found, KEY, Zone, key_in, strip_label};

/// The hashes of the chain in their order, and how the chain hashes. Each hash has one record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(in crate::signed) struct Hashes {
    pub(in crate::signed) salt: Vec<u8>,
    pub(in crate::signed) iterations: u16,
    pub(in crate::signed) list: Vec<HashedName>,
}

/// The chain of one zone as a proof searches it.
#[derive(Clone, Copy)]
struct Search<'z> {
    signed: &'z Signed,
    hashes: &'z Hashes,
}

impl<'z> Search<'z> {
    /// Where the hash of `name` stands in the chain, or where it would.
    fn find(self, name: &Name<'_>) -> Result<usize, usize> {
        let hash = hash_by(name, &self.hashes.salt, self.hashes.iterations);
        self.hashes.list.binary_search(&hash)
    }

    /// The record of the hash at `at`.
    fn proven(self, at: usize) -> Result<Proven<'z>, ProofError> {
        let hash = self.hashes.list.get(at).ok_or(ProofError::Gap)?;
        let owner = Nsec3::owner_of(hash, &self.signed.soa.name).ok_or(ProofError::Gap)?;
        let mut buffer = [0u8; KEY];
        let key = key_in(&owner, &mut buffer);
        let record = self.signed.set_at(key, RecordType::NSEC3).first();
        Ok(Proven {
            record: record.ok_or(ProofError::Gap)?,
            signatures: self.signed.signatures_at(key, RecordType::NSEC3),
        })
    }

    /// The record that matches `name`, which the zone has.
    fn matching(self, name: &Name<'_>) -> Result<Proven<'z>, ProofError> {
        self.proven(self.find(name).map_err(|_| ProofError::Gap)?)
    }

    /// The record whose span holds the hash of `name`, which the zone does not have: that of the
    /// last hash before it, and the last record of the chain for a hash before the first.
    fn covering(self, name: &Name<'_>) -> Result<Proven<'z>, ProofError> {
        match self.find(name) {
            Ok(_) => Err(ProofError::HashMet),
            Err(at) => {
                let last = self.hashes.list.len().checked_sub(1);
                self.proven(at.checked_sub(1).or(last).ok_or(ProofError::Gap)?)
            }
        }
    }

    /// Refuse the name of a question that does not exist and has the hash of a name of the zone
    /// (RFC 5155 section 7.2.9).
    fn absent(self, name: &Name<'_>) -> Result<(), ProofError> {
        match self.find(name) {
            Ok(_) => Err(ProofError::HashMet),
            Err(_) => Ok(()),
        }
    }
}

impl Zone {
    /// [`Zone::proof`] for a chain of hashes. `name` is in the zone.
    pub(super) fn nsec3_proof<'z>(
        &'z self,
        signed: &'z Signed,
        hashes: &'z Hashes,
        name: &Name<'_>,
        found: &Found<'_>,
    ) -> Result<DenialProof<'z>, ProofError> {
        let search = Search { signed, hashes };
        let mut proof = DenialProof::default();
        let mut buffer = [0u8; KEY];
        let key = key_in(name, &mut buffer);
        match found {
            Found::Data(_) | Found::Alias(_) | Found::Rewritten { .. } | Found::TooLong(_) => {}
            // A zone with an ANAME takes no signature.
            Found::Flattened { .. } => return Err(ProofError::Gap),
            Found::Referral(cut) => {
                if cut.ds.is_empty() {
                    proof.add(Some(search.matching(&cut.name)?))?;
                }
            }
            // An empty non-terminal has a record of its own.
            Found::NoData
                if self.names.contains_key(key)
                    || self.cuts.contains_key(key)
                    || self.empty.contains(key) =>
            {
                proof.add(Some(search.matching(name)?))?;
            }
            // The name is in no map, so a wildcard answers it or nothing does.
            Found::Made(_) | Found::MadeAlias(_) | Found::NoData | Found::Missing => {
                let encloser = self.encloser(key).ok_or(ProofError::Gap)?;
                let closest = name_of(encloser);
                // The suffix of the key one label below the closest encloser. The walk borrows, so
                // the one name that it makes is the next closer name.
                let mut suffix = key;
                while let Some(parent) = strip_label(suffix)
                    && parent.len() > encloser.len()
                {
                    suffix = parent;
                }
                let next_closer = name_of(suffix);
                // Where the two are one name, the cover of the next closer name judges it.
                if suffix.len() < key.len() {
                    search.absent(name)?;
                }
                let (wildcard_key, wildcard) = wildcard_at(encloser);
                if matches!(found, Found::Made(_) | Found::MadeAlias(_)) {
                    proof.add(Some(search.covering(&next_closer)?))?;
                    let held = self.names.get(&wildcard_key).ok_or(ProofError::Gap)?;
                    proof.wildcard = Some(&held.name);
                } else {
                    let wildcard = wildcard.ok_or(ProofError::Gap)?;
                    proof.add(Some(search.matching(&closest)?))?;
                    proof.add(Some(search.covering(&next_closer)?))?;
                    let last = match found {
                        Found::Missing => search.covering(&wildcard),
                        _ => search.matching(&wildcard),
                    };
                    proof.add(Some(last?))?;
                }
            }
        }
        Ok(proof)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests;
