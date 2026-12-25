//! The proofs of the aliases of a chain that a wildcard made.
//!
//! An answer for a chain of aliases keeps one authority section, that of its last part. So the
//! records that show how a wildcard made an earlier alias stand beside the alias until the reply is
//! written.

use dns_proto::{Class, Name, RData, Record, RecordType};

use crate::value::Evidence;

/// The proof of one alias that a wildcard made (RFC 4035 section 3.1.3.3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HopProof {
    /// The alias, which the reply must keep for the proof to go out.
    pub owner: Name<'static>,
    pub class: Class,
    /// The type of the alias.
    pub covered: RecordType,
    /// Whether the validator chose these sets and found them Secure.
    pub judged: bool,
    /// Whole NSEC or NSEC3 sets with their signatures.
    pub sets: Evidence,
}

/// The proofs of the aliases of one answer.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct HopProofs(Vec<HopProof>);

/// What the authority section of a reply gets for its aliases.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Additions {
    pub records: Vec<Record<'static>>,
    /// Whether each proof was judged. A reply with one that was not has no AD.
    pub judged: bool,
}

/// Two parts of one reply that hold other records for one set.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Clash {
    /// The signer of the part that comes first in the chain.
    pub zone: Name<'static>,
    /// The alias of the proof whose part that is, or of the proof that differs from the authority
    /// section, which belongs to the end of the chain.
    pub alias: Name<'static>,
    /// The type of that alias.
    pub covered: RecordType,
    /// Whether another zone signed the other part.
    pub two_zones: bool,
}

/// The signer of the first signature of `records`.
fn signer<'r>(records: impl IntoIterator<Item = &'r Record<'r>>) -> Option<Name<'static>> {
    records.into_iter().find_map(|record| match &record.rdata {
        RData::Rrsig(rrsig) => Some(rrsig.signer_name().clone().into_owned()),
        _ => None,
    })
}

/// The set that `record` belongs to: its owner, its class and its type, or the type that a
/// signature covers, and whether it is a signature.
fn set_of<'r>(record: &'r Record<'_>) -> (&'r Name<'r>, Class, RecordType) {
    let rtype = match &record.rdata {
        RData::Rrsig(rrsig) => rrsig.type_covered(),
        _ => record.record_type(),
    };
    (&record.name, record.class, rtype)
}

/// Whether two records are equal but for their TTL.
fn same(one: &Record<'_>, other: &Record<'_>) -> bool {
    one.name == other.name && one.class == other.class && one.rdata == other.rdata
}

impl HopProof {
    /// Whether a set of this proof is the set of `key`.
    fn holds(&self, key: (&Name<'_>, Class, RecordType)) -> bool {
        self.sets.sets().iter().any(|set| {
            let records = set.to_records(set.ttl());
            records.first().is_some_and(|record| set_of(record) == key)
        })
    }
}

impl HopProofs {
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Keep `proof`. Where its alias has a proof already, a judged one replaces one that was not.
    pub fn push(&mut self, proof: HopProof) {
        match self.0.iter_mut().find(|held| {
            held.owner == proof.owner && held.class == proof.class && held.covered == proof.covered
        }) {
            Some(held) if proof.judged && !held.judged => *held = proof,
            Some(_) => {}
            None => self.0.push(proof),
        }
    }

    pub fn merge(&mut self, other: Self) {
        for proof in other.0 {
            self.push(proof);
        }
    }

    /// Drop each proof whose alias is not in `records`.
    pub fn retain(&mut self, records: &[Record<'_>]) {
        self.0.retain(|proof| {
            records.iter().any(|record| {
                record.record_type() == proof.covered
                    && record.class == proof.class
                    && record.name == proof.owner
            })
        });
    }

    /// The records that go behind `held`, the authority section: each set of the proofs one time,
    /// and none that `held` has already. Sets are compared whole, with no regard to the TTL.
    ///
    /// `None` where two sets of one owner, class and type hold other records. A validator can pass
    /// each alone, and no validator checked the two as one set.
    pub fn additions(&self, held: &[Record<'_>]) -> Result<Additions, Clash> {
        let mut records: Vec<Record<'static>> = Vec::new();
        let mut judged = true;
        for proof in &self.0 {
            let mut added = false;
            for set in proof.sets.sets() {
                let mut whole = set.to_records(set.ttl());
                whole.extend(set.signature_records(set.ttl()));
                let Some(key) = whole.first().map(set_of) else {
                    continue;
                };
                let before: Vec<&Record<'_>> = held
                    .iter()
                    .chain(&records)
                    .filter(|record| set_of(record) == key)
                    .collect();
                if before.is_empty() {
                    records.extend(whole);
                    added = true;
                    continue;
                }
                let equal = before.len() == whole.len()
                    && whole
                        .iter()
                        .all(|record| before.iter().any(|held| same(held, record)));
                if !equal {
                    let new = signer(&whole);
                    let old = signer(before.iter().copied());
                    // A part of `held` is the end of the chain, so the alias of this proof is
                    // before it.
                    let from_held = held.iter().any(|record| set_of(record) == key);
                    let two_zones = new.is_some() && old.is_some() && new != old;
                    // The proofs are in the order of the chain, so the first that holds this set
                    // is the one that put it in.
                    let earlier = match two_zones && !from_held {
                        true => self.0.iter().find(|earlier| earlier.holds(key)),
                        false => None,
                    };
                    let (first, hop) = match earlier {
                        Some(earlier) => (old, earlier),
                        None => (new, proof),
                    };
                    return Err(Clash {
                        zone: first.unwrap_or_else(Name::root),
                        alias: hop.owner.clone(),
                        covered: hop.covered,
                        two_zones,
                    });
                }
            }
            judged &= proof.judged || !added;
        }
        Ok(Additions { records, judged })
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests;
