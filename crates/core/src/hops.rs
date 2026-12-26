//! The proofs of the aliases of a chain that a wildcard made.
//!
//! An answer for a chain of aliases keeps one authority section, that of its last part. So the
//! records that show how a wildcard made an earlier alias stand beside the alias until the reply is
//! written.

use std::collections::HashSet;
use std::time::{Duration, Instant};

use dns_proto::{Class, Name, RData, Record, RecordType, Ttl};

use crate::value::{Evidence, RecordSet};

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
    /// Whole NSEC or NSEC3 sets with their signatures, with the TTL they had at `read`.
    pub sets: Evidence,
    /// When the reply that gave the sets was read. The TTL counts from then, across every wait.
    pub read: Instant,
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
    /// The sets of judged proofs whose records the authority section holds with other signatures.
    better: Vec<Vec<Record<'static>>>,
}

impl Additions {
    /// Put the proofs into `authorities`: each set of a judged proof in place of the copy that is
    /// there, so AD never rests on a signature that nobody checked, and the others behind.
    pub fn put(self, authorities: &mut Vec<Record<'_>>) {
        for set in self.better {
            let Some(key) = set.first().map(set_of) else {
                continue;
            };
            let at = authorities.iter().position(|record| set_of(record) == key);
            authorities.retain(|record| set_of(record) != key);
            let at = at.unwrap_or(authorities.len()).min(authorities.len());
            authorities.splice(at..at, set.iter().cloned());
        }
        authorities.extend(self.records);
    }
}

/// Two parts of one reply that hold other records for one set.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Clash {
    /// A signer of the part that comes first in the chain, for the log and the metric. Where the
    /// parts are of one zone, it signed both. Of several, it is the longest name at or above the
    /// owner of the set, because no other zone can sign the set. The root where there is none.
    pub zone: Name<'static>,
    /// The alias of the proof whose part that is, or of the proof that differs from the authority
    /// section, which belongs to the end of the chain.
    pub alias: Name<'static>,
    /// The type of that alias.
    pub covered: RecordType,
    /// Whether another zone signed the other part: the two have no signer in common.
    pub two_zones: bool,
}

/// The zones that the signatures of `records` name. A hash set, because a set can carry some
/// hundreds of signatures.
fn signers<'r>(records: impl IntoIterator<Item = &'r Record<'r>>) -> HashSet<&'r Name<'r>> {
    let signer = |record: &'r Record<'r>| match &record.rdata {
        RData::Rrsig(rrsig) => Some(rrsig.signer_name()),
        _ => None,
    };
    records.into_iter().filter_map(signer).collect()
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

    /// The proofs as an answer holds them: `None` where there is none.
    pub fn boxed(self) -> Option<Box<Self>> {
        (!self.is_empty()).then(|| Box::new(self))
    }

    /// Keep the proof that `alias`, a set of a store, holds, for a reply that goes out with `ttl`
    /// left, read at `now`. A set with no proof adds nothing.
    pub fn push_stored(&mut self, alias: &RecordSet, ttl: Ttl, judged: bool, now: Instant) {
        let Some(proof) = alias.proof() else {
            return;
        };
        let sets = proof.sets().iter().map(|set| set.clone().with_ttl(ttl));
        if let Some(sets) = Evidence::new(sets.collect(), Vec::new()) {
            self.push(HopProof {
                owner: alias.name().clone(),
                class: alias.class(),
                covered: alias.rtype(),
                judged,
                sets,
                read: now,
            });
        }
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

    /// The sets that prove the alias at `owner`.
    pub fn of(&self, owner: &Name<'_>, class: Class, covered: RecordType) -> Option<&Evidence> {
        self.0
            .iter()
            .find(|proof| proof.owner == *owner && proof.class == class && proof.covered == covered)
            .map(|proof| &proof.sets)
    }

    /// Settle the proofs now, and give no set more than `ttl`, for a proof that goes out beside an
    /// entry with `ttl` left. A set with less of its own keeps it.
    pub fn set_ttl(&mut self, ttl: Ttl) {
        self.settle(Instant::now());
        for proof in &mut self.0 {
            let sets = proof
                .sets
                .sets()
                .iter()
                .map(|set| {
                    let left = set.ttl().min(ttl);
                    set.clone().with_ttl(left)
                })
                .collect();
            if let Some(capped) = Evidence::new(sets, Vec::new()) {
                proof.sets = capped;
            }
        }
    }

    /// Say that the sets were read at `when` at the latest, for proofs taken after their reply
    /// arrived.
    pub fn read_by(&mut self, when: Instant) {
        for proof in &mut self.0 {
            proof.read = proof.read.min(when);
        }
    }

    /// Take the time since each proof was read off its TTLs, for a reply that goes out at `now`. A
    /// judged proof keeps the TTL that the validator gave its alias as its limit, so one that ran
    /// out on the way goes out with a TTL of 0.
    pub fn settle(&mut self, now: Instant) {
        for proof in &mut self.0 {
            let whole = now.saturating_duration_since(proof.read).as_secs();
            let waited = u32::try_from(whole).unwrap_or(u32::MAX);
            let sets = proof
                .sets
                .sets()
                .iter()
                .map(|set| {
                    let left = set.ttl().seconds().saturating_sub(waited);
                    set.clone().with_ttl(Ttl::new(left).unwrap_or(set.ttl()))
                })
                .collect();
            if let Some(settled) = Evidence::new(sets, Vec::new()) {
                proof.sets = settled;
                // By the seconds that came off alone, so the part of a second is not lost and
                // counts at the next settle.
                proof.read += Duration::from_secs(whole);
            }
        }
    }

    /// Drop the proofs that `drop` names.
    pub fn drop_where(&mut self, drop: impl Fn(&HopProof) -> bool) {
        self.0.retain(|proof| !drop(proof));
    }

    /// Bytes it owns, for the memory bound.
    pub fn heap_size(&self) -> usize {
        self.0.capacity() * size_of::<HopProof>()
            + self
                .0
                .iter()
                .map(|proof| proof.owner.wire_len() + proof.sets.heap_size())
                .sum::<usize>()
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
        let mut better: Vec<Vec<Record<'static>>> = Vec::new();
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
                // Two parts can hold other signatures over the same records, as a zone that signs
                // again between two questions does.
                let data = |record: &&Record<'_>| record.record_type() != RecordType::RRSIG;
                let equal = before.iter().copied().filter(data).count()
                    == whole.iter().filter(data).count()
                    && whole
                        .iter()
                        .filter(data)
                        .all(|record| before.iter().any(|held| same(held, record)));
                if equal {
                    // The copy of a judged proof stays, so AD never rests on a signature that
                    // nobody checked.
                    if proof.judged && held.iter().any(|record| set_of(record) == key) {
                        let taken = |set: &Vec<Record<'_>>| set.first().map(set_of) == Some(key);
                        if !better.iter().any(taken) {
                            better.push(whole);
                        }
                    } else if proof.judged {
                        let at = records.iter().position(|record| set_of(record) == key);
                        records.retain(|record| set_of(record) != key);
                        let at = at.unwrap_or(records.len()).min(records.len());
                        records.splice(at..at, whole.iter().cloned());
                    }
                    continue;
                }
                {
                    let new = signers(&whole);
                    let old = signers(before.iter().copied());
                    // A part of `held` is the end of the chain, so the alias of this proof is
                    // before it.
                    let from_held = held.iter().any(|record| set_of(record) == key);
                    // One signer in common makes the two parts of one zone, wherever it stands
                    // among the others.
                    let common = !new.is_disjoint(&old);
                    let two_zones = !new.is_empty() && !old.is_empty() && !common;
                    // The proofs are in the order of the chain, so the first that holds this set
                    // is the one that put it in.
                    let earlier = match two_zones && !from_held {
                        true => self.0.iter().find(|earlier| earlier.holds(key)),
                        false => None,
                    };
                    let (first, hop) = match earlier {
                        Some(earlier) => (&old, earlier),
                        None => (&new, proof),
                    };
                    // The names above one owner are nested, so the last in canonical order is the
                    // longest.
                    let zone = first
                        .iter()
                        .filter(|signer| key.0.is_subdomain_of(signer))
                        .filter(|signer| !common || new.contains(*signer) && old.contains(*signer))
                        .max_by(|one, other| one.canonical_cmp(other));
                    return Err(Clash {
                        zone: zone.map_or_else(Name::root, |zone| (*zone).clone().into_owned()),
                        alias: hop.owner.clone(),
                        covered: hop.covered,
                        two_zones,
                    });
                }
            }
            judged &= proof.judged || !added;
        }
        Ok(Additions {
            records,
            judged,
            better,
        })
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests;
