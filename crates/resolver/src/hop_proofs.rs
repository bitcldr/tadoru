//! The proof of each alias that a wildcard made, taken from a reply before its authority section
//! goes.

use std::time::Instant;

use dns_proto::{Message, Name, Opcode, Question, RData, Record, RecordType};
use tadoru_core::hops::{HopProof, HopProofs};
use tadoru_core::{Evidence, Validation};

use crate::chase::Judged;
use crate::denial::{Claim, plan_in};
use crate::evidence::denial_evidence;
use crate::signature::CryptoBudget;

/// The proofs of the aliases of `kept` that a wildcard made, from `judged` or else from the NSEC and
/// NSEC3 sets of `authorities`. `None` where `kept` has no such alias, or no proof is there, and
/// then nothing is allocated.
pub fn hop_proofs(
    kept: &[Record<'_>],
    authorities: &[Record<'_>],
    judged: &[Judged],
) -> Option<HopProofs> {
    proofs_from(kept, || evidence_of(authorities), judged)
}

/// The NSEC and NSEC3 sets of `authorities`, which no one has judged.
fn evidence_of(authorities: &[Record<'_>]) -> Evidence {
    let question = Question {
        name: Name::root(),
        qtype: RecordType::NSEC,
        qclass: dns_proto::Class::IN,
    };
    let query = Message::query(0, Opcode::QUERY, question);
    let mut reply = Message::response_to(&query, 0).into_owned();
    reply.authorities = authorities
        .iter()
        .map(|record| record.clone().into_owned())
        .collect();
    denial_evidence(&reply, &Name::root(), None).unwrap_or_default()
}

/// [`hop_proofs`], with the NSEC and NSEC3 sets read at the first alias that needs them.
pub(crate) fn proofs_from(
    kept: &[Record<'_>],
    evidence: impl FnOnce() -> Evidence,
    judged: &[Judged],
) -> Option<HopProofs> {
    let mut evidence = Some(evidence);
    let mut sets_of_reply = None;
    let mut budget = CryptoBudget::default();
    let mut proofs = HopProofs::default();
    for record in kept {
        let RData::Rrsig(rrsig) = &record.rdata else {
            continue;
        };
        if rrsig.type_covered() != RecordType::CNAME
            || usize::from(rrsig.labels()) >= record.name.rrsig_label_count()
        {
            continue;
        }
        let aliases = kept.iter().any(|alias| {
            alias.record_type() == RecordType::CNAME
                && alias.name == record.name
                && alias.class == record.class
        });
        if !aliases {
            continue;
        }
        let owner = record.name.clone().into_owned();
        let held = judged.iter().find(|set| {
            set.owner == owner && set.class == record.class && set.rtype == Some(RecordType::CNAME)
        });
        // The proof that the validator chose stands alone for a set that it found Secure, an empty
        // one too.
        let (sets, secure) = match held {
            Some(set) if set.validation == Validation::Secure => (lasting(set), true),
            Some(set) if !set.proof.is_empty() => (lasting(set), false),
            _ => {
                if let Some(read) = evidence.take() {
                    sets_of_reply = Some(read());
                }
                let Some(of_reply) = &sets_of_reply else {
                    continue;
                };
                let closest_encloser = owner.rightmost(usize::from(rrsig.labels()));
                let claim = Claim::Wildcard {
                    name: &owner,
                    closest_encloser: &closest_encloser,
                };
                // The zone that signed the alias proves it, as at the chase.
                let zone = rrsig.signer_name().clone().into_owned();
                let Ok(planned) = plan_in(&zone, claim, of_reply, &mut budget) else {
                    continue;
                };
                if planned.over_limit() {
                    continue;
                }
                let used = planned.uses().iter().map(|set| (*set).clone()).collect();
                let Some(used) = Evidence::new(used, Vec::new()) else {
                    continue;
                };
                (used, false)
            }
        };
        if sets.is_empty() {
            continue;
        }
        proofs.push(HopProof {
            owner,
            class: record.class,
            covered: RecordType::CNAME,
            judged: secure,
            sets,
            read: Instant::now(),
        });
    }
    (!proofs.is_empty()).then_some(proofs)
}

/// The proof of `set`, with no TTL past what the validator gave the set, which counts the
/// signatures too.
fn lasting(set: &Judged) -> Evidence {
    let Some(most) = set.ttl else {
        return set.proof.clone();
    };
    let capped = set
        .proof
        .sets()
        .iter()
        .map(|proof| proof.clone().with_ttl(proof.ttl().min(most)))
        .collect();
    Evidence::new(capped, Vec::new()).unwrap_or_default()
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests;
