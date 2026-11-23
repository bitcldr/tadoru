//! What the NSEC and NSEC3 records of a reply prove.
//!
//! A reply claims a denial, or a wildcard answer, or an unsigned cut. Its evidence has to prove it.
//! The work runs in two steps. [`plan`] reads the evidence and picks the sets that prove the claim,
//! and checks no signature. The caller checks the signature of each set the plan uses, and of no
//! other. [`Plan::finish`] then gives the result. So a proof never rests on a set whose signature
//! failed. A forged record can make the plan pick it, and then its signature fails. It can make the
//! plan fail, and a forger who can do that can also drop the reply. It cannot make a proof pass.

use core::cmp::Ordering;

use dns_proto::{Name, Nsec, RData, RecordType, Ttl};
use tadoru_core::{CryptoLimit, Evidence, Fault, RecordSet, Unsigned, Validation};

use crate::keys::ZoneKeys;
use crate::nsec3::{Chain, Link, MAX_ITERATIONS};
use crate::serial_time::SerialTime;
use crate::signature::{CryptoBudget, Expansion, Unverified, Verified};

/// What a reply says, which its evidence has to prove.
#[derive(Debug, Clone, Copy)]
pub enum Claim<'a> {
    /// NXDOMAIN for the name.
    NoName { name: &'a Name<'a> },
    /// The name exists and holds nothing of this type, and no alias.
    NoData {
        name: &'a Name<'a>,
        qtype: RecordType,
    },
    /// An answer made from a wildcard, with the closest encloser its RRSIG Labels field gives. The
    /// encloser comes from `Verified::expansion` of the answer's own check, never from the reply,
    /// and it is a proper ancestor of the name or the plan refuses it.
    Wildcard {
        name: &'a Name<'a>,
        closest_encloser: &'a Name<'a>,
    },
    /// A referral to this cut with no DS set, or a NODATA for DS at it.
    Unsigned { cut: &'a Name<'a> },
}

impl Claim<'_> {
    /// The name the claim is about.
    fn name(&self) -> &Name<'_> {
        match self {
            Self::NoName { name } | Self::NoData { name, .. } | Self::Wildcard { name, .. } => name,
            Self::Unsigned { cut } => cut,
        }
    }

    /// Whether the proof comes from the parent side of the name: DS lives in the parent (RFC 4035
    /// section 5.2).
    fn proved_by_the_parent(&self) -> bool {
        matches!(
            self,
            Self::Unsigned { .. }
                | Self::NoData {
                    qtype: RecordType::DS,
                    ..
                }
        )
    }
}

/// What the evidence established.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Proof {
    /// Every name the claim is about is proven. `ttl` is the least lifetime of the records the proof
    /// used.
    Proven { ttl: Ttl },
    /// Proven only as far as an opt-out cover reaches (RFC 5155 section 9.2).
    OptOut { ttl: Ttl },
}

/// Why the evidence does not prove the claim.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Unproven {
    /// No record matches or covers a name the claim needs.
    Missing,
    /// A record shows what the claim denies: the type, a CNAME, the name itself, or its wildcard.
    Contradicted,
    /// The only records that would prove it are ones RFC 6840 section 4.1 excludes: the parent side
    /// of a cut, or a DNAME owner.
    AncestorDelegation,
    /// NSEC3 with only unknown hash algorithms or flags (RFC 5155 sections 8.1 and 8.2).
    UnknownHash,
    /// NSEC3 records of one zone with two sets of parameters (RFC 5155 section 8.2).
    MixedParameters,
    /// NSEC3 with more iterations than the bound, whose signature passed.
    Iterations(u16),
    /// The resolution's crypto budget stopped the proof, at this bound.
    Budget(CryptoLimit),
}

impl Unproven {
    /// The `outcome` label of `dns_dnssec_proofs_total`. The bound of `Iterations` and `Budget`
    /// stays out, because `dns_dnssec_crypto_limits_total` names the bound.
    pub fn label(self) -> &'static str {
        match self {
            Self::Missing => "missing",
            Self::Contradicted => "contradicted",
            Self::AncestorDelegation => "ancestor_delegation",
            Self::UnknownHash => "unknown_hash",
            Self::MixedParameters => "mixed_parameters",
            Self::Iterations(_) => "iterations",
            Self::Budget(_) => "budget",
        }
    }
}

/// The `outcome` label of `dns_dnssec_proofs_total` for a checked proof.
pub fn outcome(result: &Result<Proof, Failure>) -> &'static str {
    match result {
        Ok(Proof::Proven { .. }) => "proven",
        Ok(Proof::OptOut { .. }) => "opt_out",
        Err(Failure::Unproven(unproven)) => unproven.label(),
        Err(Failure::Unverified(_)) => "unverified",
    }
}

/// The `record` label of `dns_dnssec_proofs_total`: the records that the zone of the proof gave.
/// [`plan`] reads NSEC where the zone gave it, and NSEC3 only where it did not. `none` where the
/// zone gave neither, or no zone signed a set.
pub fn record(claim: &Claim<'_>, evidence: &Evidence) -> &'static str {
    let Some(zone) = proof_zone(claim, evidence) else {
        return "none";
    };
    let group = zone_group(zone, evidence);
    let has = |rtype| group.iter().any(|set| set.rtype() == rtype);
    match (has(RecordType::NSEC), has(RecordType::NSEC3)) {
        (true, _) => "nsec",
        (false, true) => "nsec3",
        (false, false) => "none",
    }
}

/// The sets of the evidence that prove a claim, if their signatures pass, and what they then
/// prove.
#[derive(Debug)]
pub struct Plan<'e> {
    /// Three sets at most: a match, a cover and a wildcard cover.
    uses: Vec<&'e RecordSet>,
    reach: Reach,
    /// The signer of every set of `uses`, whose keys check them.
    zone: Name<'static>,
}

/// Why a plan did not become a proof: its sets did not prove the claim, or a signature over one of
/// them failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Failure {
    Unproven(Unproven),
    Unverified(Unverified),
}

/// What a plan proves once its sets are checked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Reach {
    Whole,
    OptOut,
    Iterations(u16),
}

impl<'e> Plan<'e> {
    /// The sets whose signatures the caller checks, and no others.
    pub fn uses(&self) -> &[&'e RecordSet] {
        &self.uses
    }

    /// The zone whose keys check the plan: the signer of every set it uses.
    pub fn zone(&self) -> &Name<'static> {
        &self.zone
    }

    /// Check the signature of each set of `uses` with the keys of the plan's zone, and give the
    /// result. The plan checks the sets itself, so no result of another set can stand in for one.
    /// A set that came from a wildcard expansion is refused: a denial record is never synthesized
    /// (RFC 4035 section 5.3.4), and one expanded at another owner proves nothing there.
    pub fn verify(
        self,
        keys: &ZoneKeys,
        now: SerialTime,
        budget: &mut CryptoBudget,
    ) -> Result<Proof, Failure> {
        if *keys.zone() != self.zone {
            return Err(Failure::Unverified(Unverified::NoKey));
        }
        let mut verified = Vec::with_capacity(self.uses.len());
        for set in &self.uses {
            let one = keys.verify(set, now, budget).map_err(Failure::Unverified)?;
            if one.expansion != Expansion::None {
                return Err(Failure::Unproven(Unproven::Missing));
            }
            verified.push(one);
        }
        self.finish(&verified).map_err(Failure::Unproven)
    }

    /// The result, given what `ZoneKeys::verify` answered for each set of `uses`, in the same order.
    /// The lifetime is the least of theirs. A count that is not the count of `uses` proves nothing.
    fn finish(self, verified: &[Verified]) -> Result<Proof, Unproven> {
        if verified.len() != self.uses.len() {
            return Err(Unproven::Missing);
        }
        let ttl = verified
            .iter()
            .map(|verified| verified.ttl)
            .min()
            .ok_or(Unproven::Missing)?;
        self.reached(ttl)
    }

    /// The result for sets whose signatures an earlier proof checked, such as the spans of
    /// `cache::Spans`. Each set carries the time it has left as its TTL, and the lifetime is the
    /// least of those. No signature is checked here, so a caller passes only sets that passed one.
    /// A set with a signature made at a wildcard is refused, as [`Plan::verify`] refuses it: the
    /// label count of an RRSIG below the owner's means the set was expanded.
    pub(crate) fn recalled(self) -> Result<Proof, Unproven> {
        let expanded = self.uses.iter().any(|set| {
            let owner = set.name().rrsig_label_count();
            let mut signatures = set.signatures().iter();
            signatures.any(|rrsig| usize::from(rrsig.labels()) < owner)
        });
        if expanded {
            return Err(Unproven::Missing);
        }
        let ttl = self
            .uses
            .iter()
            .map(|set| set.ttl())
            .min()
            .ok_or(Unproven::Missing)?;
        self.reached(ttl)
    }

    /// What the plan proves, with `ttl` as the least lifetime of its sets.
    fn reached(self, ttl: Ttl) -> Result<Proof, Unproven> {
        match self.reach {
            Reach::Whole => Ok(Proof::Proven { ttl }),
            Reach::OptOut => Ok(Proof::OptOut { ttl }),
            Reach::Iterations(iterations) => Err(Unproven::Iterations(iterations)),
        }
    }

    /// The same plan, to be checked with the keys of `zone`.
    fn in_zone(self, zone: &Name<'static>) -> Self {
        Self {
            zone: zone.clone(),
            ..self
        }
    }

    /// A plan that proves the whole claim with these sets, each once. The zone is filled by `plan`.
    fn whole(mut uses: Vec<&'e RecordSet>) -> Self {
        let mut seen: Vec<*const RecordSet> = Vec::new();
        uses.retain(|set| {
            let at: *const RecordSet = *set;
            let first = !seen.contains(&at);
            seen.push(at);
            first
        });
        Self {
            uses,
            reach: Reach::Whole,
            zone: Name::root(),
        }
    }
}

/// The zone whose sets [`plan`] reads for `claim`, with no hash and no signature spent: the longest
/// signer that is an ancestor of the name, or the name itself. For DS and for an unsigned cut it is
/// the longest proper ancestor. The chase establishes this zone before it plans.
pub fn proof_zone<'e>(claim: &Claim<'_>, evidence: &'e Evidence) -> Option<&'e Name<'static>> {
    let name = claim.name();
    // The root has no parent, so the root zone itself answers for DS at the root.
    let parent_side = claim.proved_by_the_parent() && !name.is_root();
    evidence
        .sets()
        .iter()
        .filter_map(|set| set.signatures().first().map(|rrsig| rrsig.signer_name()))
        .filter(|signer| match parent_side {
            true => name != *signer && name.is_subdomain_of(signer),
            false => name.is_subdomain_of(signer),
        })
        .max_by_key(|signer| signer.label_count())
}

/// Which sets would prove `claim`. No signature is checked here.
///
/// One zone per proof. The sets are grouped by the Signer's Name of their signatures, and the group
/// whose signer is the longest ancestor of the name, or the name itself, is the one read. For DS and
/// for an unsigned cut it is the longest proper ancestor, because DS lives in the parent. The rest
/// are ignored, so a reply that mixes the parent's records with the child's cannot build a proof out
/// of both halves. A set with no signature has no signer, and it proves nothing.
pub fn plan<'e>(
    claim: Claim<'_>,
    evidence: &'e Evidence,
    budget: &mut CryptoBudget,
) -> Result<Plan<'e>, Unproven> {
    if let Claim::Wildcard {
        name,
        closest_encloser,
    } = claim
        && (name == closest_encloser || !name.is_subdomain_of(closest_encloser))
    {
        return Err(Unproven::Missing);
    }
    let zone = proof_zone(&claim, evidence).ok_or(Unproven::Missing)?;
    let group = zone_group(zone, evidence);
    let nsec: Vec<(&'e RecordSet, &'e Nsec<'static>)> = group
        .iter()
        .filter_map(|set| match set.rdata().first() {
            Some(RData::Nsec(nsec)) => Some((*set, nsec)),
            _ => None,
        })
        .collect();
    if !nsec.is_empty() {
        let planned = Nsecs {
            records: nsec,
            zone,
        }
        .plan(claim);
        return planned.map(|plan| plan.in_zone(zone));
    }
    let nsec3: Vec<&'e RecordSet> = group
        .into_iter()
        .filter(|set| set.rtype() == RecordType::NSEC3)
        .collect();
    if nsec3.is_empty() {
        return Err(Unproven::Missing);
    }
    let chain = Chain::new(&nsec3, zone)?;
    // Past the bound no hash runs. The plan still names one set, whose signature must pass before
    // the answer is Insecure, which RFC 9276 section 3.2 requires.
    if chain.iterations > MAX_ITERATIONS {
        let first = chain.first().ok_or(Unproven::Missing)?;
        return Ok(Plan {
            uses: vec![first],
            reach: Reach::Iterations(chain.iterations),
            zone: zone.clone(),
        });
    }
    nsec3_plan(claim, &chain, budget).map(|plan| plan.in_zone(zone))
}

/// The sets of the evidence that `zone` signed, which are the ones a proof in that zone reads. A
/// denial set holds one record. Two at one owner are ambiguous: the signature covers the set in
/// canonical order, and which record a reader takes first is the order of the reply.
fn zone_group<'e>(zone: &Name<'_>, evidence: &'e Evidence) -> Vec<&'e RecordSet> {
    evidence
        .sets()
        .iter()
        .filter(|set| {
            set.signatures()
                .first()
                .is_some_and(|rrsig| rrsig.signer_name() == zone)
        })
        .filter(|set| set.count() == 1)
        .collect()
}

/// The NSEC3 rules of the denial table. Wherever the cover of the next closer name is opt-out, the
/// reach is `OptOut` (RFC 5155 section 9.2). A matching NSEC3 proves the types at its owner
/// whatever its flag says (section 6).
fn nsec3_plan<'e>(
    claim: Claim<'_>,
    chain: &Chain<'e>,
    budget: &mut CryptoBudget,
) -> Result<Plan<'e>, Unproven> {
    let reach = |cover: &Link<'_>| match cover.opt_out() {
        true => Reach::OptOut,
        false => Reach::Whole,
    };
    let planned = |uses: Vec<&'e RecordSet>, reach: Reach| {
        let mut plan = Plan::whole(uses);
        plan.reach = reach;
        plan
    };
    match claim {
        Claim::NoName { name } => {
            let proof = chain.closest_encloser(name, budget)?;
            let source = proof.name.wildcard_child().ok_or(Unproven::Missing)?;
            if chain.matching(&source, budget)?.is_some() {
                return Err(Unproven::Contradicted);
            }
            let wildcard = chain.covering(&source, budget)?.ok_or(Unproven::Missing)?;
            Ok(planned(
                vec![proof.matched.set, proof.cover.set, wildcard.set],
                reach(&proof.cover),
            ))
        }
        Claim::NoData { name, qtype } => {
            if let Some(matched) = chain.matching(name, budget)? {
                // For any type but DS, the parent does not speak for a name at a cut (RFC 6840
                // section 4.1).
                let parent_side = matched.has(RecordType::NS) && !matched.has(RecordType::SOA);
                if parent_side && qtype != RecordType::DS {
                    return Err(Unproven::AncestorDelegation);
                }
                return match nsec3_holds_nothing_of(&matched, qtype) {
                    true => Ok(Plan::whole(vec![matched.set])),
                    false => Err(Unproven::Contradicted),
                };
            }
            let proof = chain.closest_encloser(name, budget)?;
            let source = proof.name.wildcard_child().ok_or(Unproven::Missing)?;
            if let Some(wildcard) = chain.matching(&source, budget)? {
                return match nsec3_holds_nothing_of(&wildcard, qtype) {
                    true => Ok(planned(
                        vec![proof.matched.set, proof.cover.set, wildcard.set],
                        reach(&proof.cover),
                    )),
                    false => Err(Unproven::Contradicted),
                };
            }
            // No match for DS: a closest encloser proof whose cover of the next closer name is
            // opt-out (RFC 5155 section 8.6).
            match qtype == RecordType::DS && proof.cover.opt_out() {
                true => Ok(planned(
                    vec![proof.matched.set, proof.cover.set],
                    Reach::OptOut,
                )),
                false => Err(Unproven::Missing),
            }
        }
        Claim::Wildcard {
            name,
            closest_encloser,
        } => {
            if chain.matching(name, budget)?.is_some() {
                return Err(Unproven::Contradicted);
            }
            let next_closer = next_closer(name, closest_encloser).ok_or(Unproven::Missing)?;
            let cover = chain
                .covering(&next_closer, budget)?
                .ok_or(Unproven::Missing)?;
            Ok(planned(vec![cover.set], reach(&cover)))
        }
        Claim::Unsigned { cut } => {
            if let Some(matched) = chain.matching(cut, budget)? {
                let delegation = matched.has(RecordType::NS)
                    && !matched.has(RecordType::DS)
                    && !matched.has(RecordType::SOA);
                return match delegation {
                    true => Ok(Plan::whole(vec![matched.set])),
                    false => Err(Unproven::Contradicted),
                };
            }
            // No match: a closest encloser proof for the cut, with an opt-out cover of the next
            // closer name (RFC 5155 section 8.9).
            let proof = chain.closest_encloser(cut, budget)?;
            match proof.cover.opt_out() {
                true => Ok(planned(
                    vec![proof.matched.set, proof.cover.set],
                    Reach::OptOut,
                )),
                false => Err(Unproven::Missing),
            }
        }
    }
}

/// Whether a matching NSEC3 denies `qtype`: neither the type nor CNAME is set. ANY is denied only at
/// an empty non-terminal, whose NSEC3 has an empty bitmap (RFC 5155 section 8.5, RFC 6840 section
/// 4.2).
fn nsec3_holds_nothing_of(matched: &Link<'_>, qtype: RecordType) -> bool {
    match qtype {
        RecordType::ANY => matched.record.type_bit_maps().types().next().is_none(),
        _ => !matched.has(qtype) && !matched.has(RecordType::CNAME),
    }
}

/// How long a proven denial lives: the least of three lifetimes. They are the proof's, the RFC 2308
/// section 5 lifetime of its SOA, and that of the SOA's own check.
///
/// The proof's lifetime is already the least of each set's TTL and the time left on its signature
/// (RFC 4035 section 5.3.3). The first two together are what RFC 9077 section 3 asks a zone to
/// publish. So a zone that publishes a longer NSEC TTL gets the shorter one here. An opt-out proof
/// lives no longer than its records either.
pub fn denial_ttl(proof: &Proof, rfc_2308: Ttl, soa: &Verified) -> Ttl {
    let (Proof::Proven { ttl } | Proof::OptOut { ttl }) = proof;
    (*ttl).min(rfc_2308).min(soa.ttl)
}

/// The outcome of a proof as the state of the denial it proves.
pub fn validation(outcome: &Result<Proof, Unproven>) -> Validation {
    match outcome {
        Ok(Proof::Proven { .. }) => Validation::Secure,
        Ok(Proof::OptOut { .. }) => Validation::Insecure(Unsigned::OptOut),
        Err(Unproven::Iterations(_)) => Validation::Insecure(Unsigned::Iterations),
        Err(Unproven::Budget(limit)) => Validation::Bogus(Fault::Budget(*limit)),
        Err(_) => Validation::Bogus(Fault::NsecMissing),
    }
}

/// The NSEC records of one zone, with the sets they came in.
struct Nsecs<'e, 'z> {
    records: Vec<(&'e RecordSet, &'e Nsec<'static>)>,
    zone: &'z Name<'static>,
}

impl<'e> Nsecs<'e, '_> {
    fn plan(&self, claim: Claim<'_>) -> Result<Plan<'e>, Unproven> {
        let mut excluded = false;
        let outcome = match claim {
            Claim::NoName { name } => self.no_name(name, &mut excluded),
            Claim::NoData { name, qtype } => self.no_data(name, qtype, &mut excluded),
            Claim::Wildcard {
                name,
                closest_encloser,
            } => self.wildcard(name, closest_encloser, &mut excluded),
            Claim::Unsigned { cut } => self.unsigned(cut),
        };
        match outcome {
            Err(Unproven::Missing) if excluded => Err(Unproven::AncestorDelegation),
            other => other,
        }
    }

    /// The records that can be read for `name`, with the two tests of RFC 6840 section 4.1. An NSEC
    /// whose owner is a proper ancestor of the name, from the parent side of a cut or with DNAME
    /// set, is set aside. `excluded` notes that one was.
    fn usable(
        &self,
        name: &Name<'_>,
        excluded: &mut bool,
    ) -> Vec<(&'e RecordSet, &'e Nsec<'static>)> {
        self.records
            .iter()
            .copied()
            .filter(|(set, nsec)| {
                let set_aside = self.excluded(set.name(), nsec, name);
                *excluded |= set_aside;
                !set_aside
            })
            .collect()
    }

    /// Whether RFC 6840 section 4.1 sets this NSEC aside for `name`.
    fn excluded(&self, owner: &Name<'_>, nsec: &Nsec<'_>, name: &Name<'_>) -> bool {
        let above = owner != name && name.is_subdomain_of(owner);
        let bits = &nsec.type_bit_maps;
        let parent_side = bits.contains(RecordType::NS)
            && !bits.contains(RecordType::SOA)
            && owner != self.zone
            && owner.is_subdomain_of(self.zone);
        let dname = bits.contains(RecordType::DNAME);
        above && (parent_side || dname)
    }

    /// NXDOMAIN: an NSEC covers the name, and an NSEC covers the source of synthesis of the
    /// encloser it gives. A match of either is a contradiction.
    fn no_name(&self, name: &Name<'_>, excluded: &mut bool) -> Result<Plan<'e>, Unproven> {
        let records = self.usable(name, excluded);
        if records.iter().any(|(set, _)| set.name() == name) {
            return Err(Unproven::Contradicted);
        }
        let (cover, nsec) = find_cover(&records, name).ok_or(Unproven::Missing)?;
        let encloser = encloser_of(name, cover.name(), &nsec.next_domain_name);
        let source = encloser.wildcard_child().ok_or(Unproven::Missing)?;
        if records.iter().any(|(set, _)| *set.name() == source) {
            return Err(Unproven::Contradicted);
        }
        let (wildcard_cover, _) = find_cover(&records, &source).ok_or(Unproven::Missing)?;
        Ok(Plan::whole(vec![cover, wildcard_cover]))
    }

    /// NODATA: an NSEC matches the name with neither the type nor CNAME set, or the name is an empty
    /// non-terminal, or a wildcard answers the name with neither.
    fn no_data(
        &self,
        name: &Name<'_>,
        qtype: RecordType,
        excluded: &mut bool,
    ) -> Result<Plan<'e>, Unproven> {
        let records = self.usable(name, excluded);
        if let Some((set, nsec)) = records.iter().find(|(set, _)| set.name() == name) {
            // For DS, the child's apex NSEC has SOA set, and it says nothing about DS: the parent's
            // NSEC of the delegation point does. The root has no parent, so its NSEC speaks.
            let child_apex = qtype == RecordType::DS
                && nsec.type_bit_maps.contains(RecordType::SOA)
                && !name.is_root();
            // The parent's NSEC of a delegation point speaks for DS there and nothing else: the
            // child holds the rest of the name's data (RFC 6840 section 4.1).
            let bits = &nsec.type_bit_maps;
            let parent_side = bits.contains(RecordType::NS)
                && !bits.contains(RecordType::SOA)
                && set.name() != self.zone;
            if parent_side && qtype != RecordType::DS {
                return Err(Unproven::AncestorDelegation);
            }
            if !child_apex {
                return match holds_nothing_of(nsec, qtype) {
                    true => Ok(Plan::whole(vec![*set])),
                    false => Err(Unproven::Contradicted),
                };
            }
        }
        // An empty non-terminal: the name sorts after an owner and before its next name, and the
        // next name is below it. ANY is NODATA only here (RFC 6840 section 4.2).
        let empty = records.iter().find(|(set, nsec)| {
            between(set.name(), &nsec.next_domain_name, name)
                && nsec.next_domain_name.is_subdomain_of(name)
                && nsec.next_domain_name != *name
        });
        if let Some((set, _)) = empty {
            return Ok(Plan::whole(vec![*set]));
        }
        // A wildcard NODATA: the name does not exist, and its source of synthesis holds nothing of
        // the type.
        let (cover, nsec) = find_cover(&records, name).ok_or(Unproven::Missing)?;
        let encloser = encloser_of(name, cover.name(), &nsec.next_domain_name);
        let source = encloser.wildcard_child().ok_or(Unproven::Missing)?;
        let (matched, wildcard) = records
            .iter()
            .find(|(set, _)| *set.name() == source)
            .ok_or(Unproven::Missing)?;
        match holds_nothing_of(wildcard, qtype) {
            true => Ok(Plan::whole(vec![cover, *matched])),
            false => Err(Unproven::Contradicted),
        }
    }

    /// A wildcard answer: an NSEC covers the next closer name of the closest encloser the signature
    /// gives, so the name the client asked for does not exist in its own right.
    fn wildcard(
        &self,
        name: &Name<'_>,
        encloser: &Name<'_>,
        excluded: &mut bool,
    ) -> Result<Plan<'e>, Unproven> {
        let records = self.usable(name, excluded);
        if records.iter().any(|(set, _)| set.name() == name) {
            return Err(Unproven::Contradicted);
        }
        let next_closer = next_closer(name, encloser).ok_or(Unproven::Missing)?;
        let (cover, _) = find_cover(&records, &next_closer).ok_or(Unproven::Missing)?;
        Ok(Plan::whole(vec![cover]))
    }

    /// An unsigned cut: the parent's NSEC matches the cut with NS set, and DS, SOA and CNAME clear
    /// (RFC 6840 section 4.4). The ancestor tests do not apply, because the cut is the owner.
    fn unsigned(&self, cut: &Name<'_>) -> Result<Plan<'e>, Unproven> {
        let (set, nsec) = self
            .records
            .iter()
            .find(|(set, _)| set.name() == cut)
            .ok_or(Unproven::Missing)?;
        let bits = &nsec.type_bit_maps;
        let delegation = bits.contains(RecordType::NS)
            && !bits.contains(RecordType::DS)
            && !bits.contains(RecordType::SOA)
            && !bits.contains(RecordType::CNAME);
        match delegation {
            true => Ok(Plan::whole(vec![*set])),
            false => Err(Unproven::Contradicted),
        }
    }
}

/// Whether a matching NSEC denies `qtype`: neither the type nor CNAME is set. For NSEC and RRSIG a
/// signed NSEC proves both exist, whatever the bits say (RFC 4035 section 5.4), and ANY is never
/// denied at a name that has an NSEC of its own.
fn holds_nothing_of(nsec: &Nsec<'_>, qtype: RecordType) -> bool {
    let always_there = matches!(
        qtype,
        RecordType::NSEC | RecordType::RRSIG | RecordType::ANY
    );
    !always_there
        && !nsec.type_bit_maps.contains(qtype)
        && !nsec.type_bit_maps.contains(RecordType::CNAME)
}

/// The first NSEC of `records` that covers `name`.
fn find_cover<'e>(
    records: &[(&'e RecordSet, &'e Nsec<'static>)],
    name: &Name<'_>,
) -> Option<(&'e RecordSet, &'e Nsec<'static>)> {
    records
        .iter()
        .copied()
        .find(|(set, nsec)| covers(set.name(), &nsec.next_domain_name, name))
}

/// Whether an NSEC of `owner` and `next` covers `name`: the name sorts after the owner and before the
/// next name, and the next name is not below the name. A next name below the name makes the name an
/// empty non-terminal, which exists, so "covers" here proves absence with no exception to remember.
fn covers(owner: &Name<'_>, next: &Name<'_>, name: &Name<'_>) -> bool {
    between(owner, next, name) && !next.is_subdomain_of(name)
}

/// Whether `name` sorts strictly after `owner` and strictly before `next`, in the canonical order.
/// The last NSEC of a zone wraps: its next name is the apex, which sorts before its owner. A zone of
/// one name has an NSEC whose next name is its owner, and it covers every other name.
fn between(owner: &Name<'_>, next: &Name<'_>, name: &Name<'_>) -> bool {
    let after_owner = owner.canonical_cmp(name) == Ordering::Less;
    let before_next = name.canonical_cmp(next) == Ordering::Less;
    match owner.canonical_cmp(next) {
        Ordering::Less => after_owner && before_next,
        Ordering::Greater | Ordering::Equal => (after_owner || before_next) && name != owner,
    }
}

/// The closest encloser an NSEC that covers `name` gives: the longest ancestor of the name that is
/// also an ancestor of the owner or of the next name. Every name below one name sorts in one block
/// right after it, so the cover also covers each name between the name and that encloser.
pub(crate) fn encloser_of(name: &Name<'_>, owner: &Name<'_>, next: &Name<'_>) -> Name<'static> {
    let one = common_ancestor(name, owner);
    let other = common_ancestor(name, next);
    match one.label_count() >= other.label_count() {
        true => one,
        false => other,
    }
}

/// The longest name that both `one` and `other` are at or below.
fn common_ancestor(one: &Name<'_>, other: &Name<'_>) -> Name<'static> {
    let (mut a, mut b) = (one.clone().into_owned(), other.clone().into_owned());
    while a.label_count() > b.label_count() {
        a = a.parent().map_or_else(Name::root, Name::into_owned);
    }
    while b.label_count() > a.label_count() {
        b = b.parent().map_or_else(Name::root, Name::into_owned);
    }
    while a != b {
        a = a.parent().map_or_else(Name::root, Name::into_owned);
        b = b.parent().map_or_else(Name::root, Name::into_owned);
    }
    a
}

/// The next closer name: the encloser with one more label of `name`. `None` where the name is not
/// below the encloser.
fn next_closer(name: &Name<'_>, encloser: &Name<'_>) -> Option<Name<'static>> {
    if name == encloser || !name.is_subdomain_of(encloser) {
        return None;
    }
    let mut at = name.clone().into_owned();
    while at.label_count() > encloser.label_count() + 1 {
        at = at.parent()?.into_owned();
    }
    Some(at)
}

/// The example zone of RFC 5155 appendix A, for the tests of `nsec3`.
#[cfg(test)]
pub(crate) fn tests_zone(flags: u8, iterations: u16) -> Evidence {
    tests::rfc_5155_zone(flags, iterations)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
pub(crate) mod tests {
    use super::*;
    use crate::serial_time::SerialTime;
    use crate::signature::Expansion;
    use dns_proto::{Algorithm, Class, Nsec3, Nsec3Hash, Record, Rrsig, TypeBitmap};

    fn name(text: &str) -> Name<'static> {
        Name::from_text(text).unwrap()
    }

    fn signed(record: Record<'static>, signer: &str) -> RecordSet {
        let rtype = record.record_type();
        let labels = u8::try_from(record.name.label_count()).unwrap();
        let rrsig = Rrsig::new(
            rtype,
            Algorithm::ED25519,
            labels,
            300,
            9,
            1,
            7,
            name(signer),
            vec![1; 64],
        );
        let signature = Record::new(
            record.name.clone(),
            Class::IN,
            record.ttl,
            RData::Rrsig(rrsig),
        );
        RecordSet::new(vec![record])
            .unwrap()
            .with_signatures(vec![signature])
            .unwrap()
    }

    fn nsec(owner: &str, next: &str, types: &[RecordType], signer: &str) -> RecordSet {
        let mut all = types.to_vec();
        all.extend([RecordType::NSEC, RecordType::RRSIG]);
        let nsec = Nsec {
            next_domain_name: name(next),
            type_bit_maps: TypeBitmap::from_types(&all),
        };
        signed(
            Record::new(
                name(owner),
                Class::IN,
                Ttl::new(300).unwrap(),
                RData::Nsec(nsec),
            ),
            signer,
        )
    }

    /// A zone written for the test: an apex, an address, an empty non-terminal `c` above `b.c`, a
    /// DNAME, an unsigned delegation `sub`, a wildcard under the empty non-terminal `w`, and `z`.
    fn zone() -> Evidence {
        use RecordType as T;
        let sets = vec![
            nsec(
                "example.com",
                "a.example.com",
                &[T::SOA, T::NS, T::DNSKEY],
                "example.com",
            ),
            nsec("a.example.com", "b.c.example.com", &[T::A], "example.com"),
            nsec(
                "b.c.example.com",
                "dname.example.com",
                &[T::A],
                "example.com",
            ),
            nsec(
                "dname.example.com",
                "sub.example.com",
                &[T::DNAME],
                "example.com",
            ),
            nsec(
                "sub.example.com",
                "*.w.example.com",
                &[T::NS],
                "example.com",
            ),
            nsec("*.w.example.com", "z.example.com", &[T::TXT], "example.com"),
            nsec(
                "z.example.com",
                "example.com",
                &[T::A, T::MX],
                "example.com",
            ),
        ];
        Evidence::new(sets, vec![]).unwrap()
    }

    fn planned(claim: Claim<'_>) -> Result<Vec<String>, Unproven> {
        let evidence = zone();
        let plan = plan(claim, &evidence, &mut CryptoBudget::default())?;
        Ok(plan
            .uses()
            .iter()
            .map(|set| set.name().to_string())
            .collect())
    }

    #[test]
    fn nxdomain_takes_the_cover_and_the_wildcard_cover() {
        let nope = name("nope.example.com");
        assert_eq!(
            planned(Claim::NoName { name: &nope }).unwrap(),
            ["dname.example.com.", "example.com."]
        );
        let exists = name("a.example.com");
        assert_eq!(
            planned(Claim::NoName { name: &exists }),
            Err(Unproven::Contradicted)
        );
        let under_wildcard = name("q.w.example.com");
        assert_eq!(
            planned(Claim::NoName {
                name: &under_wildcard
            }),
            Err(Unproven::Contradicted),
            "the wildcard answers it"
        );
    }

    #[test]
    fn nodata_by_match_by_empty_non_terminal_and_by_wildcard() {
        let a = name("a.example.com");
        assert_eq!(
            planned(Claim::NoData {
                name: &a,
                qtype: RecordType::MX
            })
            .unwrap(),
            ["a.example.com."]
        );
        assert_eq!(
            planned(Claim::NoData {
                name: &a,
                qtype: RecordType::A
            }),
            Err(Unproven::Contradicted)
        );
        assert_eq!(
            planned(Claim::NoData {
                name: &a,
                qtype: RecordType::NSEC
            }),
            Err(Unproven::Contradicted),
            "a signed NSEC proves itself"
        );
        assert_eq!(
            planned(Claim::NoData {
                name: &a,
                qtype: RecordType::ANY
            }),
            Err(Unproven::Contradicted)
        );
        let empty = name("c.example.com");
        assert_eq!(
            planned(Claim::NoData {
                name: &empty,
                qtype: RecordType::A
            })
            .unwrap(),
            ["a.example.com."]
        );
        assert_eq!(
            planned(Claim::NoData {
                name: &empty,
                qtype: RecordType::ANY
            })
            .unwrap(),
            ["a.example.com."],
            "ANY at an empty non-terminal"
        );
        let wild = name("q.w.example.com");
        assert_eq!(
            planned(Claim::NoData {
                name: &wild,
                qtype: RecordType::MX
            })
            .unwrap(),
            ["*.w.example.com."]
        );
        assert_eq!(
            planned(Claim::NoData {
                name: &wild,
                qtype: RecordType::TXT
            }),
            Err(Unproven::Contradicted)
        );
    }

    #[test]
    fn a_wildcard_answer_takes_the_cover_of_the_next_closer_name() {
        let (asked, encloser) = (name("q.w.example.com"), name("w.example.com"));
        let claim = Claim::Wildcard {
            name: &asked,
            closest_encloser: &encloser,
        };
        assert_eq!(planned(claim).unwrap(), ["*.w.example.com."]);
        let real = name("a.example.com");
        let apex = name("example.com");
        assert_eq!(
            planned(Claim::Wildcard {
                name: &real,
                closest_encloser: &apex
            }),
            Err(Unproven::Contradicted)
        );
    }

    #[test]
    fn an_unsigned_cut_and_its_ds() {
        let cut = name("sub.example.com");
        assert_eq!(
            planned(Claim::Unsigned { cut: &cut }).unwrap(),
            ["sub.example.com."]
        );
        assert_eq!(
            planned(Claim::NoData {
                name: &cut,
                qtype: RecordType::DS
            })
            .unwrap(),
            ["sub.example.com."]
        );
        let signed_name = name("z.example.com");
        assert_eq!(
            planned(Claim::Unsigned { cut: &signed_name }),
            Err(Unproven::Contradicted),
            "z is not a cut"
        );
    }

    /// RFC 6840 section 4.1: the parent side of a cut, and a DNAME owner, deny nothing below them.
    #[test]
    fn the_ancestor_delegation_and_the_dname_deny_nothing_below() {
        let below_cut = name("www.sub.example.com");
        assert_eq!(
            planned(Claim::NoName { name: &below_cut }),
            Err(Unproven::AncestorDelegation)
        );
        let below_dname = name("x.dname.example.com");
        assert_eq!(
            planned(Claim::NoName { name: &below_dname }),
            Err(Unproven::AncestorDelegation)
        );
    }

    /// For DS the child's apex NSEC, with SOA set, says nothing. The parent's NSEC does.
    #[test]
    fn the_child_apex_nsec_does_not_deny_ds() {
        let child = Evidence::new(
            vec![nsec(
                "sub.example.com",
                "a.sub.example.com",
                &[RecordType::SOA, RecordType::NS],
                "sub.example.com",
            )],
            vec![],
        )
        .unwrap();
        let cut = name("sub.example.com");
        let found = plan(
            Claim::NoData {
                name: &cut,
                qtype: RecordType::DS,
            },
            &child,
            &mut CryptoBudget::default(),
        );
        assert_eq!(
            found.unwrap_err(),
            Unproven::Missing,
            "the child's records are not the parent's"
        );
    }

    /// One zone per proof: the longest signer that holds the name, so the child's records answer for
    /// a name in the child, and the parent's records are ignored there.
    #[test]
    fn a_proof_reads_the_zone_of_the_name() {
        let mut sets = zone().sets().to_vec();
        sets.push(nsec(
            "sub.example.com",
            "a.sub.example.com",
            &[RecordType::SOA, RecordType::NS],
            "sub.example.com",
        ));
        let mixed = Evidence::new(sets, vec![]).unwrap();
        let inside = name("b.sub.example.com");
        let plan = plan(
            Claim::NoName { name: &inside },
            &mixed,
            &mut CryptoBudget::default(),
        );
        // The child's one NSEC covers the name but not the wildcard of its encloser.
        assert_eq!(plan.unwrap_err(), Unproven::Missing);
    }

    /// The lifetime is the least of the checked sets, and a count that is not the count of the sets
    /// proves nothing.
    #[test]
    fn finish_takes_the_least_lifetime() {
        let evidence = zone();
        let nope = name("nope.example.com");
        let plan = plan(
            Claim::NoName { name: &nope },
            &evidence,
            &mut CryptoBudget::default(),
        )
        .unwrap();
        let verified = |ttl| Verified {
            ttl: Ttl::new(ttl).unwrap(),
            expiration: SerialTime::new(9),
            expansion: Expansion::None,
            key_tag: 7,
            algorithm: Algorithm::ED25519,
            original_ttl: Ttl::ZERO,
        };
        assert_eq!(
            plan.finish(&[verified(300), verified(60)]),
            Ok(Proof::Proven {
                ttl: Ttl::new(60).unwrap()
            })
        );
        let again = super::plan(
            Claim::NoName { name: &nope },
            &evidence,
            &mut CryptoBudget::default(),
        )
        .unwrap();
        assert_eq!(again.finish(&[verified(300)]), Err(Unproven::Missing));
    }

    /// The parent's NSEC of a delegation point proves DS there, and no other type.
    #[test]
    fn the_parent_nsec_at_a_cut_proves_ds_alone() {
        let cut = name("sub.example.com");
        assert_eq!(
            planned(Claim::NoData {
                name: &cut,
                qtype: RecordType::A
            }),
            Err(Unproven::AncestorDelegation)
        );
        assert!(
            planned(Claim::NoData {
                name: &cut,
                qtype: RecordType::DS
            })
            .is_ok()
        );
    }

    /// An unsigned cut needs the parent's NSEC at the cut with NS set, and DS, SOA and CNAME clear
    /// (RFC 6840 section 4.4). The DS bit says the cut has a DS set, the SOA bit makes the owner the
    /// apex of a zone, and a CNAME owner is no cut. Each is a contradiction, so a reply that strips
    /// the DS set and keeps its NSEC cannot make the child Insecure.
    #[test]
    fn an_unsigned_cut_needs_ns_with_ds_soa_and_cname_clear() {
        use RecordType as T;
        let cut = name("sub.example.com");
        let at_the_cut = |types: &[T]| {
            let set = nsec("sub.example.com", "z.example.com", types, "example.com");
            Evidence::new(vec![set], vec![]).unwrap()
        };
        let proof = |types: &[T]| {
            plan(
                Claim::Unsigned { cut: &cut },
                &at_the_cut(types),
                &mut CryptoBudget::default(),
            )
            .map(|plan| plan.reach)
        };
        assert_eq!(proof(&[T::NS]), Ok(Reach::Whole), "NS alone proves the cut");
        for types in [&[T::NS, T::DS][..], &[T::NS, T::SOA], &[T::NS, T::CNAME]] {
            assert_eq!(proof(types), Err(Unproven::Contradicted), "{types:?}");
        }
    }

    /// A denial set of two records is ambiguous, and it is skipped.
    #[test]
    fn a_set_of_two_denials_is_skipped() {
        let two = {
            let records: Vec<Record<'static>> = ["b.example.com", "c.example.com"]
                .iter()
                .map(|next| {
                    let nsec = Nsec {
                        next_domain_name: name(next),
                        type_bit_maps: TypeBitmap::from_types(&[RecordType::A]),
                    };
                    Record::new(
                        name("a.example.com"),
                        Class::IN,
                        Ttl::new(300).unwrap(),
                        RData::Nsec(nsec),
                    )
                })
                .collect();
            let rrsig = Rrsig::new(
                RecordType::NSEC,
                Algorithm::ED25519,
                3,
                300,
                9,
                1,
                7,
                name("example.com"),
                vec![1; 64],
            );
            let signature = Record::new(
                name("a.example.com"),
                Class::IN,
                Ttl::new(300).unwrap(),
                RData::Rrsig(rrsig),
            );
            RecordSet::new(records)
                .unwrap()
                .with_signatures(vec![signature])
                .unwrap()
        };
        let evidence = Evidence::new(vec![two], vec![]).unwrap();
        let a = name("a.example.com");
        let found = plan(
            Claim::NoData {
                name: &a,
                qtype: RecordType::MX,
            },
            &evidence,
            &mut CryptoBudget::default(),
        );
        assert_eq!(found.unwrap_err(), Unproven::Missing);
    }

    /// The root has no parent: the root zone's own NSEC answers for DS at the root.
    #[test]
    fn ds_at_the_root_is_proved_by_the_root() {
        let evidence = Evidence::new(
            vec![nsec(
                ".",
                "com",
                &[RecordType::SOA, RecordType::NS, RecordType::DNSKEY],
                ".",
            )],
            vec![],
        )
        .unwrap();
        let root = Name::root();
        let found = plan(
            Claim::NoData {
                name: &root,
                qtype: RecordType::DS,
            },
            &evidence,
            &mut CryptoBudget::default(),
        );
        assert!(found.is_ok(), "{found:?}");
    }

    /// A wildcard claim whose encloser is not a proper ancestor of the name is refused.
    #[test]
    fn a_wildcard_claim_needs_an_ancestor_as_its_encloser() {
        let (asked, other) = (name("q.w.example.com"), name("z.example.com"));
        assert_eq!(
            planned(Claim::Wildcard {
                name: &asked,
                closest_encloser: &other
            }),
            Err(Unproven::Missing)
        );
        assert_eq!(
            planned(Claim::Wildcard {
                name: &asked,
                closest_encloser: &asked
            }),
            Err(Unproven::Missing)
        );
    }

    /// The plan checks its sets itself: with the zone's keys it proves, with another zone's keys it
    /// fails, and a set expanded from a wildcard proves nothing.
    #[test]
    fn a_plan_checks_its_own_sets() {
        use crate::crypto::testing::Signer;
        use crate::keys::Support;
        let signer = Signer::new();
        let key = dns_proto::Dnskey::new(
            dns_proto::DnskeyFlags::new(257),
            3,
            Algorithm::ED25519,
            signer.public_key(),
        );
        let tag = key.key_tag();
        let zone_name = name("example.com");
        let keys_of = |owner: &str| {
            let set = RecordSet::new(vec![Record::new(
                name(owner),
                Class::IN,
                Ttl::new(3600).unwrap(),
                RData::Dnskey(key.clone()),
            )])
            .unwrap();
            ZoneKeys::from_secure(&set, Support::default()).unwrap()
        };
        let unsigned = |owner: &str, next: &str, types: &[RecordType]| {
            let nsec = Nsec {
                next_domain_name: name(next),
                type_bit_maps: TypeBitmap::from_types(types),
            };
            RecordSet::new(vec![Record::new(
                name(owner),
                Class::IN,
                Ttl::new(300).unwrap(),
                RData::Nsec(nsec),
            )])
            .unwrap()
        };
        let window = (1, 1_000_000);
        let signed = |set| crate::signature::signed_for_test(set, &signer, tag, &zone_name, window);
        let evidence = Evidence::new(
            vec![signed(unsigned(
                "a.example.com",
                "z.example.com",
                &[RecordType::A, RecordType::NSEC, RecordType::RRSIG],
            ))],
            vec![],
        )
        .unwrap();
        let a = name("a.example.com");
        let claim = Claim::NoData {
            name: &a,
            qtype: RecordType::MX,
        };
        let now = SerialTime::new(500);
        let proof = plan(claim, &evidence, &mut CryptoBudget::default())
            .unwrap()
            .verify(&keys_of("example.com"), now, &mut CryptoBudget::default());
        assert!(matches!(proof, Ok(Proof::Proven { .. })), "{proof:?}");
        let other = plan(claim, &evidence, &mut CryptoBudget::default())
            .unwrap()
            .verify(&keys_of("example.org"), now, &mut CryptoBudget::default());
        assert_eq!(other, Err(Failure::Unverified(Unverified::NoKey)));

        // The NSEC of *.example.com, expanded at x.example.com: its signature holds, over the
        // wildcard, and the plan refuses it.
        let wildcard = signed(unsigned(
            "*.example.com",
            "z.example.com",
            &[RecordType::TXT, RecordType::NSEC, RecordType::RRSIG],
        ));
        let rrsig = wildcard.signatures()[0].clone();
        let expanded = unsigned(
            "x.example.com",
            "z.example.com",
            &[RecordType::TXT, RecordType::NSEC, RecordType::RRSIG],
        )
        .with_signatures(vec![Record::new(
            name("x.example.com"),
            Class::IN,
            Ttl::new(300).unwrap(),
            RData::Rrsig(rrsig),
        )])
        .unwrap();
        let evidence = Evidence::new(vec![expanded], vec![]).unwrap();
        let x = name("x.example.com");
        let claim = Claim::NoData {
            name: &x,
            qtype: RecordType::A,
        };
        let proof = plan(claim, &evidence, &mut CryptoBudget::default())
            .unwrap()
            .verify(&keys_of("example.com"), now, &mut CryptoBudget::default());
        assert_eq!(proof, Err(Failure::Unproven(Unproven::Missing)));
    }

    /// Write the seeds of the fuzz target `plan_denial`, where somebody asks for them:
    /// `TADORU_WRITE_FUZZ_SEEDS=1 cargo test -p resolver seeds`. Each is a control byte, then a
    /// reply whose question names the claim and whose authority section is the evidence: the zone
    /// of RFC 5155 appendix A, and the NSEC zone of these tests.
    #[test]
    fn seeds_for_plan_denial() {
        if std::env::var("TADORU_WRITE_FUZZ_SEEDS").is_err() {
            return;
        }
        use dns_proto::{Message, Opcode, Question};
        let to = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("fuzz/seeds/plan_denial");
        std::fs::create_dir_all(&to).unwrap();
        let write =
            |file: &str, control: u8, qname: &str, qtype: RecordType, evidence: &Evidence| {
                let question = Question {
                    name: name(qname),
                    qtype,
                    qclass: Class::IN,
                };
                let mut reply =
                    Message::response_to(&Message::query(1, Opcode::QUERY, question), 4096)
                        .into_owned();
                reply.authorities = evidence.to_records();
                let mut seed = vec![control];
                reply.write(&mut seed).unwrap();
                std::fs::write(to.join(file), seed).unwrap();
            };
        let nsec3 = rfc_5155_zone(1, 12);
        write(
            "nsec3_name_error",
            0,
            "a.c.x.w.example",
            RecordType::A,
            &nsec3,
        );
        write("nsec3_no_data", 1, "ns1.example", RecordType::MX, &nsec3);
        write(
            "nsec3_wildcard",
            2 | (1 << 2),
            "a.z.w.example",
            RecordType::A,
            &nsec3,
        );
        write("nsec3_opt_out_cut", 3, "c.example", RecordType::DS, &nsec3);
        write(
            "nsec3_many_iterations",
            0,
            "a.c.x.w.example",
            RecordType::A,
            &rfc_5155_zone(0, 151),
        );
        let nsec = zone();
        write(
            "nsec_name_error",
            0,
            "nope.example.com",
            RecordType::A,
            &nsec,
        );
        write(
            "nsec_empty_non_terminal",
            1,
            "c.example.com",
            RecordType::A,
            &nsec,
        );
        write("nsec_wildcard", 2, "q.w.example.com", RecordType::A, &nsec);
        write(
            "nsec_unsigned_cut",
            3,
            "sub.example.com",
            RecordType::DS,
            &nsec,
        );
    }

    /// A denial lives the least of its proof, its SOA by RFC 2308, and the SOA's own check, however
    /// the three are ordered.
    #[test]
    fn a_denial_lives_the_least_of_three() {
        let ttl = |seconds| Ttl::new(seconds).unwrap();
        let soa = |seconds| Verified {
            ttl: ttl(seconds),
            expiration: SerialTime::new(9),
            expansion: Expansion::None,
            key_tag: 7,
            algorithm: Algorithm::ED25519,
            original_ttl: Ttl::ZERO,
        };
        for (proof, rfc_2308, checked, least) in
            [(60, 300, 900, 60), (900, 60, 300, 60), (300, 900, 60, 60)]
        {
            assert_eq!(
                denial_ttl(
                    &Proof::Proven { ttl: ttl(proof) },
                    ttl(rfc_2308),
                    &soa(checked)
                ),
                ttl(least)
            );
            assert_eq!(
                denial_ttl(
                    &Proof::OptOut { ttl: ttl(proof) },
                    ttl(rfc_2308),
                    &soa(checked)
                ),
                ttl(least)
            );
        }
    }

    #[test]
    fn each_outcome_has_its_state() {
        let ttl = Ttl::new(1).unwrap();
        assert_eq!(validation(&Ok(Proof::Proven { ttl })), Validation::Secure);
        assert_eq!(
            validation(&Ok(Proof::OptOut { ttl })),
            Validation::Insecure(Unsigned::OptOut)
        );
        assert_eq!(
            validation(&Err(Unproven::Iterations(200))),
            Validation::Insecure(Unsigned::Iterations)
        );
        assert_eq!(
            validation(&Err(Unproven::Budget(CryptoLimit::Calls))),
            Validation::Bogus(Fault::Budget(CryptoLimit::Calls))
        );
        assert_eq!(
            validation(&Err(Unproven::Contradicted)),
            Validation::Bogus(Fault::NsecMissing)
        );
    }

    // NSEC3, by the example zone of RFC 5155 appendix A and the answers of appendix B.

    /// The chain of appendix A: owner hash, next hash, the types, all with opt-out as the RFC signs
    /// them, or with `flags` in their place.
    pub(crate) fn rfc_5155_zone(flags: u8, iterations: u16) -> Evidence {
        rfc_5155_zone_by(flags, iterations, |_, types| Some(types.to_vec()))
    }

    /// The chain of appendix A, with the types of each record that `edit` gives for its owner hash
    /// and its types. `None` leaves that record out, as a reply that strips it does.
    pub(crate) fn rfc_5155_zone_by(
        flags: u8,
        iterations: u16,
        edit: impl Fn(&str, &[RecordType]) -> Option<Vec<RecordType>>,
    ) -> Evidence {
        use RecordType as T;
        let chain: [(&str, &str, &[T]); 12] = [
            (
                "0p9mhaveqvm6t7vbl5lop2u3t2rp3tom",
                "2t7b4g4vsa5smi47k61mv5bv1a22bojr",
                &[T::MX, T::DNSKEY, T::NS, T::SOA, T::NSEC3PARAM, T::RRSIG],
            ),
            (
                "2t7b4g4vsa5smi47k61mv5bv1a22bojr",
                "2vptu5timamqttgl4luu9kg21e0aor3s",
                &[T::A, T::RRSIG],
            ),
            (
                "2vptu5timamqttgl4luu9kg21e0aor3s",
                "35mthgpgcu1qg68fab165klnsnk3dpvl",
                &[T::MX, T::RRSIG],
            ),
            (
                "35mthgpgcu1qg68fab165klnsnk3dpvl",
                "b4um86eghhds6nea196smvmlo4ors995",
                &[T::NS, T::DS, T::RRSIG],
            ),
            (
                "b4um86eghhds6nea196smvmlo4ors995",
                "gjeqe526plbf1g8mklp59enfd789njgi",
                &[T::MX, T::RRSIG],
            ),
            (
                "gjeqe526plbf1g8mklp59enfd789njgi",
                "ji6neoaepv8b5o6k4ev33abha8ht9fgc",
                &[T::new(13), T::A, T::AAAA, T::RRSIG],
            ),
            (
                "ji6neoaepv8b5o6k4ev33abha8ht9fgc",
                "k8udemvp1j2f7eg6jebps17vp3n8i58h",
                &[],
            ),
            (
                "k8udemvp1j2f7eg6jebps17vp3n8i58h",
                "kohar7mbb8dc2ce8a9qvl8hon4k53uhi",
                &[],
            ),
            (
                "kohar7mbb8dc2ce8a9qvl8hon4k53uhi",
                "q04jkcevqvmu85r014c7dkba38o0ji5r",
                &[T::A, T::RRSIG],
            ),
            (
                "q04jkcevqvmu85r014c7dkba38o0ji5r",
                "r53bq7cc2uvmubfu5ocmm6pers9tk9en",
                &[T::A, T::RRSIG],
            ),
            (
                "r53bq7cc2uvmubfu5ocmm6pers9tk9en",
                "t644ebqk9bibcna874givr6joj62mlhv",
                &[T::MX, T::RRSIG],
            ),
            (
                "t644ebqk9bibcna874givr6joj62mlhv",
                "0p9mhaveqvm6t7vbl5lop2u3t2rp3tom",
                &[T::A, T::new(13), T::AAAA, T::RRSIG],
            ),
        ];
        let sets = chain
            .iter()
            .filter_map(|(owner, next, types)| Some((owner, next, edit(owner, types)?)))
            .map(|(owner, next, types)| {
                let next = Nsec3::hash_from_base32hex(next.as_bytes()).unwrap();
                let record = Nsec3::new(
                    Nsec3Hash::SHA1,
                    flags,
                    iterations,
                    vec![0xAA, 0xBB, 0xCC, 0xDD],
                    next,
                    TypeBitmap::from_types(&types),
                )
                .unwrap();
                signed(
                    Record::new(
                        name(&format!("{owner}.example")),
                        Class::IN,
                        Ttl::new(3600).unwrap(),
                        RData::Nsec3(record),
                    ),
                    "example",
                )
            })
            .collect();
        Evidence::new(sets, vec![]).unwrap()
    }

    fn proved(claim: Claim<'_>, evidence: &Evidence) -> Result<(Vec<String>, Reach), Unproven> {
        let plan = plan(claim, evidence, &mut CryptoBudget::default())?;
        let owners = plan
            .uses()
            .iter()
            .map(|set| {
                set.name()
                    .labels()
                    .next()
                    .map(|l| String::from_utf8_lossy(l).into_owned())
                    .unwrap()
            })
            .collect();
        Ok((owners, plan.reach))
    }

    /// Appendix B.1: NXDOMAIN for a.c.x.w.example. The closest encloser is x.w.example, its next
    /// closer c.x.w.example is covered, and so is the wildcard *.x.w.example. Every record of the
    /// zone has opt-out, so the answer is opt-out, and without the flag it is proven.
    #[test]
    fn rfc_5155_b1_name_error() {
        let asked = name("a.c.x.w.example");
        let (uses, reach) = proved(Claim::NoName { name: &asked }, &rfc_5155_zone(1, 12)).unwrap();
        assert_eq!(
            uses,
            [
                "b4um86eghhds6nea196smvmlo4ors995",
                "0p9mhaveqvm6t7vbl5lop2u3t2rp3tom",
                "35mthgpgcu1qg68fab165klnsnk3dpvl"
            ]
        );
        assert_eq!(reach, Reach::OptOut);
        let (_, strict) = proved(Claim::NoName { name: &asked }, &rfc_5155_zone(0, 12)).unwrap();
        assert_eq!(strict, Reach::Whole);
    }

    /// Appendix B.2 and B.2.1: NODATA by a match proves the types whatever the flag, for a name with
    /// records and for an empty non-terminal.
    #[test]
    fn rfc_5155_b2_no_data() {
        let zone = rfc_5155_zone(1, 12);
        let ns1 = name("ns1.example");
        assert_eq!(
            proved(
                Claim::NoData {
                    name: &ns1,
                    qtype: RecordType::MX
                },
                &zone
            )
            .unwrap(),
            (
                vec!["2t7b4g4vsa5smi47k61mv5bv1a22bojr".to_string()],
                Reach::Whole
            )
        );
        assert_eq!(
            proved(
                Claim::NoData {
                    name: &ns1,
                    qtype: RecordType::A
                },
                &zone
            ),
            Err(Unproven::Contradicted)
        );
        let empty = name("y.w.example");
        assert_eq!(
            proved(
                Claim::NoData {
                    name: &empty,
                    qtype: RecordType::A
                },
                &zone
            )
            .unwrap()
            .1,
            Reach::Whole
        );
        assert_eq!(
            proved(
                Claim::NoData {
                    name: &empty,
                    qtype: RecordType::ANY
                },
                &zone
            )
            .unwrap()
            .1,
            Reach::Whole
        );
    }

    /// Appendix B.3: the referral to c.example, an unsigned delegation inside an opt-out span.
    #[test]
    fn rfc_5155_b3_opt_out_delegation() {
        let cut = name("c.example");
        let (uses, reach) = proved(Claim::Unsigned { cut: &cut }, &rfc_5155_zone(1, 12)).unwrap();
        assert_eq!(
            uses,
            [
                "0p9mhaveqvm6t7vbl5lop2u3t2rp3tom",
                "35mthgpgcu1qg68fab165klnsnk3dpvl"
            ]
        );
        assert_eq!(reach, Reach::OptOut);
        assert_eq!(
            proved(Claim::Unsigned { cut: &cut }, &rfc_5155_zone(0, 12)),
            Err(Unproven::Missing),
            "no opt-out, no proof"
        );
        let signed_cut = name("a.example");
        assert_eq!(
            proved(Claim::Unsigned { cut: &signed_cut }, &rfc_5155_zone(1, 12)),
            Err(Unproven::Contradicted),
            "a.example has DS"
        );
    }

    /// RFC 5155 section 8.6: a NODATA for DS. A match with DS clear proves it, at a name with data
    /// and at an unsigned delegation, where the parent's record speaks for DS. With no match, a
    /// closest encloser proof whose cover of the next closer name is opt-out proves it as far as
    /// opt-out reaches. Without opt-out it proves nothing.
    #[test]
    fn rfc_5155_no_data_for_ds() {
        use RecordType as T;
        let zone = rfc_5155_zone(1, 12);
        let ds_at = |owner: &Name<'_>, evidence: &Evidence| {
            proved(
                Claim::NoData {
                    name: owner,
                    qtype: T::DS,
                },
                evidence,
            )
        };
        let ns1 = name("ns1.example");
        assert_eq!(
            ds_at(&ns1, &zone).unwrap(),
            (
                vec!["2t7b4g4vsa5smi47k61mv5bv1a22bojr".to_string()],
                Reach::Whole
            )
        );
        // `a.example` made an unsigned delegation: its record has NS set and DS clear.
        let unsigned = rfc_5155_zone_by(1, 12, |owner, types| match owner {
            "35mthgpgcu1qg68fab165klnsnk3dpvl" => Some(vec![T::NS]),
            _ => Some(types.to_vec()),
        });
        let a = name("a.example");
        assert_eq!(
            ds_at(&a, &unsigned).unwrap(),
            (
                vec!["35mthgpgcu1qg68fab165klnsnk3dpvl".to_string()],
                Reach::Whole
            )
        );
        assert_eq!(ds_at(&a, &zone), Err(Unproven::Contradicted), "DS is set");
        let c = name("c.example");
        assert_eq!(
            ds_at(&c, &zone).unwrap(),
            (
                vec![
                    "0p9mhaveqvm6t7vbl5lop2u3t2rp3tom".to_string(),
                    "35mthgpgcu1qg68fab165klnsnk3dpvl".to_string()
                ],
                Reach::OptOut
            )
        );
        assert_eq!(
            ds_at(&c, &rfc_5155_zone(0, 12)),
            Err(Unproven::Missing),
            "no opt-out, no proof"
        );
    }

    /// An NSEC3 match proves an unsigned cut where NS is set, and DS and SOA are clear (RFC 5155
    /// section 8.9). With the SOA bit the owner is the apex of a zone, no cut, so a reply cannot
    /// make a signed child Insecure with the child's own apex record. `a.example` is given the
    /// types under test in place of its NS and DS.
    #[test]
    fn rfc_5155_an_unsigned_cut_needs_the_soa_bit_clear() {
        use RecordType as T;
        let cut = name("a.example");
        let proof = |types: &'static [T]| {
            let zone = rfc_5155_zone_by(1, 12, |owner, bits| match owner {
                "35mthgpgcu1qg68fab165klnsnk3dpvl" => Some(types.to_vec()),
                _ => Some(bits.to_vec()),
            });
            proved(Claim::Unsigned { cut: &cut }, &zone).map(|(_, reach)| reach)
        };
        assert_eq!(proof(&[T::NS]), Ok(Reach::Whole), "the control");
        assert_eq!(proof(&[T::NS, T::SOA]), Err(Unproven::Contradicted));
    }

    /// Opt-out proves only that a delegation has no DS. For any other type, a name that no record
    /// matches, with no wildcard, under an opt-out cover, has no proof: `Missing`, which is Bogus in
    /// a signed zone, never Insecure.
    #[test]
    fn an_opt_out_cover_proves_no_data_for_ds_alone() {
        let zone = rfc_5155_zone(1, 12);
        let c = name("c.example");
        for qtype in [
            RecordType::A,
            RecordType::AAAA,
            RecordType::NS,
            RecordType::TXT,
        ] {
            assert_eq!(
                proved(Claim::NoData { name: &c, qtype }, &zone),
                Err(Unproven::Missing),
                "{qtype:?}"
            );
        }
    }

    /// Appendix B.4 and B.5: a wildcard answer and a wildcard NODATA for a.z.w.example, from
    /// *.w.example. The next closer z.w.example is covered by an opt-out record.
    #[test]
    fn rfc_5155_b4_and_b5_wildcards() {
        let zone = rfc_5155_zone(1, 12);
        let (asked, encloser) = (name("a.z.w.example"), name("w.example"));
        let (uses, reach) = proved(
            Claim::Wildcard {
                name: &asked,
                closest_encloser: &encloser,
            },
            &zone,
        )
        .unwrap();
        assert_eq!(uses, ["q04jkcevqvmu85r014c7dkba38o0ji5r"]);
        assert_eq!(reach, Reach::OptOut);
        let (uses, _) = proved(
            Claim::NoData {
                name: &asked,
                qtype: RecordType::AAAA,
            },
            &zone,
        )
        .unwrap();
        assert_eq!(
            uses,
            [
                "k8udemvp1j2f7eg6jebps17vp3n8i58h",
                "q04jkcevqvmu85r014c7dkba38o0ji5r",
                "r53bq7cc2uvmubfu5ocmm6pers9tk9en"
            ]
        );
        assert_eq!(
            proved(
                Claim::NoData {
                    name: &asked,
                    qtype: RecordType::MX
                },
                &zone
            ),
            Err(Unproven::Contradicted),
            "the wildcard has MX"
        );
    }

    #[test]
    fn a_name_that_exists_is_no_name_error() {
        let exists = name("ai.example");
        assert_eq!(
            proved(Claim::NoName { name: &exists }, &rfc_5155_zone(1, 12)),
            Err(Unproven::Contradicted)
        );
    }

    /// The filter: an unknown algorithm alone, two sets of parameters, and iterations past the bound,
    /// which names one set and answers only after its signature passed.
    #[test]
    fn the_filter_of_four_steps() {
        let asked = name("a.c.x.w.example");
        let unknown = {
            let record = Nsec3::new(
                Nsec3Hash::new(2),
                0,
                0,
                vec![],
                vec![1; 20],
                TypeBitmap::from_types(&[]),
            )
            .unwrap();
            signed(
                Record::new(
                    name("0p9mhaveqvm6t7vbl5lop2u3t2rp3tom.example"),
                    Class::IN,
                    Ttl::new(300).unwrap(),
                    RData::Nsec3(record),
                ),
                "example",
            )
        };
        let only_unknown = Evidence::new(vec![unknown], vec![]).unwrap();
        assert_eq!(
            proved(Claim::NoName { name: &asked }, &only_unknown),
            Err(Unproven::UnknownHash)
        );

        let mut sets = rfc_5155_zone(1, 12).sets().to_vec();
        sets.extend(rfc_5155_zone(1, 11).sets().iter().take(1).map(|set| {
            let record = match set.rdata().first() {
                Some(RData::Nsec3(r)) => r.clone(),
                _ => unreachable!(),
            };
            let other = Nsec3::new(
                Nsec3Hash::SHA1,
                1,
                11,
                record.salt().to_vec(),
                record.next_hashed_owner_name().to_vec(),
                record.type_bit_maps().clone(),
            )
            .unwrap();
            signed(
                Record::new(
                    name("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.example"),
                    Class::IN,
                    Ttl::new(300).unwrap(),
                    RData::Nsec3(other),
                ),
                "example",
            )
        }));
        let mixed = Evidence::new(sets, vec![]).unwrap();
        assert_eq!(
            proved(Claim::NoName { name: &asked }, &mixed),
            Err(Unproven::MixedParameters)
        );

        let heavy = rfc_5155_zone(1, 151);
        let mut budget = CryptoBudget::default();
        let plan = plan(Claim::NoName { name: &asked }, &heavy, &mut budget).unwrap();
        assert_eq!(plan.uses().len(), 1);
        assert_eq!(budget.limits().hashes, 2400);
        let verified = Verified {
            ttl: Ttl::new(60).unwrap(),
            expiration: SerialTime::new(9),
            expansion: Expansion::None,
            key_tag: 7,
            algorithm: Algorithm::ED25519,
            original_ttl: Ttl::ZERO,
        };
        assert_eq!(plan.finish(&[verified]), Err(Unproven::Iterations(151)));
    }

    /// The NXDOMAIN proof of `a.c.x.w.example` hashes five names once each: the apex, the two
    /// ancestors that a record matches, the ancestor that a record covers, and the source of
    /// synthesis of the encloser, which the rule looks for a match and a cover of.
    #[test]
    fn a_proof_hashes_each_name_once() {
        let asked = name("a.c.x.w.example");
        let zone = rfc_5155_zone(1, 12);
        let mut budget = CryptoBudget::default();
        plan(Claim::NoName { name: &asked }, &zone, &mut budget).unwrap();
        assert_eq!(budget.hashes(), 5 * 13);
    }

    /// The memo belongs to the resolution, so a second proof of the same names charges no hash. The
    /// two `check` calls of `Chase::by_denial` on one reply are that case.
    #[test]
    fn a_second_proof_of_one_resolution_hashes_nothing_again() {
        let asked = name("a.c.x.w.example");
        let zone = rfc_5155_zone(1, 12);
        let mut budget = CryptoBudget::default();
        plan(Claim::NoName { name: &asked }, &zone, &mut budget).unwrap();
        let first = budget.hashes();
        plan(Claim::NoName { name: &asked }, &zone, &mut budget).unwrap();
        assert_eq!(budget.hashes(), first, "the second proof reads the memo");
        // A zone of other parameters empties the memo, so the names cost again. The proof of that
        // zone charges hashes of its own, so the count it leaves is the one to measure from.
        let other = rfc_5155_zone(1, 13);
        let _ = plan(Claim::NoName { name: &asked }, &other, &mut budget);
        let after_other = budget.hashes();
        plan(Claim::NoName { name: &asked }, &zone, &mut budget).unwrap();
        assert_eq!(
            budget.hashes(),
            after_other + first,
            "other parameters empty it"
        );
    }

    /// Each hash charges its iterations and one more, and a spent budget ends the proof.
    #[test]
    fn hashing_spends_the_budget() {
        let asked = name("a.c.x.w.example");
        let zone = rfc_5155_zone(1, 12);
        let mut budget = CryptoBudget::new(crate::signature::CryptoLimits {
            hashes: 13 * 3,
            ..Default::default()
        });
        let found = plan(Claim::NoName { name: &asked }, &zone, &mut budget);
        assert_eq!(
            found.unwrap_err(),
            Unproven::Budget(CryptoLimit::Hashes),
            "the proof needs more than three hashes"
        );
    }
}
