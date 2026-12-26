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

/// The `record` label of `dns_dnssec_proofs_total`: the records that `zone`, the zone of the proof,
/// gave.
/// [`plan`] reads NSEC where the zone gave it, and NSEC3 only where it did not. `none` where the
/// zone gave neither.
pub fn record(zone: &Name<'_>, evidence: &Evidence) -> &'static str {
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
    /// A signer of every set of `uses`, whose keys check them.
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

    /// Whether the chain has more iterations than this build computes. The set of such a plan
    /// proves nothing about the claim: it is there for its signature alone.
    pub(crate) fn over_limit(&self) -> bool {
        matches!(self.reach, Reach::Iterations(_))
    }

    /// The zone whose keys check the plan: a signer of every set it uses.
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
///
/// A set with signatures of several signers gives one of them at most, by [`likely_signer`]. The
/// choice proves nothing: the keys of the zone still have to verify each set that the plan uses.
/// Where the keys that must verify the proof are known, [`plan_in`] takes their zone instead.
pub fn proof_zone<'e>(claim: &Claim<'_>, evidence: &'e Evidence) -> Option<&'e Name<'static>> {
    let name = claim.name();
    // The root has no parent, so the root zone itself answers for DS at the root.
    let parent_side = claim.proved_by_the_parent() && !name.is_root();
    let speaks = |signer: &Name<'_>| match parent_side {
        true => name != signer && name.is_subdomain_of(signer),
        false => name.is_subdomain_of(signer),
    };
    // Each signature over the SOA has the owner of the SOA, which is the apex of its zone.
    let apex = evidence.soa_signatures().first().map(|record| &record.name);
    evidence
        .sets()
        .iter()
        .filter_map(|set| likely_signer(set, apex, speaks))
        .max_by_key(|signer| signer.label_count())
}

/// The signer that most likely made `set`, out of the ones that `speaks` allows. Anybody can put a
/// signature in front of the real one or after it, so the place of a signature says nothing.
///
/// Where the set has several signers, only one that the shape of the record fits counts ([`fits`]),
/// so the set can give none. Of several that fit, the owner of the SOA of the reply comes first, then
/// the longest name.
fn likely_signer<'e>(
    set: &'e RecordSet,
    apex: Option<&Name<'_>>,
    speaks: impl Fn(&Name<'_>) -> bool,
) -> Option<&'e Name<'static>> {
    likely_of(signers_of(set), apex, speaks, |signer| fits(set, signer))
}

/// [`likely_signer`] over the signers of a set, where `fits` says if its record fits one. It reads
/// the signers twice, however many they are, because no budget counts this work.
fn likely_of<'e>(
    signers: impl Iterator<Item = &'e Name<'static>> + Clone,
    apex: Option<&Name<'_>>,
    speaks: impl Fn(&Name<'_>) -> bool,
    fits: impl Fn(&Name<'_>) -> bool,
) -> Option<&'e Name<'static>> {
    let several = are_several(signers.clone());
    signers
        .filter(|signer| speaks(signer) && (!several || fits(signer)))
        .max_by_key(|signer| (apex == Some(*signer), signer.label_count()))
}

/// The zone that each signature over `set` names.
fn signers_of(set: &RecordSet) -> impl Iterator<Item = &Name<'static>> + Clone {
    set.signatures().iter().map(|rrsig| rrsig.signer_name())
}

/// Whether `signers` name more than one zone. One of them is then foreign to the set, and the shape
/// of the record says which zones it can be of. The only signer of a set is taken as it is, and the
/// keys of its zone judge it.
fn are_several<'e>(mut signers: impl Iterator<Item = &'e Name<'static>>) -> bool {
    let first = signers.next();
    signers.any(|signer| Some(signer) != first)
}

/// Whether the denial record of `set` can be one of `zone`. The owner of an NSEC3 is one label below
/// its zone (RFC 5155 section 3). An NSEC has its owner and its next name inside the zone, and its
/// SOA bit is set at the apex and nowhere else.
fn fits(set: &RecordSet, zone: &Name<'_>) -> bool {
    match set.rdata().first() {
        Some(RData::Nsec(nsec)) => {
            set.name().is_subdomain_of(zone)
                && nsec.next_domain_name.is_subdomain_of(zone)
                && nsec.type_bit_maps.contains(RecordType::SOA) == (set.name() == zone)
        }
        Some(RData::Nsec3(_)) => set.name().parent().is_some_and(|parent| parent == *zone),
        _ => false,
    }
}

/// Which sets would prove `claim`. No signature is checked here.
///
/// One zone per proof, the one of [`proof_zone`]. The sets of that zone are read: the ones with a
/// signature of it, wherever it stands among the others, that can be of the zone. The rest are
/// ignored, so a reply that mixes the parent's records with the child's cannot build a proof out of
/// both halves. A set with no signature has no signer, and it proves nothing.
pub fn plan<'e>(
    claim: Claim<'_>,
    evidence: &'e Evidence,
    budget: &mut CryptoBudget,
) -> Result<Plan<'e>, Unproven> {
    let zone = proof_zone(&claim, evidence).ok_or(Unproven::Missing)?;
    plan_in(zone, claim, evidence, budget)
}

/// [`plan`] in `zone`, whose keys will check the proof, whatever other signers the evidence names.
/// The proof of a wildcard answer is one of the zone that signed the answer, so no signature on the
/// evidence picks another zone for it.
pub fn plan_in<'e>(
    zone: &Name<'static>,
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

/// The sets of the evidence that a proof in `zone` reads: each has a signature that names the zone,
/// and where it has several signers, its record fits the zone ([`fits`]). A set of another zone with
/// a foreign signature that names this one stays out, so it hides no record of this zone. The
/// signatures of other signers cost no crypto call, because the check passes over them.
///
/// A denial set holds one record. Two at one owner are ambiguous: the signature covers the set in
/// canonical order, and which record a reader takes first is the order of the reply.
fn zone_group<'e>(zone: &Name<'_>, evidence: &'e Evidence) -> Vec<&'e RecordSet> {
    evidence
        .sets()
        .iter()
        .filter(|set| {
            signers_of(set).any(|signer| signer == zone)
                && (!are_several(signers_of(set)) || fits(set, zone))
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
mod signer_tests;
#[cfg(test)]
pub(crate) mod tests;
