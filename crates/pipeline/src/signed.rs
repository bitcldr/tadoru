//! The answers of a signed zone to a query with DO set: each set with its signatures, and the
//! records of denial that the answer needs (RFC 4035 section 3.1, RFC 5155 section 7.2).
//!
//! An answer is made as that of an unsigned zone, and the records of DNSSEC then go into its
//! sections. An answer with a part of its proof is worse than none, because a validator reads it as
//! forged. So where a signature or a record of denial is missing, the whole answer is SERVFAIL.

use std::sync::atomic::AtomicU64;
use std::time::Instant;

use dns_proto::{Message, Name, Question, RData, Rcode, Record, RecordType, Ttl};
use metrics::counter;
use tadoru_core::hops::{HopProof, HopProofs};
use tadoru_core::{Evidence, RecordSet};
use zone::{DenialProof, Found, ProofError, Zone};

use crate::answer::Answer;
use crate::stranger::warns;
use crate::{DnsService, Policy, telemetry};

/// Why no answer with its proof can be given.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub(crate) enum NoProof {
    #[error(transparent)]
    Proof(#[from] ProofError),
    #[error("a set of the zone has no signature")]
    NoSignature,
}

impl NoProof {
    /// The label `reason` of [`telemetry::ZONE_PROOF_FAILED`].
    fn label(self) -> &'static str {
        match self {
            Self::NoSignature => "no-signature",
            Self::Proof(ProofError::NotSigned) => "not-signed",
            Self::Proof(ProofError::Outside) => "outside",
            Self::Proof(ProofError::Gap) => "gap",
            Self::Proof(ProofError::HashMet) => "hash-met",
            Self::Proof(_) => "other",
        }
    }
}

/// When the last warning of a missing proof went out, for every zone together. Each query of a
/// broken zone fails, so a line for each one lets a client fill the log.
#[derive(Debug)]
pub(crate) struct ProofWarnings {
    /// The zero of the seconds of `last`.
    epoch: Instant,
    last: AtomicU64,
}

impl Default for ProofWarnings {
    fn default() -> Self {
        Self {
            epoch: Instant::now(),
            last: AtomicU64::new(0),
        }
    }
}

impl ProofWarnings {
    /// Whether a failure at `now` writes the warning line: one a minute at most.
    fn due(&self, now: Instant) -> bool {
        let seconds = now.saturating_duration_since(self.epoch).as_secs();
        warns(&self.last, seconds)
    }
}

/// What one step of a walk in a signed zone gives.
#[expect(
    clippy::large_enum_variant,
    reason = "a box would allocate for each signed answer, and the value moves one time"
)]
pub(crate) enum Turn<'a> {
    Answer(Answer<'a>),
    /// An alias to follow, which is in the answer already with its signatures.
    Alias(Name<'static>),
}

impl DnsService {
    /// The signed step of `zone`, a signed zone, for `name`: the answer with its signatures and its
    /// proof, the next name of an alias, or the SERVFAIL of a proof that it cannot give. `None`
    /// where the caller makes the answer as for an unsigned zone.
    ///
    /// `aliases` led to `name`, and an answer takes them. `hops` gets the proof of an alias that a
    /// wildcard made. `refers` says whether a delegation gets a referral rather than recursion.
    /// `expire` is the EDNS EXPIRE of the answer. `policy` is the one that the resolution started
    /// under.
    #[cold]
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn signed_answer<'a>(
        &self,
        request: &Message<'a>,
        zone: &Zone,
        name: &Name<'a>,
        aliases: &mut Vec<Record<'a>>,
        hops: &mut Option<Box<HopProofs>>,
        refers: bool,
        expire: Option<u32>,
        policy: &Policy,
    ) -> Option<Turn<'a>> {
        let question = &request.questions[0];
        let found = zone.look_up(name, question.qtype);
        match turn(zone, name, question.qtype, &found, aliases, hops, refers) {
            // A referral speaks for no name of the zone, so it carries no EXPIRE.
            Ok(Some(Turn::Answer(answer))) if !matches!(found, Found::Referral(_)) => {
                Some(Turn::Answer(answer.with_expire(expire)))
            }
            Ok(turn) => turn,
            Err(why) => {
                self.proof_failed(zone.id(), why.label(), &why, question, policy);
                Some(Turn::Answer(Answer {
                    unproven: true,
                    ..Answer::code(Rcode::SERVFAIL)
                }))
            }
        }
    }

    /// Count a reply of a signed zone that is SERVFAIL for want of a proof, and write the warning
    /// of it, one a minute at most.
    #[cold]
    pub(crate) fn proof_failed(
        &self,
        zone: impl std::fmt::Display,
        why: &'static str,
        error: &dyn std::fmt::Display,
        question: &Question<'_>,
        policy: &Policy,
    ) {
        counter!(telemetry::ZONE_PROOF_FAILED, "reason" => why).increment(1);
        if self.inner.proof_warnings.due(Instant::now()) {
            let reason = "a signed zone cannot prove an answer, so the query gets SERVFAIL";
            match self.names_at(policy) {
                true => {
                    tracing::warn!(%zone, name = %question.name, qtype = %question.qtype, %error, "{reason}")
                }
                false => tracing::warn!(%zone, %error, "{reason}"),
            }
        }
    }

    /// [`Self::proof_failed`] for a reply whose parts hold two versions of one set of the zone at
    /// `apex`.
    #[cold]
    pub(crate) fn two_versions(&self, apex: &Name<'_>, question: &Question<'_>, policy: &Policy) {
        // Two replies of upstreams can clash too, which is no fault of a zone here.
        let Some(zone) = policy.settings.zones.covering(apex) else {
            return;
        };
        if zone.apex() != apex || zone.signed().is_none() {
            return;
        }
        let zone = zone.id().to_string();
        let error = "two parts of the answer hold two versions of one set";
        self.proof_failed(zone, "two-versions", &error, question, policy);
    }
}

/// The step for `found` with its signatures and its proof, or `None` for a step that does not get
/// them here: an ANAME owner, and a delegation of a client that gets recursion.
fn turn<'a>(
    zone: &Zone,
    name: &Name<'_>,
    qtype: RecordType,
    found: &Found<'_>,
    aliases: &mut Vec<Record<'a>>,
    hops: &mut Option<Box<HopProofs>>,
    refers: bool,
) -> Result<Option<Turn<'a>>, NoProof> {
    let mut answer = match found {
        // No signature goes over an RRSIG set.
        Found::Data(set) if qtype == RecordType::RRSIG => {
            let mut records = std::mem::take(aliases);
            if let Some(first) = set.first() {
                all_signatures(zone, &first.name, set, &first.name, &mut records);
            }
            Answer::authoritative(records)
        }
        Found::Made(set) if qtype == RecordType::RRSIG => {
            let proof = zone.proof(name, found)?;
            let wildcard = proof.wildcard().ok_or(ProofError::Gap)?;
            let mut records = std::mem::take(aliases);
            // The order of the signatures is read at the wildcard, whose labels they count.
            if let (Some(first), Found::Data(held)) =
                (set.first(), zone.look_up(wildcard, RecordType::RRSIG))
            {
                all_signatures(zone, wildcard, held, &first.name, &mut records);
            }
            let mut answer = Answer::authoritative(records);
            append(zone, &mut answer.authorities, &proof)?;
            answer
        }
        Found::Data(set) => {
            let Some(first) = set.first() else {
                return Ok(None);
            };
            let mut records = std::mem::take(aliases);
            match qtype {
                // Each set of the name, and the NSEC record of this owner, which a zone with NSEC3
                // does not have.
                RecordType::ANY => {
                    for of_type in runs(set, Record::record_type) {
                        let rtype = of_type[0].record_type();
                        let signatures = signatures(zone, &first.name, rtype)?;
                        records.extend(
                            of_type
                                .iter()
                                .chain(usable_first(zone, signatures))
                                .cloned(),
                        );
                    }
                    if let Found::Data(nsec) = zone.look_up(&first.name, RecordType::NSEC) {
                        let signatures = signatures(zone, &first.name, RecordType::NSEC)?;
                        let from = records.len();
                        records.extend(nsec.iter().chain(usable_first(zone, signatures)).cloned());
                        live_for(&mut records[from..], zone.denial_set_ttl(nsec, signatures));
                    }
                }
                _ => {
                    let signatures = signatures(zone, &first.name, qtype)?;
                    let from = records.len();
                    records.extend(set.iter().chain(usable_first(zone, signatures)).cloned());
                    if qtype == RecordType::NSEC {
                        live_for(&mut records[from..], zone.denial_set_ttl(set, signatures));
                    }
                }
            }
            Answer::authoritative(records).with_addresses_in(zone)
        }
        // The set goes out at the name that was asked for, and its signature stands at the
        // wildcard. The signature takes the owner of the set, and its Labels field tells a
        // validator that a wildcard made the set (RFC 4035 section 5.3.2).
        Found::Made(set) => {
            let Some(first) = set.first() else {
                return Ok(None);
            };
            let proof = zone.proof(name, found)?;
            let wildcard = proof.wildcard().ok_or(ProofError::Gap)?;
            let mut records = std::mem::take(aliases);
            for of_type in runs(set, Record::record_type) {
                let rtype = of_type[0].record_type();
                let signatures = signatures(zone, wildcard, rtype)?;
                records.extend(of_type.iter().cloned());
                let made = renamed(usable_first(zone, signatures), &first.name);
                records.extend(made.map(|mut signature| {
                    // The zone made the NSEC set with the lifetime of a denial.
                    if rtype == RecordType::NSEC {
                        signature.ttl = first.ttl;
                    }
                    signature
                }));
            }
            let mut answer = Answer::authoritative(records).with_addresses_in(zone);
            append(zone, &mut answer.authorities, &proof)?;
            answer
        }
        Found::NoData => denied(zone, name, found, Rcode::NOERROR, aliases)?,
        Found::Missing => denied(zone, name, found, Rcode::NXDOMAIN, aliases)?,
        Found::Referral(_) if !refers => return Ok(None),
        // The NS set of the delegation and its glue have no signature, because the zone below
        // speaks for them (RFC 4035 section 2.2).
        Found::Referral(cut) => {
            let proof = zone.proof(name, found)?;
            let mut added = Vec::new();
            if !cut.ds().is_empty() {
                let signatures = signatures(zone, cut.name(), RecordType::DS)?;
                added.extend(
                    cut.ds()
                        .iter()
                        .chain(usable_first(zone, signatures))
                        .cloned(),
                );
            }
            append(zone, &mut added, &proof)?;
            let mut answer = Answer::referral(zone, cut, std::mem::take(aliases));
            answer.authorities.extend(added);
            answer
        }
        Found::Alias(alias) => {
            let RData::Cname(target) = &alias.rdata else {
                return Ok(None);
            };
            let signatures = signatures(zone, &alias.name, RecordType::CNAME)?;
            aliases.push((*alias).clone());
            aliases.extend(usable_first(zone, signatures).cloned());
            return Ok(Some(Turn::Alias(target.clone())));
        }
        Found::MadeAlias(alias) => {
            let RData::Cname(target) = &alias.rdata else {
                return Ok(None);
            };
            let proof = zone.proof(name, found)?;
            let wildcard = proof.wildcard().ok_or(ProofError::Gap)?;
            let signatures = signatures(zone, wildcard, RecordType::CNAME)?;
            hops.get_or_insert_default().push(HopProof {
                owner: alias.name.clone(),
                class: alias.class,
                covered: RecordType::CNAME,
                judged: false,
                sets: evidence(zone, &proof)?,
                read: Instant::now(),
            });
            aliases.push(alias.clone());
            aliases.extend(renamed(usable_first(zone, signatures), &alias.name));
            return Ok(Some(Turn::Alias(target.clone())));
        }
        // The alias that a DNAME makes takes no signature: that of the DNAME stands for it (RFC
        // 6672 section 5.3.1). A chain can use one DNAME two times, and its set goes in one time.
        Found::Rewritten { dname, alias } => {
            let RData::Cname(target) = &alias.rdata else {
                return Ok(None);
            };
            push_dname(zone, dname, aliases)?;
            aliases.push(alias.clone());
            if qtype != RecordType::CNAME {
                return Ok(Some(Turn::Alias(target.clone())));
            }
            Answer::authoritative(std::mem::take(aliases))
        }
        Found::TooLong(dname) => {
            push_dname(zone, dname, aliases)?;
            Answer {
                rcode: Rcode::YXDOMAIN,
                ..Answer::authoritative(std::mem::take(aliases))
            }
        }
        Found::Flattened { .. } => return Ok(None),
    };
    sign_additionals(&mut answer, zone);
    Ok(Some(Turn::Answer(answer)))
}

/// The runs of `set` whose records have one `key`, which reads each record two times at most. A
/// zone holds each set of a name in one run.
fn runs<T, K: PartialEq>(set: &[T], key: impl Fn(&T) -> K) -> impl Iterator<Item = &[T]> {
    set.chunk_by(move |one, next| key(one) == key(next))
}

/// Each record of `signatures` with `owner` as its owner.
fn renamed<'s, 'a: 's>(
    signatures: impl Iterator<Item = &'s Record<'static>> + 's,
    owner: &'s Name<'static>,
) -> impl Iterator<Item = Record<'a>> + 's {
    signatures.map(|signature| {
        let mut signature: Record<'a> = signature.clone();
        signature.name = owner.clone();
        signature
    })
}

/// Put `dname` with its signatures behind `aliases`, where they do not hold it.
fn push_dname<'a>(
    zone: &Zone,
    dname: &Record<'static>,
    aliases: &mut Vec<Record<'a>>,
) -> Result<(), NoProof> {
    if aliases.contains(dname) {
        return Ok(());
    }
    let signatures = signatures(zone, &dname.name, RecordType::DNAME)?;
    aliases.push(dname.clone());
    aliases.extend(usable_first(zone, signatures).cloned());
    Ok(())
}

/// Put behind `records` the signatures of `set`, the RRSIG records of `zone` at `owner`, at the
/// name `at`: those over each type as `usable_first` orders them, and those over the NSEC set for
/// the lifetime that a denial has.
fn all_signatures<'a>(
    zone: &Zone,
    owner: &Name<'_>,
    set: &[Record<'static>],
    at: &Name<'static>,
    records: &mut Vec<Record<'a>>,
) {
    let covered = |record: &Record<'static>| match &record.rdata {
        RData::Rrsig(rrsig) => Some(rrsig.type_covered()),
        _ => None,
    };
    for of_type in runs(set, covered) {
        let from = records.len();
        records.extend(renamed(usable_first(zone, of_type), at));
        if covered(&of_type[0]) == Some(RecordType::NSEC)
            && let Found::Data(nsec) = zone.look_up(owner, RecordType::NSEC)
        {
            live_for(&mut records[from..], zone.denial_set_ttl(nsec, of_type));
        }
    }
}

/// The sets of `proof` as evidence, with the lifetime that a denial of `zone` has.
fn evidence(zone: &Zone, proof: &DenialProof<'_>) -> Result<Evidence, NoProof> {
    let sets = proof
        .records()
        .map(|proven| {
            let mut record = proven.record.clone();
            record.ttl =
                zone.denial_set_ttl(std::slice::from_ref(proven.record), proven.signatures);
            let signatures = usable_first(zone, proven.signatures).cloned().collect();
            RecordSet::new(vec![record])
                .filter(|_| !proven.signatures.is_empty())
                .and_then(|set| set.with_signatures(signatures))
        })
        .collect::<Option<Vec<_>>>();
    sets.and_then(|sets| Evidence::new(sets, Vec::new()))
        .ok_or(NoProof::NoSignature)
}

/// Put behind each set of the additional section that `zone` holds with authority its signatures. A
/// set that has none goes out alone: glue below a cut, and a set that nobody signed.
fn sign_additionals(answer: &mut Answer<'_>, zone: &Zone) {
    let section = &mut answer.additionals;
    let mut at = 0;
    while let Some(first) = section.get(at) {
        let (owner, rtype) = (&first.name, first.record_type());
        let end = at
            + section[at..]
                .iter()
                .take_while(|next| next.name == *owner && next.record_type() == rtype)
                .count();
        // The signatures, and for a set that a wildcard made the owner that they take.
        let (signatures, owner) = match zone.look_up(owner, rtype) {
            Found::Data(_) => (zone.signatures(owner, rtype), None),
            Found::Made(_) => match zone.synthesis_source(owner) {
                Some(source) => (
                    zone.signatures(&source, rtype),
                    Some(owner.clone().into_owned()),
                ),
                None => (Default::default(), None),
            },
            _ => (Default::default(), None),
        };
        at = end + signatures.len();
        let placed = |signature: &Record<'static>| {
            let mut signature = signature.clone();
            if let Some(owner) = &owner {
                signature.name = owner.clone();
            }
            signature
        };
        // The order matters for a copy alone. A splice of a known length takes no buffer beside
        // the section.
        match zone.is_copy() {
            true => {
                section.splice(end..end, usable_first(zone, signatures).map(placed));
            }
            false => {
                section.splice(end..end, signatures.iter().map(placed));
            }
        }
    }
}

/// The denial `rcode` of `name`: the SOA with its signatures, and then the proof.
fn denied<'a>(
    zone: &Zone,
    name: &Name<'_>,
    found: &Found<'_>,
    rcode: Rcode,
    aliases: &mut Vec<Record<'a>>,
) -> Result<Answer<'a>, NoProof> {
    let proof = zone.proof(name, found)?;
    let signatures = signatures(zone, zone.apex(), RecordType::SOA)?;
    let mut answer = Answer::denied_locally(rcode, zone, std::mem::take(aliases));
    // The SOA of a denial can have a shorter lifetime than the one that was signed, and a signature
    // has the lifetime of its set (RFC 4034 section 3). Its Original TTL stays.
    let ttl = answer.authorities.iter().map(|soa| soa.ttl).min();
    answer
        .authorities
        .extend(usable_first(zone, signatures).map(|signature| {
            let mut signature = signature.clone();
            signature.ttl = ttl.unwrap_or(signature.ttl);
            signature
        }));
    append(zone, &mut answer.authorities, &proof)?;
    Ok(answer)
}

/// Give each of `records` the lifetime `ttl`.
fn live_for(records: &mut [Record<'_>], ttl: Ttl) {
    for record in records {
        record.ttl = ttl;
    }
}

/// Give the NSEC set `records` of `zone`, the answer to a question for that type with DO clear, the
/// lifetime of a denial (RFC 9077 section 3).
#[cold]
pub(crate) fn lower_nsec(zone: &Zone, records: &mut [Record<'_>]) {
    let Some(first) = records.first() else {
        return;
    };
    let signatures = zone.signatures(&first.name, RecordType::NSEC);
    let ttl = zone.denial_set_ttl(records, signatures);
    live_for(records, ttl);
}

/// Put each record of `proof` in `section`, with its signatures behind it, for the lifetime that a
/// denial of `zone` has.
fn append<'a>(
    zone: &Zone,
    section: &mut Vec<Record<'a>>,
    proof: &DenialProof<'_>,
) -> Result<(), NoProof> {
    for proven in proof.records() {
        if proven.signatures.is_empty() {
            return Err(NoProof::NoSignature);
        }
        let set = std::slice::from_ref(proven.record);
        let first = section.len();
        section.extend(
            set.iter()
                .chain(usable_first(zone, proven.signatures))
                .cloned(),
        );
        live_for(
            &mut section[first..],
            zone.denial_set_ttl(set, proven.signatures),
        );
    }
    Ok(())
}

/// `signatures`, those over one set of `zone`, with the ones that a validator can use first. The primary
/// of a copy can send one of another signer beside them, and a validator can take the zone of a denial
/// from the first signature that it finds. The order in a set says nothing, so no other reader sees a
/// difference (RFC 2181 section 5).
fn usable_first<'z, 'a>(
    zone: &Zone,
    signatures: &'z [Record<'a>],
) -> impl Iterator<Item = &'z Record<'a>> {
    let first = |record: &Record<'_>| !zone.is_copy() || zone.is_usable(record);
    let rest = signatures.iter().filter(move |record| !first(record));
    signatures
        .iter()
        .filter(move |record| first(record))
        .chain(rest)
}

/// The signatures over the set of `covered` at `owner`, at least one. A copy sends a set with no
/// signature as its primary does. It holds none without a signature over its SOA record, its DS sets
/// and its chain, so no denial and no referral of it goes out in part.
fn signatures<'z>(
    zone: &'z Zone,
    owner: &Name<'_>,
    covered: RecordType,
) -> Result<&'z [Record<'static>], NoProof> {
    match zone.signatures(owner, covered) {
        [] if !zone.is_copy() => Err(NoProof::NoSignature),
        signatures => Ok(signatures),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests;
