//! The answers of a signed zone to a query with DO set: each set with its signatures, and the
//! records of denial that the answer needs (RFC 4035 section 3.1, RFC 5155 section 7.2).
//!
//! An answer is made as that of an unsigned zone, and the records of DNSSEC then go into its
//! sections. An answer with a part of its proof is worse than none, because a validator reads it as
//! forged. So where a signature or a record of denial is missing, the whole answer is SERVFAIL.

use std::sync::atomic::AtomicU64;
use std::time::Instant;

use dns_proto::{Message, Name, Rcode, Record, RecordType};
use metrics::counter;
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

impl DnsService {
    /// The signed answer of `zone`, a signed zone, for `name`, or the SERVFAIL of a proof that it
    /// cannot give. `None` where the caller makes the answer as for an unsigned zone.
    ///
    /// `aliases` led to `name`, and an answer takes them. `refers` says whether a delegation gets a
    /// referral rather than recursion. `expire` is the EDNS EXPIRE of the answer. `policy` is the one
    /// that the resolution started under.
    #[cold]
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn signed_answer<'a>(
        &self,
        request: &Message<'a>,
        zone: &Zone,
        name: &Name<'a>,
        aliases: &mut Vec<Record<'a>>,
        refers: bool,
        expire: Option<u32>,
        policy: &Policy,
    ) -> Option<Answer<'a>> {
        let question = &request.questions[0];
        let found = zone.look_up(name, question.qtype);
        match answer(zone, name, question.qtype, &found, aliases, refers) {
            // A referral speaks for no name of the zone, so it carries no EXPIRE.
            Ok(Some(answer)) if matches!(found, Found::Referral(_)) => Some(answer),
            Ok(answer) => answer.map(|answer| answer.with_expire(expire)),
            Err(why) => {
                counter!(telemetry::ZONE_PROOF_FAILED, "reason" => why.label()).increment(1);
                if self.inner.proof_warnings.due(Instant::now()) {
                    let zone = zone.id();
                    let reason = "a signed zone cannot prove an answer, so the query gets SERVFAIL";
                    match self.names_at(policy) {
                        true => {
                            tracing::warn!(%zone, name = %question.name, qtype = %question.qtype, error = %why, "{reason}")
                        }
                        false => tracing::warn!(%zone, error = %why, "{reason}"),
                    }
                }
                Some(Answer {
                    unproven: true,
                    ..Answer::code(Rcode::SERVFAIL)
                })
            }
        }
    }
}

/// The answer for `found` with its signatures and its proof, or `None` for an answer that does not
/// get them here: an alias, a delegation of a client that gets recursion, a positive answer to ANY
/// or any answer to it behind an alias, and a question for the type RRSIG.
fn answer<'a>(
    zone: &Zone,
    name: &Name<'_>,
    qtype: RecordType,
    found: &Found<'_>,
    aliases: &mut Vec<Record<'a>>,
    refers: bool,
) -> Result<Option<Answer<'a>>, NoProof> {
    if qtype == RecordType::ANY && !aliases.is_empty() {
        return Ok(None);
    }
    let answer = match found {
        Found::Data(_) | Found::Made(_) if qtype == RecordType::ANY => return Ok(None),
        Found::Data(set) => {
            let Some(first) = set.first() else {
                return Ok(None);
            };
            let signatures = signatures(zone, &first.name, qtype)?;
            let mut records = std::mem::take(aliases);
            records.extend(set.iter().chain(signatures).cloned());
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
            let signatures = signatures(zone, wildcard, qtype)?;
            let mut records = std::mem::take(aliases);
            records.extend(set.iter().cloned());
            records.extend(signatures.iter().map(|signature| {
                let mut signature = signature.clone();
                signature.name = first.name.clone();
                signature
            }));
            let mut answer = Answer::authoritative(records).with_addresses_in(zone);
            append(&mut answer.authorities, &proof)?;
            answer
        }
        // The bitmap of the denial says that the name has signatures.
        Found::NoData if qtype == RecordType::RRSIG => return Ok(None),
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
                added.extend(cut.ds().iter().chain(signatures).cloned());
            }
            append(&mut added, &proof)?;
            let mut answer = Answer::referral(zone, cut, std::mem::take(aliases));
            answer.authorities.extend(added);
            answer
        }
        Found::Alias(_)
        | Found::MadeAlias(_)
        | Found::Rewritten { .. }
        | Found::TooLong(_)
        | Found::Flattened { .. } => return Ok(None),
    };
    Ok(Some(answer))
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
        .extend(signatures.iter().map(|signature| {
            let mut signature = signature.clone();
            signature.ttl = ttl.unwrap_or(signature.ttl);
            signature
        }));
    append(&mut answer.authorities, &proof)?;
    Ok(answer)
}

/// Put each record of `proof` in `section`, with its signatures behind it.
fn append<'a>(section: &mut Vec<Record<'a>>, proof: &DenialProof<'_>) -> Result<(), NoProof> {
    for proven in proof.records() {
        if proven.signatures.is_empty() {
            return Err(NoProof::NoSignature);
        }
        section.push(proven.record.clone());
        section.extend(proven.signatures.iter().cloned());
    }
    Ok(())
}

/// The signatures over the set of `covered` at `owner`, at least one.
fn signatures<'z>(
    zone: &'z Zone,
    owner: &Name<'_>,
    covered: RecordType,
) -> Result<&'z [Record<'static>], NoProof> {
    match zone.signatures(owner, covered) {
        [] => Err(NoProof::NoSignature),
        signatures => Ok(signatures),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests;
