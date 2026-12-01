//! What the walk makes of one step to judge it: the chase of an answer, a denial or the aliases of
//! a reply, with the zone that spoke, and what a verdict says about the reply it judged.

use dns_proto::{Message, Name, Question, Record, Ttl};
use tadoru_core::Validation;

use super::{Resolved, reply_of};
use crate::chase::{Chase, Speaker, Verdict};
use crate::request::Request;
use crate::step::{Denial, Step};

/// The chase of one step the walk took, from the zone `zone`, or `None` for a step that carries no
/// answer: a referral, or a reply that said nothing.
pub(super) fn chase_of_step(
    step: &Step,
    asked: &Question<'_>,
    zone: &Name<'static>,
) -> Option<Chase> {
    match step {
        Step::Answered { records, evidence } => {
            let request = Request::new(asked.clone());
            let resolved = Resolved::Answer {
                records: records.clone(),
                zone: zone.clone(),
                evidence: evidence.clone(),
            };
            let reply = reply_of(&request, resolved);
            Some(Chase::new(&reply, asked, Speaker::Zone(zone.clone())))
        }
        Step::Denied { denial, records } => Some(chase_of_denial(asked, denial, records, zone)),
        Step::Restart {
            records, evidence, ..
        } => Some(chase_of_sets(records, Some(evidence), zone)),
        Step::TooLong { records } => Some(chase_of_sets(records, None, zone)),
        Step::Referred(_) | Step::StopShortening(_) | Step::Useless(_) => None,
    }
}

/// The reply that `step` makes, an answer or a denial from `zone`, for a caller that judges it
/// itself. `None` for every other step.
pub(super) fn reply_of_step(
    request: &Request<'_>,
    step: Step,
    zone: &Name<'static>,
) -> Option<Message<'static>> {
    let resolved = match step {
        Step::Answered { records, evidence } => Resolved::Answer {
            records,
            zone: zone.clone(),
            evidence,
        },
        Step::Denied { denial, records } => Resolved::Denial { denial, records },
        Step::Restart { .. }
        | Step::TooLong { .. }
        | Step::Referred(_)
        | Step::StopShortening(_)
        | Step::Useless(_) => return None,
    };
    Some(reply_of(request, resolved))
}

/// Whether a verdict is Bogus because its reply lacks records: the signatures of a set, or the
/// NSEC and NSEC3 records that prove a denial. Another server of the zone can hold them.
pub(super) fn lacks_records(verdict: &Verdict) -> bool {
    matches!(
        verdict.validation,
        Validation::Bogus(tadoru_core::Fault::RrsigsMissing | tadoru_core::Fault::NsecMissing)
    )
}

/// The least TTL a verdict allows, where any of its sets has one: the Secure ones, and those that
/// an opt-out proof made Insecure.
pub(super) fn least_ttl(verdict: &Verdict) -> Option<Ttl> {
    verdict.sets.iter().filter_map(|judged| judged.ttl).min()
}

/// What one step adds to the client's answer.
pub(super) fn step_records(step: &Step) -> &[Record<'static>] {
    match step {
        Step::Answered { records, .. }
        | Step::Denied { records, .. }
        | Step::Restart { records, .. }
        | Step::TooLong { records } => records,
        Step::Referred(_) | Step::StopShortening(_) | Step::Useless(_) => &[],
    }
}

/// The chase of a denial from `zone`, with the aliases of its reply.
pub(super) fn chase_of_denial(
    asked: &Question<'_>,
    denial: &Denial,
    records: &[Record<'static>],
    zone: &Name<'static>,
) -> Chase {
    let request = Request::new(asked.clone());
    let resolved = Resolved::Denial {
        denial: denial.clone(),
        records: records.to_vec(),
    };
    let reply = reply_of(&request, resolved);
    Chase::new(&reply, asked, Speaker::Zone(zone.clone()))
}

/// The chase of the aliases of one reply from `zone`, whose answer comes from elsewhere.
pub(super) fn chase_of_sets(
    records: &[Record<'static>],
    evidence: Option<&tadoru_core::Evidence>,
    zone: &Name<'static>,
) -> Chase {
    let evidence = evidence.cloned().unwrap_or_default();
    Chase::sets(records, evidence, Speaker::Zone(zone.clone()))
}
