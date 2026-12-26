//! What the parent of a zone proves about its DS set.
//!
//! A copy of a zone that another server signs is checked with the keys that its parent names. So
//! the answer here is evidence and no guess: it says who gave it, which zone decided it, and until
//! when it holds. Each doubt is a [`ParentUnknown`], never "no DS set".

use std::fmt::Display;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};

use dns_proto::{Class, Message, Name, Question, RData, Rcode, Record, RecordType};
use resolver::zonemd::{ApexSets, ApexTrust, ZonemdDistrust, ZonemdTrust};
use resolver::{CryptoBudget, CryptoLimits, Request, Wall};
use tadoru_core::{RecordSet, Unsigned, Validation};

use super::Unjudged;

use crate::policy::Policy;
use crate::route::{ProbeTrust, RouteWalk};
use crate::stop::{self, Clock};
use crate::{DnsService, background_places};

/// How long the DS set of a parent that this server holds as primary is evidence. Such a zone has
/// no deadline of its own, and [`DnsService::parent_stands`] sees each change of it.
const HELD_FOR: Duration = Duration::from_secs(3_600);

/// The proved answer of a parent.
#[derive(Debug)]
pub struct ParentDs {
    pub answer: ParentAnswer,
    /// The zone that decided the answer, above the child: its keys checked the records, its proved
    /// state is that of the child, or this server holds it with the cut.
    pub zone: Name<'static>,
    /// When the proof ends. The answer is no evidence after it.
    pub until: Instant,
    pub given_by: ParentRoute,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ParentAnswer {
    /// The DS set, in which one record at least has an algorithm and a digest that this server
    /// supports.
    Ds(RecordSet),
    NoDs(NoDs),
}

/// Why a child is unsigned for a validator.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NoDs {
    /// The parent denies the DS set with a proof.
    Denied,
    /// The parent has a DS set, and this server supports no record of it.
    Unsupported,
    /// A zone at or above the parent is unsigned itself, for this reason.
    Unsigned(Unsigned),
    /// The parent, which this server holds, has a cut at the child with no DS record.
    HeldCut,
}

/// Who gave an answer, as [`DnsService::parent_stands`] compares it. It holds the policy that the
/// question started under, so no store and no zone of it goes while the two are compared.
#[derive(Debug)]
pub struct ParentRoute {
    policy: Arc<Policy>,
    by: Giver,
}

#[derive(Debug)]
enum Giver {
    /// This server holds the parent.
    Held,
    /// The parent was asked by this route, and judged with this trust.
    Asked(ProbeTrust),
}

impl ParentDs {
    /// What the DS set of the parent proves about the apex of a copy, whose sets are `sets`, at
    /// `wall`. `None` where the parent proved that the child is unsigned for a validator, so its
    /// copy proves nothing by DNSSEC. It verifies signatures, so it runs on a blocking thread.
    ///
    /// # Errors
    ///
    /// [`ZonemdDistrust`] where the copy does not prove its ZONEMD, or that it has none.
    pub fn authenticate(
        &self,
        sets: &ApexSets<'_>,
        wall: SystemTime,
    ) -> Option<Result<ZonemdTrust, ZonemdDistrust>> {
        let ParentAnswer::Ds(ds) = &self.answer else {
            return None;
        };
        // An answer comes only from a policy that validates. One of another policy has no clock to
        // judge a signature at.
        let Some(validator) = &self.given_by.policy.settings.dnssec else {
            return Some(Err(ZonemdDistrust::Clock));
        };
        let clock = validator.clock.clock(wall, Instant::now());
        let mut budget = CryptoBudget::uncounted(CryptoLimits::default());
        Some(resolver::zonemd::authenticate_apex(
            sets,
            ApexTrust::Ds(ds),
            Wall::of(clock, wall, false),
            validator.support,
            &mut budget,
        ))
    }
}

/// Why nothing is known of the DS set of a child.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ParentUnknown {
    /// The configuration validates nothing.
    ValidationOff,
    /// The server had no place left for work of its own.
    NoPlace,
    /// The route of the question has nobody to ask, or the child is the root.
    NoRoute,
    /// A zone of this server answers the question, and it holds no cut at the child.
    Local,
    /// This server holds the parent, which is stopped, expired or not loaded.
    HeldStopped,
    /// This server holds a zone above the child, and no such zone has a cut exactly there.
    HeldNoCut,
    /// This server holds the parent as a copy, and nothing authenticated the cut.
    HeldUnproved,
    /// No server gave a reply that can be judged.
    NoReply,
    /// The deadline passed.
    Late,
    /// The reply is no plain DS set of the child and no plain denial of it.
    Shape,
    /// The zone that decided the reply is not above the child.
    Signer,
    /// The reply has this state, which proves neither a DS set nor its absence.
    State(Validation),
}

impl Display for ParentUnknown {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        out.write_str(match self {
            Self::ValidationOff => "DNSSEC validation is off",
            Self::NoPlace => "the server has no place left for work of its own",
            Self::NoRoute => "the route to the parent has no server to ask",
            Self::Local => "a zone of this server covers the name and has no cut there",
            Self::HeldStopped => "the parent zone on this server does not answer now",
            Self::HeldNoCut => "the zone above it on this server has no delegation exactly there",
            Self::HeldUnproved => "the parent zone on this server is a copy that no proof covers",
            Self::NoReply => "no server gave a reply that can be judged",
            Self::Late => "the parent did not answer in time",
            Self::Shape => "the reply is no DS set of the zone and no denial of it",
            Self::Signer => "the reply is not signed by a zone above it",
            Self::State(state) => return write!(out, "the reply is {state:?}"),
        })
    }
}

impl DnsService {
    /// What the parent of the zone `apex` proves about its DS set, for the check of a copy. A zone
    /// that this server holds above the child comes first. Else the DS question goes out as a chain
    /// question does, and this server judges the reply, with every negative trust anchor ignored.
    ///
    /// It is background work: it takes one place under half the cap, and gives up where it finds
    /// none. The question, each chain question and each signature check end at `deadline`. One
    /// chase asks at most [`resolver::MOST_QUESTIONS`] chain questions and spends one crypto
    /// budget. No answer goes to the answer cache or comes from it. A zone that this server holds is
    /// read in memory and asks nobody, so its answer takes no place and has no deadline.
    ///
    /// # Errors
    ///
    /// [`ParentUnknown`] for each result that is no proof.
    pub async fn parent_ds(
        &self,
        apex: &Name<'static>,
        deadline: tokio::time::Instant,
    ) -> Result<ParentDs, ParentUnknown> {
        let policy = self.inner.policy.load_full();
        if policy.settings.dnssec.is_none() {
            return Err(ParentUnknown::ValidationOff);
        }
        let clock = Clock::for_work();
        if let Some(held) = held(&policy, apex, &clock) {
            let (answer, zone) = held?;
            return Ok(ParentDs {
                answer,
                zone,
                until: Instant::now() + HELD_FOR,
                given_by: ParentRoute {
                    policy: Arc::clone(&policy),
                    by: Giver::Held,
                },
            });
        }
        let question = ds_question(apex)?;
        let (route, validator, trust) = policy.parent_route(&question, &clock)?;
        let places = background_places(&policy.settings);
        let _running = self
            .inner
            .capacity
            .start(places)
            .ok_or(ParentUnknown::NoPlace)?;
        let seen = (self.inner.flushes.seen(), &self.inner.flushes);
        let mut validator = validator.ignoring_negative_anchors();
        // The links of a stub that validates nothing are of a private zone, so they stay out of the
        // store that the other names read.
        if let (None, Some(RouteWalk::Stub(_))) = (&route.validator, &route.walk) {
            let chain = resolver::Chain::new(resolver::Chain::FORWARD_BYTES);
            validator.chain = Arc::new(chain);
        }
        let validator = Arc::new(validator);
        let offer = resolver::Offer::default().unwaited();
        let mut path = resolver::Path::off();
        // Before the reply, so no delay on the way makes a TTL longer.
        let asked = Instant::now();
        let (reply, copy) = route
            .ask_unjudged_tagged(&question, deadline, &offer, &mut path)
            .await
            .map_err(unjudged)?;
        let ds = ds_of(&reply, apex)?;
        let request = Request {
            dnssec_ok: true,
            ..Request::new(question.clone())
        };
        let speaker = resolver::Speaker::Resolver;
        let verdict = route
            .chase(
                &validator,
                resolver::Chase::new(&reply, &question, speaker)
                    .with_copy(copy)
                    .with_decider(),
                &request,
                &policy,
                Some(seen),
                deadline,
                None,
                (&offer, &clock),
                &mut path,
            )
            .await
            .map_err(unjudged)?;
        let (answer, zone, until) = judged(&verdict, ds, apex, validator.support, asked)?;
        Ok(ParentDs {
            answer,
            zone,
            until,
            given_by: ParentRoute {
                policy: Arc::clone(&policy),
                by: Giver::Asked(trust),
            },
        })
    }

    /// Whether `parent`, an answer about the zone `apex`, is still evidence now: its proof did not
    /// end, and the configuration of now gets the answer from the same place with the same trust. A
    /// zone above the child that came since then takes the place of an answer from outside. It
    /// reads no network, so the load of a copy asks it under its lock.
    pub fn parent_stands(&self, apex: &Name<'static>, parent: &ParentDs) -> bool {
        if Instant::now() >= parent.until {
            return false;
        }
        let policy = self.inner.policy.load();
        let clock = Clock::for_work();
        // A DS set of two algorithms can stay the same answer where the support of one of them changed,
        // and that one can be the proof of the copy.
        let support = |policy: &Policy| {
            let validator = policy.settings.dnssec.as_ref();
            validator.map(|validator| validator.support)
        };
        let now = support(&policy);
        if now.is_none() || now != support(&parent.given_by.policy) {
            return false;
        }
        match &parent.given_by.by {
            Giver::Held => {
                let before = holder(&parent.given_by.policy, apex, &clock);
                let now = holder(&policy, apex, &clock);
                let same =
                    matches!((before, now), (Some(before), Some(now)) if std::ptr::eq(before, now));
                let answer = held(&policy, apex, &clock).and_then(Result::ok);
                same && answer.is_some_and(|(answer, _)| answer == parent.answer)
            }
            // The trust has the route of each question on the chain, so a zone of this server that
            // came above the child changes it.
            Giver::Asked(before) => ds_question(apex).is_ok_and(|question| {
                policy
                    .parent_route(&question, &clock)
                    .is_ok_and(|(_, _, now)| before.stands_in(&now))
            }),
        }
    }
}

fn ds_question(apex: &Name<'static>) -> Result<Question<'static>, ParentUnknown> {
    match apex.is_root() {
        true => Err(ParentUnknown::NoRoute),
        false => Ok(Question {
            name: apex.clone(),
            qtype: RecordType::DS,
            qclass: Class::IN,
        }),
    }
}

fn unjudged(why: Unjudged) -> ParentUnknown {
    match why {
        Unjudged::Late => ParentUnknown::Late,
        Unjudged::Unknown | Unjudged::StubExpired => ParentUnknown::NoReply,
    }
}

/// The zone of an operator above `apex` that decides its DS set: the nearest one that holds a cut
/// exactly there or that is stopped, whose files can lack such a cut. Else the nearest one.
fn holder<'p>(policy: &'p Policy, apex: &Name<'_>, clock: &Clock) -> Option<&'p zone::Zone> {
    let lowercase = dns_proto::LowercaseName::of(apex);
    let mut above = lowercase
        .suffixes()
        .skip(1)
        .filter_map(|suffix| policy.settings.zones.at_suffix(suffix))
        .filter(|zone| zone.origin() == zone::Origin::Operator)
        .peekable();
    let nearest = above.peek().copied();
    above
        .find(|zone| zone.cut_at(apex).is_some() || stop::stopped(zone, clock))
        .or(nearest)
}

/// The DS set of `apex` by the zone of this server that decides it, with the apex of that zone.
/// `None` where this server holds no zone above it.
fn held(
    policy: &Policy,
    apex: &Name<'_>,
    clock: &Clock,
) -> Option<Result<(ParentAnswer, Name<'static>), ParentUnknown>> {
    let zone = holder(policy, apex, clock)?;
    let decided = || {
        if stop::stopped(zone, clock) {
            return Err(ParentUnknown::HeldStopped);
        }
        let above = apex
            .parent()
            .and_then(|parent| zone.cut_at_or_above(&parent));
        let cut = zone
            .cut_at(apex)
            .filter(|_| above.is_none())
            .ok_or(ParentUnknown::HeldNoCut)?;
        if !cuts_are_proved(zone) {
            return Err(ParentUnknown::HeldUnproved);
        }
        let support = policy.settings.dnssec.as_ref();
        let answer = match RecordSet::new(cut.ds().to_vec()) {
            None => ParentAnswer::NoDs(NoDs::HeldCut),
            Some(ds) => supported(
                ds,
                support
                    .map(|validator| validator.support)
                    .unwrap_or_default(),
            ),
        };
        Ok((answer, zone.apex().clone()))
    };
    Some(decided())
}

/// Whether the cuts of `zone` are facts: the zone is a primary, or a copy whose digest matched a
/// ZONEMD that DNSSEC proved. Another copy holds what its primary sent.
fn cuts_are_proved(zone: &zone::Zone) -> bool {
    zone.overrides().notifiers().is_none()
        || zone
            .copy_stamp()
            .is_some_and(zone::copy::CopyStamp::authenticated)
}

/// An authenticated DS set, which leaves the child unsigned where this server supports no record of
/// it (RFC 4035 section 5.2).
fn supported(ds: RecordSet, support: resolver::Support) -> ParentAnswer {
    match support.unsupported_ds(&ds) {
        Some(_) => ParentAnswer::NoDs(NoDs::Unsupported),
        None => ParentAnswer::Ds(ds),
    }
}

/// The DS set of `apex` in `reply`, or `None` where the reply denies it. Any other reply is refused
/// before a chase reads it: an alias, a record of another owner or type, a DS set beside a denial
/// or under another code than NOERROR, and a reply with no answer and no SOA of the asked name or of
/// a zone above it, which denies nothing.
fn ds_of(
    reply: &Message<'static>,
    apex: &Name<'static>,
) -> Result<Option<RecordSet>, ParentUnknown> {
    if reply.answers.is_empty() {
        let soa = |record: &Record<'_>| {
            record.record_type() == RecordType::SOA
                && record.class == Class::IN
                && apex.is_subdomain_of(&record.name)
        };
        return match reply.rcode() {
            Rcode::NOERROR | Rcode::NXDOMAIN if reply.authorities.iter().any(soa) => Ok(None),
            Rcode::NOERROR | Rcode::NXDOMAIN => Err(ParentUnknown::Shape),
            _ => Err(ParentUnknown::NoReply),
        };
    }
    let denies = |record: &Record<'_>| {
        matches!(
            record.record_type(),
            RecordType::SOA | RecordType::NSEC | RecordType::NSEC3
        )
    };
    let signs = |record: &Record<'_>| matches!(&record.rdata, RData::Rrsig(rrsig) if rrsig.type_covered() == RecordType::DS);
    let (signatures, ds): (Vec<_>, Vec<_>) = reply.answers.iter().cloned().partition(signs);
    let plain = reply.rcode() == Rcode::NOERROR && !reply.authorities.iter().any(denies);
    RecordSet::new(ds)
        .and_then(|ds| ds.with_signatures(signatures))
        .filter(|ds| {
            plain && ds.name() == apex && ds.rtype() == RecordType::DS && ds.class() == Class::IN
        })
        .map(Some)
        .ok_or(ParentUnknown::Shape)
}

/// What `verdict` proves, with the zone that decided it and the end of the proof. `ds` is the DS
/// set of the reply that it judged, which was asked for at `asked`.
pub(crate) fn judged(
    verdict: &resolver::Verdict,
    ds: Option<RecordSet>,
    apex: &Name<'static>,
    support: resolver::Support,
    asked: Instant,
) -> Result<(ParentAnswer, Name<'static>, Instant), ParentUnknown> {
    use resolver::DecidedBy;
    let [judged] = verdict.sets.as_slice() else {
        return Err(ParentUnknown::Shape);
    };
    let ends = judged
        .ttl
        .map(|ttl| asked + Duration::from_secs(u64::from(ttl.seconds())));
    let (answer, zone, until) = match (judged.validation, judged.by.as_deref(), ds) {
        (Validation::Secure, Some(DecidedBy::Keys(zone)), Some(ds)) => {
            (supported(ds, support), zone, ends)
        }
        // An opt-out span that covers the child proves that it has no DS set (RFC 5155 section
        // 8.6).
        (
            Validation::Secure | Validation::Insecure(Unsigned::OptOut),
            Some(DecidedBy::Keys(zone)),
            None,
        ) => (ParentAnswer::NoDs(NoDs::Denied), zone, ends),
        // Each zone below an unsigned one is unsigned too, whatever the reply holds.
        (
            Validation::Insecure(
                why
                @ (Unsigned::Proved | Unsigned::OptOut | Unsigned::Algorithm | Unsigned::Digest),
            ),
            Some(DecidedBy::Zone { name, until }),
            _,
        ) => (ParentAnswer::NoDs(NoDs::Unsigned(why)), name, *until),
        (state, _, _) => return Err(ParentUnknown::State(state)),
    };
    if zone == apex || !apex.is_subdomain_of(zone) {
        return Err(ParentUnknown::Signer);
    }
    let until = until.ok_or(ParentUnknown::State(judged.validation))?;
    Ok((answer, zone.clone(), until))
}
