//! The reply: what the state of an answer lets a client read, its write, the answers of a rate
//! limit and of truncation, ANY, and the Extended DNS Errors.

use std::time::Instant;

use dns_proto::{
    Ceiling, Class, ExtendedError, InfoCode, MAX_MESSAGE_LEN, Message, Name, Padded, Padding,
    ProtoError, Question, RData, Rcode, Record, RecordType, Rewrite, Written,
};
use metrics::counter;
use query_log::Source;
use tadoru_core::Transport;
use tadoru_core::hops::{Clash, HopProofs};

use crate::answer::{Answer, Note, merged};
use crate::chase::chain_of;
use crate::context::QueryContext;
use crate::policy::Policy;
use crate::route::Route;
use crate::stop::Clock;
use crate::{Response, dnssec_ok, telemetry};
use resolver::MOST_ALIASES;

/// The client's own DNSSEC bits, read from its query. The bits of an outgoing query are this
/// server's where it validates, so these travel to the writer on their own.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Asked {
    /// DO: the client wants the DNSSEC records (RFC 3225).
    pub(crate) dnssec_ok: bool,
    /// CD: the client wants the data, even data that failed validation (RFC 4035 section 3.2.2).
    pub(crate) checking_disabled: bool,
    /// AD in a query: the client reads the AD bit of the answer (RFC 6840 section 5.7).
    pub(crate) authentic_data: bool,
}

impl Asked {
    pub(crate) fn of(query: &Message<'_>) -> Self {
        Self {
            dnssec_ok: dnssec_ok(query),
            checking_disabled: query.flags.checking_disabled(),
            authentic_data: query.flags.authentic_data(),
        }
    }
}

/// What the clock gate does to an answer it could not judge: the data for a grace name, and
/// SERVFAIL for any other.
///
/// A client with CD set asked for the data, so it gets it whatever the clock says. `Indeterminate`
/// for another reason, such as a trust point that was deleted, is not this file's: it stays the
/// data with AD clear, and the trust anchor code owns it.
fn graced(answer: &mut Answer<'_>, question: Option<&Name<'_>>, asked: Asked, policy: &Policy) {
    // A client with CD set is not validated, so the gate does not touch it and counts nothing.
    let Some(validator) = policy
        .settings
        .dnssec
        .as_ref()
        .filter(|_| !asked.checking_disabled)
    else {
        return;
    };
    // Under `assumed` the gate judges nothing, but a set that failed on its times is the failure a
    // wrong clock makes. It counts as refused, so a count that grows says the clock is the likely
    // cause. The writer makes it SERVFAIL, as it does every Bogus answer.
    let on_times = matches!(
        answer.verdict.as_ref().map(|verdict| verdict.validation),
        Some(tadoru_core::Validation::Bogus(
            tadoru_core::Fault::Expired | tadoru_core::Fault::NotYetValid
        ))
    );
    if on_times
        && validator
            .clock
            .clock(std::time::SystemTime::now(), Instant::now())
            == tadoru_core::Clock::Assumed
    {
        validator.clock.count_refused();
        counter!(telemetry::CLOCK_REFUSED).increment(1);
        return;
    }
    if !answer.verdict.as_ref().is_some_and(clock_alone) {
        return;
    }
    // The name the client asked about, which is what the grace names are matched against.
    if question.is_some_and(|name| resolver::grace_name(&validator.grace_names, name)) {
        validator.clock.count_graced();
        counter!(telemetry::CLOCK_GRACED).increment(1);
        return;
    }
    validator.clock.count_refused();
    counter!(telemetry::CLOCK_REFUSED).increment(1);
    answer.rcode = Rcode::SERVFAIL;
    answer.records = Vec::new();
    answer.authorities = Vec::new();
}

/// What a key of [`one_set_of_any`] names: the records of one type at the name, or the signatures
/// at the name that cover one type.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AnySet {
    Of(RecordType),
    SignaturesOf(RecordType),
}

/// Keep one set of the name in an answer to QTYPE ANY over plain UDP (RFC 8482 section 4.1).
///
/// The set is the smallest complete one by [`Record::wire_len`], with, where DO is set, the RRSIG
/// records at the name that cover it. The lowest type code breaks a tie. RRSIG, NSEC and NSEC3 are
/// not candidates while another set is there, and with DO clear none of them stays. A name that
/// holds only DNSSEC records keeps its smallest NSEC or NSEC3 set with its signatures, or else its
/// smallest group of signatures of one covered type, whatever DO says, so a name with data never
/// answers an empty NOERROR.
///
/// Of the other names, only a DNAME at an ancestor of the name stays, in the class of the
/// question, with its signatures where DO is set: the synthesized CNAME at the name needs it
/// (RFC 6672 section 3.2). That rule holds where the name holds no record too. The authority
/// section keeps the proof of a wildcard, the NSEC and NSEC3 records and the RRSIG records that
/// cover them, where DO is set, and nothing where it is clear. The additional section goes. An answer with no record, or with
/// another code, is left as it is.
///
/// Where a DNAME rewrote the name, the set is one at the end of the chain, and the DNAME, the alias
/// that it made and the signatures of the chain stay before it. Where the end of the chain holds no
/// record, the answer is left as it is: the SOA or the NS set, the proofs and the glue are what the
/// reply says of that name.
///
/// The type RRSIG has no rule in RFC 8482. A local answer to it keeps the signatures of one covered
/// type, the smallest, so a small query does not draw each signature of a name.
pub(crate) fn one_set_of_any(answer: &mut Answer<'_>, question: &Question<'_>, dnssec_ok: bool) {
    if answer.rcode != Rcode::NOERROR || answer.records.is_empty() {
        return;
    }
    if question.qtype == RecordType::RRSIG && answer.source == Source::Local {
        return one_covered_type(answer, question);
    }
    if question.qtype != RecordType::ANY {
        return;
    }
    let meta = |rtype: RecordType| {
        matches!(
            rtype,
            RecordType::RRSIG | RecordType::NSEC | RecordType::NSEC3
        )
    };
    let covered = |record: &Record<'_>| match &record.rdata {
        RData::Rrsig(signature) => Some(signature.type_covered()),
        _ => None,
    };
    // The chain of a walk of the zones here. An answer from elsewhere has none, and there a
    // DNAME rewrote the name where the chain goes on and the name holds nothing but the alias.
    let walked = answer.note.take().and_then(|note| note.chain());
    let made = match walked {
        None if answer
            .records
            .iter()
            .any(|record| record.record_type() == RecordType::DNAME)
            && !answer.records.iter().any(|record| {
                record.name == question.name
                    && record.class == question.qclass
                    && record.record_type() != RecordType::CNAME
                    && covered(record) != Some(RecordType::CNAME)
            }) =>
        {
            rewritten_names(&answer.records, question)
        }
        _ => Vec::new(),
    };
    let rewritten = walked.is_some() || made.len() > 1;
    let end = match &walked {
        Some(walked) => &walked.end,
        None => made.last().unwrap_or(&question.name),
    };
    let in_chain = |record: &Record<'_>| walked.as_ref().is_some_and(|w| w.holds(record));
    let at_name = |record: &Record<'_>| {
        record.name == *end && record.class == question.qclass && !in_chain(record)
    };
    let key_of = |record: &Record<'_>| match covered(record) {
        Some(rtype) => AnySet::SignaturesOf(rtype),
        None => AnySet::Of(record.record_type()),
    };
    // Each key at the name once, in the order of the answer.
    let mut keys: Vec<AnySet> = Vec::new();
    for record in answer.records.iter().filter(|record| at_name(record)) {
        let key = key_of(record);
        if !keys.contains(&key) {
            keys.push(key);
        }
    }
    let size = |key: AnySet, signed: bool| -> usize {
        answer
            .records
            .iter()
            .filter(|record| at_name(record))
            .filter(|record| match (key, key_of(record)) {
                (AnySet::Of(want), AnySet::Of(have)) => want == have,
                (AnySet::Of(want), AnySet::SignaturesOf(have)) => signed && want == have,
                (AnySet::SignaturesOf(want), AnySet::SignaturesOf(have)) => want == have,
                (AnySet::SignaturesOf(_), AnySet::Of(_)) => false,
            })
            .map(Record::wire_len)
            .sum()
    };
    let smallest = |candidates: Vec<AnySet>, signed: bool| {
        candidates.into_iter().min_by_key(|key| {
            let code = match key {
                AnySet::Of(rtype) | AnySet::SignaturesOf(rtype) => rtype.value(),
            };
            (size(*key, signed), code)
        })
    };
    let data: Vec<AnySet> = keys
        .iter()
        .copied()
        .filter(|key| matches!(key, AnySet::Of(rtype) if !meta(*rtype)))
        .collect();
    let denials: Vec<AnySet> = keys
        .iter()
        .copied()
        .filter(|key| matches!(key, AnySet::Of(rtype) if meta(*rtype)))
        .collect();
    let signatures: Vec<AnySet> = keys
        .iter()
        .copied()
        .filter(|key| matches!(key, AnySet::SignaturesOf(_)))
        .collect();
    // The set, and whether its signatures go with it. `None` where the name holds no record, and
    // the rest of the answer is then held to the rule of other names alone.
    let kept = match smallest(data, dnssec_ok) {
        Some(key) => Some((key, dnssec_ok)),
        None => smallest(denials, true)
            .or_else(|| smallest(signatures, true))
            .map(|key| (key, true)),
    };
    // What stays beside the set at the end: the chain of the walk, and else the DNAME above the
    // name and, in a chain that a DNAME made, each alias before its end.
    let dname_above = |record: &Record<'_>| {
        let of_chain = |rtype: RecordType| match rtype {
            RecordType::DNAME => std::iter::once(&question.name)
                .chain(&made)
                .any(|at| record.name != *at && at.is_subdomain_of(&record.name)),
            RecordType::CNAME => {
                rewritten
                    && record.name != *end
                    && (record.name == question.name || made.contains(&record.name))
            }
            _ => false,
        };
        if walked.is_some() {
            return in_chain(record) && (dnssec_ok || covered(record).is_none());
        }
        record.class == question.qclass
            && (of_chain(record.record_type())
                || (dnssec_ok && covered(record).is_some_and(of_chain)))
    };
    let empty_end = rewritten && !answer.records.iter().any(at_name);
    answer.records.retain(|record| {
        if !at_name(record) {
            return dname_above(record);
        }
        let Some((kept, signed)) = kept else {
            return false;
        };
        match (kept, key_of(record)) {
            (AnySet::Of(want), AnySet::Of(have)) => want == have,
            (AnySet::Of(want), AnySet::SignaturesOf(have)) => signed && want == have,
            (AnySet::SignaturesOf(want), AnySet::SignaturesOf(have)) => want == have,
            (AnySet::SignaturesOf(_), AnySet::Of(_)) => false,
        }
    });
    // The chain ends at a name with no record: what the reply says of that name stays whole.
    if empty_end {
        return;
    }
    // The proof of a wildcard: NSEC and NSEC3, and the RRSIG records that cover them.
    match dnssec_ok {
        true => answer.authorities.retain(|record| {
            matches!(record.record_type(), RecordType::NSEC | RecordType::NSEC3)
                || matches!(covered(record), Some(RecordType::NSEC | RecordType::NSEC3))
        }),
        false => answer.authorities.clear(),
    }
    answer.additionals.clear();
    answer.required = 0;
}

/// The name of `question`, and each name that a DNAME of `records` rewrote it to, in the order of
/// the chain. An ordinary alias is followed by no question to ANY or to the type RRSIG, so the chain
/// ends there.
fn rewritten_names(records: &[Record<'_>], question: &Question<'_>) -> Vec<Name<'static>> {
    let mut names = vec![question.name.clone().into_owned()];
    while names.len() <= MOST_ALIASES {
        let at = &names[names.len() - 1];
        let next = records.iter().find_map(|record| match &record.rdata {
            RData::Dname(into) if record.class == question.qclass => {
                match at.rewritten(&record.name, into) {
                    Rewrite::Into(next) => Some(next),
                    Rewrite::NotBelow | Rewrite::TooLong => None,
                }
            }
            _ => None,
        });
        match next {
            Some(next) if !names.contains(&next) => names.push(next),
            _ => break,
        }
    }
    names
}

/// Of the signatures at the end of the chain of an answer to the type RRSIG, keep those of the
/// covered type whose records are the smallest together. The lowest type code breaks a tie.
fn one_covered_type(answer: &mut Answer<'_>, question: &Question<'_>) {
    let walked = answer.note.take().and_then(|note| note.chain());
    let end = walked.as_ref().map_or(&question.name, |walked| &walked.end);
    let in_chain = |record: &Record<'_>| walked.as_ref().is_some_and(|w| w.holds(record));
    let covered = |record: &Record<'_>| match &record.rdata {
        RData::Rrsig(signature)
            if record.name == *end && record.class == question.qclass && !in_chain(record) =>
        {
            Some(signature.type_covered())
        }
        _ => None,
    };
    let mut sizes: Vec<(RecordType, usize)> = Vec::new();
    for record in &answer.records {
        let Some(rtype) = covered(record) else {
            continue;
        };
        match sizes.iter_mut().find(|(held, _)| *held == rtype) {
            Some((_, size)) => *size += record.wire_len(),
            None => sizes.push((rtype, record.wire_len())),
        }
    }
    let Some((kept, _)) = sizes
        .into_iter()
        .min_by_key(|(rtype, size)| (*size, rtype.value()))
    else {
        return;
    };
    answer
        .records
        .retain(|record| covered(record).is_none_or(|rtype| rtype == kept));
}

/// The answer as this client gets it, and whether its AD bit is set.
///
/// A Bogus answer is SERVFAIL to a client with CD clear, and the data to one with CD set (RFC
/// 4035 section 5.5). AD is set for a Secure answer alone, and only for a client that set DO or AD
/// (RFC 6840 section 5.8). AD says every set of both sections is Secure (RFC 4035 section 3.2.3).
/// The authority section of a positive answer is not judged, so a judged positive answer goes out
/// without it. A denial's holds its SOA and its proof alone. A client with DO clear gets no DNSSEC
/// record, whatever the client that led the resolution asked for. A stale Secure answer sets AD as
/// a fresh one does, because `Cache::get_or_stale` ends its stale window at its earliest signature
/// expiration. Every other state is the data with AD clear. That covers an
/// answer this server wrote itself, which is `Unchecked`.
pub(crate) fn written<'a>(
    mut answer: Answer<'a>,
    question: Option<&Question<'_>>,
    asked: Asked,
    policy: &Policy,
    clock: &Clock,
) -> (Answer<'a>, bool) {
    let qtype = question.map(|question| question.qtype);
    // The clock gate first: a name it cannot judge is the data or a SERVFAIL, by the name asked.
    graced(
        &mut answer,
        question.map(|question| &question.name),
        asked,
        policy,
    );
    if let Some(error) = validation_code(&answer, asked, policy) {
        answer.extended.push(error);
    }
    // A Bogus answer is SERVFAIL to a client with CD clear. No NTA let its data through, so it gets
    // no code 33.
    let validation = answer.validation();
    let failed =
        matches!(validation, tadoru_core::Validation::Bogus(_)) && !asked.checking_disabled;
    if !failed {
        let negative = negative_codes(&answer, question, asked, (policy, clock));
        answer.extended.extend(negative);
    }
    in_wire_order(&mut answer.extended);
    if failed {
        answer.rcode = Rcode::SERVFAIL;
        answer.records = Vec::new();
        answer.authorities = Vec::new();
        return (answer, false);
    }
    // A client with DO clear gets no DNSSEC record, unless its question asked for that type
    // (RFC 4035 section 3.2.1).
    if !asked.dnssec_ok {
        let unasked = |record: &Record<'_>| {
            let rtype = record.record_type();
            matches!(
                rtype,
                RecordType::RRSIG | RecordType::NSEC | RecordType::NSEC3
            ) && qtype != Some(rtype)
                && qtype != Some(RecordType::ANY)
        };
        answer.records.retain(|record| !unasked(record));
        answer.authorities.retain(|record| {
            !matches!(
                record.record_type(),
                RecordType::RRSIG | RecordType::NSEC | RecordType::NSEC3
            )
        });
    }
    let positive = qtype.is_some_and(|qtype| is_positive(&answer, qtype));
    // A positive answer that was judged goes out with no authority records but the proof of a
    // set that a wildcard made. Nobody judged the state of the rest, so AD covers what is sent. An
    // answer with validation off keeps them, as it did.
    if positive && let Some(verdict) = &answer.verdict {
        let proofs = proofs_of(verdict, answer.source);
        // Where the answer is not Secure, validation chose no proof for an alias that a wildcard
        // made, and a client with DO needs it all the same to judge the alias. A stored answer
        // keeps it already.
        if asked.dnssec_ok
            && validation != tadoru_core::Validation::Secure
            && matches!(proofs, Proofs::Judged(_))
        {
            let unjudged =
                resolver::hop_proofs(&answer.records, &answer.authorities, &verdict.sets);
            answer.hops = merged(answer.hops.take(), unjudged.map(Box::new));
        }
        answer.authorities.retain(|record| proofs.keeps(record));
    }
    let judged = match positive {
        true => answer.verdict.is_some() || answer.authorities.is_empty(),
        false => answer.authorities.iter().all(|record| {
            matches!(
                record.record_type(),
                RecordType::SOA | RecordType::NSEC | RecordType::NSEC3 | RecordType::RRSIG
            )
        }),
    };
    // The proof of each alias that a wildcard made, behind the authority section. An answer whose
    // records went away has no alias left, so it gets none.
    let hops_judged = match answer.hops.take() {
        Some(hops) if asked.dnssec_ok => add_hops(&mut answer, *hops),
        _ => true,
    };
    // A SERVFAIL holds no data for AD to vouch for, though the SERVFAIL of a chain into a stopped
    // zone keeps the state of the answer it replaced. AD says that the records of the answer and
    // the authority sections are authentic (RFC 4035 section 3.2.3), so every other code keeps it,
    // such as a YXDOMAIN whose DNAME was proved (RFC 6672 section 2.2). Review found an allowlist
    // of NOERROR and NXDOMAIN that cleared AD there.
    let authentic = validation == tadoru_core::Validation::Secure
        && judged
        && hops_judged
        && answer.rcode != Rcode::SERVFAIL
        && (asked.dnssec_ok || asked.authentic_data);
    (answer, authentic)
}

/// Put the proofs of `hops` whose alias `answer` holds behind its authority section, and say
/// whether each one that went in was judged.
///
/// Two parts of a reply can hold other records for one set, which no validator checked as one.
/// Where two zones signed them, as for the NSEC records of a name at a cut, the reply ends right
/// behind the alias whose proof holds the first part, and a resolver asks on from there. Else the
/// reply is SERVFAIL.
#[cold]
fn add_hops(answer: &mut Answer<'_>, mut hops: HopProofs) -> bool {
    if !matches!(
        answer.rcode,
        Rcode::NOERROR | Rcode::NXDOMAIN | Rcode::YXDOMAIN
    ) {
        return true;
    }
    hops.retain(&answer.records);
    hops.settle(Instant::now());
    let mut added = hops.additions(&answer.authorities);
    // What a cut keeps can hold a clash of its own, so cut again. Each pass takes a record or the
    // authority section away, and the loop stops at one that takes neither, so it ends.
    while let Err(clash) = &added
        && clash.two_zones
    {
        let before = answer.records.len();
        // Nothing stays with no alias to end at, and an empty NOERROR would deny the name.
        if !cut_behind(&mut answer.records, clash)
            || (answer.records.len() == before && answer.authorities.is_empty())
        {
            break;
        }
        answer.rcode = Rcode::NOERROR;
        answer.soa_line = None;
        answer.authorities = Vec::new();
        answer.additionals = Vec::new();
        answer.required = 0;
        hops.retain(&answer.records);
        added = hops.additions(&answer.authorities);
    }
    match added {
        Ok(added) => {
            let judged = added.judged;
            added.put(&mut answer.authorities);
            judged
        }
        Err(clash) => {
            answer.note = Some(Box::new(Note::TwoVersions(clash.zone)));
            answer.rcode = Rcode::SERVFAIL;
            answer.authoritative = false;
            answer.records = Vec::new();
            answer.authorities = Vec::new();
            answer.additionals = Vec::new();
            answer.required = 0;
            false
        }
    }
}

/// Cut `records` right behind the alias of `clash` and the signatures over it, and say whether that
/// alias is there.
///
/// The alias stays whatever signed it, because an empty NOERROR would deny the name. Nothing behind
/// it stays, whoever signed it: the proof of a later alias can be in the authority section, which
/// goes. A resolver asks on from the target. Review found both faults, each with AD set.
fn cut_behind(records: &mut Vec<Record<'_>>, clash: &Clash) -> bool {
    let of_alias = |record: &Record<'_>| {
        let rtype = match &record.rdata {
            RData::Rrsig(rrsig) => rrsig.type_covered(),
            _ => record.record_type(),
        };
        rtype == clash.covered && record.name == clash.alias
    };
    let is_alias = |record: &Record<'_>| record.record_type() == clash.covered && of_alias(record);
    let Some(alias) = records.iter().position(is_alias) else {
        return false;
    };
    let mut at = 0;
    records.retain(|record| {
        at += 1;
        at <= alias + 1 || of_alias(record)
    });
    true
}

/// Whether `answer` holds records of the type `qtype` that was asked for.
fn is_positive(answer: &Answer<'_>, qtype: RecordType) -> bool {
    answer.rcode == Rcode::NOERROR
        && answer
            .records
            .iter()
            .any(|record| record.record_type() == qtype || qtype == RecordType::ANY)
}

/// The authority section that the failure entry of `answer` holds: what a fresh reply to a client
/// with CD set keeps of it, so a later reply from the entry sends no other set.
pub(crate) fn replayed_authorities(answer: &Answer<'_>, qtype: RecordType) -> Vec<Record<'static>> {
    let proofs = match &answer.verdict {
        Some(verdict) if is_positive(answer, qtype) => Some(proofs_of(verdict, answer.source)),
        _ => None,
    };
    answer
        .authorities
        .iter()
        .filter(|record| proofs.as_ref().is_none_or(|proofs| proofs.keeps(record)))
        .map(|record| record.clone().into_owned())
        .collect()
}

/// The authority records a judged positive answer keeps: the proof of each set that a wildcard
/// made (RFC 4035 section 3.1.3.3).
enum Proofs<'v> {
    /// A fresh answer keeps the NSEC and NSEC3 sets the chase used, and the signatures over them.
    /// The reply can carry more, and nobody judged those. A record at the owner, class and type of
    /// a used set is a record of that set, which the chase checked whole.
    Judged(Vec<(&'v Name<'static>, Class, RecordType)>),
    /// An answer from the cache holds the stored proofs and no other authority record.
    Stored,
}

impl Proofs<'_> {
    fn keeps(&self, record: &Record<'_>) -> bool {
        let rtype = match &record.rdata {
            RData::Rrsig(rrsig) => rrsig.type_covered(),
            _ => record.record_type(),
        };
        if !matches!(rtype, RecordType::NSEC | RecordType::NSEC3) {
            return false;
        }
        match self {
            Self::Judged(used) => used.iter().any(|(owner, class, used)| {
                **owner == record.name && *class == record.class && *used == rtype
            }),
            Self::Stored => true,
        }
    }
}

/// The proofs of the sets of `verdict`, read by where the answer came from.
fn proofs_of(verdict: &resolver::Verdict, source: Source) -> Proofs<'_> {
    match source {
        Source::Cache | Source::Stale | Source::Synthesized => Proofs::Stored,
        _ => Proofs::Judged(
            verdict
                .sets
                .iter()
                .flat_map(|judged| judged.proof.sets())
                .map(|set| (set.name(), set.class(), set.rtype()))
                .collect(),
        ),
    }
}

/// Whether the clock alone left this verdict undecided, with no set of another `Indeterminate`
/// reason among its sets. A trust point that was deleted belongs to the trust anchor code, and it
/// stays the data with AD clear. The gate acts on this verdict alone, and its codes say so.
fn clock_alone(verdict: &resolver::Verdict) -> bool {
    let of = |state: tadoru_core::Validation| match state {
        tadoru_core::Validation::Indeterminate(reason) => Some(reason),
        _ => None,
    };
    of(verdict.validation) == Some(tadoru_core::Undecided::Clock)
        && verdict
            .sets
            .iter()
            .filter_map(|judged| of(judged.validation))
            .all(|reason| reason == tadoru_core::Undecided::Clock)
}

/// The Extended DNS Error that says why the state of `answer` is not Secure, as this client gets it.
///
/// It is decided here rather than where the state was judged, because two facts of this client
/// decide it. The CD bit is one: the clock gate does not act for a client with CD set, so that
/// client gets no code for the clock. The other is the response code
/// the gate left. An answer shared by the single flight gets it once for each waiter. An answer
/// this server wrote itself was judged by nobody, so it gets none.
fn validation_code(
    answer: &Answer<'_>,
    asked: Asked,
    policy: &Policy,
) -> Option<ExtendedError<'static>> {
    use tadoru_core::{Clock, Undecided, Validation};
    if matches!(answer.source, Source::Local | Source::Blocked) {
        return None;
    }
    let state = answer.validation();
    let gated = state == Validation::Indeterminate(Undecided::Clock)
        && answer.verdict.as_ref().is_some_and(clock_alone);
    let clock = match gated {
        true if asked.checking_disabled => return None,
        true => policy
            .settings
            .dnssec
            .as_ref()
            .map_or(Clock::Synchronized, |validator| {
                validator
                    .clock
                    .clock(std::time::SystemTime::now(), Instant::now())
            }),
        // A clock that reads as synchronized gives no text. That fits every other state, and a
        // verdict the gate did not act on, which keeps code 5 with nothing about the clock.
        false => Clock::Synchronized,
    };
    state.extended_error(clock, answer.rcode)
}

/// One code 33 for each negative trust anchor that took a link of `answer` out of validation, in
/// the order of the alias chain.
///
/// A resolution names the entries itself: the verdict holds each entry the resolution applied, as
/// it stood then, so an entry that ended while the resolution ran is still named. A cached answer
/// has no resolution and judged sets, so each name of its alias chain is matched against the
/// entries that stand now. A fresh answer is never matched that way, because an entry that started
/// after its resolution did not act on it. A name a zone of this server answers is never matched,
/// because nothing validates it. A Secure answer gets none, and one with no verdict was not
/// validated. The caller leaves out an answer it sends as SERVFAIL, and this leaves out the rest
/// but NOERROR and NXDOMAIN, because no entry let their data through.
fn negative_codes(
    answer: &Answer<'_>,
    question: Option<&Question<'_>>,
    asked: Asked,
    (policy, clock): (&Policy, &Clock),
) -> Vec<ExtendedError<'static>> {
    let (Some(verdict), Some(validator), Some(question)) = (
        answer.verdict.as_ref(),
        policy.settings.dnssec.as_ref(),
        question,
    ) else {
        return Vec::new();
    };
    if verdict.validation == tadoru_core::Validation::Secure
        || !matches!(answer.rcode, Rcode::NOERROR | Rcode::NXDOMAIN)
    {
        return Vec::new();
    }
    let standing = validator.negative.load();
    let mut entries: Vec<&tadoru_core::NegativeAnchor> = verdict.passed();
    if verdict.sets.is_empty() && !standing.is_empty() {
        let now = std::time::SystemTime::now();
        let chain = chain_of(question, &answer.records);
        for name in std::iter::once(&question.name).chain(chain.targets.iter()) {
            let Some(entry) = standing.covering(name, now) else {
                continue;
            };
            let asked_here = Question {
                name: name.clone(),
                ..question.clone()
            };
            // The clock of the query: a DS question at the apex of a child reads the stop of the
            // zone above it. One that went to the zone above is no answer of a zone here.
            let here = match policy.route(&asked_here, asked.dnssec_ok, clock) {
                Route::Zone(zone) => policy.ds_above(zone, name, question.qtype, clock).is_none(),
                _ => false,
            };
            if !here {
                entries.push(entry);
            }
        }
    }
    let mut codes: Vec<ExtendedError<'static>> = Vec::new();
    let mut named: Vec<&Name<'static>> = Vec::new();
    for entry in entries {
        // One code for each suffix: two sets under one entry name it once.
        if named.contains(&entry.suffix()) {
            continue;
        }
        named.push(entry.suffix());
        let suffix = entry.suffix().to_string();
        let mut text = format!("{suffix} until {}", moment_text(entry.until()));
        if let Some(note) = entry.note() {
            text.push_str(": ");
            text.push_str(note);
        }
        codes.push(
            ExtendedError::new(InfoCode::NEGATIVE_TRUST_ANCHOR)
                .with_text(text)
                .with_kept(suffix.len()),
        );
    }
    codes
}

/// A moment as the text of RFC 3339, in UTC with `Z` and to the second, such as
/// `2026-10-01T18:00:00Z`. A moment before 1970 reads as 1970.
pub(crate) fn moment_text(at: std::time::SystemTime) -> String {
    let seconds = at
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let days = i64::try_from(seconds / 86_400).unwrap_or(i64::MAX);
    let left = seconds % 86_400;
    // The civil date of the days since 1970, by the method of Howard Hinnant's `civil_from_days`.
    let shifted = days.saturating_add(719_468);
    let era = shifted.div_euclid(146_097);
    let of_era = shifted.rem_euclid(146_097);
    let year_of_era = (of_era - of_era / 1_460 + of_era / 36_524 - of_era / 146_096) / 365;
    let of_year = of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_shifted = (5 * of_year + 2) / 153;
    let day = of_year - (153 * month_shifted + 2) / 5 + 1;
    let month = if month_shifted < 10 {
        month_shifted + 3
    } else {
        month_shifted - 9
    };
    let year = year_of_era + era * 400 + i64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
        left / 3_600,
        left / 60 % 60,
        left % 60
    )
}

/// The codes a client received, by number, from the codes of the answer and what the writer did.
///
/// None where the response has no OPT record, because the codes go in that record. None where
/// the writer dropped them all to fit the records. Review found the first: an answer to a query
/// with no OPT record still holds its codes, and the counter counted them.
pub(crate) fn codes_received(
    extended: &[ExtendedError<'_>],
    opt: bool,
    kept: dns_proto::Kept,
) -> Vec<u16> {
    match (opt, kept) {
        (false, _) | (true, dns_proto::Kept::Nothing) => Vec::new(),
        (true, dns_proto::Kept::Whole | dns_proto::Kept::Codes) => {
            extended.iter().map(|error| error.code().value()).collect()
        }
    }
}

/// The codes of one answer in the order the wire carries them, each code once.
///
/// The validation code goes first, then 3 or 19, then each 33 in the order of the alias chain,
/// and 4, 15, 18 or 20 last. The sort is stable, so the codes 33 keep the order they came in. A
/// code 33 names one negative trust anchor in its text, so a second 33 is the same one only where
/// its text is the same. Every other code goes out once, with the text it came with first.
fn in_wire_order(extended: &mut Vec<ExtendedError<'static>>) {
    if extended.len() < 2 {
        return;
    }
    let rank = |error: &ExtendedError<'_>| match error.code() {
        InfoCode::STALE_ANSWER | InfoCode::STALE_NXDOMAIN_ANSWER => 1,
        InfoCode::NEGATIVE_TRUST_ANCHOR => 2,
        InfoCode::FORGED_ANSWER
        | InfoCode::BLOCKED
        | InfoCode::PROHIBITED
        | InfoCode::NOT_AUTHORITATIVE => 3,
        _ => 0,
    };
    extended.sort_by_key(rank);
    let same = |kept: &ExtendedError<'_>, error: &ExtendedError<'_>| match error.code() {
        InfoCode::NEGATIVE_TRUST_ANCHOR => kept.text() == error.text(),
        code => kept.code() == code,
    };
    let mut index = 1;
    while index < extended.len() {
        match extended[..index]
            .iter()
            .any(|kept| same(kept, &extended[index]))
        {
            true => {
                extended.remove(index);
            }
            false => index += 1,
        }
    }
}

/// Write `response` to `query` within `budget`, padded where the query arrived over an encrypted
/// transport and carried an OPT record. A padded answer
/// moves [`telemetry::PADDED`].
///
/// The answer to a signed request is padded less the octets of its TSIG record, counted from the
/// first question of this answer, so the answer with its record ends on the block.
pub(crate) fn write_answer(
    response: &Message<'_>,
    query: &Message<'_>,
    ctx: &QueryContext,
    out: &mut Vec<u8>,
    budget: usize,
) -> Result<Written, ProtoError> {
    let transport = ctx.transport();
    let written = match (padding_for(query, transport), ctx.signed()) {
        // The budget keeps the room of the longest record, and this answer takes `appended`. So
        // the write of a padded answer takes the room back and keeps `appended` alone, and a
        // record shorter than its bound leaves no gap under the last block.
        (Some(padding), Some(signed)) => {
            let appended = signed.appended_len(response.questions.first().map(|asked| &asked.name));
            let padding = padding.with_room(u16::try_from(appended).unwrap_or(u16::MAX));
            let budget = (budget + ctx.room()).saturating_sub(appended);
            response.write_within_padded(out, budget, padding)
        }
        (Some(padding), None) => response.write_within_padded(out, budget, padding),
        (None, _) => response.write_within(out, budget),
    };
    if let Ok(Written {
        padded: Padded::Yes,
        ..
    }) = written
    {
        counter!(telemetry::PADDED, "transport" => transport.label()).increment(1);
    }
    written
}

/// How the answer to `query` is padded over `transport`. `None` on plain UDP and TCP, because
/// padding there hides nothing (RFC 7830 section 6), and `None` for a query with no OPT record.
///
/// DoT pads up to the payload size the query advertised. DoH, on either version of HTTP, and DoQ
/// pad up to the message limit, because RFC 8484 section 6 and RFC 9250 section 4.6 tell the server
/// to ignore that size.
pub(crate) fn padding_for(query: &Message<'_>, transport: Transport) -> Option<Padding> {
    let ceiling = match transport {
        Transport::Tls => Ceiling::Advertised,
        Transport::Https | Transport::Quic | Transport::Http3 => Ceiling::MessageLimit,
        Transport::Udp | Transport::Tcp => return None,
    };
    Padding::response_to(query, ceiling)
}

/// What a query a rate limit refused gets: nothing over UDP, and a REFUSED with the connection
/// closed after it over a stream.
///
/// Over UDP the query is dropped: REFUSED is an answer, and an answer is what an attacker using
/// this server as a reflector wants. Over a stream, silence protects nothing, because the
/// connection already cost this server its state.
///
/// Over an encrypted transport the REFUSED carries the question and an OPT record, so it is padded
/// as any answer is (RFC 7830 section 4). `Message::refusal_to` reads the bytes with a bound on the
/// work, so a refused client gets no parse. A query outside that bound, and every query over plain
/// TCP, get a bare header.
pub(crate) fn limited_response(query: &[u8], ctx: &QueryContext, out: &mut Vec<u8>) -> Response {
    out.clear();
    if ctx.transport().is_datagram() {
        return Response::Drop;
    }
    if ctx.transport().is_encrypted()
        && let Some(refusal) = Message::refusal_to(query, ctx.max_udp_payload())
        && write_answer(
            &refusal.response,
            &refusal.query,
            ctx,
            out,
            MAX_MESSAGE_LEN - ctx.room(),
        )
        .is_ok()
    {
        return Response::AnsweredThenClose;
    }
    out.clear();
    out.extend_from_slice(&refused_header(query));
    Response::AnsweredThenClose
}

/// What a client outside the recursion list gets over UDP past its bar, or past the budget of the
/// server: an empty answer with TC set, so a real client asks again over TCP. The code and AA of the answer it replaces
/// (`replaced`), the opcode and the question of the query, RA clear, and no record. An OPT record
/// goes back where the query had one, with this server's payload size, the DO bit of the query and
/// no option (RFC 6891 section 6.1.1, RFC 3225 section 3).
///
/// It is never longer than `query`, the datagram that asked: a question that pointed into the
/// header grows when it is written out in full, and such an answer is dropped rather than sent.
///
/// For a signed request it also keeps the room of its TSIG record out of the payload size of the
/// client, so the signed slip fits. Where it does not fit with its OPT record, it goes without
/// one. A code that needs the OPT record, such as BADVERS, then has nothing to go in, and the slip
/// is dropped: the writer refuses such a code without the record, and never sends its low bits.
pub(crate) fn truncated_reply(
    query: &[u8],
    request: &Message<'_>,
    replaced: (Rcode, bool),
    ctx: &QueryContext,
    out: &mut Vec<u8>,
) -> Response {
    let (rcode, authoritative) = replaced;
    out.clear();
    let mut response = Message::response_to(request, ctx.max_udp_payload());
    response.set_rcode(rcode);
    response.flags = response
        .flags
        .with_authoritative(authoritative)
        .with_truncated(true)
        .with_recursion_available(false);
    let room = ctx.room();
    let bound = match room {
        0 => query.len(),
        _ => query.len().min(
            usize::from(request.effective_payload_size(ctx.max_udp_payload())).saturating_sub(room),
        ),
    };
    let whole = usize::from(ctx.max_udp_payload());
    if response.write_within(out, whole).is_ok() && out.len() <= bound {
        return Response::Answered;
    }
    out.clear();
    if room > 0 && response.edns.take().is_some() {
        if response.write_within(out, bound).is_ok() && out.len() <= bound {
            return Response::Answered;
        }
        out.clear();
    }
    Response::Drop
}

/// A REFUSED with nothing in it but a header, built from the query's first bytes without
/// parsing it: the identifier, the opcode and the RD bit copied, and every count zero. Twelve
/// bytes, for a stream the rate limit is about to close. A query too short to carry an
/// identifier gets zero.
pub(crate) fn refused_header(query: &[u8]) -> [u8; 12] {
    let mut header = [0u8; 12];
    if let [high, low, flags, ..] = query {
        header[0] = *high;
        header[1] = *low;
        // QR set, the opcode and RD as the query had them.
        header[2] = 0x80 | (flags & 0x79);
    }
    header[3] = 0x05;
    header
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests;
