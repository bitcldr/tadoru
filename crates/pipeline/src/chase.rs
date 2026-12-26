//! The chase of an alias across routes: its state, which carries the budget of the question
//! (`resolver::Spend`), the holds of a failed chase, the alias chain and its rewrites.

use crate::answer::merged;
use crate::forward::Forwarder;
use crate::policy::Policy;
use crate::route::{ChainRoute, Route, RouteKind, RouteWalk};
use crate::row::chain_json;
use crate::stop::Clock;
#[cfg(all(test, debug_assertions))]
#[path = "chase/tests/copy.rs"]
mod copy_tests;
#[cfg(test)]
mod holds_tests;
pub(crate) mod parent;
use crate::answer::{Answer, Cost};
use crate::cached::{bypassed, from_cache};
use crate::reply;
use crate::reply::Asked;
#[cfg(test)]
use crate::tests;
use crate::{
    CUT_GRACE, Deciding, DnsService, Origin, Unjudged, dnssec_ok, flattened, joined_verdict,
    late_at, outbound_subnet, telemetry, unvalidated, walk_timed_out,
};
use dns_proto::{Class, InfoCode, Message, Name, Question, RData, Rcode, Record, RecordType};
use metrics::counter;
use query_log::Source;
use resolver::{Request, Spend};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tadoru_core::Generation;

/// The name outside the stub at `apex` that the chain of `records` ends at, where the chain for
/// `question` leaves the stub and holds no answer at its end. The walk of a stub gives such a
/// chain, and the rest is chased on the route of the name it ends at.
///
/// `resolver::ChainEnd` says where the chain ends, so this route reads it as the DNSSEC check
/// does. A question for the alias itself ends at its own name. An ANY question stops at an
/// ordinary CNAME, and goes on through one that a DNAME implies (RFC 6672 section 3.2). The first
/// version stopped every ANY question at its own name. Then the check judged a chain below a DNAME
/// that leaves the stub as a denial of a name of another route. Found by review. A chain that
/// loops, runs past the bound or cannot be read leaves nothing, and the check judges it whole.
pub(crate) fn chain_exit_outside(
    records: &[Record<'_>],
    question: &Question<'_>,
    apex: &Name<'_>,
) -> Option<Name<'static>> {
    let end = resolver::ChainEnd::of(records, question);
    let resolver::ChainEnd::Terminal(name) = &end else {
        return None;
    };
    (*name != question.name
        && !name.is_subdomain_of(apex)
        && !end.is_answered_in(records, question))
    .then(|| name.clone())
}

/// The chase of the reply of the walk of a stub. A chain that `leaves` the stub is judged as its
/// aliases alone. An alias from an earlier step is judged on the sets of the reply of that step.
pub(crate) fn of_stub(
    walked: &resolver::Walked,
    question: &Question<'_>,
    leaves: bool,
) -> resolver::Chase {
    let speaker = resolver::Speaker::Resolver;
    let chase = match leaves {
        true => resolver::Chase::aliases(&walked.reply, speaker),
        false => resolver::Chase::new(&walked.reply, question, speaker),
    };
    chase.with_earlier(walked.hops.as_deref())
}

/// The walk from the root that stopped at an alias into a name of a `[[forward]]`, with the name
/// that the chase goes on from, as `Forwarder::judge` marks a chain that leaves its route. A
/// question for every type, and one for RRSIG, gets the aliases alone, as a cut forwarded answer
/// does, and the forward is not asked. The walk gives such an RRSIG answer the verdict Unchecked.
/// `None` fails the answer closed: a DNAME before the cut rewrites its name, which says what that
/// name leads to, so neither half can go.
pub(crate) fn handed_off(
    walked: resolver::Walked,
    qtype: RecordType,
) -> Option<(resolver::Walked, Option<Name<'static>>)> {
    let Some(target) = walked.handed_to().cloned() else {
        return Some((walked, None));
    };
    if rewrites_name(&walked.reply.answers, &target) {
        return None;
    }
    let exit = match qtype {
        RecordType::ANY | RecordType::RRSIG => None,
        _ => Some(target),
    };
    Some((walked, exit))
}

/// The answer of the walk from the root to a DS question, cut where its chain reaches the apex of a
/// signed zone here and another route holds the zone above ([`Policy::exit_of`]). The aliases stay,
/// with their own states and proofs, and the name that the chase goes on from comes with them. What
/// the walk said past them goes. Every other answer comes back as it is. `None` fails the answer
/// closed, as [`handed_off`] does.
pub(crate) fn cut_at_apex(
    mut walked: resolver::Walked,
    policy: &Policy,
    request: &Request<'_>,
    clock: &Clock,
) -> Option<(resolver::Walked, Option<Name<'static>>)> {
    let reply = &mut walked.reply;
    let question = &request.question;
    let exit = (question.qtype == RecordType::DS)
        .then(|| {
            // The rule of an alias alone is not read: the walk follows an alias itself.
            let route = (&RouteKind::Ordinary, clock);
            let bits = (request.dnssec_ok, false);
            let (answers, authorities) = (&reply.answers, &reply.authorities);
            policy.exit_of(answers, authorities, reply.rcode(), question, bits, route)
        })
        .flatten();
    let Some(exit) = exit else {
        return Some((walked, None));
    };
    if exit.rewritten_in(&reply.answers) {
        return None;
    }
    let kept = kept_before(&reply.answers, &exit.used);
    // The states of the aliases alone count. An alias that has none keeps the state of the whole
    // answer at most, so a Bogus one never passes.
    walked.verdict = walked.verdict.map(|whole| {
        let judges = |judged: &resolver::Judged, record: &Record<'_>| {
            judged.owner == record.name && judged.rtype == Some(record.record_type())
        };
        let mut aliases = kept
            .iter()
            .filter(|record| record.record_type() != RecordType::RRSIG);
        let every = aliases.all(|record| whole.sets.iter().any(|judged| judges(judged, record)));
        let all = whole.validation;
        let mut sets = whole.sets;
        sets.retain(|judged| kept.iter().any(|record| judges(judged, record)));
        let mut verdict = resolver::Verdict::of(sets);
        if !every {
            verdict.validation = verdict
                .validation
                .weakest(all)
                .weakest(tadoru_core::Validation::Unchecked);
        }
        verdict
    });
    if let Some(hops) = &mut walked.hops {
        hops.retain(&kept);
    }
    reply.answers = kept;
    reply.authorities = Vec::new();
    reply.set_rcode(Rcode::NOERROR);
    Some((walked, Some(exit.target)))
}

/// The next name of a chain of aliases after `name` in `records`, and the places of the records
/// that make the step: a CNAME at the name, with the DNAME it was made from where there is one, or
/// a DNAME above the name with no CNAME made from it. A DNAME and its CNAME are one step.
///
/// Only the records of `qclass` count, or of every class where it is ANY, as `ChainEnd::of` reads
/// them. Review found a CNAME of another class taking the place of the alias of the question.
pub(crate) fn alias_step(
    records: &[Record<'_>],
    name: &Name<'_>,
    qclass: Class,
) -> Option<(Name<'static>, Vec<usize>)> {
    let in_class = |record: &Record<'_>| qclass == Class::ANY || record.class == qclass;
    let dname_of = |target: &Name<'_>| {
        records.iter().position(|record| match &record.rdata {
            RData::Dname(to) if in_class(record) => {
                rewritten_by(name, &record.name, to).is_some_and(|made| made == *target)
            }
            _ => false,
        })
    };
    if let Some((at, target)) =
        records
            .iter()
            .enumerate()
            .find_map(|(at, record)| match &record.rdata {
                RData::Cname(target) if record.name == *name && in_class(record) => {
                    Some((at, target.clone().into_owned()))
                }
                _ => None,
            })
    {
        let mut used: Vec<usize> = dname_of(&target).into_iter().collect();
        used.push(at);
        return Some((target, used));
    }
    records
        .iter()
        .enumerate()
        .find_map(|(at, record)| match &record.rdata {
            RData::Dname(to) if in_class(record) => {
                rewritten_by(name, &record.name, to).map(|made| (made, vec![at]))
            }
            _ => None,
        })
}

/// What a chase keeps of the answer of one route where its chain crosses into another: the records
/// at `used`, the places of the aliases that led to the crossing, and the signatures at their names.
pub(crate) fn kept_before<'a>(records: &[Record<'a>], used: &[usize]) -> Vec<Record<'a>> {
    let owners: Vec<&Name<'a>> = used
        .iter()
        .filter_map(|at| records.get(*at).map(|record| &record.name))
        .collect();
    records
        .iter()
        .enumerate()
        .filter(|(at, record)| {
            used.contains(at)
                || (record.record_type() == RecordType::RRSIG && owners.contains(&&record.name))
        })
        .map(|(_, record)| record.clone())
        .collect()
}

/// Where the chain of an answer leaves its route ([`Policy::exit_of`]): the first name of another
/// route it reaches, and the places of the aliases before that name. The answer keeps those
/// aliases alone. `chased` says whether the chase then asks that name on its own route: it does
/// for every question but ANY and RRSIG, whose answer is cut there and goes out as it is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct AliasExit {
    pub(crate) target: Name<'static>,
    pub(crate) used: Vec<usize>,
    pub(crate) chased: bool,
}

impl AliasExit {
    /// Whether a DNAME among the aliases that the exit keeps of `records` also rewrites its
    /// target: the target is below the owner of the DNAME. The kept half then says what the target
    /// leads to, which the route of the target answers.
    pub(crate) fn rewritten_in(&self, records: &[Record<'_>]) -> bool {
        rewrites_name(
            self.used.iter().filter_map(|at| records.get(*at)),
            &self.target,
        )
    }
}

/// Whether a DNAME among `records` rewrites `name`: `name` is strictly below the owner of the
/// DNAME. A DNAME does not rewrite its own owner.
pub(crate) fn rewrites_name<'r, 'n: 'r>(
    records: impl IntoIterator<Item = &'r Record<'n>>,
    name: &Name<'_>,
) -> bool {
    records.into_iter().any(|record| {
        matches!(record.rdata, RData::Dname(_))
            && *name != record.name
            && name.is_subdomain_of(&record.name)
    })
}

/// The names that one chase of aliases passed and the alias steps it took, across every route it
/// went through. A name passed twice is a loop, and a step past [`zone::MAX_CHAIN`] is a chain
/// longer than any that a zone of this server may hold. Review found the chase across routes
/// bounded by its records and with no check of a loop.
///
/// A chase that `ask_elsewhere` starts on a route that validates carries the one deadline and the
/// one budget of its question too, which every route of the chase spends from. Every
/// other chase carries none, and each of its routes resolves as before.
#[derive(Debug, Clone)]
pub(crate) struct ChaseState {
    visited: Vec<Name<'static>>,
    steps: usize,
    spend: Option<Arc<Spend>>,
}

impl ChaseState {
    /// A chase that starts at `name`.
    pub(crate) fn starting_at(name: &Name<'_>) -> Self {
        Self {
            visited: vec![name.clone().into_owned()],
            steps: 0,
            spend: None,
        }
    }

    /// The same chase, spending from `spend`.
    fn with_spend(self, spend: Arc<Spend>) -> Self {
        Self {
            spend: Some(spend),
            ..self
        }
    }

    /// Take one alias step to `next`. `false` where the chase passed `next` before, or where the
    /// step passes the bound.
    pub(crate) fn step(&mut self, next: &Name<'_>) -> bool {
        self.steps += 1;
        if self.steps > zone::MAX_CHAIN || self.visited.iter().any(|known| known == next) {
            return false;
        }
        self.visited.push(next.clone().into_owned());
        true
    }
}

/// The SERVFAIL of a chase of aliases that looped or passed its bound: a failure of this server,
/// with no record of the routes it went through, counted with the failures of the walk.
///
/// It is `failed`, because the same data loops again: a chase across routes holds its own question
/// off for `failure_ttl`.
pub(crate) fn chain_failure<'a>() -> Answer<'a> {
    counter!(telemetry::RECURSION_FAILURES, "reason" => resolver::Bound::Aliases.label())
        .increment(1);
    Answer {
        failed: true,
        ..Answer::code(Rcode::SERVFAIL)
    }
}

/// The failures of chases across routes, each held for the question of the client that met it.
/// Not in the cache, because a failure entry is keyed by one part, and a chase
/// rests on every route it crossed: a hold records the trust epoch of every route and the count of
/// flushes, and a move of either drops it. Nothing of the half that leaves is cached, so without
/// a hold each retry asks the first route again, and RFC 9520 section 3.2 asks a resolver not to.
#[derive(Debug, Default)]
pub(crate) struct ChaseHolds {
    held: std::sync::Mutex<std::collections::HashMap<HoldKey, Kept>>,
    /// The count of holds, read before the lock, so a question takes no lock where there is none.
    count: std::sync::atomic::AtomicUsize,
    /// How often a full table was scanned to make room, so a test counts the passes.
    #[cfg(test)]
    scans: std::sync::atomic::AtomicUsize,
}

/// A hold in the table, and when it was written, which is what a full table drops by.
#[derive(Debug)]
struct Kept {
    hold: ChaseHold,
    written: Instant,
}

/// A held question: the part of the route that gave the alias, the name, the type, the class, and
/// the client subnet option that a walk from the root sends for this client. A failure of a
/// tailored answer of one network is no answer for another, so the option is part of the key.
/// Review found a Bogus target of one network served to the next.
type HoldKey = (
    tadoru_core::Partition<'static>,
    Name<'static>,
    RecordType,
    Class,
    Option<dns_proto::ClientSubnet>,
);

#[derive(Debug)]
pub(crate) struct ChaseHold {
    pub(crate) until: Instant,
    /// The count of flushes when the hold was written.
    pub(crate) seen: tadoru_core::Seen,
    /// The trust epoch of every route of the policy when the hold was written
    /// ([`Policy::trust_epochs`]).
    pub(crate) epochs: Vec<u64>,
    /// The cache generation when the hold was written.
    pub(crate) generation: Generation,
    /// The fault and the joined chain of a Bogus failure, which a client with CD reads.
    pub(crate) bogus: Option<(tadoru_core::Fault, tadoru_core::BadAnswer)>,
}

impl ChaseHolds {
    /// The most holds at once. A full table makes room by dropping its older half, so a flood of
    /// failing aliases costs a bounded table, and one scan for each half table of new holds.
    pub(crate) const MOST: usize = 4_096;

    /// How many holds the table holds, for a test that counts what a chase wrote. Its tests run
    /// with debug assertions alone.
    #[cfg(all(test, debug_assertions))]
    pub(crate) fn len(&self) -> usize {
        self.count.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Hold `key` as `hold` says, written at `now`. A full table first drops every hold that no
    /// longer stands: past its end, or where `stands` says its flush count, its epochs or its
    /// generation moved. Review found such holds keeping their places until their end. Where the
    /// table is still full, the half written first goes in the same scan, so the next inserts find
    /// room with no scan. A table that kept every hold that stood refused the new one and scanned
    /// again at the next. `false` where the lock is poisoned alone.
    pub(crate) fn hold(
        &self,
        key: HoldKey,
        hold: ChaseHold,
        now: Instant,
        stands: impl Fn(&ChaseHold) -> bool,
    ) -> bool {
        let Ok(mut held) = self.held.lock() else {
            return false;
        };
        if held.len() >= Self::MOST && !held.contains_key(&key) {
            #[cfg(test)]
            self.scans
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            held.retain(|_, kept| kept.hold.until > now && stands(&kept.hold));
            if held.len() >= Self::MOST {
                crate::rate::drop_older_half(&mut held, |kept| kept.written);
            }
        }
        held.insert(key, Kept { hold, written: now });
        self.count
            .store(held.len(), std::sync::atomic::Ordering::Relaxed);
        true
    }

    /// The failure held for `key`, where it stands: before its end, with no flush since it was
    /// written, and with the trust epochs that `epochs` gives now. One that no longer stands is
    /// dropped.
    pub(crate) fn read(
        &self,
        key: &HoldKey,
        epochs: impl FnOnce() -> Vec<u64>,
        flushes: &tadoru_core::Flushes,
        now: Instant,
    ) -> Option<Answer<'static>> {
        if self.count.load(std::sync::atomic::Ordering::Relaxed) == 0 {
            return None;
        }
        let mut held = self.held.lock().ok()?;
        let hold = &held.get(key)?.hold;
        if hold.until <= now || flushes.since(hold.seen) || hold.epochs != epochs() {
            held.remove(key);
            self.count
                .store(held.len(), std::sync::atomic::Ordering::Relaxed);
            return None;
        }
        let (validation, bad) = match &hold.bogus {
            Some((fault, bad)) => (
                tadoru_core::Validation::Bogus(*fault),
                Some(Box::new(bad.clone())),
            ),
            None => (tadoru_core::Validation::Unchecked, None),
        };
        Some(from_cache(
            resolver::CachedAnswer {
                rcode: Rcode::SERVFAIL,
                records: Vec::new(),
                authorities: Vec::new(),
                hops: None,
                freshness: cache::Freshness::Fresh,
                held: bad,
                claimed: false,
                synthesized: false,
                validation,
            },
            Source::Cache,
        ))
    }
}

/// The most octets of proofs that the hold of one failed chase keeps. One large set can stand
/// beside each of 16 aliases, so a hold above this keeps no proof, and the table of holds stays
/// bound by the count of its entries.
const MOST_PROOF_OCTETS: usize = 64 * 1024;

/// `bad` as a hold keeps it.
pub(crate) fn within_hold(mut bad: tadoru_core::BadAnswer) -> tadoru_core::BadAnswer {
    let large = |proofs: &tadoru_core::hops::HopProofs| proofs.heap_size() > MOST_PROOF_OCTETS;
    if bad.proofs.as_deref().is_some_and(large) {
        bad.proofs = None;
    }
    bad
}

/// The part of `held` that the route that answered may say: its chain from `from` up to the first
/// name for which `crosses` holds, with the signatures at the names it passed. `None` where its
/// chain loops or passes the bound of `state`. A client with CD set reads it in place of the
/// failure (RFC 4035 section 3.2.2).
pub(crate) fn held_within(
    held: tadoru_core::BadAnswer,
    from: &Name<'_>,
    qclass: Class,
    mut state: ChaseState,
    crosses: impl Fn(&Name<'_>) -> bool,
) -> Option<tadoru_core::BadAnswer> {
    let mut name = from.clone().into_owned();
    let mut used: Vec<usize> = Vec::new();
    while let Some((next, at)) = alias_step(&held.answers, &name, qclass) {
        if !state.step(&next) {
            return None;
        }
        used.extend(at);
        if crosses(&next) {
            let owners: Vec<Name<'static>> = used
                .iter()
                .map(|at| held.answers[*at].name.clone())
                .collect();
            let answers = held
                .answers
                .iter()
                .enumerate()
                .filter(|(at, record)| {
                    used.contains(at)
                        || (record.record_type() == RecordType::RRSIG
                            && owners.contains(&record.name))
                })
                .map(|(_, record)| record.clone())
                .collect::<Vec<_>>();
            // The authority section goes, and with it the proof of an alias that stays.
            let taken = resolver::hop_proofs(&answers, &held.authorities, &[]);
            let mut proofs = merged(held.proofs, taken.map(Box::new));
            // The proof of an alias that was cut goes with it.
            if let Some(proofs) = &mut proofs {
                proofs.retain(&answers);
            }
            let proofs = proofs.filter(|proofs| !proofs.is_empty());
            return Some(tadoru_core::BadAnswer {
                rcode: Rcode::NOERROR,
                answers,
                authorities: Vec::new(),
                proofs,
            });
        }
        name = next;
    }
    Some(held)
}

/// `chased` behind `prefix`: the aliases of the earlier routes, and then what the last one said.
/// The AA bit is the one of `prefix`. The answer that a client with CD set reads holds the aliases
/// in front too. Review found it without them.
///
/// The state is the weakest of the two, with the sets of both, so a chain is Secure only where
/// each route proved its part. Aliases in front that nobody judged, those of a zone of this server
/// among them, leave the answer no stronger than `Unchecked`. Review found a chain of two Secure
/// parts read as `Unchecked`.
pub(crate) fn joined_chain<'a>(mut prefix: Answer<'a>, chased: Answer<'a>) -> Answer<'a> {
    // An answer that a signed zone could not prove goes out bare.
    if chased.unproven {
        prefix.records.clear();
        prefix.authoritative = false;
    }
    let upstream = joined_upstream(&prefix, &chased);
    let path = joined_path(prefix.path.as_deref(), chased.path.as_deref());
    let verdict = joined_verdict(prefix.verdict, chased.verdict.clone());
    let held = chased.held.map(|mut held| {
        held.proofs = merged(prefix.hops.clone(), held.proofs.take());
        Box::new(tadoru_core::BadAnswer {
            answers: prefix
                .records
                .iter()
                .map(|record| record.clone().into_owned())
                .chain(held.answers)
                .collect(),
            ..*held
        })
    });
    Answer {
        arrived: None,
        rcode: chased.rcode,
        // An alias answers ANY and the type RRSIG, so no join puts an alias in front of a walked
        // chain.
        note: chased.note,
        records: prefix.records.into_iter().chain(chased.records).collect(),
        // The authority section of the chased answer, so a negative one stays worth remembering
        // downstream. It is the external zone's SOA and not this server's, which is what the name
        // in it says.
        authorities: chased.authorities,
        // Still true about the question's name, whoever answered for the target.
        authoritative: prefix.authoritative,
        hops: merged(prefix.hops, chased.hops),
        verdict,
        held,
        // The upstream that each half named itself, and not one read again from the joined path,
        // which knows neither the source of a half nor the steps that it left out. Review found a
        // SERVFAIL of this server naming the server of a referral.
        upstream,
        path,
        // A half that read a cell makes the whole chain an answer of its clock alone.
        touched: prefix.touched || chased.touched,
        ..chased
    }
}

/// `answer` with `path`, and the upstream that the path names, only where the answer stays the
/// upstream's, as `Forwarder::forward` gives them: a SERVFAIL that this server wrote, because a
/// chain question failed or a budget ran out, is no upstream's reply.
pub(crate) fn traced_answer(answer: Answer<'static>, path: resolver::Path) -> Answer<'static> {
    let upstream = match answer.source {
        Source::Forwarded => upstream_of(Some(&path)),
        _ => None,
    };
    Answer { upstream, ..answer }.with_path(path)
}

/// The upstream that a path names: the server of its last step of the question that a server
/// replied to ([`resolver::Path::answered`]), as its address and port, or as the name and port of
/// an upstream that a proxy reaches by its name.
pub(crate) fn upstream_of(path: Option<&resolver::Path>) -> Option<tadoru_core::Destination> {
    path.and_then(resolver::Path::answered)
        .map(|step| step.server.clone())
}

/// The upstream of an answer that joins `prefix` and the half `chased` after it. A half whose
/// path holds a step that a server replied to speaks for itself, with its own upstream: `None`
/// where the answer is this server's failure or its path left steps out. A half that no server
/// replied to, such as one from the cache or one whose servers stayed silent, leaves the upstream
/// of `prefix`.
pub(crate) fn joined_upstream(
    prefix: &Answer<'_>,
    chased: &Answer<'_>,
) -> Option<tadoru_core::Destination> {
    match chased.path.as_deref().and_then(resolver::Path::answered) {
        Some(_) => chased.upstream.clone(),
        None => prefix.upstream.clone(),
    }
}

/// The answer of a zone of this server at the end of a chase, after the aliases of `before`: the
/// path of both, and the upstream that `before` named, because the zone asked nobody. The AA bit
/// and the source are the ones the chase decided.
pub(crate) fn ended_in_zone<'a>(
    answer: Answer<'a>,
    before: Option<&resolver::Path>,
    upstream: Option<tadoru_core::Destination>,
    authoritative: bool,
    source: Source,
) -> Answer<'a> {
    let path = joined_path(before, answer.path.as_deref());
    Answer {
        authoritative: authoritative && !answer.unproven,
        source,
        upstream,
        path,
        ..answer
    }
}

/// The upstream of a recursed answer: the server whose reply ended the walk, as [`upstream_of`]
/// finds it. None where the path left steps out. The walk records its steps in order, so the step
/// that ended it is the first to fall past [`resolver::path::MAX_STEPS`], and the last answer
/// step kept is then an earlier server, such as one that only referred the walk on. No upstream
/// is better than a wrong one. A step left out past the end of the walk, such as a chain question
/// of the chase of a stub's reply, also leaves the row without one.
pub(crate) fn upstream_of_walk(path: &resolver::Path) -> Option<tadoru_core::Destination> {
    match path.left_out() {
        0 => upstream_of(Some(path)),
        _ => None,
    }
}

/// The path of an answer that a chase across two routes joined: the steps of the first route,
/// then those of the second, in one path that `MAX_STEPS` bounds. So the row shows the route that
/// sent the alias and the route that answered its end. The maintainer chose this on 2026-11-01.
pub(crate) fn joined_path(
    first: Option<&resolver::Path>,
    then: Option<&resolver::Path>,
) -> Option<Arc<resolver::Path>> {
    match (first, then) {
        (None, None) => None,
        (Some(only), None) | (None, Some(only)) => Some(Arc::new(only.clone())),
        (Some(first), Some(then)) => {
            let mut joined = first.clone();
            joined.absorb(then.clone(), resolver::path::Purpose::Answer);
            Some(Arc::new(joined))
        }
    }
}

/// Withdraw the local copy of the root through the walk of the root, where a set that the root
/// signs failed from it in `chase` and the verdict is Bogus. The chain questions of a forward that
/// the root zone answers go to that walk, and the copy gave their replies. The walk drops what the
/// copy proved in its own stores and, through its [`ChainFlush`], in the chain stores of the other
/// routes, this forward's among them. The forwarded answer keeps its verdict: nothing is asked
/// again here, and the next question meets no copy.
fn withdraw_copy(
    policy: &Policy,
    chase: &resolver::Chase,
    verdict: &resolver::Verdict,
    clock: &Clock,
) {
    let Some(failure) = chase.copy_failure() else {
        return;
    };
    let question = Question {
        name: failure.owner.clone(),
        qtype: failure.rtype,
        qclass: Class::IN,
    };
    if let ChainRoute::Ask(route) = policy.chain_route(&question, clock)
        && let Some(RouteWalk::Root(walk)) = &route.walk
    {
        walk.withdraw_copy(failure, verdict.validation);
    }
}

/// The flush of the chain store of the walk of the root and of every other route of the policy in
/// force, under one mark, which the walk calls where it withdrew the local copy of the root. A forward keeps its links in
/// a store of its own, and a Bogus link of a TLD there would hold the answers under it Bogus. The
/// cell of the policy is bound after the policy is built, and held weakly, because the policy holds
/// the walk that holds this.
#[derive(Debug, Default)]
pub(crate) struct ChainFlush {
    policy: std::sync::OnceLock<std::sync::Weak<arc_swap::ArcSwap<Policy>>>,
}

impl ChainFlush {
    /// Read the policy in force from `policy` at each flush. The first binding stays.
    pub(crate) fn bind(&self, policy: &Arc<arc_swap::ArcSwap<Policy>>) {
        let _ = self.policy.set(Arc::downgrade(policy));
    }
}

impl resolver::WithdrawFlush for ChainFlush {
    fn flush_beside(&self, own: &resolver::Chain) {
        let all = tadoru_core::cached::Flush::All;
        let Some(cell) = self.policy.get().and_then(std::sync::Weak::upgrade) else {
            resolver::Chain::flush_all([own], &all);
            return;
        };
        let policy = cell.load();
        let beside = policy
            .chain_stores()
            .filter(|store| !std::ptr::eq(*store, own));
        resolver::Chain::flush_all(std::iter::once(own).chain(beside), &all);
    }
}

impl Forwarder {
    /// The same route with `walk` as its walk, its trust epoch and chain store kept.
    pub(crate) fn with_walk(&self, walk: RouteWalk) -> Self {
        Self {
            suffix: self.suffix.clone(),
            exempt: self.exempt.clone(),
            walk: Some(walk),
            validator: self.validator.clone(),
            resolution: self.resolution.clone(),
            upstreams: self.upstreams.clone(),
            health: Arc::clone(&self.health),
            epoch: self.epoch,
            concurrency: self.concurrency,
            rests_on_stop: self.rests_on_stop,
        }
    }

    /// The same route with `chain` as the chain store of its validator, for a route whose links no
    /// longer hold, at `epoch`, a new trust epoch of the build ([`Epochs::next`]).
    pub(crate) fn with_chain(&self, chain: Arc<resolver::Chain>, epoch: u64) -> Self {
        Self {
            suffix: self.suffix.clone(),
            exempt: self.exempt.clone(),
            walk: self.walk.clone(),
            validator: self.validator.as_ref().map(|validator| {
                Arc::new(resolver::Validator {
                    chain,
                    ..resolver::Validator::clone(validator)
                })
            }),
            resolution: self.resolution.clone(),
            upstreams: self.upstreams.clone(),
            health: Arc::clone(&self.health),
            epoch,
            concurrency: self.concurrency,
            rests_on_stop: self.rests_on_stop,
        }
    }

    /// Judge a forwarded reply by the chain of trust, or `None` where the chain cannot be built.
    ///
    /// No zone is known, so the speaker is a resolver. Each chain question goes through the route
    /// that holds its answer, which `Policy::chain_route` names, and joins the single flight of
    /// that route's chain store. The leader hands the reply over only after its chase stored what
    /// the reply proved, so a waiter that wakes reads the store first. The questions run inside
    /// the resolution's deadline, and they take no permit of their own, because they run in the
    /// task of the leader.
    ///
    /// Each chain question that this chase asks is a child of `path`, absorbed as `chain`. A
    /// question that another chase leads, or that a zone of this server answers, sends nothing
    /// and records nothing.
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn chase(
        &self,
        validator: &Arc<resolver::Validator>,
        chase: resolver::Chase,
        request: &Request<'_>,
        policy: &Arc<Policy>,
        seen: Option<(tadoru_core::Seen, &Arc<tadoru_core::Flushes>)>,
        deadline: tokio::time::Instant,
        spend: Option<&Spend>,
        (offer, clock): (&resolver::Offer, &Clock),
        path: &mut resolver::Path,
    ) -> Result<resolver::Verdict, Unjudged> {
        let Some(spend) = spend else {
            let judged = self
                .chase_spending(
                    validator,
                    chase,
                    request,
                    policy,
                    seen,
                    deadline,
                    (offer, clock),
                    path,
                )
                .await
                .0;
            return late_at(judged, deadline);
        };
        let share = spend.take();
        let chase = chase.with_asked(share.asked).with_budget(share.budget);
        let (judged, chase) = self
            .chase_spending(
                validator,
                chase,
                request,
                policy,
                seen,
                deadline,
                (offer, clock),
                path,
            )
            .await;
        spend.give_back(chase);
        late_at(judged, deadline)
    }

    /// The chase of [`Forwarder::chase`], with the chase back where it is not lost: a step that ran
    /// past the deadline takes the chase with it, and its budget is spent. Each chain question it
    /// asks offers what `offer`, the state of the client question, says.
    #[allow(clippy::too_many_arguments)]
    async fn chase_spending(
        &self,
        validator: &Arc<resolver::Validator>,
        mut chase: resolver::Chase,
        request: &Request<'_>,
        policy: &Arc<Policy>,
        seen: Option<(tadoru_core::Seen, &Arc<tadoru_core::Flushes>)>,
        deadline: tokio::time::Instant,
        (offer, clock): (&resolver::Offer, &Clock),
        path: &mut resolver::Path,
    ) -> (Result<resolver::Verdict, Unjudged>, Option<resolver::Chase>) {
        use resolver::{Chased, Joined};
        #[cfg(test)]
        let _ended = tests::Ended;
        // The flights this chase led and answered, which stay open until it ends, so a chase that
        // joins late reads the reply rather than ask it again. It drops on every
        // way out of this chase, a cancel and an unwind included, and each drop forgets its
        // question. Declared after `_ended`, so the flights are gone before a test hears that the
        // chase ended.
        let mut open: Vec<resolver::Answered<resolver::Heard>> = Vec::new();
        let read_at = Instant::now();
        let system_time = std::time::SystemTime::now();
        let wall = validator.wall(&request.question.name, system_time, read_at);
        let anchors = validator.anchors.load();
        // One reading of the list for the whole answer, as of the anchors.
        let negative = validator.negative.load_full();
        // Each step runs on the blocking pool, so it owns what it reads
        // (`resolver::Chase::next_blocking`).
        // A clone of the clock shares its one reading and its flag, so a step reads the wall only
        // where nothing read it first, and a read in a step marks the work.
        let step = |chase: resolver::Chase| {
            let (validator, anchors, negative, policy, clock) = (
                Arc::clone(validator),
                Arc::clone(&anchors),
                Arc::clone(&negative),
                Arc::clone(policy),
                clock.clone(),
            );
            let seen = seen.map(|(seen, flushes)| (seen, Arc::clone(flushes)));
            chase.next_blocking(deadline, move |chase| {
                #[cfg(test)]
                tests::in_step(&validator.chain, &clock);
                let chains = |zone: &Name<'_>| policy.chain_store(zone, &validator.chain, &clock);
                let trust = resolver::Trust {
                    anchors: &anchors,
                    chains: &chains,
                    seen: seen.as_ref().map(|(seen, flushes)| (*seen, &**flushes)),
                    cuts: None,
                    wall,
                    negative: &negative,
                    system_time,
                    read_at,
                    support: validator.support,
                    failure_ttl: validator.failure_ttl,
                };
                chase.next(&trust, Instant::now())
            })
        };
        // A step the leader already took, so it stored its links before it handed the reply on.
        let mut taken: Option<Chased> = None;
        // Whether the store holds the link that `question` asks for now: a live link at the zone
        // that a DS or DNSKEY question is about, in the store where the next step reads it. Another
        // chase can store it after this chase's step read the store and before this chase joins
        // the flight, because a leader stores before it finishes, and the flight is gone then. An
        // SOA question finds an apex, and the store holds nothing that answers it.
        let stored = |question: &Question<'_>| {
            matches!(question.qtype, RecordType::DS | RecordType::DNSKEY)
                && policy
                    .chain_store(&question.name, &validator.chain, clock)
                    .get(&question.name, Instant::now())
                    .is_some()
        };
        // The count of flushes this resolution started under, which a reply carries, so a chase of
        // another count does not use it (`resolver::ChainReply::for_chase`).
        let flushes_seen = seen.map(|(seen, _)| seen);
        // The question this chase did not ask because the store held its link. The step after
        // reads that link. Where it asks the same question again, the link went in between, so the
        // question goes out rather than the store being read in a loop.
        let mut skipped: Option<Question<'static>> = None;
        // Whether the chain question that this chase heard last, and asked itself, got no reply
        // because it ran out of time on its own attempt or deadline, while the chase still had
        // time. Where the chase then ends unresolvable on that question, it says that nothing
        // answered in time. Each question this chase
        // takes up sets it again, so an earlier timeout says nothing of a later end.
        let mut unheard_in_time = false;
        loop {
            if tokio::time::Instant::now() >= deadline {
                return (Err(Unjudged::Late), Some(chase));
            }
            let next = match taken.take() {
                Some(next) => next,
                // A late step ends the chase, and the budget went with it.
                None => match step(chase).await {
                    Ok((back, next)) => {
                        chase = back;
                        next
                    }
                    Err(_) => return (Err(Unjudged::Unknown), None),
                },
            };
            let question = match next {
                Chased::Ask(question) => question,
                Chased::Done(verdict) => {
                    withdraw_copy(policy, &chase, &verdict, clock);
                    return (Ok(verdict), Some(chase));
                }
                Chased::Unresolvable => {
                    let why = match unheard_in_time {
                        true => Unjudged::Late,
                        false => Unjudged::Unknown,
                    };
                    return (Err(why), Some(chase));
                }
            };
            unheard_in_time = false;
            // A zone this server holds answers no chain question. It is unsigned, and it takes the
            // place of a signed parent, so the zone the question is about reads Insecure rather
            // than unresolvable. A route with nobody to ask leaves the chain unbuilt.
            let route = match policy.chain_route(&question, clock) {
                // A route that a copy or a stopped zone gave marks the work, whoever asks on it:
                // the leader of the question, a waiter, or a read of its store.
                ChainRoute::Ask(route) => {
                    if route.rests_on_stop {
                        clock.touch();
                    }
                    route
                }
                ChainRoute::Local => {
                    chase.hear_local(&question);
                    continue;
                }
                ChainRoute::Unreachable => return (Err(Unjudged::Unknown), Some(chase)),
            };
            // The steps of this question. The deadline goes into the resolution, so an attempt in
            // flight at the deadline ends as one that its deadline cut short, and keeps its step.
            let mut child = path.nested();
            let store = route
                .validator
                .as_ref()
                .map_or(&validator.chain, |validator| &validator.chain);
            // A waiter whose flight ended with nothing joins again, twice at most, and then asks
            // on its own. So one failed leader does not send every waiter to the upstream.
            let mut heard = Err(Unjudged::Unknown);
            let mut led = None;
            // A chase that would send the question reads the store again first, once per question.
            let mut moot = false;
            let read_again = skipped.as_ref() != Some(&question);
            #[cfg(test)]
            tests::hold_before_join(&question).await;
            for _ in 0..3 {
                let joined = store.ask(&question);
                #[cfg(test)]
                tests::after_join(&question);
                match joined {
                    // Dropping the leader forgets the question, so a chase that joined in the
                    // meantime reads nothing, joins again and reads the store as this one did.
                    Joined::Leader(_) if read_again && stored(&question) => {
                        moot = true;
                        break;
                    }
                    Joined::Leader(leader) => {
                        // Charged, where the budget of kept replies has room, so that the flight
                        // may stay open with it.
                        heard = route
                            .ask_chain_until(
                                &question,
                                deadline,
                                flushes_seen,
                                store,
                                offer,
                                &mut child,
                            )
                            .await
                            .map(|reply| Arc::new(reply.charged(store)));
                        led = Some(leader);
                        break;
                    }
                    Joined::Waiter(mut waiting) => {
                        #[cfg(test)]
                        tests::waiting(&question);
                        match tokio::time::timeout_at(deadline, waiting.recv()).await {
                            // A reply of a leader that started under another count of flushes,
                            // or past its TTL, is no evidence for this chase, which asks alone.
                            Ok(Some(Some(reply)))
                                if reply.for_chase(flushes_seen, Instant::now()).is_none() =>
                            {
                                break;
                            }
                            Ok(Some(Some(reply))) => {
                                heard = Ok(reply);
                                break;
                            }
                            // The leader heard nothing. That stays on the flight until the leader
                            // leaves, so this waits for that, or the next join read it again.
                            Ok(Some(None)) => {
                                if tokio::time::timeout_at(deadline, waiting.ended())
                                    .await
                                    .is_err()
                                {
                                    return (Err(Unjudged::Late), Some(chase));
                                }
                            }
                            Ok(None) => {}
                            Err(_) => return (Err(Unjudged::Late), Some(chase)),
                        }
                    }
                    // The flights are full. The question goes out on this resolution alone.
                    Joined::Refused => break,
                }
            }
            if heard.is_err() && led.is_none() && !moot && read_again && stored(&question) {
                moot = true;
            }
            if moot {
                skipped = Some(question);
                continue;
            }
            if heard.is_err() && led.is_none() {
                heard = route
                    .ask_chain_until(&question, deadline, flushes_seen, store, offer, &mut child)
                    .await
                    .map(Arc::new);
            }
            path.absorb(child, resolver::path::Purpose::Chain);
            // A chain question to a learned stub past its expire has nobody to ask, as a route with
            // nobody to ask has, and it says so: the answer is SERVFAIL with code 22. Review found
            // it read as any reply that did not come.
            if matches!(heard, Err(Unjudged::StubExpired)) {
                if let Some(leader) = led {
                    leader.finish(None);
                }
                return (Err(Unjudged::StubExpired), Some(chase));
            }
            unheard_in_time = matches!(heard, Err(Unjudged::Late));
            let heard = heard.ok();
            chase.hear(
                &question,
                heard.as_deref().map(resolver::ChainReply::message),
                heard.as_deref().map(resolver::ChainReply::bound),
            );
            if let Some(leader) = led {
                // A late step stored nothing yet, and the waiters judge the reply themselves.
                let Ok((back, next)) = step(chase).await else {
                    leader.finish(heard);
                    return (Err(Unjudged::Unknown), None);
                };
                chase = back;
                taken = Some(next);
                // A reply stays with its open flight until this chase ends, where another chase can
                // use it now. No reply, one that the budget had no room for, and one that no other
                // chase may use, such as one of TTL 0, finish the flight at once: its waiters join
                // again, and the next chase leads a flight that the others share.
                let shared = heard.as_ref().is_some_and(|reply| {
                    reply.kept() && reply.for_chase(flushes_seen, Instant::now()).is_some()
                });
                match shared {
                    true => open.push(leader.answer(heard)),
                    false => leader.finish(heard),
                }
                #[cfg(test)]
                tests::answered(&question).await;
            }
        }
    }

    /// The reply to one chain question from this route, with DO and CD set: from the upstreams,
    /// or from the walk. `None` where no usable reply came. Nothing here judges it, because the
    /// chase checks the sets it asked for itself. It reads no cache and writes none.
    ///
    /// With the reply comes the local copy of the root that gave it, where the walk of the route
    /// took it from one.
    async fn ask_chain(
        &self,
        question: &Question<'static>,
        deadline: tokio::time::Instant,
        offer: &resolver::Offer,
        path: &mut resolver::Path,
    ) -> Result<
        (
            Message<'static>,
            Option<Arc<resolver::local_root::Installed>>,
        ),
        Unjudged,
    > {
        let kind = match question.qtype {
            RecordType::DS => "ds",
            RecordType::DNSKEY => "dnskey",
            _ => "soa",
        };
        let route = match self.suffix {
            Some(_) => "forward",
            None => "ordinary",
        };
        counter!(telemetry::DNSSEC_CHAIN_QUESTIONS, "type" => kind, "route" => route).increment(1);
        self.ask_unjudged_tagged(question, deadline, offer, path)
            .await
    }

    /// [`Self::ask_chain`], with the reply shared, as the single flight of the chain store hands
    /// it on: its TTL counts from now, and it carries `seen`, the count of flushes that the
    /// resolution of the chase that asked started under, and the epoch of `store`, the store of
    /// its flight, read before it asks. It carries the tag of the copy of the root that gave it, so
    /// the links proved from it, and every waiter of its flight, keep where it came from.
    async fn ask_chain_until(
        &self,
        question: &Question<'static>,
        deadline: tokio::time::Instant,
        seen: Option<tadoru_core::Seen>,
        store: &resolver::Chain,
        offer: &resolver::Offer,
        path: &mut resolver::Path,
    ) -> Result<resolver::ChainReply, Unjudged> {
        let epoch = store.epoch();
        self.ask_chain(question, deadline, offer, path)
            .await
            .map(|(message, copy)| {
                resolver::ChainReply::new(message, Instant::now(), seen, epoch).with_copy(copy)
            })
    }

    /// Ask this route one question with DO and CD set, and give back the reply nobody judged.
    ///
    /// Apart from [`Self::ask_chain`] because the counter belongs to the chain of trust. The probe of
    /// the routes asks the same way and is not a chain question, and counting it would make every
    /// reload look like validation work.
    ///
    /// Both callers are work of the server, the probe of a negative trust anchor and the fetch of
    /// the root keys, so a walk that the question takes walks as with `recursion_parallel` 1, with
    /// no group.
    pub(crate) async fn ask_with_dnssec(
        &self,
        question: &Question<'static>,
    ) -> Option<Message<'static>> {
        let deadline = tokio::time::Instant::now() + self.resolution.deadline();
        let offer = resolver::Offer::default().unwaited();
        self.ask_unjudged(question, deadline, &offer, &mut resolver::Path::off())
            .await
            .ok()
    }

    /// The reply of [`Self::ask_with_dnssec`], or why none came: [`Unjudged::StubExpired`] where
    /// this is the walk of a learned stub past its expire, [`Unjudged::Late`] where nothing
    /// answered in time, and [`Unjudged::Unknown`] for every other failure. Nothing answered in
    /// time where the last attempt of the upstreams timed out or their deadline was spent, or
    /// where the walk ran out of its deadline, also while it primed ([`walk_timed_out`]), as the
    /// answer of a forward and of a walk read it. A reply with a
    /// failure code is no timeout, and neither is a walk whose servers each timed out.
    ///
    /// It ends at `until` at the latest. The upstreams take it as the bound of their resolution, so
    /// an attempt that it cuts ends with its error and its sample, as a later half of a chase across
    /// routes ends, and records its step in `path`. The walk takes it as its deadline, and
    /// records its steps in `path` too. Each datagram offers what `offer`, the state of the client
    /// question of the chase, says.
    pub(crate) async fn ask_unjudged(
        &self,
        question: &Question<'static>,
        until: tokio::time::Instant,
        offer: &resolver::Offer,
        path: &mut resolver::Path,
    ) -> Result<Message<'static>, Unjudged> {
        self.ask_unjudged_tagged(question, until, offer, path)
            .await
            .map(|(message, _)| message)
    }

    /// [`Self::ask_unjudged`], with the local copy of the root that gave the records of the
    /// reply, where the walk of the root took them from one. The walk of a stub and
    /// the upstreams never read the copy, so they give none.
    async fn ask_unjudged_tagged(
        &self,
        question: &Question<'static>,
        until: tokio::time::Instant,
        offer: &resolver::Offer,
        path: &mut resolver::Path,
    ) -> Result<
        (
            Message<'static>,
            Option<Arc<resolver::local_root::Installed>>,
        ),
        Unjudged,
    > {
        let request = Request {
            dnssec_ok: true,
            checking_disabled: true,
            ..Request::new(question.clone())
        };
        match &self.walk {
            // The walk ends at `until` itself, so its steps come back with it. The cut from
            // outside is the net under a step of the walk that does not look at the deadline,
            // such as a check of signatures, and it loses the steps of that walk. It waits
            // `CUT_GRACE` past `until`, so the walk's own deadline wins where both fall at once.
            Some(RouteWalk::Root(walk)) => {
                let deadline = until.min(tokio::time::Instant::now() + self.resolution.deadline());
                tokio::time::timeout_at(
                    until + CUT_GRACE,
                    walk.resolve_unjudged(&request, deadline, offer, path),
                )
                .await
                .unwrap_or(Err(resolver::IterationError::DeadlineSpent))
                .map_err(|error| match walk_timed_out(&error) {
                    true => Unjudged::Late,
                    false => Unjudged::Unknown,
                })
            }
            Some(RouteWalk::Stub(walk)) => {
                let deadline = until.min(tokio::time::Instant::now() + self.resolution.deadline());
                match tokio::time::timeout_at(
                    until + CUT_GRACE,
                    walk.resolve_offering(&request, deadline, offer, path),
                )
                .await
                {
                    Ok(Ok(walked)) => Ok((walked.reply, None)),
                    Ok(Err(resolver::IterationError::StubExpired { .. })) => {
                        Err(Unjudged::StubExpired)
                    }
                    Ok(Err(error)) if walk_timed_out(&error) => Err(Unjudged::Late),
                    Err(_) => Err(Unjudged::Late),
                    Ok(Err(_)) => Err(Unjudged::Unknown),
                }
            }
            None => self
                .resolution
                .resolve_offering(
                    &request,
                    &self.upstreams,
                    &self.health,
                    Some(until),
                    offer,
                    path,
                )
                .await
                .map_err(|error| match error {
                    resolver::UpstreamError::TimedOut { .. }
                    | resolver::UpstreamError::DeadlineSpent { .. } => Unjudged::Late,
                    _ => Unjudged::Unknown,
                })
                .and_then(|reply| match resolver::is_failure_code(reply.rcode()) {
                    true => Err(Unjudged::Unknown),
                    false => Ok((reply, None)),
                }),
        }
    }
}

/// The most hops of an alias chain this server tests.
///
/// Sixteen, which is the bound `resolver::cacheable` walks a chain under. A chain that goes past it
/// is not walked further, and [`DnsService::cloaked`] refuses the answer rather than sending it.
/// The resolver's bound does not cover this, which review found: a forwarded answer arrives whole
/// from somebody else, so a walk over an answer needs a number of its own.
pub(crate) const MAX_CHAIN: usize = 16;

/// The alias chain inside an answer, from the question's name forward.
///
/// An answer with no alias builds an empty one and allocates nothing for it. That is nearly every
/// answer. A target is owned, because a DNAME leads to a name that no record of the answer holds.
///
/// The question's own name is not a target. The first test read it before the lookup, and reading
/// it twice is work with no answer in it.
#[derive(Debug, Default)]
pub(crate) struct AliasChain {
    /// The targets, in the order the chain reaches them.
    pub(crate) targets: Vec<Name<'static>>,
    /// Why the walk stopped where it did.
    pub(crate) stop: Cut,
}

/// Why a walk of an answer's alias chain stopped.
///
/// One value rather than a flag for each reason: the two reasons that are not `Ended` each refuse
/// the answer, and they refuse it with a different line in the log. An enum keeps a third reason
/// from arriving as a third flag that the caller can forget.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Cut {
    /// The chain ran out, or it returned to a name the walk had been to. Every target was read.
    #[default]
    Ended,
    /// A CNAME continued past [`MAX_CHAIN`], so there is a target no rule was read against.
    TooLong,
    /// A link cannot be read: two CNAMEs of one name with two targets, two DNAMEs above it that
    /// disagree, or a CNAME that disagrees with its DNAME. The answer has no one chain to walk.
    Ambiguous,
    /// A name the walk reached is an alias and owns other data.
    Crowded,
}

/// The first rewrite in this answer that leads into this network, if any.
///
/// The rebinding check reads addresses, and a rewrite carries a name. So an answer from outside can
/// point a public name at `nas.home.arpa` and carry no address at all, and the client asks for that
/// target next. This server answers it from a zone, with no check over the answer, and the client's
/// origin is still the public name. That is a rebinding attack with the address arriving one query
/// later.
///
/// Two record types rewrite a name. A CNAME names one name, so what it leads to is looked up. A DNAME
/// rewrites a whole subtree (RFC 6672), so the name a client ends up asking for is not in the answer
/// and the subtree is what gets tested. A first version read CNAME alone, and a bare DNAME walked
/// past it. Review found that, and also that the only other rule reading DNAMEs is a blocking rule,
/// which does nothing on a server that blocks nothing.
///
/// Only for a question that carries an address, because the attack needs a client to connect. A
/// question for MX or TXT that gets an alias into a local zone leads to an MX or a TXT record there,
/// and nothing connects to one. `ANY` counts, because an address is among what it asks for, and so
/// do SVCB and HTTPS, whose hints a client connects to (RFC 9460 section 7.3).
///
/// A rewrite the exemption covers is skipped, which is [`Policy::exempts`] and the same rule the
/// address check reads. A `[[forward]]` to a router exists to answer the names of its own suffix, and
/// a rewrite between two of them is that router's business. One owned by a name that forward does not
/// answer for is not, and it is read.
///
/// Every record of the answer, rather than the chain the question walked. A chain walk that stopped
/// early leaves a record no rule was read against, and the rewrite can be exactly that record.
pub(crate) fn alias_inside<'a>(
    question: &Question<'_>,
    records: &'a [Record<'a>],
    policy: &Policy,
    forwarder: &Forwarder,
    (flattened, clock): (&flattened::Flattened, &Clock),
) -> Option<(&'a Record<'a>, Name<'a>)> {
    if !connects(question.qtype) {
        return None;
    }
    records.iter().find_map(|record| {
        // The type first, because most records in an answer are not a rewrite, and both tests after
        // this one walk something. Review found this the other way round.
        let binding = matches!(
            question.qtype,
            RecordType::SVCB | RecordType::HTTPS | RecordType::ANY
        ) && matches!(&record.rdata, RData::Svcb(_) | RData::Https(_));
        let rewrites = binding
            || matches!(&record.rdata, RData::Cname(_))
            || record.record_type() == RecordType::DNAME;
        if !rewrites || policy.exempts(forwarder.exempt.as_ref(), &record.name) {
            return None;
        }
        match &record.rdata {
            // An SVCB or HTTPS record from upstream sends a client to its target as an alias does:
            // in AliasMode to the records of the same type there, and in ServiceMode to its
            // addresses (RFC 9460 sections 2.4.2 and 2.5.2). A target of `.` is the owner, whose
            // addresses the address check reads.
            RData::Svcb(service) | RData::Https(service) if !service.target().is_root() => {
                let target = service.target();
                let leads = match service.priority() {
                    0 => policy.leads_into_this_network(
                        target,
                        record.record_type(),
                        (Some(flattened), clock),
                    ),
                    _ => policy
                        .hosts_lead_inside(std::slice::from_ref(target), (Some(flattened), clock)),
                };
                leads.then(|| (record, target.clone()))
            }
            RData::Cname(target) => policy
                .leads_into_this_network(target, question.qtype, (Some(flattened), clock))
                .then(|| (record, target.clone())),
            // A DNAME rewrites the question rather than naming one name, so the name a client ends
            // up asking for is worked out and then read by the same rule. A first version tested the
            // whole target subtree, which refused a rewrite into an empty served zone and broke three
            // of this crate's own tests.
            _ if record.record_type() == RecordType::DNAME => {
                let target = dname_target(&record.rdata)?;
                let asked = rewritten_by(&question.name, &record.name, &target)?;
                policy
                    .leads_into_this_network(&asked, question.qtype, (Some(flattened), clock))
                    .then_some((record, asked))
            }
            _ => None,
        }
    })
}

/// Whether an answer of `qtype` gives a client somewhere to connect to: the address records, and
/// SVCB and HTTPS with their hints (RFC 9460 section 7.3). `ANY` counts, because an address is among
/// what it asks for. The alias check of rebinding reads no other type.
fn connects(qtype: RecordType) -> bool {
    matches!(
        qtype,
        RecordType::A | RecordType::AAAA | RecordType::ANY | RecordType::SVCB | RecordType::HTTPS
    )
}

/// What the DNAMEs of an answer make of the names that a client asks for.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Rewrites {
    /// Each name made, every one of them read.
    Read(Vec<Name<'static>>),
    /// The walk stopped short of its end, at its bound or at a DNAME whose target does not read,
    /// so where it leads is not known. The names made until then.
    Unread(Vec<Name<'static>>),
}

/// The name that `record` sends a client on to: the target of a CNAME where `cnames` says so, and
/// that of an SVCB or HTTPS record, other than the root, where `bindings` says so.
pub(crate) fn alias_target<'r, 'n>(
    record: &'r Record<'n>,
    cnames: bool,
    bindings: bool,
) -> Option<&'r Name<'n>> {
    match &record.rdata {
        RData::Cname(target) if cnames => Some(target),
        RData::Svcb(service) | RData::Https(service) if bindings && !service.target().is_root() => {
            Some(service.target())
        }
        _ => None,
    }
}

/// How many names above the names of a walk [`dname_rewrites`] reads for one answer, at most.
///
/// Each read hashes a name of up to 255 octets, so the bound holds the cost of a hostile answer
/// with thousands of deep names. A walk that would read more is `Unread`, which refuses the answer.
/// That is safe, because the walk runs only where the answer holds a DNAME and a zone is stopped,
/// and a valid answer reads few: one for each label depth of a DNAME owner, for the question, the
/// targets of the answer and `MAX_CHAIN` names made.
pub(crate) const MAX_DNAME_PROBES: usize = MAX_CHAIN * 64;

/// The names that `dnames` make of the names in `first` and of each name they make in turn, as a
/// client follows them (RFC 6672 section 3.3), so a DNAME into the owner of another is followed
/// too, with the number of names above them that the walk read.
///
/// A DNAME rewrites each name strictly below its owner (RFC 6672 section 2.3). The owners are
/// indexed once, the same DNAME once, by their folded bytes and by their depth in labels. Each
/// name of the walk reads the name above it at each depth where an owner is, and at no other, and
/// no name is read where the answer holds no DNAME. So the cost grows with the names and the depths
/// of the owners, not with the names times the DNAMEs, and [`MAX_DNAME_PROBES`] bounds it. Each
/// name is read once. The names in `first` are the question and the targets of the answer,
/// borrowed and charged to no bound of the steps. The steps that the DNAMEs make are bounded as a
/// walk is, checked before each one: `MAX_CHAIN` DNAMEs that rewrite a name, and `MAX_CHAIN` names
/// made. Past a bound the walk is `Unread`, because the names past it are not read. A DNAME whose
/// payload does not read as one name, which `dns-proto` keeps opaque, ends the walk `Unread` where
/// it rewrites a name, because this server cannot say what it makes. Review found one round of
/// rewrites, a round built whole before its bound, every DNAME of an answer counted against the
/// bound, an opaque DNAME read as a rewrite into the root, the targets of the answer counted as
/// steps, and then each name above a name hashed in full at every label.
pub(crate) fn dname_rewrites(first: &[&Name<'_>], dnames: &[&Record<'_>]) -> (Rewrites, usize) {
    use std::hash::{BuildHasher, Hasher};
    if dnames.is_empty() {
        return (Rewrites::Read(Vec::new()), 0);
    }
    let hasher = std::collections::hash_map::RandomState::new();
    // The folded bytes of a name, as `Name` compares them.
    let key = |wire: &[u8]| {
        let mut hash = hasher.build_hasher();
        for byte in wire {
            hash.write_u8(byte.to_ascii_lowercase());
        }
        hash.finish()
    };
    // Where each label of a name starts in its wire form, the root last.
    let starts = |wire: &[u8]| {
        let mut starts = Vec::new();
        let mut offset = 0;
        while let Some(&length) = wire.get(offset) {
            starts.push(offset);
            if length == 0 {
                break;
            }
            offset += 1 + usize::from(length);
        }
        starts
    };
    let mut owners: std::collections::HashMap<u64, Vec<(usize, &Record<'_>)>> =
        std::collections::HashMap::new();
    let mut depths = Vec::new();
    for (index, dname) in dnames.iter().enumerate() {
        let bucket = owners.entry(key(dname.name.wire())).or_default();
        if !bucket
            .iter()
            .any(|(_, same)| same.name == dname.name && same.rdata == dname.rdata)
        {
            bucket.push((index, dname));
            depths.push(starts(dname.name.wire()).len() - 1);
        }
    }
    depths.sort_unstable();
    depths.dedup();
    let mut asked = std::collections::HashSet::new();
    let first: Vec<&Name<'_>> = first
        .iter()
        .copied()
        .filter(|name| asked.insert(*name))
        .collect();
    let mut made: Vec<Name<'static>> = Vec::new();
    let mut seen = std::collections::HashSet::new();
    let mut used = Vec::new();
    let mut probes = 0;
    for at in 0.. {
        let owned;
        let name = match first.get(at) {
            Some(name) => *name,
            None => match made.get(at - first.len()) {
                Some(name) => {
                    owned = name.clone();
                    &owned
                }
                None => break,
            },
        };
        let wire = name.wire();
        let starts = starts(wire);
        let labels = starts.len() - 1;
        // Only the names strictly above this one, so at the depths below its own.
        for &depth in depths.iter().take_while(|depth| **depth < labels) {
            if probes == MAX_DNAME_PROBES {
                return (Rewrites::Unread(made), probes);
            }
            probes += 1;
            let above = wire.get(starts[labels - depth]..).unwrap_or_default();
            let Some(bucket) = owners.get(&key(above)) else {
                continue;
            };
            for &(index, dname) in bucket {
                if !dname.name.wire().eq_ignore_ascii_case(above) {
                    continue;
                }
                let RData::Dname(into) = &dname.rdata else {
                    return (Rewrites::Unread(made), probes);
                };
                if !used.contains(&index) {
                    if used.len() == MAX_CHAIN {
                        return (Rewrites::Unread(made), probes);
                    }
                    used.push(index);
                }
                let Some(next) = rewritten_by(name, &dname.name, into) else {
                    continue;
                };
                if asked.contains(&next) || seen.contains(&next) {
                    continue;
                }
                if made.len() == MAX_CHAIN {
                    return (Rewrites::Unread(made), probes);
                }
                seen.insert(next.clone());
                made.push(next);
            }
        }
    }
    (Rewrites::Read(made), probes)
}

/// The name a DNAME turns `question` into, or `None` where that DNAME does not apply.
///
/// RFC 6672 section 3.4.1 replaces the owner's labels with the target's, so the prefix of the
/// question is kept and the tail is swapped. [`Name::rewritten`] holds the arithmetic, and the walk
/// of the recursive resolver reads the same function.
///
/// `None` where the DNAME does not own the question, where the question is the owner itself, because
/// a DNAME does not rewrite its own owner, and where the result is too long to be a name. A client
/// cannot use that last one either (RFC 6672 section 2.2 makes it YXDOMAIN).
fn rewritten_by(question: &Name<'_>, owner: &Name<'_>, target: &Name<'_>) -> Option<Name<'static>> {
    match question.rewritten(owner, target) {
        dns_proto::Rewrite::Into(name) => Some(name),
        dns_proto::Rewrite::NotBelow | dns_proto::Rewrite::TooLong => None,
    }
}

/// The name a DNAME rewrites into.
///
/// `dns-proto` types a DNAME whose payload is one name, and keeps any other payload opaque. An
/// opaque one answers with the root, which every name is under, so such a record counts as
/// rewriting into whatever this server holds. A DNAME from the internet that this cannot read is a
/// record a client acts on and this server cannot judge, and serving it is the worse of the two
/// answers.
fn dname_target(rdata: &RData<'_>) -> Option<Name<'static>> {
    match rdata {
        RData::Dname(target) => Some(target.clone().into_owned()),
        RData::Unknown(_) => Some(Name::root()),
        _ => None,
    }
}

/// What this server's own data says about a name an alias points at.
///
/// Three answers rather than a boolean, because a local alias has to be followed. A zone holding
/// `away IN CNAME outside.example.com.` leads out, and treating every alias as leading in refuses a
/// legitimate answer. Review found that.
#[derive(Debug)]
pub(crate) enum LeadsTo {
    /// An address on this network. An alias here is the attack.
    Inside,
    /// Nothing that leads in: no record, a public address, or a destination whose answers are read.
    Outside,
    /// An alias of this server's own, to follow.
    Alias(Name<'static>),
    /// The hosts that SVCB or HTTPS records in ServiceMode send a client to: each named target,
    /// and the owner for a target of `.`. Their addresses decide (RFC 9460 section 2.5.2).
    Endpoints(Vec<Name<'static>>),
}

impl LeadsTo {
    /// What a zone's answer means for the rule.
    ///
    /// `Rebinding::points_inside` decides what inside means, so this rule and the rule that reads
    /// addresses cannot drift apart. That is also where an operator's own prefixes arrive, and a
    /// routed IPv6 prefix a zone answers with is inside for the same reason a private address is.
    /// NODATA and a name the zone does not hold lead nowhere, which is what every empty served zone
    /// answers.
    pub(crate) fn of(found: zone::Found<'_>, rebinding: &tadoru_core::Rebinding) -> Self {
        match found {
            zone::Found::Data(records) => Self::from_records(records, rebinding),
            zone::Found::Made(records) => Self::from_records(&records, rebinding),
            // An ANAME owner needs its set, so [`Policy::local_answer`] reads it before this, for
            // every class of zone. Refusing is the safe answer to a shape that changed.
            zone::Found::Flattened { .. } => Self::Inside,
            zone::Found::Alias(record) => match &record.rdata {
                RData::Cname(target) => Self::Alias(target.clone().into_owned()),
                // A zone answers `Alias` for a CNAME and nothing else, so this arm is unreachable
                // today. Refusing rather than serving is the safe answer to a shape that changed.
                _ => Self::Inside,
            },
            zone::Found::MadeAlias(record) => match &record.rdata {
                RData::Cname(target) => Self::Alias(target.clone().into_owned()),
                _ => Self::Inside,
            },
            // A DNAME above the name, followed like a CNAME to the name it maps to. So a DNAME into
            // a name of this network leads in, and one out of every zone leads out.
            zone::Found::Rewritten { alias, .. } => match &alias.rdata {
                RData::Cname(target) => Self::Alias(target.clone().into_owned()),
                _ => Self::Inside,
            },
            // A mapping longer than a name can be. The client gets YXDOMAIN and no name to ask for
            // next (RFC 6672 section 2.2).
            zone::Found::NoData | zone::Found::Missing | zone::Found::TooLong(_) => Self::Outside,
            // A cut needs the forwards of the policy, so [`Policy::local_answer`] reads it before
            // this. A zone this build serves holds no cut. Refusing is the safe answer to a shape
            // that changed.
            zone::Found::Referral(_) => Self::Inside,
        }
    }

    /// What an A, AAAA or ANY question at an ANAME owner leads to: the addresses of the family
    /// asked for in the set of the owner, both for ANY, and the other records of the name.
    ///
    /// Any set that the map holds counts, fresh or not, because a set past its lifetime can still
    /// answer within the stale limit. A set from a target in a local zone is local data, and it can
    /// hold an address of this network. An alias from outside to such an owner is the attack.
    ///
    /// [`Policy::local_answer`] reads the targets of the owner before this, so no set leads where
    /// the other records lead.
    pub(crate) fn of_set(
        set: Option<&flattened::FlatSet>,
        data: &[Record<'_>],
        qtype: RecordType,
        rebinding: &tadoru_core::Rebinding,
    ) -> Self {
        let four = matches!(qtype, RecordType::A | RecordType::ANY);
        let six = matches!(qtype, RecordType::AAAA | RecordType::ANY);
        let inside = set.is_some_and(|set| {
            let fours = set.a().iter().filter(|_| four).map(|four| RData::A(*four));
            let sixes = set
                .aaaa()
                .iter()
                .filter(|_| six)
                .map(|six| RData::Aaaa(*six));
            fours
                .chain(sixes)
                .any(|rdata| rebinding.address_inside(&rdata).is_some())
        });
        match inside {
            true => Self::Inside,
            false => Self::from_records(data, rebinding),
        }
    }

    fn from_records(records: &[Record<'_>], rebinding: &tadoru_core::Rebinding) -> Self {
        if records
            .iter()
            .any(|record| record_points_inside(record, rebinding))
        {
            return Self::Inside;
        }
        // An SVCB or HTTPS record in AliasMode sends a client on to its target, as a CNAME does
        // (RFC 9460 section 2.4.2). A target of `.` names no service, and leads nowhere.
        let alias = records.iter().find_map(|record| match &record.rdata {
            RData::Svcb(binding) | RData::Https(binding)
                if binding.priority() == 0 && !binding.target().is_root() =>
            {
                Some(binding.target().clone().into_owned())
            }
            _ => None,
        });
        if let Some(target) = alias {
            return Self::Alias(target);
        }
        // One in ServiceMode sends a client to the addresses of its target, or of its owner for a
        // target of `.` (RFC 9460 section 2.5.2).
        let hosts: Vec<Name<'static>> = records
            .iter()
            .filter_map(|record| match &record.rdata {
                RData::Svcb(binding) | RData::Https(binding) if binding.priority() != 0 => {
                    let host = match binding.target().is_root() {
                        true => &record.name,
                        false => binding.target(),
                    };
                    Some(host.clone().into_owned())
                }
                _ => None,
            })
            .collect();
        match hosts.is_empty() {
            true => Self::Outside,
            false => Self::Endpoints(hosts),
        }
    }
}

/// Whether one record holds an address that belongs to this network: an address record, or a hint
/// of SVCB or HTTPS.
fn record_points_inside(record: &Record<'_>, rebinding: &tadoru_core::Rebinding) -> bool {
    rebinding.address_inside(&record.rdata).is_some()
}

/// The answer without each SVCB or HTTPS set that holds a record which does not read as its type,
/// and without the signatures over that set.
///
/// The rebinding check cannot read the hints inside such a record, so an address of this network
/// could pass in it. A client rejects the whole set anyway, because one record of it is malformed
/// (RFC 9460 section 2.2), so the set goes whole rather than one record of it.
pub(crate) fn without_unread_bindings(mut answer: Answer<'_>) -> Answer<'_> {
    let unread = |rdata: &RData<'_>| {
        matches!(rdata, RData::Unknown(data)
            if matches!(data.record_type(), RecordType::SVCB | RecordType::HTTPS))
    };
    // The sets the cache would keep go the same way, or a later question gets the set from there.
    answer
        .cacheable
        .retain(|set| !set.rdata().iter().any(&unread));
    let unread: Vec<(Name<'static>, RecordType)> = answer
        .records
        .iter()
        .filter(|record| unread(&record.rdata))
        .map(|record| (record.name.clone().into_owned(), record.record_type()))
        .collect();
    if unread.is_empty() {
        return answer;
    }
    answer.records.retain(|record| {
        let rtype = match &record.rdata {
            RData::Rrsig(rrsig) => rrsig.type_covered(),
            _ => record.record_type(),
        };
        !unread
            .iter()
            .any(|(name, unread)| *unread == rtype && *name == record.name)
    });
    answer
}

/// What the rebinding check says about an answer that arrived from outside.
///
/// Three outcomes rather than an `Option`, because an answer the allow list covers is neither
/// refused nor ordinary. It goes to the client that asked and it stays out of the cache, and an
/// `Option` would have the caller read the allow list a second time to tell those two apart.
#[derive(Debug)]
pub(crate) enum Rebound {
    /// Nothing the question reaches points inside, or the check is off. The answer is cached as any
    /// other is.
    Ordinary,
    /// The answer points inside and `rebind_allow` names the question. Serve it, store nothing.
    Allowed,
    /// The answer points inside and no exception covers it. The client gets SERVFAIL.
    Refused(RebindRefusal),
}

/// What a refusal of rebinding protection names, for its log line ([`DnsService::rebound`]).
#[derive(Debug, Clone)]
pub(crate) enum RebindRefusal {
    /// An alias at `owner` whose `target` is a name of this network.
    Alias {
        owner: Name<'static>,
        target: Name<'static>,
    },
    /// A record at `owner` with an address inside the network.
    Address {
        owner: Name<'static>,
        address: std::net::IpAddr,
    },
}

impl RebindRefusal {
    /// Log the refusal of the answer to `question`.
    ///
    /// The name asked for and the name that answered, because a refusal an operator cannot act on
    /// is a refusal they turn off. A chain that ends inside the network is refused over its last
    /// hop, and the question alone does not say which name carried the address. Both are names, so
    /// `store_names = false` takes them out and leaves the address or the target, which is not
    /// somebody's browsing. `cloaked` writes its own refusal the same way.
    /// Found by review.
    ///
    /// `store_names` is on only where it was on as the resolution started and is on as the line is
    /// written ([`DnsService::names_at`]). So a reload that turns names off during a resolution
    /// keeps them out of its line, and one that turns them on names no question asked while they
    /// were off.
    pub(crate) fn log(&self, store_names: bool, question: &Question<'_>) {
        match self {
            Self::Alias { owner, target } => refused_alias(store_names, question, owner, target),
            Self::Address { owner, address } => {
                let reason = "refused an answer that points at a private address";
                match store_names {
                    true => tracing::warn!(
                        question = %question.name,
                        owner = %owner,
                        %address,
                        "{reason}"
                    ),
                    false => tracing::warn!(%address, "{reason}"),
                }
            }
        }
    }

    /// Count the refusal of one reply that goes out, in `dns_refused_total`.
    pub(crate) fn count() {
        counter!(
            telemetry::REFUSED,
            "reason" => telemetry::REFUSED_REBINDING,
        )
        .increment(1);
    }
}

/// Whether the lines of the resolver for a question that goes outside may name it: where
/// `store_names` is on, and never for a lookup of the server itself (`flatten_lookup`). The
/// resolver reads the value once, as the resolution starts, so a reload during a lookup of the DNS
/// client cannot reach its lines. A lookup of the server names no question there at all.
fn names_outside(policy: &Policy, deciding: &Deciding<'_>) -> bool {
    policy.settings.privacy.store_names && deciding.origin != Origin::Server
}

/// Log the refusal of an answer whose alias points into this network. The caller counts it.
/// `store_names` is read as for [`RebindRefusal::log`].
fn refused_alias(store_names: bool, question: &Question<'_>, owner: &Name<'_>, target: &Name<'_>) {
    let reason = "refused an answer whose alias points into this network";
    match store_names {
        true => tracing::warn!(
            question = %question.name,
            owner = %owner,
            %target,
            "{reason}"
        ),
        // The target stays, and the question goes. The question is the name somebody browsed to,
        // which is what the setting keeps out of a log. The target is a name in the operator's own
        // network, chosen by whoever wrote the hostile answer rather than by a client, so it reveals
        // no browsing and it is the one field an operator needs to act.
        // Review found the first version logging neither.
        false => tracing::warn!(%target, "{reason}"),
    }
}

/// SERVFAIL in place of an answer from outside to `question` that reaches into a stopped zone
/// ([`Policy::leads_into_stopped`]), and the answer itself otherwise. `asked` holds the bits of
/// the client, not the ones that went out: DO, which the route of a name reads, and CD, without
/// which the client never reads the held chain of a failure of validation, so the chain is read
/// for a client with CD set alone. Any other client gets that failure as it is, with its code.
///
/// The SERVFAIL carries no record and no held chain. It keeps the verdict, the source and the
/// upstream, so the query log, the counts of validation and the Extended DNS Error say what the
/// answer was and where it came from. AD stays clear, because a SERVFAIL holds no data. The log
/// line names nobody's question.
pub(crate) fn held_to_stops(
    policy: &Policy,
    question: &Question<'_>,
    (asked, clock): (Asked, &Clock),
    answer: Answer<'static>,
) -> Answer<'static> {
    let (held, held_authorities) = match (&answer.held, asked.checking_disabled) {
        (Some(held), true) => (held.answers.as_slice(), held.authorities.as_slice()),
        _ => (&[][..], &[][..]),
    };
    if !policy.leads_into_stopped(
        question,
        &answer.records,
        held,
        [&answer.authorities, held_authorities],
        asked.dnssec_ok,
        clock,
    ) {
        return answer;
    }
    tracing::debug!("an answer from outside reaches into a stopped zone, and is answered SERVFAIL");
    Answer {
        source: answer.source,
        upstream: answer.upstream,
        path: answer.path,
        verdict: answer.verdict,
        ..Answer::code(Rcode::SERVFAIL)
    }
}

/// The answer with the records nobody asked for taken out of its answer section.
///
/// `resolver::cacheable` drops them on the way into the cache: an answer for `example.com` that
/// also offers a record for `bank.example` is the oldest poisoning attempt there is. The client
/// used to get them anyway, and a stub that caches more than its own question caches them. This
/// server's cache does not, and a client's cache is not this server's to choose. Found by review.
///
/// [`Reached`] holds the rule per record. This builds what that rule reads: the names the walk read
/// in order, and the owner of each DNAME the answer explains.
///
/// A query **for** an alias is answered with the alias, and the chain it starts is not followed
/// (RFC 1034 section 4.3.2). So a CNAME question walks nothing and keeps the queried name alone,
/// which is what `resolver::cacheable` keeps for one. Following the chain here let `q CNAME bank`
/// carry a record for `bank` to the client while the cache took the alias alone. Found by review.
///
/// Two shapes keep the answer section as it arrived. A chain that did not end cleanly is one: two
/// aliases at one name and a chain past the bound both leave a set of names that stops early, and a
/// scrub against it takes the answer's last record out. That is a broken answer rather than a
/// refused one. Such a reply is refused on every path, not only where a rule can block: the
/// forwarder and the walk read each reply as it arrives, and one whose chain they cannot walk fails
/// its attempt. Review found the truncated chain.
///
/// A question in every class is the other. `alias_at` matches the class of a record against the
/// question's, so such a question walks no chain at all, and a scrub against an empty walk takes
/// out the alias the answer is built on.
///
/// The authority and the additional sections are left alone, but for the DNSSEC records a client
/// without DO does not get. An SOA belongs to a zone above the
/// name, and an address record for a mail exchange belongs to a name nobody asked for, so "the
/// chain reached it" is the wrong question about them. Neither section is cached, apart from the
/// SOA of a denial, which `resolver::cacheable` stores under the denied name.
pub(crate) fn without_volunteered<'a>(request: &Request<'_>, mut answer: Answer<'a>) -> Answer<'a> {
    // Owned, because `chain_of` ties the question's lifetime to the records it walks and the
    // records here outlive the request. One name and one per hop, on the path that just waited
    // for an upstream.
    // The DNSSEC records stay here, whoever asked. The writer takes them out for a client that
    // set no DO (RFC 4035 section 3.2.1), so each client of one coalesced answer gets what its own
    // bit asks for.
    let question = request.question.clone().into_owned();
    if question.qclass == Class::ANY {
        return answer;
    }
    let hops: Vec<Name<'static>> = match question.qtype == RecordType::CNAME {
        true => Vec::new(),
        false => {
            let chain = chain_of(&question, &answer.records);
            if chain.stop != Cut::Ended {
                return answer;
            }
            chain.targets
        }
    };
    let reached = Reached {
        question: &question,
        // The names the walk read, in order. `hops[i]` is the target of the alias at `walked[i]`, so
        // the two together are the steps a DNAME has to explain. The last name is the one the chain
        // reached, which is where the type asked for is answered.
        walked: std::iter::once(&question.name).chain(hops.iter()).collect(),
        hops: &hops,
    };
    // The rule reads the whole answer section, for the signature that has to find the set it covers.
    // `retain` hands a closure one record at a time, so the answers are collected first and read off
    // in the order `retain` walks. One allocation per answer, and none per record.
    let keeping: Vec<bool> = answer
        .records
        .iter()
        .map(|record| reached.keeps(record, &answer.records))
        .collect();
    let mut keeping = keeping.into_iter();
    answer.records.retain(|_| keeping.next().unwrap_or(false));
    answer
}

/// What the question reached in this answer, which is what a record has to belong to to stay.
struct Reached<'n> {
    question: &'n Question<'static>,
    /// The queried name, then the target of each alias the walk followed.
    walked: Vec<&'n Name<'static>>,
    /// Those targets alone, so the alias at `walked[i]` is tested against `hops[i]`.
    hops: &'n [Name<'static>],
}

impl Reached<'_> {
    /// Whether this record of the answer section is one the question reached.
    ///
    /// Four shapes stay, which is what `resolver::cacheable` keeps out of the same answer:
    ///
    /// - The records of the type asked for, at the name the chain reached.
    /// - The alias at each name the walk left, where its target is the next name the walk read. A
    ///   name that owns an alias owns nothing else (RFC 1034 section 3.6.2), so nothing else stays
    ///   there.
    /// - A DNAME this answer explains, and the signature over it.
    /// - Every record at a name the walk read, where the question asks for any type. Such a question
    ///   asks about the whole name, and nothing of such an answer is cached.
    ///
    /// The type asked for is tested first, so a question **for** a DNAME or **for** a signature is
    /// answered with one. The two rules below are about a record that came beside the answer, and
    /// review found them taking the answer itself out of a query for either type.
    fn keeps(&self, record: &Record<'_>, answer: &[Record<'_>]) -> bool {
        if record.class != self.question.qclass {
            return false;
        }
        if self.answers_the_question(record) {
            return true;
        }
        let rtype = record.record_type();
        if rtype == RecordType::DNAME {
            return self.explains_a_step(record);
        }
        // Kept whoever asked. The writer takes a signature out for a client with DO clear.
        if rtype == RecordType::RRSIG {
            return self.signs_a_set_that_stays(record, answer);
        }
        false
    }

    /// Whether this record is one the question asked for.
    ///
    /// The type asked for at the name the chain reached, or the alias at a name the walk left. A
    /// question for any type keeps every record at a name the walk read.
    fn answers_the_question(&self, record: &Record<'_>) -> bool {
        let Some(step) = self.step_of(&record.name) else {
            return false;
        };
        if self.question.qtype == RecordType::ANY {
            return true;
        }
        match self.hops.get(step) {
            Some(next) => matches!(&record.rdata, RData::Cname(target) if target == next),
            None => record.record_type() == self.question.qtype,
        }
    }

    /// Whether the answer this DNAME record implies is the one the answer section carries.
    ///
    /// RFC 6672 section 3.2 sends the DNAME and the CNAME it synthesizes together, and
    /// [`dname_rewrite`] reads the rewrite out of the payload. So the pair is tested rather than
    /// trusted: the rewrite of a name the walk read has to be the target of the alias the answer
    /// holds at that name.
    ///
    /// A DNAME with no alias of its own says every name under its owner is somewhere else, and a
    /// DNAME-aware client acts on it (RFC 6672 section 5.3.1). An upstream can add one to an answer
    /// the chain already explains, so an answer for `www.example.com` carried `example.com DNAME
    /// attacker.test` to the client. Review found that hole, and then the parser that closes it.
    ///
    /// Each DNAME is read on its own payload rather than on its owner, because an answer can carry
    /// two of them at one name. Keeping the owner would have the DNAME that explains the answer
    /// carry the one beside it, which is the same hole with one more record in it. Also found by
    /// review.
    fn explains_a_step(&self, record: &Record<'_>) -> bool {
        if record.class != self.question.qclass {
            return false;
        }
        let Some(target) = dname_rewrite(&record.rdata) else {
            return false;
        };
        self.walked
            .iter()
            .zip(self.hops)
            .any(|(from, to)| rewritten_by(from, &record.name, &target).as_ref() == Some(to))
    }

    /// Whether this signature covers a record set of this answer that stays.
    ///
    /// A signature of a set this took out proves nothing, and review was right that reading which set
    /// a signature covers needs no more than the first field of the payload (RFC 4034 section 3.1).
    /// So the answer has to hold a record of that type, at that name, that stays on its own account.
    /// A signature of a set that is not in the answer at all stays for nobody either, which review
    /// found on the second reading.
    fn signs_a_set_that_stays(&self, record: &Record<'_>, answer: &[Record<'_>]) -> bool {
        let Some(covered) = type_covered(&record.rdata) else {
            return false;
        };
        answer.iter().any(|signed| {
            signed.name == record.name
                && signed.class == record.class
                && signed.record_type() == covered
                && (self.answers_the_question(signed)
                    || (covered == RecordType::DNAME && self.explains_a_step(signed)))
        })
    }

    /// Which step of the walk owns this name, if any.
    fn step_of(&self, name: &Name<'_>) -> Option<usize> {
        self.walked.iter().position(|walked| *name == **walked)
    }
}

/// The name a DNAME rewrites into, where its payload holds one name and nothing else.
///
/// [`dname_target`] answers the root for an opaque DNAME, which is the safe reading where a DNAME
/// refuses an answer: a rewrite of everything is the worst it can be. Here the safe reading is the
/// other one, because the answer is whether a record travels. An opaque DNAME explains nothing, so
/// the record goes. Found by review.
fn dname_rewrite(rdata: &RData<'_>) -> Option<Name<'static>> {
    match rdata {
        RData::Dname(target) => Some(target.clone().into_owned()),
        _ => None,
    }
}

/// The type a signature covers (RFC 4034 section 3.1.1), or `None` for a record that is not one.
///
/// A signature is `RData::Rrsig`, typed, and never `RData::Unknown`: the parser types every record
/// of the type, and `UnknownRdata::new` refuses it.
fn type_covered(rdata: &RData<'_>) -> Option<RecordType> {
    match rdata {
        RData::Rrsig(signature) => Some(signature.type_covered()),
        _ => None,
    }
}

/// The chain of an answer, from the question's name, on the walk of `resolver::AliasWalk`.
///
/// Owners rather than the order of the answer section. A section holds the records a resolver
/// collected, and their order is not the chain's order. A forwarded answer can hold a record about
/// a name the chain never reaches, and testing that name blocks an answer for a reason nobody can
/// see in it. Review asked for this correction.
///
/// The link rule is the resolver's, so a DNAME means one thing here and there (RFC 6672). A DNAME
/// above the name is a link whether the answer sent the CNAME it implies or not, so the name it
/// rewrites into is a target, and a rule is read against it. The first versions followed CNAME
/// owners alone, and refused an answer whose DNAME had no CNAME beside it, as one this server could
/// not read. The maintainer chose the resolver's rule on 2026-10-29.
///
/// A question for every type walks on past an ordinary CNAME, because a forwarder can answer one
/// with the chain walked and the address in it. A question for a CNAME reads its own name alone.
pub(crate) fn chain_of(question: &Question<'_>, records: &[Record<'_>]) -> AliasChain {
    let walk = resolver::AliasWalk::of(records, question);
    AliasChain {
        targets: walk.targets,
        stop: match walk.end {
            resolver::WalkEnd::Ended => Cut::Ended,
            resolver::WalkEnd::TooLong => Cut::TooLong,
            resolver::WalkEnd::Ambiguous => Cut::Ambiguous,
            resolver::WalkEnd::Crowded => Cut::Crowded,
        },
    }
}

impl DnsService {
    /// Follow a local alias whose target no local zone holds, or an alias that leaves a stub, where
    /// the walk of the stub stopped. `aliased` holds the aliases, and its AA bit stays on the answer.
    ///
    /// The chase goes through the ordinary path, which is the cache and then the forwarder. So it
    /// takes what that path takes: the deadline of the request that caused it, because this runs
    /// inside the caller's timeout, and the forwarder of the revision the query is being answered
    /// under. The recursion access list applies here for the same reason, and so do the forwarded
    /// suffixes: the chase is an ordinary query and not a path beside one. So the destination is
    /// the one the target's own suffix names, which is not always the one the question's name would
    /// have used.
    ///
    /// One query, not a loop. The forwarder returns the whole chain it followed, so there is no
    /// hop to count here. The local hops are bounded where the revision is checked.
    ///
    /// A client that did not ask for recursion gets the aliases and no chase. So does a client
    /// outside the recursion access list, and a client on a server with no forwarder, because
    /// there is nobody to ask. The aliases are the true answer to what was asked either way, and
    /// AA says this server owns them. REFUSED would be the wrong answer to a client outside the
    /// list here: the question's name is in a zone this server holds, and the aliases are data
    /// rather than work done on somebody's behalf.
    ///
    /// The row this query logs is the row the chase earned. A query that went out says `forwarded`,
    /// and a target already remembered says `cache`. Two rows say `local`, and both are honest: a
    /// chase that nobody answered, because the SERVFAIL was written here, and a target the lists
    /// block, which carries the blocked policy beside it. A row saying `local` for a query that did
    /// go out would hide the query. The upstream column stays empty, because the resolver returns a
    /// message and not the address that gave it.
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn chase_outside<'a>(
        &self,
        request: &Message<'a>,
        aliased: Answer<'a>,
        target: Name<'static>,
        state: ChaseState,
        policy: &Arc<Policy>,
        deciding: Deciding<'_>,
        recursion: bool,
    ) -> Answer<'a> {
        let question = &request.questions[0];
        // The AA bit of the answer that holds the aliases: set for a zone of this server, and clear
        // for the walk of a stub, which holds no data of its zone.
        let authoritative = aliased.authoritative;
        // The destination the target's own suffix names, and the ordinary list otherwise. The chase
        // is an ordinary query rather than a path beside one, so an alias into a forwarded suffix
        // goes where that suffix says. The route is the one the caller
        // read, so a DS query with DO for `home.arpa` goes to the ordinary list here too, and not
        // to a forward for that suffix. Found by review. A target below a cut of a local zone reads
        // as that zone, and takes the route of a name no zone holds instead.
        let chased = Question {
            name: target.clone(),
            qtype: question.qtype,
            qclass: question.qclass,
        };
        let route = match policy.route(&chased, dnssec_ok(request), deciding.clock) {
            // A target below a cut of a local zone takes the route of a name no zone holds: a
            // stub or a `[[forward]]` that covers it, and the ordinary list otherwise. A DS question
            // at the apex of a signed zone goes to the zone above it, for a client that may ask the
            // zone.
            Route::Zone(zone) => policy
                .ds_above_for(zone, &target, question.qtype, &deciding)
                .unwrap_or_else(|| policy.elsewhere(&target)),
            route => route,
        };
        // A stub with no servers to start at has somebody to ask, and cannot yet. Review found it
        // read as nobody to ask, which answered NOERROR with the aliases alone.
        let (chosen, unreached) = match route {
            Route::Forwarded(forwarder) => (Some(Arc::clone(forwarder)), false),
            Route::Stub(stub) => (stub.forwarder.clone(), stub.forwarder.is_none()),
            Route::Zone(_) | Route::Upstream => (policy.forwarder.clone(), false),
        };
        // The kind of the route that answers the target, whose chain the chase reads on.
        let answering = match route {
            Route::Zone(_) => RouteKind::Zone,
            Route::Forwarded(forwarder) => {
                RouteKind::Forward(forwarder.suffix.clone().unwrap_or_else(Name::root))
            }
            Route::Stub(stub) => RouteKind::Stub(stub.apex.clone()),
            Route::Upstream => RouteKind::Ordinary,
        };
        if !request.flags.recursion_desired() || !recursion {
            return aliased;
        }
        if unreached {
            return Answer {
                rcode: Rcode::SERVFAIL,
                ..aliased
            }
            .with_extended(InfoCode::NO_REACHABLE_AUTHORITY);
        }
        // Nobody to ask. The aliases of a zone of this server are its own data, and stand. The
        // chain of a stub is what the stub said, and no answer: it answers SERVFAIL with code 22
        // behind the chain. Review found it answering NOERROR.
        let Some(forwarder) = chosen else {
            if authoritative {
                return aliased;
            }
            return Answer {
                rcode: Rcode::SERVFAIL,
                ..aliased
            }
            .with_extended(InfoCode::NO_REACHABLE_AUTHORITY);
        };
        let Some(mut outside) = Request::from_query(request, names_outside(policy, &deciding))
        else {
            return Answer::code(Rcode::FORMERR);
        };
        // The bits that go out are this server's where the route validates, so this path shares
        // the flight and the cache with every other.
        if forwarder.validator.is_some() {
            outside.dnssec_ok = true;
            outside.checking_disabled = true;
        }
        // The walk from the root tells the servers where the client is, for the target as for a
        // question of the client for it, so the two read one tailored answer. Review found the
        // chase sending no option, and its plain answer then read by every network.
        if matches!(forwarder.walk, Some(RouteWalk::Root(_))) {
            outside.client_subnet =
                outbound_subnet(deciding.subnet, deciding.client(), &policy.settings.subnets);
        }

        // The lists, before the query leaves. A blocked name never reaches an upstream, which is
        // the privacy half of blocking, and this path went out first
        // and blocked the answer on the way back: the target of a local alias told a stranger's
        // resolver what somebody's television asks for. Review found it.
        //
        // This is the answer-side test moved in front of the query it is about, so it asks the
        // group the same question that test asks: a group with `cname_blocking` off does not
        // block a name for being an alias target, here either. A
        // bypassed client reads as "not blocked" inside `blocked`, so it chases as before. The
        // setting and the switch are not read inside `blocked`, so this test reads them below.
        //
        // What the client reads is still the answer-side test's own answer, because that runs on
        // the way out and replaces the chain with the blocked shape for the name that was asked.
        // This one decides whether a query leaves, not what comes back.
        //
        // The setting and the switch are read here, because `blocked` does not: `decide` reads
        // them above this path. Without it a local alias to a listed target stayed blocked while
        // an operator had blocking turned off. Found by review, in the first version of this fix.
        if !self.blocking_off(&policy.settings.blocking)
            && deciding.asker.group.cname_blocking
            && let Some(client) = deciding.client()
            && let (Some(blocked), _) = self.blocked(
                &chased,
                client,
                deciding.asker.group,
                policy,
                deciding.held,
                request.edns.is_some(),
            )
        {
            // The aliases stay in front of it. They are this server's own data and they are true,
            // whatever the target turned out to be, and a client that asked for the name in the
            // zone gets the chain that explains the answer.
            //
            // This block is the answer-side test's own, moved in front of the query: it marks the
            // chain judged, so `cloaked` does not test it again, and it fills what that test would
            // have written in the row, the target and the chain. The second test once blocked the
            // same target again for a NOERROR mode, counted it twice, and replaced this answer with
            // one that lost the aliases. Found by review.
            let mut blocked = blocked;
            if let Some(carried) = blocked.blocked.as_mut()
                && policy.settings.privacy.store_names
            {
                carried.name = Some(target.to_string());
                carried.chain = chain_json(question, &chain_of(question, &aliased.records));
            }
            return Answer {
                arrived: None,
                records: aliased.records.into_iter().chain(blocked.records).collect(),
                authoritative,
                chain_judged: true,
                timed_out: false,
                touched: aliased.touched,
                hops: aliased.hops,
                ..blocked
            };
        }

        // The target's name, and everything else the client asked for: the type, the class and
        // both DNSSEC bits. A chase that dropped them would ask a different question from the
        // one it is answering.
        let outside = Request {
            question: Question {
                name: target,
                qtype: question.qtype,
                qclass: question.qclass,
            },
            ..outside
        };
        // A chase that `ask_elsewhere` started spends from the one budget of the question, and waits
        // for its target until the one deadline at most, a flight that it joins included.
        // A deadline spent here is this server's, so nothing holds it. Every other chase
        // resolves its target as before.
        let resolved = self.resolve(
            &forwarder,
            &outside,
            policy,
            deciding.origin,
            deciding.asker(),
            state.spend.as_ref(),
            deciding.clock,
        );
        let chased = match &state.spend {
            Some(spend) => tokio::time::timeout_at(spend.deadline, resolved)
                .await
                .unwrap_or_else(|_| Answer {
                    costly: Some(Cost::Machine),
                    ..Answer::code(Rcode::SERVFAIL)
                }),
            None => resolved.await,
        };
        let chased = self.guarded(
            policy,
            &forwarder,
            &outside.question,
            (Asked::of(request), deciding.clock),
            chased,
        );
        self.continue_chain(
            request,
            Some(aliased),
            chased,
            outside.question.name.clone().into_owned(),
            answering,
            state,
            policy,
            deciding,
        )
        .await
    }

    /// Follow the alias at the end of `aliased` to `target`, on the route of the target: the zone of
    /// this server that holds it, or the chase of [`DnsService::chase_outside`] for any other
    /// route. The chase out of a stub takes it, whose walk stops at an alias that leaves the stub.
    /// The AA bit of `aliased` stays on the answer.
    ///
    /// Boxed, because a chase can lead to another stub whose walk stops at an alias again. `state`
    /// holds the names and the steps of the whole chase, so a loop or a chain longer than
    /// [`zone::MAX_CHAIN`] steps answers SERVFAIL.
    pub(crate) fn follow_target<'s, 'a, 'd>(
        &'s self,
        request: &'s Message<'a>,
        aliased: Answer<'a>,
        target: Name<'static>,
        state: ChaseState,
        policy: &'s Arc<Policy>,
        deciding: Deciding<'d>,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Answer<'a>> + Send + 's>>
    where
        'a: 's,
        'd: 's,
    {
        Box::pin(async move {
            let question = &request.questions[0];
            let chased = Question {
                name: target.clone(),
                qtype: question.qtype,
                qclass: question.qclass,
            };
            // A DS question at the apex of a signed zone goes straight to the chase on the route of
            // the zone above, which keeps the verdict of the aliases. A stopped zone and a route
            // with nobody to ask stay with the zone, which fails them.
            let past = |zone: &zone::Zone| {
                let above = policy.ds_above_for(zone, &target, question.qtype, &deciding);
                let asked = match above {
                    Some(Route::Upstream) => policy.forwarder.is_some(),
                    above => above.is_some(),
                };
                asked && !crate::stop::stopped(zone, deciding.clock)
            };
            match policy.route(&chased, dnssec_ok(request), deciding.clock) {
                Route::Zone(zone) if !past(zone) => {
                    let authoritative = aliased.authoritative;
                    let source = aliased.source;
                    let hops = aliased.hops;
                    // The exchanges that brought the chain here, which the zone's answer does not
                    // hold.
                    let before = aliased.path.clone();
                    let upstream = aliased.upstream.clone();
                    // A route before the zone that read a cell makes the chain an answer of its
                    // clock, whatever the zone answers.
                    let touched = aliased.touched;
                    // The zone chase keeps the AA state of the answer it started from, so a chain of a
                    // stub with nobody to ask past the zone is still no answer. Review found it
                    // reading as the aliases of the zone.
                    let answer = self
                        .answer_in_zone_from(
                            request,
                            zone,
                            target,
                            aliased.records,
                            state,
                            authoritative,
                            policy,
                            deciding,
                            true,
                        )
                        .await;
                    // The query log names where the chase went before the zone, as the answer of a
                    // chase out of a zone names the route it went to. Review found it named local.
                    // A failure of this server, such as a chain that loops, holds no record and
                    // stays local. Found by review.
                    let source = match answer.source {
                        Source::Local if !answer.records.is_empty() => source,
                        other => other,
                    };
                    let ended =
                        ended_in_zone(answer, before.as_deref(), upstream, authoritative, source);
                    Answer {
                        touched: ended.touched || touched,
                        ..ended
                    }
                    .with_hops_before(hops)
                }
                _ => {
                    self.chase_outside(request, aliased, target, state, policy, deciding, true)
                        .await
                }
            }
        })
    }

    /// An answer from outside to `question`, as it leaves for the client, held to the zones in
    /// force: the guard of a stopped zone ([`held_to_stops`]), and then the alias check of
    /// rebinding, read again with `policy`.
    ///
    /// The check of rebinding reads the zones of this server, and `fetch` runs it before the cache
    /// takes an answer. An answer from the cache, or from a question in flight that this one
    /// joined, carries the decision of the zones of that moment. A change of the zones moves no
    /// cache generation, and [`DnsService::reload_zones`] keeps the questions in flight too. So an
    /// alias that led nowhere then can lead into this network now: a change can add the private
    /// address that a cached CNAME, DNAME, SVCB or HTTPS record names. The alias check runs again here for an answer that holds
    /// such a record, with the held chain for a client with CD set. A question of a type that the
    /// check does not read, and an answer with no such record, are read no further. The check of
    /// addresses reads no zone, so its decision stands.
    ///
    /// A refusal answers SERVFAIL, keeps the source, the upstream and the verdict, as the guard of
    /// a stopped zone and the refusal of `fetch` do, and is logged and counted as `fetch` counts
    /// it. The cache holds the data of the upstream and no refusal: this decides again on each
    /// answer that leaves. So a refused entry answers SERVFAIL until its lifetime ends, or until
    /// the zones change back, and then it answers again with no new question. Nothing is dropped
    /// here, because a drop races with a resolution in flight that writes the entry back, and an
    /// answer of a joined question or one made from the spans would need it too. Review found the
    /// decision of the cache outliving a change of the zones, and then a drop that missed those.
    fn guarded(
        &self,
        policy: &Policy,
        forwarder: &Forwarder,
        question: &Question<'_>,
        (asked, clock): (Asked, &Clock),
        answer: Answer<'static>,
    ) -> Answer<'static> {
        let answer = held_to_stops(policy, question, (asked, clock), answer);
        let rebinding = &policy.settings.rebinding;
        // As `rebound` reads it: a question for the alias itself follows no chain, and a failure
        // carries no answer to read.
        if !rebinding.is_on() || question.qtype == RecordType::CNAME || !connects(question.qtype) {
            return answer;
        }
        let records = match answer.rcode {
            Rcode::NOERROR => answer.records.as_slice(),
            _ => &[],
        };
        let held = match (&answer.held, asked.checking_disabled) {
            (Some(held), true) if held.rcode == Rcode::NOERROR => held.answers.as_slice(),
            _ => &[],
        };
        let aliases = |record: &Record<'_>| {
            matches!(
                record.rdata,
                RData::Cname(_) | RData::Svcb(_) | RData::Https(_)
            ) || record.record_type() == RecordType::DNAME
        };
        if !records.iter().chain(held).any(aliases) {
            return answer;
        }
        let inside = [records, held].into_iter().find_map(|records| {
            alias_inside(
                question,
                records,
                policy,
                forwarder,
                (&self.inner.flattened, clock),
            )
            .map(|(record, target)| (record.name.clone().into_owned(), target.into_owned()))
        });
        let Some((owner, target)) = inside else {
            return answer;
        };
        if rebinding.allows(&question.name) {
            return answer;
        }
        refused_alias(self.names_at(policy), question, &owner, &target);
        RebindRefusal::count();
        Answer {
            source: answer.source,
            upstream: answer.upstream,
            path: answer.path,
            verdict: answer.verdict,
            ..Answer::code(Rcode::SERVFAIL)
        }
    }

    /// Ask somebody else for a name no local zone holds.
    ///
    /// The recursion access list is not tested here. `decide` refused every client outside it
    /// before this ran, for any name no local zone covers, which is every name that reaches this
    /// function. A cached answer is guarded as much as a fetched
    /// one: it is the same work with the cost already paid, and handing it to a stranger answers a
    /// question they had no right to ask. Both come through here, so one gate above covers both.
    pub(crate) async fn ask_elsewhere<'a>(
        &self,
        request: &Message<'a>,
        policy: &Arc<Policy>,
        suffix: Option<Arc<Forwarder>>,
        deciding: &Deciding<'_>,
    ) -> Answer<'a> {
        // The forwarder of this name's suffix, where it has one, and the ordinary list otherwise.
        // A suffix that names a destination is never NXDOMAIN for want of somewhere to ask, even on
        // a server with an empty `forwarders`.
        // Code 20 says what that NXDOMAIN means: this server holds no zone for the name, and has
        // nobody to ask.
        let Some(forwarder) = suffix.or_else(|| policy.forwarder.clone()) else {
            return Answer::code(Rcode::NXDOMAIN).with_extended(InfoCode::NOT_AUTHORITATIVE);
        };

        let Some(mut forward) = Request::from_query(request, names_outside(policy, deciding))
        else {
            return Answer::code(Rcode::FORMERR);
        };
        // Where the route validates, the bits that go out are its own, and they are both set.
        // The client's travel to the writer as `Asked`. So four clients with four combinations of
        // DO and CD share one query and one answer.
        // A route that does not validate sends the client's bits, as a server with validation off
        // does. The switch of the whole server first set them there too, and CD then turned off
        // the checks of an upstream while this server made none. Found by review.
        if forwarder.validator.is_some() {
            forward.dnssec_ok = true;
            forward.checking_disabled = true;
        }
        // The walk alone tells a server where a client is. A forwarder is a recursive resolver of
        // somebody else's, and the option is for the authoritative server that answers.
        if matches!(forwarder.walk, Some(RouteWalk::Root(_))) {
            forward.client_subnet =
                outbound_subnet(deciding.subnet, deciding.client(), &policy.settings.subnets);
        }

        // RD clear means the client wants an answer only from this server's own data, which is
        // a zone or the cache. No zone holds this name, so the cache answers or nobody does.
        // Forwarding or walking anyway recurses for a client that asked this server not to. The
        // first version refused before it read the cache, so a client on the list never got the
        // answer this server already held. The
        // cache is read under the same rules as `resolve` reads it.
        if !request.flags.recursion_desired() {
            return match bypassed(&forward, &forwarder) {
                false => self
                    .tailored(&forwarder, &forward, policy, deciding.asker(), None)
                    .map(|(answer, _)| answer)
                    .or_else(|| self.cached(&forward, policy, &forwarder))
                    .map(|answer| {
                        self.guarded(
                            policy,
                            &forwarder,
                            &forward.question,
                            (Asked::of(request), deciding.clock),
                            answer,
                        )
                    }),
                true => None,
            }
            // Code 20, which RFC 8914 section 4.21 asks for here. The fix is on the client's side.
            .unwrap_or_else(|| {
                Answer::code(Rcode::REFUSED).with_extended(InfoCode::NOT_AUTHORITATIVE)
            });
        }

        // A chase of this question that failed a moment ago holds it.
        let seen = self.inner.flushes.seen();
        let chases = forwarder.walk.is_none() && forwarder.validator.is_some();
        // The option that a walk from the root sends for this client, which keys a hold.
        let subnet = outbound_subnet(deciding.subnet, deciding.client(), &policy.settings.subnets);
        if chases && let Some(held) = self.held_chase(&forwarder, &forward.question, policy, subnet)
        {
            return held;
        }
        // Where this route can start a chase across routes, the question has one deadline and one
        // budget for all of it. The first half spends from the budget and is not
        // bound by the deadline: it resolves as any question does.
        let spend = chases.then(|| {
            Arc::new(Spend::until(
                tokio::time::Instant::now() + forwarder.resolution.deadline(),
            ))
        });
        let answer = self
            .resolve(
                &forwarder,
                &forward,
                policy,
                deciding.origin,
                deciding.asker(),
                spend.as_ref(),
                deciding.clock,
            )
            .await;
        let answer = self.guarded(
            policy,
            &forwarder,
            &forward.question,
            (Asked::of(request), deciding.clock),
            answer,
        );
        // An answer whose chain leaves for a name of another route goes on there:
        // `Forwarder::forward` judged it as its aliases, kept them alone and marked where the chain
        // left ([`Policy::exit_of`]). A chain into a name of a `[[forward]]` is marked on every
        // route, and a chain with nothing at its end only where the route validates. The chase
        // follows that mark rather than the rule read again, so a waiter under other zones cannot
        // send the half as an answer. The walk of a stub follows its own rule in `ask_stub`. A
        // walk from the root follows its aliases itself, and marks where it stopped at the name
        // of a forward (`handed_off`). Review found the rule read twice.
        if answer.exit.is_none() || answer.failed {
            return Answer {
                exit: None,
                ..answer
            };
        }
        let name = forward.question.name.clone().into_owned();
        // Every half from here on is a later half, whoever led the flight of the first one.
        let state = match spend {
            Some(spend) => {
                spend.follow();
                ChaseState::starting_at(&name).with_spend(spend)
            }
            None => ChaseState::starting_at(&name),
        };
        // Boxed: a chase across routes is a cold arm, so its state stays out of the future of a plain
        // query.
        let chased = Box::pin(self.continue_chain(
            request,
            None,
            answer,
            name,
            forwarder.kind(),
            state,
            policy,
            *deciding,
        ))
        .await;
        // A mark that is still there is a half that no route took: the policy in force has no
        // other route at that name. The half proves nothing about the name, so it is no answer.
        if chased.exit.is_some() {
            return unvalidated();
        }
        // Only a route that reads a hold writes one. A route that validates nothing chases with
        // no hold, as a chase out of a zone of this server does, and a hold of it would fill the
        // table and the count of failures for no reader.
        if chases {
            self.hold_failed_chase(
                &forwarder,
                &forward.question,
                policy,
                (&chased, deciding.clock),
                seen,
                subnet,
            );
        }
        chased
    }

    /// The failure that a chase of `question` met, held in the part of `forwarder`, where it stands
    /// ([`ChaseHolds::read`]).
    pub(crate) fn held_chase(
        &self,
        forwarder: &Forwarder,
        question: &Question<'_>,
        policy: &Policy,
        subnet: Option<dns_proto::ClientSubnet>,
    ) -> Option<Answer<'static>> {
        let key = (
            forwarder.partition(policy.cache_generation).into_owned(),
            question.name.clone().into_owned(),
            question.qtype,
            question.qclass,
            subnet,
        );
        self.inner.holds.read(
            &key,
            || policy.trust_epochs(),
            &self.inner.flushes,
            Instant::now(),
        )
    }

    /// Hold `question` off for `failure_ttl` where its chase across routes failed: a target that
    /// failed, Bogus or not answered, a loop, or a chain past the bound. The hold
    /// is in the part of `forwarder`, the route that gave the alias. A Bogus one holds the joined
    /// chain, which a client with CD reads.
    ///
    /// A failure that this server caused is not held, a spent deadline or budget among them, and
    /// neither is a refusal, which is decided again on each answer that leaves. A flush since
    /// `seen` holds nothing. `subnet` is the option that a walk from the root sends for this
    /// client, which is part of the key ([`HoldKey`]). A chase that read the cell of a copy, or
    /// that a published stop shaped, in its answer or on `clock`, holds nothing either: its failure
    /// is of one clock, and a hold would answer it to every other.
    pub(crate) fn hold_failed_chase(
        &self,
        forwarder: &Forwarder,
        question: &Question<'_>,
        policy: &Policy,
        (chased, clock): (&Answer<'_>, &Clock),
        seen: tadoru_core::Seen,
        subnet: Option<dns_proto::ClientSubnet>,
    ) {
        if chased.touched || clock.touched() {
            return;
        }
        let fault = match chased.validation() {
            tadoru_core::Validation::Bogus(fault) => Some(fault),
            _ => None,
        };
        // A route at rest is a failure of the network the chase met, as a target that timed out is,
        // though it writes no failure entry of its own question.
        let failed = (chased.failed || chased.resting || fault.is_some())
            && chased.costly.is_none()
            && !chased.limited
            && !chased.skipped;
        if !failed || self.inner.flushes.since(seen) {
            return;
        }
        let bogus = fault.map(|fault| {
            let bad = match &chased.held {
                Some(held) => (**held).clone(),
                None => tadoru_core::BadAnswer {
                    rcode: chased.rcode,
                    answers: chased
                        .records
                        .iter()
                        .map(|record| record.clone().into_owned())
                        .collect(),
                    authorities: reply::replayed_authorities(chased, question.qtype),
                    proofs: chased.proofs(),
                },
            };
            (fault, within_hold(bad))
        });
        let now = Instant::now();
        let key = (
            forwarder.partition(policy.cache_generation).into_owned(),
            question.name.clone().into_owned(),
            question.qtype,
            question.qclass,
            subnet,
        );
        let epochs = policy.trust_epochs();
        let hold = ChaseHold {
            until: now + Duration::from_secs(u64::from(policy.settings.failure_ttl.seconds())),
            seen,
            epochs: epochs.clone(),
            generation: policy.cache_generation,
            bogus,
        };
        let stands = |hold: &ChaseHold| {
            !self.inner.flushes.since(hold.seen)
                && hold.epochs == epochs
                && hold.generation == policy.cache_generation
        };
        if self.inner.holds.hold(key, hold, now, stands) {
            counter!(cache::telemetry::FAILURES).increment(1);
        }
    }
}
