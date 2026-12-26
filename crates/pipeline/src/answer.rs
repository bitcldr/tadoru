//! The type `Answer`: what the routing stage decided, before it becomes a message, and its methods.

use std::sync::Arc;
use std::time::Instant;

use dns_proto::{
    Class, ExtendedError, InfoCode, Message, Name, Question, RData, Rcode, Record, RecordType, Ttl,
};
use metrics::counter;
use query_log::Source;
use tadoru_core::Transport;
use tadoru_core::hops::{HopProof, HopProofs};

use crate::reply::Asked;
use tadoru_core::{NegativeAnswer, RecordSet};

use crate::policy::{Blocked, Hit, Report, blocked_record, report_of, report_record};
use crate::{telemetry, transfer};

/// Which kind of costly failure an answer is.
///
/// Both are held off the client's prefix for a second, and neither is cached for everybody. They
/// differ where stale data stands behind the question: a failure of the question may then write the
/// shared failure recheck entry, and a failure of the machine may not. One client that spends the
/// socket budget otherwise stops the refresh of every name it touched, for everybody.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Cost {
    /// The question's own: a walk that spent a budget or its deadline on it.
    Question,
    /// This server's own: no socket left, a forward whose deadline passed before any attempt, the
    /// cap on resolutions, or the table of questions in flight full.
    Machine,
}

/// The one box for what few answers carry, so the future of a query stays small. A reply holds at
/// most one of the two: the chain is read where the code is NOERROR, and two versions of one set
/// make it SERVFAIL.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Note {
    /// The chain that led to the records, for a question to ANY or to the type RRSIG that the zones
    /// here answered behind an alias.
    Chain(WalkedChain),
    /// The zone of the proofs that hold two versions of one set. The caller counts the failure.
    TwoVersions(Name<'static>),
}

/// The chain of aliases that a walk of the zones here followed to the records of an answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct WalkedChain {
    /// The sets of the chain, each by its owner and type. A signature belongs to the set that it
    /// covers.
    sets: Vec<(Name<'static>, RecordType)>,
    /// The name that the chain ends at.
    pub(crate) end: Name<'static>,
}

impl Note {
    pub(crate) fn chain(self) -> Option<WalkedChain> {
        match self {
            Self::Chain(chain) => Some(chain),
            Self::TwoVersions(_) => None,
        }
    }
}

impl WalkedChain {
    /// The chain whose records are `records`, which ends at `end`.
    pub(crate) fn of(records: &[Record<'_>], end: Name<'static>) -> Self {
        let mut sets: Vec<(Name<'static>, RecordType)> = Vec::new();
        for record in records {
            let set = (record.name.clone().into_owned(), set_type(record));
            if !sets.contains(&set) {
                sets.push(set);
            }
        }
        Self { sets, end }
    }

    /// Whether `record` is a record of the chain.
    pub(crate) fn holds(&self, record: &Record<'_>) -> bool {
        let rtype = set_type(record);
        self.sets
            .iter()
            .any(|(owner, held)| *held == rtype && *owner == record.name)
    }
}

/// The type of the set of `record`: for a signature, the type that it covers.
fn set_type(record: &Record<'_>) -> RecordType {
    match &record.rdata {
        RData::Rrsig(signature) => signature.type_covered(),
        _ => record.record_type(),
    }
}

/// What the routing stage decided, before it becomes a message.
///
/// `Clone` because coalescing hands one answer to every client waiting for it.
/// The shared copy is behind an `Arc`, so a waiter that goes away costs a
/// refcount rather than a copy of the records.
#[derive(Debug, Clone)]
pub(crate) struct Answer<'a> {
    pub(crate) rcode: Rcode,
    pub(crate) records: Vec<Record<'a>>,
    /// Where this came from, for the query log. One value and
    /// not a set of flags: a query has exactly one outcome.
    pub(crate) source: Source,
    /// Which upstream answered, when one did.
    pub(crate) upstream: Option<tadoru_core::Destination>,
    /// The exchanges of the resolution that made this answer, for the query log.
    /// Behind an `Arc`, so each waiter
    /// of a coalesced answer shares it for a count. `None` where no resolution sent anything: an
    /// answer from the cache, from this server, or of a route at rest.
    pub(crate) path: Option<Arc<resolver::Path>>,
    /// The record sets worth remembering, which are not the records being sent.
    /// A reply carries what the upstream chose to include; this is what the
    /// question actually reached (`resolver::cacheable`).
    pub(crate) cacheable: Vec<RecordSet>,
    /// The negative answer worth remembering, when the reply was one.
    pub(crate) denial: Option<NegativeAnswer>,
    /// Whether the whole resolution failed, which is worth remembering for a
    /// different reason: not because of what it says about the name, but
    /// because asking again immediately would not work either.
    pub(crate) failed: bool,
    /// The authority section. Empty for anything this server answers itself,
    /// and carrying the SOA of a negative answer when the answer was forwarded.
    /// Dropping it would make a forwarded NXDOMAIN uncacheable downstream, which
    /// RFC 2308 section 5 says needs that record.
    pub(crate) authorities: Vec<Record<'a>>,
    /// The additional section. The designation puts the address record of the TargetName here
    /// (RFC 9462 section 4), the referral its glue, and a local answer the addresses of the hosts
    /// that its NS, MX or SRV records name (RFC 1034 section 4.3.2 step 6). Empty otherwise.
    pub(crate) additionals: Vec<Record<'a>>,
    /// How many records at the front of `additionals` the answer needs: the in-domain glue of a
    /// referral, without which a resolver cannot reach the servers of the cut (RFC 9471). The
    /// truncating writer sets TC rather than leave one out. Zero for every other answer.
    pub(crate) required: usize,
    /// Whether the answer sets TC whatever fits, so a client over UDP asks again over TCP. An IXFR
    /// over UDP into the whole-zone time of its apex is the one answer that sets it.
    /// False for every other answer.
    pub(crate) truncated: bool,
    pub(crate) authoritative: bool,
    /// The seconds of EDNS EXPIRE that the answer carries where its query asked for the option
    /// (`crate::expire`): set only by an answer with AA set from a zone of the operator, which is
    /// no referral, and only where the query asked. `None` for every other answer.
    pub(crate) expire: Option<u32>,
    /// The debug line of an answer of one SOA to an IXFR, which goes out once the written answer
    /// is known to hold the SOA (`transfer::SoaLine`). `None` for every other answer.
    pub(crate) soa_line: Option<Box<transfer::SoaLine>>,
    /// Which rule blocked it, for the log row. `None` for every answer that no rule decided.
    pub(crate) blocked: Option<Blocked>,
    /// Whether a rate limit refused the resolution this answer needed. Such a query is dropped
    /// over UDP and refused with the connection closed over a stream, as a query over the query
    /// limit is.
    pub(crate) limited: bool,
    /// Whether the server's own lookup found no place in the background budget, or a full table of
    /// questions in flight, so it asked nothing. The flattening task tries such a lookup again a
    /// moment later, rather than count it as a failure of the target.
    pub(crate) skipped: bool,
    /// Whether the names of this answer's alias chain went through the second blocking test
    /// already, which makes this answer that test's own. The chase out of a local zone sets it on
    /// the block it builds, and `cloaked` leaves such an answer alone, so one alias to a blocked
    /// target is blocked and counted once. A mark rather than the source of the answer: a source
    /// says where an answer came from, and not which test has read its chain.
    pub(crate) chain_judged: bool,
    /// Whether the resolution failed at a cost, and of which kind: it spent its budget, reached
    /// its deadline, or found this server at capacity. Such a failure is not cached, so the same
    /// client asking again walks again, and the one-second suppression is what stops that.
    /// The kind decides whether serve-stale may
    /// share it.
    pub(crate) costly: Option<Cost>,
    /// The SCOPE this answer covers, which the answer to a client carries in its client subnet
    /// option: the length of the network a tailored answer is stored under, and 0 for an answer
    /// that covers every client.
    pub(crate) scope: u8,
    /// The DNSSEC state of each set of the answer, where a route validated it.
    /// `None` for everything else.
    pub(crate) verdict: Option<resolver::Verdict>,
    /// The answer that failed validation, which the cache holds as the failure of this question.
    /// A client with CD set reads it, and every other client gets the SERVFAIL this answer is
    /// (RFC 4035 section 3.2.2).
    pub(crate) held: Option<Box<tadoru_core::BadAnswer>>,
    /// When the reply arrived from an upstream, taken before its chase. A time to live counts
    /// from then (RFC 1035 section 3.2.1), so the time a chase takes comes off every record.
    /// The walk gives the time its earliest reply arrived, because its answer joins several.
    /// `None` where the store takes the time it runs. Found by review.
    pub(crate) arrived: Option<Instant>,
    /// The Extended DNS Errors this answer carries.
    /// Empty for nearly every answer, so it costs no allocation there. Each code is pushed where
    /// the fact that causes it is known, and `handle` writes the list into the OPT record.
    pub(crate) extended: Vec<ExtendedError<'static>>,
    /// The name of another route where the chain of this answer left the route that gave it, with
    /// nothing at its end. The answer then holds the aliases before that name alone, and the chase
    /// asks the name on its own route. `None` for every other answer, and for one that
    /// the chase has followed.
    pub(crate) exit: Option<Name<'static>>,
    /// Whether this failure is a later half of a chase across routes that ran out of what was left
    /// of the deadline or the budget of its question. It is that question's alone:
    /// no failure entry, no hold and no hold-off of the prefix, and a client that waited on it asks
    /// again on its own.
    pub(crate) spent: bool,
    /// Every upstream of the route rests, so nothing was asked (`UpstreamError::Resting`). Not a
    /// failure of the question, so no failure entry and no prefix hold, but a failure of the
    /// network that the hold of a chase across routes keeps, as it keeps a target that timed out.
    pub(crate) resting: bool,
    /// Whether the resolution failed because nothing answered in time: the last attempt of a
    /// forward timed out, its deadline or that of its question was spent, or a walk ran out of its
    /// deadline. A shared resolution sends a clone of its answer to each waiter, so a waiter keeps
    /// it. The lookup of the server reads it, so the DNS client tells a timeout from a name that
    /// gives no address. False for every other
    /// answer, a failure read back from the failure cache included.
    pub(crate) timed_out: bool,
    /// Whether the work behind this answer read the deadline of a secondary copy, or sent through
    /// a route that a copy gave. Such an answer holds at the clock of that work alone, because the
    /// deadline can move with no publish. So it goes into no store that another query reads, and a
    /// query that joined the work resolves again at its own clock. False for every other answer.
    pub(crate) touched: bool,
    /// Whether a signed zone could not prove this answer, so it is SERVFAIL with no record. Such an
    /// answer stays bare behind the aliases of a chase too: no alias goes in front of it and AA stays
    /// clear. Not a failure of the question, so nothing holds it, and the next query tries again.
    pub(crate) unproven: bool,
    /// What the steps after the walk still need of it, where they need something.
    pub(crate) note: Option<Box<Note>>,
    /// The proofs of the aliases that a wildcard made, which the reply gets beside them. `None` for
    /// each answer with no such alias, which is nearly each one.
    pub(crate) hops: Option<Box<HopProofs>>,
}

/// The text of code 0 on a SERVFAIL where every server's answer had an alias chain that cannot be
/// walked.
pub(crate) const UNWALKABLE_TEXT: &str = "an upstream answer whose alias chain cannot be read";

/// The proofs of both, those of `held` first.
pub(crate) fn merged(
    held: Option<Box<HopProofs>>,
    more: Option<Box<HopProofs>>,
) -> Option<Box<HopProofs>> {
    match (held, more) {
        (Some(mut held), Some(more)) => {
            held.merge(*more);
            Some(held)
        }
        (held, more) => held.or(more),
    }
}

/// The answer a client with CD set reads in place of the SERVFAIL of a name that failed
/// validation: what the failure entry holds (RFC 4035 section 3.2.2). Every other client reads the
/// answer as it is, which is that SERVFAIL.
pub(crate) fn with_held(mut answer: Answer<'_>, asked: Asked) -> Answer<'_> {
    if let Some(held) = answer.held.take()
        && asked.checking_disabled
    {
        let tadoru_core::BadAnswer {
            rcode,
            answers,
            authorities,
            proofs,
        } = *held;
        answer.rcode = rcode;
        answer.records = answers;
        answer.authorities = authorities;
        answer.hops = proofs;
    }
    answer
}

/// The proofs of the reply of a walk whose earliest reply arrived at `arrived`. Where the route
/// judged the reply, after the walk, and `chosen` says that the verdict stands, each alias that the
/// verdict found Secure has the proof that the chase chose, or none, and the proofs of the steps
/// stay for the others. Else those of the steps of the walk go out, with what `verdict`
/// chose in their place where it judged the alias.
pub(crate) fn walked_hops(
    hops: Option<Box<HopProofs>>,
    reply: &Message<'_>,
    verdict: Option<&resolver::Verdict>,
    chosen: bool,
    arrived: Option<Instant>,
) -> Option<Box<HopProofs>> {
    let hops = match (chosen, verdict) {
        (true, Some(verdict)) => {
            let secure = |proof: &HopProof| {
                verdict.sets.iter().any(|set| {
                    set.validation == tadoru_core::Validation::Secure
                        && set.owner == proof.owner
                        && set.class == proof.class
                        && set.rtype == Some(proof.covered)
                })
            };
            let chose = resolver::hop_proofs(&reply.answers, &reply.authorities, &verdict.sets);
            // The choice takes its place in the chain first, and then the proofs that nobody
            // judged go, of the aliases that the verdict found Secure.
            let mut all = merged(hops, chose.map(Box::new));
            if let Some(all) = &mut all {
                all.drop_where(|proof| !proof.judged && secure(proof));
            }
            all
        }
        _ => {
            let judged = verdict.map_or(&[][..], |verdict| &verdict.sets);
            let taken = resolver::hop_proofs(&reply.answers, &reply.authorities, judged);
            merged(hops, taken.map(Box::new))
        }
    };
    read_by(hops, arrived)
}

/// The proofs of `hops`, for sets that were read at `arrived`, where that is known.
pub(crate) fn read_by(
    mut hops: Option<Box<HopProofs>>,
    arrived: Option<Instant>,
) -> Option<Box<HopProofs>> {
    if let (Some(hops), Some(arrived)) = (&mut hops, arrived) {
        hops.read_by(arrived);
    }
    hops
}

impl<'a> Answer<'a> {
    /// The same answer, carrying `path` where the resolution sent anything. A path with no step
    /// and nothing left out is a resolution that asked nobody, such as a route at rest, and the
    /// row of such an answer has no path.
    pub(crate) fn with_path(self, path: resolver::Path) -> Self {
        let sent = !path.steps().is_empty() || path.left_out() > 0;
        Self {
            path: sent.then(|| Arc::new(path)),
            ..self
        }
    }

    /// The same answer, with the proofs of `hops` behind its own, for aliases later in the chain.
    pub(crate) fn with_hops(mut self, hops: Option<Box<HopProofs>>) -> Self {
        self.hops = merged(self.hops.take(), hops);
        self
    }

    /// The same answer, with the proofs of `hops` in front of its own, for aliases earlier in the
    /// chain.
    pub(crate) fn with_hops_before(mut self, hops: Option<Box<HopProofs>>) -> Self {
        self.hops = merged(hops, self.hops.take());
        self
    }

    /// The proofs of the aliases that a wildcard made: those that the answer holds already, and
    /// those that its authority section gives.
    pub(crate) fn proofs(&self) -> Option<Box<HopProofs>> {
        let judged = self
            .verdict
            .as_ref()
            .map_or(&[][..], |verdict| &verdict.sets);
        let taken = resolver::hop_proofs(&self.records, &self.authorities, judged);
        merged(
            self.hops.clone(),
            read_by(taken.map(Box::new), self.arrived),
        )
    }

    /// The answer with those proofs, before its authority section goes.
    pub(crate) fn proven(mut self) -> Self {
        self.hops = self.proofs();
        self
    }

    /// The weakest state of the answer, or `Unchecked` where no route validated it.
    pub(crate) fn validation(&self) -> tadoru_core::Validation {
        self.verdict
            .as_ref()
            .map_or(tadoru_core::Validation::Unchecked, |verdict| {
                verdict.validation
            })
    }

    /// The state a cache write stores for the set or denial at `owner` of `rtype`, with the
    /// lifetime the chase allows it, or `None` where it may not be stored: any part of a Bogus
    /// answer. A set the chase judged has its own state. Anything else takes the weakest state of
    /// the answer, with the least lifetime of any part. A denial of a shortened name in the walk is
    /// such a case: the chase judged the name above the one the client asked for.
    ///
    /// A Secure CNAME with no signature of its own is one a DNAME made, because the chase makes
    /// no other unsigned set Secure (RFC 4035 section 3.2.3). It is marked, so the cache takes it.
    pub(crate) fn kept(
        &self,
        owner: &Name<'_>,
        class: Class,
        rtype: Option<RecordType>,
        unsigned: bool,
    ) -> Option<tadoru_core::Kept> {
        let Some(verdict) = &self.verdict else {
            return Some(tadoru_core::Kept::UNCHECKED);
        };
        // A Bogus answer is held whole by its failure entry, and none of its parts is written.
        let whole = verdict.validation.kept()?;
        let judged = verdict.sets.iter().find(|judged| {
            judged.owner == *owner && judged.class == class && judged.rtype == rtype
        });
        let (kept, ttl) = match judged {
            Some(judged) => (judged.validation.kept()?, judged.ttl),
            None => (
                whole,
                verdict.sets.iter().filter_map(|judged| judged.ttl).min(),
            ),
        };
        let kept = match ttl {
            Some(ttl) => kept.with_ttl(ttl),
            None => kept,
        };
        let synthesized = unsigned
            && rtype == Some(RecordType::CNAME)
            && kept.validation() == tadoru_core::Validation::Secure;
        Some(kept.with_synthesized(synthesized))
    }

    /// The set as the cache stores it, with the proof that a wildcard made it, so a later hit
    /// gives a client with DO the proof as well. A set that the validator found Secure takes the
    /// proof that the validator chose and nothing else. Any other set takes its entry of
    /// `proofs`, which nobody judged. The state that comes back with it is the one the store gets:
    /// the chase gave no end for such a proof, so the entry lives no longer than any set of it.
    pub(crate) fn proved(
        &self,
        set: &RecordSet,
        kept: tadoru_core::Kept,
        proofs: Option<&HopProofs>,
    ) -> (RecordSet, tadoru_core::Kept) {
        if kept.validation() != tadoru_core::Validation::Secure
            && let Some(sets) =
                proofs.and_then(|proofs| proofs.of(set.name(), set.class(), set.rtype()))
        {
            let ends = sets.sets().iter().map(RecordSet::ttl).chain(kept.ttl());
            let kept = match ends.min() {
                Some(least) => kept.with_ttl(least),
                None => kept,
            };
            return (set.clone().with_proof(sets.clone()), kept);
        }
        let judged = self.verdict.as_ref().and_then(|verdict| {
            verdict.sets.iter().find(|judged| {
                judged.owner == *set.name()
                    && judged.class == set.class()
                    && judged.rtype == Some(set.rtype())
                    && !judged.proof.is_empty()
            })
        });
        let set = match judged {
            Some(judged) => set.clone().with_proof(judged.proof.clone()),
            None => set.clone(),
        };
        (set, kept)
    }

    pub(crate) fn code(rcode: Rcode) -> Self {
        Self {
            exit: None,
            spent: false,
            resting: false,
            arrived: None,
            extended: Vec::new(),
            rcode,
            records: Vec::new(),
            // Decided here, without asking anybody, which is what `local` means.
            source: Source::Local,
            upstream: None,
            path: None,
            cacheable: Vec::new(),
            denial: None,
            failed: false,
            authorities: Vec::new(),
            additionals: Vec::new(),
            required: 0,
            truncated: false,
            authoritative: false,
            soa_line: None,
            blocked: None,
            limited: false,
            costly: None,
            scope: 0,
            verdict: None,
            held: None,
            skipped: false,
            chain_judged: false,
            timed_out: false,
            touched: false,
            unproven: false,
            hops: None,
            note: None,
            expire: None,
        }
    }

    /// The refusal of `query_from`, over
    /// `transport`: REFUSED with AA clear, the shape of the refusal of recursion, and Extended DNS
    /// Error 18 over a connection alone. So over UDP a stranger cannot tell a name of a narrowed
    /// zone from a name outside every zone. `aliases` are the aliases of a chase that led here
    /// from a zone the client may ask, which stay true, and the only records of the answer. Each
    /// refusal moves `dns_refused_total{reason="zone"}`.
    pub(crate) fn refused_in_zone(aliases: Vec<Record<'a>>, transport: Transport) -> Self {
        counter!(telemetry::REFUSED, "reason" => telemetry::REFUSED_ZONE).increment(1);
        let refused = Self {
            records: aliases,
            ..Self::code(Rcode::REFUSED)
        };
        match transport.is_datagram() {
            true => refused,
            false => refused.with_extended(InfoCode::PROHIBITED),
        }
    }

    /// Whether this answer holds no record in any section and writes no Extended DNS Error: a bare
    /// REFUSED, FORMERR or NOTIMP, which is about the size of its query, so a client outside the
    /// recursion list is not counted for it before it is written. A code goes out only in an OPT
    /// record, so `option`, whether the query had one, says whether the codes count. A refusal of
    /// [`Answer::refused_in_zone`] that carries aliases holds records.
    pub(crate) fn carries_nothing(&self, option: bool) -> bool {
        self.records.is_empty()
            && self.authorities.is_empty()
            && self.additionals.is_empty()
            && (self.extended.is_empty() || !option)
    }

    /// The same answer with one more Extended DNS Error, with no text. It goes after the codes the
    /// answer holds already.
    pub(crate) fn with_extended(mut self, code: InfoCode) -> Self {
        self.extended.push(ExtendedError::new(code));
        self
    }

    /// The SERVFAIL of a resolution where no server gave an answer whose alias chain can be walked,
    /// and one sent such an answer. Code 0 (Other Error), with a fixed text, because no code of the
    /// registry names it (RFC 8914 section 4.1). A failure read back from the failure cache carries
    /// no code, as a cached failure never does.
    pub(crate) fn unwalkable() -> Self {
        Self {
            failed: true,
            ..Self::code(Rcode::SERVFAIL)
        }
        .with_extended_text(InfoCode::OTHER_ERROR, UNWALKABLE_TEXT)
    }

    /// The same answer with one more Extended DNS Error, with a fixed text.
    fn with_extended_text(mut self, code: InfoCode, text: &'static str) -> Self {
        self.extended.push(ExtendedError::new(code).with_text(text));
        self
    }

    /// The same answer with the Extended DNS Error of a block, where the query carries an OPT
    /// record. Code 4 (Forged Answer) where the answer holds records, and code 15 (Blocked) where
    /// it holds none (RFC 8914 section 4.5). The answer reads which of the two it is, so no caller
    /// chooses the code. `text` runs only where a code goes out and `block_report` is on.
    pub(crate) fn with_block_code<T>(mut self, report: Report, text: impl FnOnce() -> T) -> Self
    where
        T: Into<std::borrow::Cow<'static, str>>,
    {
        if !report.option {
            return self;
        }
        let code = match self.records.is_empty() {
            true => InfoCode::BLOCKED,
            false => InfoCode::FORGED_ANSWER,
        };
        let error = match report.on {
            true => ExtendedError::new(code).with_text(text()),
            false => ExtendedError::new(code),
        };
        self.extended.push(error);
        self
    }

    /// The answer for a name a rule blocks.
    ///
    /// The null address by default, which is `0.0.0.0` for A and `::` for AAAA, and an empty
    /// answer for every other type. It is what common blockers
    /// answer, and it is the shape that keeps a client talking to this server: NXDOMAIN reads
    /// as a broken resolver to a browser with an encrypted resolver of its own, which then goes
    /// looking for another. The other three modes are that feature's own work.
    ///
    /// A zone transfer is refused. This server holds no zone for a blocked name, so it has
    /// nothing to transfer.
    ///
    /// Three flags and one absence, each with a reason. The AA bit is clear, because this
    /// server holds no zone for the name and setting it claims otherwise. No SOA goes in the
    /// authority section, because a SOA is what lets a client cache a negative answer, and a
    /// cached block is what makes unblocking slow. Nothing is cacheable here, so the cache
    /// stays policy-neutral.
    pub(crate) fn blocked(
        question: &Question<'a>,
        hit: &Hit<'_>,
        record: bool,
        name: bool,
        group_answer: tadoru_core::Blocked,
        ttl: Ttl,
        report: Report,
    ) -> Self {
        // The strings for the log row, and only where a row will carry them. Rendering them for
        // every blocked answer allocated on a path that answers from memory. Found by review.
        let blocked = record.then(|| Blocked {
            origin: hit.origin(),
            list: hit.list().map(str::to_string),
            rule: name.then(|| hit.rule()),
            // Empty for a block on the name asked for. The second test fills both, because it
            // is the test that has a chain to report.
            name: None,
            chain: None,
        });
        // The rule's own answer where it has one, which is a pattern rule with a `mode`. Resolved
        // here rather than by the caller, so no caller can forget the override.
        let answer = hit.answer(group_answer);
        // No transfer arrives here. The policy step refuses one above the blocking test, for every
        // name, so nothing about the lists decides it. A branch here used to answer the refusal and
        // attribute it to the rule, which said the lists refused the transfer. They did not.
        // Found by review.

        // A TXT question about a blocked name explains itself, whatever the mode says for every
        // other type. This runs ahead of the mode below, so `nxdomain` does not hide the report.
        if report.on && question.qtype == RecordType::TXT {
            let (record, text) = report_record(question, hit, ttl);
            let answer = Self {
                source: Source::Blocked,
                records: record.into_iter().collect(),
                blocked,
                ..Self::code(Rcode::NOERROR)
            };
            return answer.with_block_code(report, || text);
        }
        // NXDOMAIN says the name does not exist, for every type. It blocks harder and breaks harder:
        // a resolver may take it as "and nothing under it exists either" (RFC 8020), so one blocked
        // name can take a name under it that nobody blocked.
        if matches!(answer, tadoru_core::Blocked::NxDomain) {
            let answer = Self {
                source: Source::Blocked,
                blocked,
                ..Self::code(Rcode::NXDOMAIN)
            };
            return answer.with_block_code(report, || report_of(hit));
        }

        // The addresses this mode answers with, per family. `None` means an empty answer for that
        // family, which is what a mode with one address does for the other one: a server answering
        // an A record for an AAAA question is a server nobody can debug.
        let (four, six) = match answer {
            tadoru_core::Blocked::Zero => (
                Some(std::net::Ipv4Addr::UNSPECIFIED),
                Some(std::net::Ipv6Addr::UNSPECIFIED),
            ),
            tadoru_core::Blocked::NoData | tadoru_core::Blocked::NxDomain => (None, None),
            tadoru_core::Blocked::V4(four) => (Some(four), None),
            tadoru_core::Blocked::V6(six) => (None, Some(six)),
            tadoru_core::Blocked::Both(four, six) => (Some(four), Some(six)),
        };
        let records = match question.qtype {
            RecordType::A => four
                .map(|four| vec![blocked_record(question, RData::A(four), ttl)])
                .unwrap_or_default(),
            RecordType::AAAA => six
                .map(|six| vec![blocked_record(question, RData::Aaaa(six), ttl)])
                .unwrap_or_default(),
            RecordType::ANY => four
                .map(|four| blocked_record(question, RData::A(four), ttl))
                .into_iter()
                .chain(six.map(|six| blocked_record(question, RData::Aaaa(six), ttl)))
                .collect(),
            // Every other type gets an empty answer: NOERROR with no records, which RFC 2308
            // section 2.2 calls NODATA. A blocked MX query answering an address is a mail
            // server that is not one.
            _ => Vec::new(),
        };

        Self {
            exit: None,
            spent: false,
            resting: false,
            arrived: None,
            extended: Vec::new(),
            rcode: Rcode::NOERROR,
            records,
            source: Source::Blocked,
            upstream: None,
            path: None,
            cacheable: Vec::new(),
            denial: None,
            failed: false,
            authorities: Vec::new(),
            additionals: Vec::new(),
            required: 0,
            truncated: false,
            // Not authoritative. This server holds no zone for the name.
            authoritative: false,
            soa_line: None,
            blocked,
            limited: false,
            skipped: false,
            chain_judged: false,
            timed_out: false,
            touched: false,
            unproven: false,
            hops: None,
            note: None,
            expire: None,
            costly: None,
            scope: 0,
            verdict: None,
            held: None,
        }
        .with_block_code(report, || report_of(hit))
    }

    /// A negative answer out of a local zone: NODATA or NXDOMAIN, with the zone's SOA.
    ///
    /// The SOA is what lets a client remember the answer (RFC 2308 section 5), and its lifetime
    /// is the smaller of the record's own TTL and the SOA's minimum field, which the zone
    /// decides. `records` is the alias chain that led here. It is empty for most negative
    /// answers, and it is not for one that followed an alias to a name with nothing on it.
    ///
    /// Nothing is cacheable, for the reason a positive local answer is not: the zone is in
    /// memory, so the cache has nothing to save.
    pub(crate) fn denied_locally(
        rcode: Rcode,
        zone: &zone::Zone,
        records: Vec<Record<'a>>,
    ) -> Self {
        Self {
            records,
            authorities: vec![zone.negative_soa()],
            authoritative: true,
            ..Self::code(rcode)
        }
    }

    /// A referral to the servers of `cut` (RFC 1034 section 4.3.2 step 3b). AA is clear, because
    /// the zone below answers for the names of the cut, and the answer section is empty. After
    /// an alias whose target sits below the cut, the answer section keeps `aliases` and AA stays
    /// set, because the first owner is in the zone, as BIND answers. The
    /// authority section holds the NS set. The additional section holds the glue of the servers
    /// inside the cut, then the glue of the servers below another cut of the zone, then the
    /// addresses that `zone` holds as data for its other servers. RFC 9471 asks for every
    /// address that is available. Only the first group is required: without it a resolver
    /// cannot reach a server that sits inside the cut it asks about.
    pub(crate) fn referral(zone: &zone::Zone, cut: &zone::Cut, aliases: Vec<Record<'a>>) -> Self {
        let mut additionals: Vec<Record<'static>> = cut.glue().cloned().collect();
        let required = additionals.len();
        additionals.extend(cut.sibling_glue().cloned());
        for record in cut.ns() {
            let RData::Ns(server) = &record.rdata else {
                continue;
            };
            // A server inside the cut or below another cut has its glue above already. A name
            // the zone holds as data answers with its addresses.
            for rtype in [RecordType::A, RecordType::AAAA] {
                if let zone::Found::Data(records) = zone.look_up(server, rtype) {
                    for address in records {
                        if !additionals.contains(address) {
                            additionals.push(address.clone());
                        }
                    }
                }
            }
        }
        Self {
            authoritative: !aliases.is_empty(),
            records: aliases,
            authorities: cut.ns().to_vec(),
            additionals,
            required,
            ..Self::authoritative(Vec::new())
        }
    }

    /// The same answer, carrying `expire`, the seconds of EDNS EXPIRE of the zone that answered
    /// the question, where the query asked for the option.
    pub(crate) fn with_expire(self, expire: Option<u32>) -> Self {
        Self { expire, ..self }
    }

    /// The additional section of RFC 1034 section 4.3.2 step 6: the A and AAAA records that `zone`
    /// holds for each host that an NS, MX, SRV, SVCB or HTTPS record of the answer names. A host in
    /// another zone, or below a cut of this one, adds nothing. The section is a help and not a
    /// promise, so the truncating writer drops it without TC.
    ///
    /// An SVCB or HTTPS target adds its records of the same type as well (RFC 9460 section 4.1).
    /// A target of `.` is the owner itself in ServiceMode, so the owner's addresses go, and no
    /// service in AliasMode, so nothing goes (RFC 9460 section 2.5).
    pub(crate) fn with_addresses_in(mut self, zone: &zone::Zone) -> Self {
        // One look per host and type, and a set the answer already holds is not repeated, as an
        // ANY answer at the apex of `localhost` would. Review found a scan of the section per
        // address, which grows with the square of a large set.
        let mut asked: std::collections::HashSet<(&Name<'_>, RecordType)> =
            std::collections::HashSet::new();
        let held: std::collections::HashSet<(&Name<'_>, RecordType)> = self
            .records
            .iter()
            .map(|record| (&record.name, record.record_type()))
            .collect();
        let mut additionals: Vec<Record<'a>> = Vec::new();
        let mut ended: std::collections::HashSet<(Name<'static>, RecordType)> =
            std::collections::HashSet::new();
        for record in &self.records {
            let (host, same) = match &record.rdata {
                RData::Ns(host) => (host, None),
                RData::Mx { exchange, .. } => (exchange, None),
                RData::Srv { target, .. } => (target, None),
                RData::Svcb(binding) | RData::Https(binding) => {
                    match (binding.target().is_root(), binding.priority()) {
                        (true, 0) => continue,
                        (true, _) => (&record.name, None),
                        (false, _) => (binding.target(), Some(record.record_type())),
                    }
                }
                _ => continue,
            };
            if !host.is_subdomain_of(zone.apex()) {
                continue;
            }
            let rtypes = [Some(RecordType::A), Some(RecordType::AAAA), same];
            for rtype in rtypes.into_iter().flatten() {
                if held.contains(&(host, rtype)) || !asked.insert((host, rtype)) {
                    continue;
                }
                // A target that is an alias leads to the records at the end of its chain, inside
                // the zone and within the bound of a chain, with each CNAME on the way. RFC 9460
                // lets an SVCB target be an alias, and the zone refuses one for the other types.
                // Two chains that end at one name add its records once, and a DNAME on the way adds
                // itself and the CNAME it makes, as an answer through it does.
                let mut at: Name<'static> = host.clone().into_owned();
                for _ in 0..=zone::MAX_CHAIN {
                    let alias = match zone.look_up(&at, rtype) {
                        zone::Found::Data(found) => {
                            if !held.contains(&(&at, rtype)) && ended.insert((at, rtype)) {
                                additionals.extend(found.iter().cloned());
                            }
                            break;
                        }
                        zone::Found::Made(made) => {
                            if !held.contains(&(&at, rtype)) && ended.insert((at, rtype)) {
                                additionals.extend(made);
                            }
                            break;
                        }
                        zone::Found::Alias(alias) => alias.clone(),
                        zone::Found::MadeAlias(alias) => alias,
                        zone::Found::Rewritten { dname, alias } => {
                            let answered = held.contains(&(&dname.name, RecordType::DNAME));
                            if !answered && !additionals.contains(dname) {
                                additionals.push(dname.clone());
                            }
                            alias
                        }
                        _ => break,
                    };
                    let RData::Cname(target) = &alias.rdata else {
                        break;
                    };
                    let next = target.clone().into_owned();
                    // A CNAME that the answer holds already is not repeated.
                    let answered = held.contains(&(&alias.name, RecordType::CNAME));
                    if !answered && !additionals.contains(&alias) {
                        additionals.push(alias);
                    }
                    if !next.is_subdomain_of(zone.apex()) {
                        break;
                    }
                    at = next;
                }
            }
        }
        self.additionals = additionals;
        self
    }

    pub(crate) fn authoritative(records: Vec<Record<'a>>) -> Self {
        Self {
            exit: None,
            spent: false,
            resting: false,
            arrived: None,
            extended: Vec::new(),
            rcode: Rcode::NOERROR,
            records,
            source: Source::Local,
            upstream: None,
            path: None,
            // This server owns the name, so there is nothing to remember: the
            // answer is already as close to hand as a cached one would be.
            cacheable: Vec::new(),
            denial: None,
            failed: false,
            authorities: Vec::new(),
            additionals: Vec::new(),
            required: 0,
            truncated: false,
            authoritative: true,
            soa_line: None,
            blocked: None,
            limited: false,
            skipped: false,
            chain_judged: false,
            timed_out: false,
            touched: false,
            unproven: false,
            hops: None,
            note: None,
            expire: None,
            costly: None,
            scope: 0,
            verdict: None,
            held: None,
        }
    }
}
