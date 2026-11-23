//! The chain of trust for one answer: a machine that judges each set of a reply, and says which
//! question it needs answered next.
//!
//! It does no IO. A driver, the walk or the forwarder, asks each question the machine names, with
//! DO and CD set, and hands the reply back. So every rule is a test with hand-written messages.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};

use arc_swap::ArcSwap;
use cache::INDETERMINATE_TTL;
use dns_proto::{Class, Message, Name, Question, RData, Rcode, Record, RecordType, Rewrite, Ttl};
use metrics::counter;
use tadoru_core::cached::Seen;
use tadoru_core::{
    ClockGate, Evidence, Fault, NegativeAnchor, NegativeAnchors, RecordSet, Undecided, Unsigned,
    Validation,
};

use crate::alias_chain::{ChainEnd, implies_alias};
use crate::anchors::{Anchors, TrustAnchors};
use crate::chain::{Above, Chain, Epoch, Fence, Grounds, Link, Proved, ReplyBound};
use crate::delegation::Signer;
use crate::delegations::Delegations;
use crate::denial::{self, Claim, Failure, Proof, Unproven};
use crate::evidence::{Found, denial_evidence};
use crate::keys::{CandidateKeys, DsMatch, Support, Unmatched, UnsupportedWhy, ZoneKeys};
use crate::serial_time::SerialTime;
use crate::signature::{CryptoBudget, Expansion, Unverified};
use crate::step::dname_target;
use crate::telemetry;
use crate::wall::{Wall, grace_name};

/// The most chain questions one chase asks. A chain from the root to a zone twelve cuts deep fits
/// cold. The reverse tree of IPv6 is the deepest real case, at about seven cuts.
pub const MOST_QUESTIONS: usize = 24;

/// Who answered the reply under judgement.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Speaker {
    /// A server of this zone, with AA set. That is the walk.
    Zone(Name<'static>),
    /// A resolver that answered for somebody else's zone. That is the forwarding mode.
    Resolver,
}

/// What the machine needs next.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Chased {
    /// Ask this question with DO and CD set, and hand the reply to [`Chase::hear`].
    Ask(Question<'static>),
    /// The judgement is done.
    Done(Verdict),
    /// The chain cannot be built: a chain question got no answer, or the question budget ended.
    /// That is a resolution failure, not a state.
    Unresolvable,
}

/// What the machine reads beside the reply.
pub struct Trust<'a> {
    /// The root's trust point.
    pub anchors: &'a TrustAnchors,
    /// The store of the route that holds a zone.
    pub chains: &'a dyn Fn(&Name<'_>) -> &'a Chain,
    /// The walk's cuts, with the DS evidence of each. `None` in the forwarding mode.
    pub cuts: Option<&'a Delegations>,
    /// The time signatures are judged against.
    pub wall: Wall,
    /// The negative trust anchors that stand.
    pub negative: &'a NegativeAnchors,
    /// The system time `wall` was read at, which the negative anchors end by.
    pub system_time: SystemTime,
    /// What this server takes as supported.
    pub support: Support,
    /// How long a Bogus link lives, 1 to 300 seconds.
    pub failure_ttl: Duration,
    /// The count of flushes this resolution started under, where the driver lends one. A link this
    /// chase proves is not stored where a flush ran since, the rule every other store keeps.
    pub seen: Option<(Seen, &'a tadoru_core::Flushes)>,
}

/// What a driver validates with, built with each configuration generation. Cloned for each
/// route, with a chain store of its own.
#[derive(Debug, Clone)]
pub struct Validator {
    /// The root's trust point, which the anchor task replaces.
    pub anchors: Arc<Anchors>,
    /// The links that the chases of this route proved.
    pub chain: Arc<Chain>,
    /// How far the wall clock is trusted.
    pub clock: Arc<ClockGate>,
    /// The names that answer while the clock is unconfirmed, `clock_grace_names`.
    pub grace_names: Vec<Name<'static>>,
    /// The negative trust anchors that stand, which the NTA task of the binary publishes at each
    /// start, end and reload of an entry. One list for the life of the process, like `anchors`.
    pub negative: Arc<ArcSwap<NegativeAnchors>>,
    pub support: Support,
    /// How long a Bogus link lives, 1 to 300 seconds.
    pub failure_ttl: Duration,
    /// Whether the sets of a proven denial fill the span store and answer the other names they
    /// cover, `aggressive_nsec`. No answer in the cache depends on
    /// it, so it moves no cache generation.
    pub aggressive: bool,
}

impl Validator {
    /// The time the signatures of one answer to `name` are judged against, read once for the
    /// answer.
    pub fn wall(&self, name: &Name<'_>, system_time: SystemTime, now: Instant) -> Wall {
        let clock = self.clock.clock(system_time, now);
        Wall::of(clock, system_time, grace_name(&self.grace_names, name))
    }

    /// The same validator, with a list of negative trust anchors of its own that stays empty. The
    /// probe of an entry judges with it, because the entry it probes must not decide the probe.
    /// The chain store is the same one, because the forwarding mode reads
    /// the chain store of each route in any case. So the probe drops the links under the entry
    /// before it asks, and the failure of an earlier probe does not decide it.
    pub fn ignoring_negative_anchors(&self) -> Self {
        Self {
            negative: Arc::default(),
            ..self.clone()
        }
    }
}

/// The weakest state of the reply, and the state of each set.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Verdict {
    /// The weakest state of every set the reply carries. `Unchecked` where it carries none.
    pub validation: Validation,
    /// The state of each set, and of the denial where the reply is one.
    pub sets: Vec<Judged>,
}

impl Verdict {
    /// The verdict on these sets: the weakest state of them, or `Unchecked` where there are none.
    pub fn of(sets: Vec<Judged>) -> Self {
        let validation = match sets.split_first() {
            None => Validation::Unchecked,
            Some((first, rest)) => rest.iter().fold(first.validation, |state, judged| {
                state.weakest(judged.validation)
            }),
        };
        Self { validation, sets }
    }

    /// Each negative trust anchor that took a set of the reply out of validation, once, in the order
    /// of the sets. Code 33 names each one.
    pub fn passed(&self) -> Vec<&NegativeAnchor> {
        let mut passed: Vec<&NegativeAnchor> = Vec::new();
        for entry in self
            .sets
            .iter()
            .filter_map(|judged| judged.negative.as_ref())
        {
            if !passed.contains(&entry) {
                passed.push(entry);
            }
        }
        passed
    }
}

/// The state of one set of a reply.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Judged {
    pub owner: Name<'static>,
    pub class: Class,
    /// `None` for the denial of a whole name.
    pub rtype: Option<RecordType>,
    pub validation: Validation,
    /// The TTL that the records and the signatures of the set allow (RFC 4035 section 5.3.3 for
    /// a Secure set). An opt-out denial or answer has one too, so that its entry does not outlive
    /// the proof stored with it. `None` otherwise.
    pub ttl: Option<Ttl>,
    /// The negative trust anchor that took the set out of validation, as it stood then. The answer
    /// names it even where the entry ended before the answer went out.
    pub negative: Option<NegativeAnchor>,
    /// The NSEC or NSEC3 sets that proved how a wildcard made the set, with their signatures. Empty
    /// for every other set. A client with DO gets them in the authority section, because a
    /// validator behind this server cannot judge the set without them (RFC 4035 section 3.1.3.3).
    pub proof: Evidence,
    /// The sets that proved a denial, which the span store keeps, with the zone, its SOA and the
    /// clock the proof was checked against. `proof` holds none of these, and a denial leaves it
    /// empty. `None` for every other set.
    pub spans: Option<Arc<DenialSets>>,
}

/// The sets a `Proven` or `OptOut` denial used, with their signatures, for `cache::Spans`. Only a
/// proof checked against a clock that the gate trusts has them, because each span's end comes
/// from that clock. The lifetime is the `ttl` of its [`Judged`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DenialSets {
    /// The zone whose keys checked the proof.
    pub apex: Name<'static>,
    /// The NSEC or NSEC3 sets the plan used, and no other set of the reply.
    pub sets: Vec<RecordSet>,
    /// The SOA of the denial, where its signature passed under the same keys.
    pub soa: Option<RecordSet>,
    /// The wall clock the signatures were judged against, in seconds since 1970.
    pub wall: u32,
}

/// The chain questions spent and the crypto budget that the chases of one client question share,
/// where its aliases cross routes. A driver lends it to each chase in turn, with
/// [`Chase::with_asked`] and [`Chase::with_budget`], and takes it back after.
#[derive(Debug, Default)]
pub struct Share {
    /// The chain questions spent, of [`MOST_QUESTIONS`].
    pub asked: usize,
    pub budget: CryptoBudget,
}

impl Share {
    /// Whether an earlier chase spent any of it.
    pub fn is_reduced(&self) -> bool {
        self.asked > 0 || !self.budget.is_untouched()
    }
}

/// One answer under judgement.
#[derive(Debug)]
pub struct Chase {
    items: Vec<Item>,
    /// The state of each item once it is judged, and when, so a chase that goes on spends nothing
    /// twice and gives the TTL left.
    judged: Vec<Option<(Judged, Instant)>>,
    speaker: Speaker,
    /// The NSEC and NSEC3 sets of the reply, which prove a wildcard answer.
    evidence: Evidence,
    /// The replies to the chain questions, by owner and type, each with its bound where a driver
    /// gave one. `None` where no reply came.
    heard: HashMap<(Name<'static>, RecordType), Option<HeardReply>>,
    /// The chain questions whose route is a zone that this server holds as primary.
    local: HashSet<(Name<'static>, RecordType)>,
    /// The zones this chase established, each with what it rests on. The store keeps them too,
    /// where their parent is there.
    zones: HashMap<Name<'static>, Kept>,
    /// The zones whose DS evidence on the walk's cut failed its check. Their parent is asked.
    distrusted: HashSet<Name<'static>>,
    asked: usize,
    /// The question asked last and not heard yet, so asking it again costs nothing.
    pending: Option<Question<'static>>,
    budget: CryptoBudget,
    /// The proof that decides the item under judgement. It counts when `judge` stores the item.
    /// A Need before that drops it, so a chase that goes on counts each item once.
    tally: Option<Tally>,
}

/// A reply that a chase heard, with its bound where the driver gave one.
type HeardReply = (Message<'static>, Option<ReplyBound>);

/// What a reply claims, which the chase judges.
#[derive(Debug, Clone)]
enum Item {
    /// A set of the answer section, with its signatures inside.
    Set(RecordSet),
    /// The denial of a name, or of a type at it.
    Denial {
        name: Name<'static>,
        qtype: Option<RecordType>,
        soa: Option<RecordSet>,
        evidence: Evidence,
        /// The question asked for DS data, which is data of the zone above its owner. Apart from
        /// `qtype`, which an NXDOMAIN leaves out. Review found the DS path lost there.
        ds: bool,
    },
}

/// What the chase knows about one zone.
#[derive(Debug, Clone)]
enum Zone {
    Secure {
        keys: Arc<ZoneKeys>,
        expires_at: Instant,
    },
    Insecure(Unsigned),
    Bogus(Fault),
    /// This server cannot decide. The store keeps nothing of it.
    Indeterminate(Undecided),
    /// Not a cut: its records are in the zone at this apex.
    Inside(Name<'static>),
}

/// What the chase knows about one zone, and what that rests on.
#[derive(Debug, Clone)]
struct Kept {
    zone: Zone,
    basis: Basis,
}

impl Kept {
    /// A state that no proof is behind, such as the choice of an operator. It ends now, so nothing
    /// that rests on it is stored.
    fn unproved(zone: Zone, now: Instant) -> Self {
        Self {
            zone,
            basis: Basis {
                ends: Some(now),
                fence: Fence::default(),
            },
        }
    }
}

/// What a state rests on, which a state proved from it inherits: when its proof ends, and the
/// epochs of the stores whose evidence it was read or proved from.
#[derive(Debug, Clone, Default)]
struct Basis {
    /// When the proof ends. A zone proved from this state lives no longer. `None`
    /// where nothing bounds it.
    ends: Option<Instant>,
    /// The epochs of the evidence, each read before that evidence was read. A zone proved from
    /// this state is not stored where a flush of one of those stores came since.
    fence: Fence,
}

/// A zone just established.
#[derive(Debug)]
struct Established {
    zone: Zone,
    /// How long it lives. `None` where the state has none of its own, which is `failure_ttl`.
    lives: Option<Duration>,
    /// The zone whose proof it rests on.
    parent: Option<Name<'static>>,
    /// What the state that proved it rests on: the parent state that the chase used, with the end
    /// of its proof, and not the parent link that the store holds at the write. A state proved
    /// from the walk's cut ends no later than the cut's DS evidence, too.
    above: Basis,
}

impl Established {
    /// A state that rests on nothing above it: an anchor, or a cut it crosses.
    fn alone(zone: Zone, lives: Option<Duration>) -> Self {
        Self {
            zone,
            lives,
            parent: None,
            above: Basis::default(),
        }
    }

    /// The Bogus of DS evidence whose signer is outside: signed across a cut, or by a name that is
    /// no zone. It rests on `fence`, the fence of what says so, and on no parent.
    fn across(fence: Fence) -> Self {
        Self {
            above: Basis { ends: None, fence },
            ..Self::alone(Zone::Bogus(Fault::SignerOutside), None)
        }
    }

    /// The same state, resting also on evidence that ends at `ends`. The walk's cut keeps its DS
    /// evidence for less than the TTL of the records, where the evidence arrived earlier or its
    /// signatures end first, so a state proved from it lives no longer than the cut keeps it.
    fn resting_until(mut self, ends: Instant) -> Self {
        self.above.ends = Some(self.above.ends.map_or(ends, |held| held.min(ends)));
        self
    }

    /// A state proved from `parent`, whose state the chase holds as `above`.
    fn under(zone: Zone, lives: Option<Duration>, parent: Name<'static>, above: Basis) -> Self {
        Self {
            zone,
            lives,
            parent: Some(parent),
            above,
        }
    }
}

/// A proof that passed, with the keys that checked it and the end of their link.
/// The state of one set, the TTL a Secure set is allowed, and the proof of a set a wildcard made.
type Judgement = (Validation, Option<Ttl>, Evidence);

/// A denial proof as `dns_dnssec_proofs_total` labels it: the records and the outcome.
type Tally = (&'static str, &'static str);

type Checked<'e> = (Proof, Arc<ZoneKeys>, Instant, Vec<&'e RecordSet>);

/// Why a step cannot finish yet.
enum Need {
    Ask(Question<'static>),
    Unresolvable,
    /// The question went to a zone that this server holds as primary, which takes the place of a
    /// signed parent. The zone it is about reads
    /// Insecure, as an operator's choice.
    Local,
}

impl Chase {
    /// A chase of `reply` to `question`. The answer section is grouped into sets, each with the
    /// signatures over it. A reply with nothing of the question's type is a denial of the name the
    /// aliases end at, and its evidence is the NSEC and NSEC3 sets of the authority section.
    pub fn new(reply: &Message<'_>, question: &Question<'_>, speaker: Speaker) -> Self {
        let root = Name::root();
        let mut items = Vec::new();
        // Nobody signs a signature record, so an RRSIG question judges nothing, and its answer
        // stays `Unchecked`.
        if question.qtype != RecordType::RRSIG {
            // Only the sets of the question's class are judged, or of every class where it asks
            // for every class. A set of another class answers nothing, and judging it let
            // unsigned data of another class turn a signed answer Bogus. Found by review.
            let sets: Vec<RecordSet> = sets_of(&reply.answers)
                .into_iter()
                .filter(|set| question.qclass == Class::ANY || set.class() == question.qclass)
                .collect();
            // A set of the type and class at the end of the aliases answers the question, or any
            // set there for an ANY question. A CNAME question ends at its own name, and an ANY
            // question at an ordinary CNAME, so the alias answers both (`ChainEnd::of`). A CNAME
            // question is answered by a DNAME above the name too, whose CNAME the reply need not
            // carry. A set anywhere else answers nothing.
            //
            // A chain that loops, runs past the bound or cannot be read answers nothing either, and
            // its denial is about the name it stopped at. That name owns an alias, and a NODATA
            // proof needs the CNAME bit clear, so no NSEC or NSEC3 proves it, and a signed zone
            // reads Bogus. The reader before `ChainEnd` took the first alias of a name, so the
            // order of the section chose between a Secure answer and a denial. Found by review.
            let (name, answered) = match ChainEnd::of(&reply.answers, question) {
                ChainEnd::Terminal(name) => {
                    let answered = sets.iter().any(|set| {
                        *set.name() == name
                            && (set.rtype() == question.qtype || question.qtype == RecordType::ANY)
                    }) || (question.qtype == RecordType::CNAME
                        && implies_alias(&reply.answers, &name, question.qclass));
                    (name, answered)
                }
                ChainEnd::Looped { at } | ChainEnd::TooLong { at } | ChainEnd::Ambiguous { at } => {
                    (at, false)
                }
            };
            items.extend(sets.into_iter().map(Item::Set));
            let denial = match reply.rcode() {
                Rcode::NXDOMAIN => true,
                Rcode::NOERROR => !answered,
                _ => false,
            };
            if denial {
                let soa_owner = deepest_soa(reply.authorities.iter(), &name);
                let soa = soa_owner
                    .as_ref()
                    .and_then(|owner| Found::of(reply, &root).set(owner, RecordType::SOA));
                items.push(Item::Denial {
                    name,
                    qtype: (reply.rcode() == Rcode::NOERROR).then_some(question.qtype),
                    soa,
                    evidence: denial_evidence(reply, &root, soa_owner.as_ref()).unwrap_or_default(),
                    ds: question.qtype == RecordType::DS,
                });
            }
        }
        let evidence = denial_evidence(reply, &root, None).unwrap_or_default();
        Self::of(items, evidence, speaker)
    }

    /// A chase of the sets of `records` alone, with `evidence` to prove a wildcard among them. No
    /// denial is judged. That is the aliases of a restart, whose answer comes from another zone.
    pub fn sets(records: &[Record<'_>], evidence: Evidence, speaker: Speaker) -> Self {
        let items = sets_of(records).into_iter().map(Item::Set).collect();
        Self::of(items, evidence, speaker)
    }

    /// A chase of the aliases in the answer section of `reply`, whose end another route answers:
    /// its sets, with the NSEC and NSEC3 sets of the authority section to prove a wildcard among
    /// them. No denial is judged, because the name at the end is not this reply's to deny. That is
    /// a chain that leaves the stub whose walk gave `reply`.
    pub fn aliases(reply: &Message<'_>, speaker: Speaker) -> Self {
        let evidence = denial_evidence(reply, &Name::root(), None).unwrap_or_default();
        Self::sets(&reply.answers, evidence, speaker)
    }

    fn of(items: Vec<Item>, evidence: Evidence, speaker: Speaker) -> Self {
        Self {
            judged: vec![None; items.len()],
            items,
            speaker,
            evidence,
            heard: HashMap::new(),
            local: HashSet::new(),
            zones: HashMap::new(),
            distrusted: HashSet::new(),
            asked: 0,
            pending: None,
            budget: CryptoBudget::default(),
            tally: None,
        }
    }

    /// The same chase, spending from `budget`, the crypto budget of the whole resolution.
    #[must_use]
    pub fn with_budget(self, budget: CryptoBudget) -> Self {
        Self { budget, ..self }
    }

    /// The crypto budget, for the resolution that goes on after this chase.
    pub fn into_budget(self) -> CryptoBudget {
        self.budget
    }

    /// The same chase, with `asked` chain questions of [`MOST_QUESTIONS`] already spent by the
    /// resolution it is part of. A client question whose aliases cross routes judges one answer
    /// on each route, and all of them share one count.
    #[must_use]
    pub fn with_asked(self, asked: usize) -> Self {
        Self {
            asked: asked.min(MOST_QUESTIONS),
            ..self
        }
    }

    /// The chain questions spent so far, by this chase and by the ones it took the count from.
    pub fn asked(&self) -> usize {
        self.asked
    }

    /// What the machine needs next: a question, or the verdict.
    pub fn next(&mut self, trust: &Trust<'_>, now: Instant) -> Chased {
        let mut sets = Vec::with_capacity(self.items.len());
        for index in 0..self.items.len() {
            match self.judge(index, trust, now) {
                Ok(judged) => sets.push(judged),
                Err(Need::Ask(question)) => return self.ask(question),
                // `establish` reads a local question as Insecure, so this reaches here only from
                // a question outside it, which no driver routes to a zone. Unresolvable, as no
                // reply is.
                Err(Need::Unresolvable | Need::Local) => return Chased::Unresolvable,
            }
        }
        Chased::Done(Verdict::of(sets))
    }

    /// `step`, which calls [`Chase::next`], on the blocking pool of tokio, with the chase moved in
    /// and back.
    ///
    /// A step makes the signature checks, and eight 4096-bit RSA checks hold a thread for some
    /// milliseconds on a small machine. On a worker that thread would stop the tasks that read the
    /// sockets. `step` owns what it reads, because a job of the blocking pool borrows nothing. A
    /// panic in `step` goes on in the caller. Where the runtime stops before the job starts, tokio
    /// drops the job and the chase with its budget. So this never returns, and the runtime drops
    /// the task that waits on it. No caller goes on with a fresh budget.
    ///
    /// `Err` where `deadline` passes before the step ends, so a full pool holds no resolution past
    /// its deadline, and no permit or single flight with it. A step still in the queue is aborted,
    /// and a step already running goes to its end with the chase. The `Err` holds a chase in its
    /// place whose budget is spent, and the caller ends the resolution on its deadline. Found by
    /// review. The chase is boxed there, because it is over 400 octets and every `Ok` would carry
    /// that size for an `Err` that a missed deadline alone returns.
    pub async fn next_blocking(
        self,
        deadline: tokio::time::Instant,
        step: impl FnOnce(&mut Chase) -> Chased + Send + 'static,
    ) -> Result<(Chase, Chased), Box<Chase>> {
        let speaker = self.speaker.clone();
        let mut chase = self;
        let mut job = tokio::task::spawn_blocking(move || {
            let chased = step(&mut chase);
            (chase, chased)
        });
        let Ok(finished) = tokio::time::timeout_at(deadline, &mut job).await else {
            // A job still in the queue never starts, so the queue does not outgrow the permits.
            // A job already running cannot be stopped, and the pool bounds those. Found by review.
            job.abort();
            let late = Chase::sets(&[], Evidence::default(), speaker);
            return Err(Box::new(late.with_budget(CryptoBudget::spent())));
        };
        match finished {
            Ok(stepped) => Ok(stepped),
            // The panic of the step goes on to the caller as it was, and nothing here formats it.
            #[allow(clippy::disallowed_methods)]
            Err(error) => match error.try_into_panic() {
                Ok(panic) => std::panic::resume_unwind(panic),
                Err(_) => std::future::pending().await,
            },
        }
    }

    /// A chain question whose route is a zone that this server holds as primary, which answers no
    /// chain question. The zone it is about reads Insecure rather than unresolvable: the zones of
    /// this server are unsigned until the server signs them, and the operator's zone takes the
    /// place of a signed parent.
    pub fn hear_local(&mut self, asked: &Question<'_>) {
        let key = (asked.name.clone().into_owned(), asked.qtype);
        if self
            .pending
            .as_ref()
            .is_some_and(|pending| pending.name == key.0 && pending.qtype == key.1)
        {
            self.pending = None;
        }
        self.local.insert(key);
    }

    /// The reply to a chain question, or `None` where the question got no reply. `bound` is when
    /// the TTL of the reply runs out and the epoch of its store (`ChainReply::bound`), where the
    /// driver knows them: a link that this chase proves from the reply lives no longer than that
    /// TTL, however late it proves it, and is not stored where the store was flushed since. `None`
    /// bounds nothing beyond the TTLs themselves.
    pub fn hear(
        &mut self,
        asked: &Question<'_>,
        reply: Option<&Message<'_>>,
        bound: Option<ReplyBound>,
    ) {
        let key = (asked.name.clone().into_owned(), asked.qtype);
        if self
            .pending
            .as_ref()
            .is_some_and(|pending| pending.name == key.0 && pending.qtype == key.1)
        {
            self.pending = None;
        }
        self.heard
            .insert(key, reply.map(|reply| (reply.clone().into_owned(), bound)));
    }

    /// A question to ask, within the budget. The question asked last and not heard yet is not
    /// counted again.
    fn ask(&mut self, question: Question<'static>) -> Chased {
        if self.pending.as_ref() != Some(&question) {
            if self.asked == MOST_QUESTIONS {
                return Chased::Unresolvable;
            }
            self.asked += 1;
            self.pending = Some(question.clone());
        }
        Chased::Ask(question)
    }

    /// The state of one item, or what it needs first.
    fn judge(&mut self, index: usize, trust: &Trust<'_>, now: Instant) -> Result<Judged, Need> {
        if let Some((judged, at)) = &self.judged[index] {
            let gone =
                u32::try_from(now.saturating_duration_since(*at).as_secs()).unwrap_or(u32::MAX);
            let ttl = judged
                .ttl
                .map(|ttl| Ttl::new(ttl.seconds().saturating_sub(gone)).unwrap_or(Ttl::ZERO));
            return Ok(Judged {
                ttl,
                ..judged.clone()
            });
        }
        // A DNAME is judged inside the item that follows it, so the outer proof waits.
        let outer = self.tally.take();
        let judged = self.judge_anew(index, trust, now);
        if let (Ok(_), Some(tally)) = (&judged, self.tally.take()) {
            count(tally);
        }
        self.tally = outer;
        judged
    }

    /// The state of one item that no judgement holds yet, which `judge` then stores.
    fn judge_anew(
        &mut self,
        index: usize,
        trust: &Trust<'_>,
        now: Instant,
    ) -> Result<Judged, Need> {
        let item = self.items[index].clone();
        let (owner, class, rtype) = match &item {
            Item::Set(set) => (set.name().clone(), set.class(), Some(set.rtype())),
            Item::Denial { name, qtype, .. } => (name.clone(), Class::IN, *qtype),
        };
        // The operator took the name out of validation, or nothing can be judged: no question.
        let negative = trust.negative.covering(&owner, trust.system_time).cloned();
        let none = Evidence::default;
        let mut spans = None;
        let (validation, ttl, proof) = if negative.is_some() {
            (Validation::Insecure(Unsigned::Operator), None, none())
        } else if trust.wall == Wall::Implausible {
            (Validation::Indeterminate(Undecided::Clock), None, none())
        } else if trust.anchors.is_deleted() {
            (Validation::Indeterminate(Undecided::Anchor), None, none())
        } else {
            match &item {
                Item::Set(set) => self.judge_set(set, trust, now)?,
                Item::Denial { .. } => {
                    let (validation, ttl, sets) = self.judge_denial(&item, trust, now)?;
                    spans = sets.map(Arc::new);
                    (validation, ttl, none())
                }
            }
        };
        let judged = Judged {
            owner,
            class,
            rtype,
            validation,
            ttl,
            negative,
            proof,
            spans,
        };
        self.judged[index] = Some((judged.clone(), now));
        Ok(judged)
    }

    /// A set of the answer section. Several signers are each tried, and one success is enough
    /// (RFC 6840 section 5.4). Where none succeeds, the first signer's state stands, and so does
    /// the proof that signer judged.
    fn judge_set(
        &mut self,
        set: &RecordSet,
        trust: &Trust<'_>,
        now: Instant,
    ) -> Result<Judgement, Need> {
        // A hash set, because a set can carry some hundreds of signatures. Found by review.
        let mut seen = HashSet::new();
        let signers: Vec<Name<'static>> = set
            .signatures()
            .iter()
            .map(|rrsig| rrsig.signer_name())
            .filter(|signer| seen.insert(*signer))
            .cloned()
            .collect();
        if signers.is_empty() {
            let (validation, ttl) = self.judge_unsigned(set, trust, now)?;
            return Ok((validation, ttl, Evidence::default()));
        }
        let mut first = None;
        for signer in &signers {
            let state = self.judge_signed(set, signer, trust, now)?;
            let tally = self.tally.take();
            if state.0 == Validation::Secure {
                self.tally = tally;
                return Ok(state);
            }
            first.get_or_insert((state, tally));
        }
        let Some((state, tally)) = first else {
            return Ok((
                Validation::Bogus(Fault::RrsigsMissing),
                None,
                Evidence::default(),
            ));
        };
        self.tally = tally;
        Ok(state)
    }

    /// A set with the signatures of one signer. A set that a wildcard made comes with the sets
    /// that proved it, for a Secure set and for an opt-out one.
    fn judge_signed(
        &mut self,
        set: &RecordSet,
        signer: &Name<'static>,
        trust: &Trust<'_>,
        now: Instant,
    ) -> Result<Judgement, Need> {
        let alone = |validation| (validation, None, Evidence::default());
        if !self.holds(signer, set, trust, now) {
            return Ok(alone(Validation::Bogus(Fault::SignerOutside)));
        }
        let (keys, expires_at) = match self.establish(signer, trust, now)? {
            Zone::Secure { keys, expires_at } => (keys, expires_at),
            Zone::Inside(_) => return Ok(alone(Validation::Bogus(Fault::SignerOutside))),
            other => return Ok(alone(unsigned_state(&other))),
        };
        let verified = match keys.verify(set, serial_of(trust.wall), &mut self.budget) {
            Ok(verified) => verified,
            Err(unverified) => return Ok(alone(fault_state(unverified, trust.wall))),
        };
        let mut ttl = verified.ttl;
        let mut proof = Evidence::default();
        if let Expansion::Wildcard { closest_encloser } = &verified.expansion {
            // A wildcard made the set, so the reply must prove that no closer name exists.
            let claim = Claim::Wildcard {
                name: set.name(),
                closest_encloser,
            };
            let evidence = self.evidence.clone();
            let (checked, used) = match self.prove(claim, &evidence, true, trust, now)? {
                Ok((checked, _, _, used)) => (checked, used),
                Err(state) => return Ok(alone(state)),
            };
            // The sets are NSEC and NSEC3 sets of the evidence, so `Evidence::new` takes them. An
            // empty proof here would send the answer with AD set and no proof, as before this rule.
            proof =
                Evidence::new(used.into_iter().cloned().collect(), Vec::new()).unwrap_or_default();
            debug_assert!(!proof.is_empty(), "a checked wildcard claim used no set");
            match checked {
                Proof::Proven { ttl: proved } => ttl = ttl.min(proved),
                Proof::OptOut { ttl: proved } => {
                    let ttl = cap(ttl.min(proved), expires_at, now, trust.wall);
                    return Ok((Validation::Insecure(Unsigned::OptOut), Some(ttl), proof));
                }
            }
        }
        Ok((
            Validation::Secure,
            Some(cap(ttl, expires_at, now, trust.wall)),
            proof,
        ))
    }

    /// A set with no signature: its zone decides. A CNAME that a DNAME of this answer made carries
    /// no signature of its own (RFC 4035 section 3.2.3), and it takes the state of the DNAME.
    fn judge_unsigned(
        &mut self,
        set: &RecordSet,
        trust: &Trust<'_>,
        now: Instant,
    ) -> Result<(Validation, Option<Ttl>), Need> {
        if set.rtype() == RecordType::CNAME
            && let Some(dname) = self.explaining(set)
        {
            let judged = self.judge(dname, trust, now)?;
            return Ok((judged.validation, judged.ttl));
        }
        let ds = set.rtype() == RecordType::DS;
        Ok(
            match self.unsigned_zone(set.name(), None, ds, trust, now)? {
                Zone::Secure { .. } => (Validation::Bogus(Fault::RrsigsMissing), None),
                other => (unsigned_state(&other), None),
            },
        )
    }

    /// The state of the zone that holds unsigned data at `owner`.
    ///
    /// The reply's SOA names the zone, where the SOA is above the owner and inside the zone asked.
    /// A forwarded reply without one names none, so the reply to `owner SOA` names it. In the walk
    /// it is the zone asked. But a server of a Secure zone can also serve an unsigned child, and
    /// answer for it with AA set. So where the zone asked is Secure and the owner is below its
    /// apex, the reply to `owner SOA` names the real apex, which the chase establishes in turn. A
    /// false apex proves nothing, because the parent's proof of no cut sends the chase back up.
    ///
    /// Where a zone of this server answers the `owner SOA` question, the owner sits in the
    /// operator's zone, which reads Insecure as an operator's choice. Not for DS data: the DS set
    /// of a name is data of the zone above it, and a zone of this server at that name is not the
    /// zone that holds it. Review found a DS answer from upstream for the apex of such a zone read
    /// that way.
    fn unsigned_zone(
        &mut self,
        owner: &Name<'static>,
        soa: Option<&RecordSet>,
        ds: bool,
        trust: &Trust<'_>,
        now: Instant,
    ) -> Result<Zone, Need> {
        // DS data is data of the zone above its owner (RFC 4034 section 5). So its zone is looked
        // for from the parent: an SOA at the owner names the zone below the data. Review found an
        // unproved DS denial judged under an Insecure child that way, with no local zone involved,
        // and one taken out of validation by a local zone at its owner.
        let at = match ds {
            true => owner
                .parent()
                .map_or_else(|| owner.clone(), Name::into_owned),
            false => owner.clone(),
        };
        // Where a zone of this server answers the SOA question, the data sits in the operator's
        // zone, which reads Insecure as an operator's choice.
        let local = |found: Result<Option<Name<'static>>, Need>| match found {
            Err(Need::Local) => Err(Ok(Zone::Insecure(Unsigned::Operator))),
            other => Ok(other),
        };
        let inside = |apex: &Name<'_>| match &self.speaker {
            Speaker::Zone(asked) => apex.is_subdomain_of(asked),
            Speaker::Resolver => true,
        };
        if let Some(soa) = soa.filter(|soa| at.is_subdomain_of(soa.name()) && inside(soa.name())) {
            let apex = soa.name().clone();
            return Ok(self.establish_apex(&apex, trust, now)?.1.zone);
        }
        let asked = match &self.speaker {
            Speaker::Zone(asked) => asked.clone(),
            Speaker::Resolver => {
                let apex = match local(self.soa_apex(&at)) {
                    Ok(found) => found?.ok_or(Need::Unresolvable)?,
                    Err(decided) => return decided,
                };
                return Ok(self.establish_apex(&apex, trust, now)?.1.zone);
            }
        };
        let (apex, Kept { zone: state, .. }) = self.establish_apex(&asked, trust, now)?;
        if !matches!(state, Zone::Secure { .. }) || at == apex {
            return Ok(state);
        }
        let found = match local(self.soa_apex(&at)) {
            Ok(found) => found?,
            Err(decided) => return decided,
        };
        match found {
            Some(found) if found != apex && found.is_subdomain_of(&apex) => {
                Ok(self.establish_apex(&found, trust, now)?.1.zone)
            }
            _ => Ok(state),
        }
    }

    /// The apex the reply to `owner SOA` names: its deepest SOA at or above the owner.
    ///
    /// A server follows a CNAME at the name asked, so the reply can hold only the SOA of the zone at
    /// the end of the chain. No CNAME owner is a zone apex (RFC 1034 section 3.6.2). So where the
    /// reply names no zone above the owner and the name asked is an alias, the question goes one
    /// label up. An SOA above the owner is taken first, so a deep wildcard alias asks once.
    fn soa_apex(&self, owner: &Name<'static>) -> Result<Option<Name<'static>>, Need> {
        let mut at = owner.clone();
        loop {
            let reply = self.reply(&at, RecordType::SOA)?;
            let found = deepest_soa(reply.answers.iter().chain(&reply.authorities), owner);
            let aliased = reply
                .answers
                .iter()
                .any(|record| record.name == at && record.record_type() == RecordType::CNAME);
            if found.is_some() || !aliased {
                return Ok(found);
            }
            let Some(parent) = at.parent() else {
                return Ok(None);
            };
            at = parent.into_owned();
        }
    }

    /// The item of the signed DNAME set that rewrites the owner of `cname` into its target. Its
    /// judgement is kept, so many aliases of one DNAME check its signature once.
    fn explaining(&self, cname: &RecordSet) -> Option<usize> {
        let RData::Cname(target) = cname.rdata().first()? else {
            return None;
        };
        self.items.iter().position(|item| match item {
            Item::Set(dname)
                if dname.rtype() == RecordType::DNAME
                    && dname.class() == cname.class()
                    && !dname.signatures().is_empty() =>
            {
                let into = dname.rdata().first().and_then(dname_target);
                into.is_some_and(|into| {
                    matches!(cname.name().rewritten(dname.name(), &into),
                        Rewrite::Into(name) if name == *target)
                })
            }
            _ => false,
        })
    }

    /// A denial: NXDOMAIN or NODATA, proved by the evidence of its zone, with its SOA checked by the
    /// same keys. A proof that held gives the sets it used as well, where the clock is trusted.
    fn judge_denial(
        &mut self,
        item: &Item,
        trust: &Trust<'_>,
        now: Instant,
    ) -> Result<(Validation, Option<Ttl>, Option<DenialSets>), Need> {
        let Item::Denial {
            name,
            qtype,
            soa,
            evidence,
            ds,
        } = item
        else {
            return Ok((Validation::Unchecked, None, None));
        };
        let claim = match qtype {
            None => Claim::NoName { name },
            Some(qtype) => Claim::NoData {
                name,
                qtype: *qtype,
            },
        };
        if denial::proof_zone(&claim, evidence).is_none() {
            // Nothing signed proves it, so the zone of the name decides.
            return Ok(
                match self.unsigned_zone(name, soa.as_ref(), *ds, trust, now)? {
                    Zone::Secure { .. } => {
                        self.tally = Some(tally_missing(&claim, evidence));
                        (denial::validation(&Err(Unproven::Missing)), None, None)
                    }
                    other => (unsigned_state(&other), None, None),
                },
            );
        }
        let (proof, keys, expires_at, used) = match self.prove(claim, evidence, true, trust, now)? {
            Ok(proved) => proved,
            Err(state) => return Ok((state, None, None)),
        };
        // An opt-out proof is Insecure, and it still lives no longer than its records do. The SOA
        // check below replaces that state where the SOA signature fails, as for a proven proof.
        let (state, ttl) = match proof {
            Proof::Proven { ttl } => (Validation::Secure, ttl),
            Proof::OptOut { ttl } => (Validation::Insecure(Unsigned::OptOut), ttl),
        };
        // The SOA of the proof's zone gives the RFC 2308 lifetime, and its signature is checked
        // with the same keys. An SOA of another zone proves nothing, and the proof's lifetime
        // stands.
        let soa = soa.as_ref().filter(|soa| soa.name() == keys.zone());
        let ttl = match soa {
            Some(soa) => match keys.verify(soa, serial_of(trust.wall), &mut self.budget) {
                Ok(verified) => denial::denial_ttl(&proof, rfc_2308(soa), &verified),
                Err(unverified) => return Ok((fault_state(unverified, trust.wall), None, None)),
            },
            None => ttl,
        };
        let spans = trust
            .wall
            .checked_seconds(trust.system_time)
            .map(|wall| DenialSets {
                apex: keys.zone().clone(),
                sets: used.into_iter().cloned().collect(),
                soa: soa.cloned(),
                wall,
            });
        Ok((state, Some(cap(ttl, expires_at, now, trust.wall)), spans))
    }

    /// Establish the zone of a proof, then plan and check it with that zone's keys. The outer
    /// `Err` is what the chase needs first, and the inner one the state where the proof fails. An
    /// answer's proof comes from the zone asked or below it, where the walk asked; `bound` says so.
    fn prove<'e>(
        &mut self,
        claim: Claim<'_>,
        evidence: &'e Evidence,
        bound: bool,
        trust: &Trust<'_>,
        now: Instant,
    ) -> Result<Result<Checked<'e>, Validation>, Need> {
        let Some(zone) = denial::proof_zone(&claim, evidence).cloned() else {
            // The answer that needs this proof is Secure, so a proof is missing.
            self.tally = Some(tally_missing(&claim, evidence));
            return Ok(Err(denial::validation(&Err(Unproven::Missing))));
        };
        if let (true, Speaker::Zone(asked)) = (bound, &self.speaker)
            && !zone.is_subdomain_of(asked)
        {
            return Ok(Err(Validation::Bogus(Fault::SignerOutside)));
        }
        let (keys, expires_at) = match self.establish(&zone, trust, now)? {
            Zone::Secure { keys, expires_at } => (keys, expires_at),
            Zone::Inside(_) => return Ok(Err(Validation::Bogus(Fault::SignerOutside))),
            other => return Ok(Err(unsigned_state(&other))),
        };
        let checked = self.check(claim, evidence, &keys, trust);
        self.tally = Some(tally_of(&claim, evidence, &checked));
        Ok(match checked {
            Ok((proof, used)) => Ok((proof, keys, expires_at, used)),
            Err(failure) => Err(failed(failure, trust.wall)),
        })
    }

    /// Plan a proof and check its signatures with `keys`, and give the sets it used. `verify`
    /// consumes the plan, so the sets are read before it runs.
    fn check<'e>(
        &mut self,
        claim: Claim<'_>,
        evidence: &'e Evidence,
        keys: &ZoneKeys,
        trust: &Trust<'_>,
    ) -> Result<(Proof, Vec<&'e RecordSet>), Failure> {
        let plan = denial::plan(claim, evidence, &mut self.budget).map_err(Failure::Unproven)?;
        let used = plan.uses().to_vec();
        let proof = plan.verify(keys, serial_of(trust.wall), &mut self.budget)?;
        Ok((proof, used))
    }

    /// Whether `signer` can hold `set` (RFC 4035 section 5.3.1). The owner is at or below the
    /// signer. In the walk, the signer is the zone asked or a zone below it. And no cut that a
    /// store knows lies between the two, because a cut there means the set belongs to the deeper
    /// zone. A DS set belongs to the zone above its owner, so the search starts one label up.
    fn holds(&self, signer: &Name<'_>, set: &RecordSet, trust: &Trust<'_>, now: Instant) -> bool {
        if !set.name().is_subdomain_of(signer) {
            return false;
        }
        if let Speaker::Zone(asked) = &self.speaker
            && !signer.is_subdomain_of(asked)
        {
            return false;
        }
        let start = match set.rtype() == RecordType::DS && set.name() != signer {
            true => set.name().parent().map(Name::into_owned),
            false => Some(set.name().clone()),
        };
        let mut at = start;
        while let Some(name) = at {
            if name == *signer {
                return true;
            }
            if self.is_cut(&name, trust, now) {
                return false;
            }
            at = name.parent().map(Name::into_owned);
        }
        false
    }

    /// A cut that a store or this chase knows strictly between `zone` and `parent`, with the fence
    /// of what says it is there. DS evidence for the zone is then the data of that cut's zone, and
    /// a signature by `parent` over it is a replay.
    fn crosses_a_cut(
        &self,
        zone: &Name<'static>,
        parent: &Name<'static>,
        trust: &Trust<'_>,
        now: Instant,
    ) -> Option<Fence> {
        let mut at = zone.parent().map(Name::into_owned);
        while let Some(name) = at {
            if name == *parent {
                return None;
            }
            if let Some(fence) = self.cut_at(&name, trust, now) {
                return Some(fence);
            }
            at = name.parent().map(Name::into_owned);
        }
        None
    }

    /// Whether a store, or this chase, knows a zone cut at `name`.
    fn is_cut(&self, name: &Name<'static>, trust: &Trust<'_>, now: Instant) -> bool {
        self.cut_at(name, trust, now).is_some()
    }

    /// The fence of what knows a zone cut at `name`, where something does: the walk's cuts, which
    /// the count of the server fences alone, a zone this chase keeps, or the link of a store, read
    /// in the epoch of that store.
    fn cut_at(&self, name: &Name<'static>, trust: &Trust<'_>, now: Instant) -> Option<Fence> {
        if trust.cuts.is_some_and(|cuts| cuts.is_cut(name)) {
            return Some(Fence::default());
        }
        if let Some(kept) = self.zones.get(name)
            && !matches!(kept.zone, Zone::Inside(_))
        {
            return Some(kept.basis.fence.clone());
        }
        let proved = (trust.chains)(name).get(name, now)?;
        (!matches!(proved.link(), Link::Inside { .. })).then(|| fence_of(proved.epoch()))
    }

    /// The zone state of `name`, following `Inside` up to the apex that holds it, with that apex.
    fn establish_apex(
        &mut self,
        name: &Name<'static>,
        trust: &Trust<'_>,
        now: Instant,
    ) -> Result<(Name<'static>, Kept), Need> {
        let mut at = name.clone();
        // The fences of the `Inside` states followed on the way, which the state found rests on too.
        let mut followed = Fence::default();
        loop {
            let mut kept = self.establish_kept(&at, trust, now)?;
            match &kept.zone {
                // Strictly above, so the walk up ends.
                Zone::Inside(apex) if *apex != at && at.is_subdomain_of(apex) => {
                    followed.join(&kept.basis.fence);
                    at = apex.clone();
                }
                Zone::Inside(_) => {
                    kept.zone = Zone::Bogus(Fault::SignerOutside);
                    kept.basis.fence.join(&followed);
                    return Ok((at, kept));
                }
                _ => {
                    kept.basis.fence.join(&followed);
                    return Ok((at, kept));
                }
            }
        }
    }

    /// The state of one zone, by [`Chase::establish_kept`].
    fn establish(
        &mut self,
        zone: &Name<'static>,
        trust: &Trust<'_>,
        now: Instant,
    ) -> Result<Zone, Need> {
        self.establish_kept(zone, trust, now).map(|kept| kept.zone)
    }

    /// Establish one zone by the five steps: the store, an anchor, the parent's evidence, the reply
    /// to `Z DS`, and the store again. With what the state rests on, which a zone proved from it
    /// inherits.
    fn establish_kept(
        &mut self,
        zone: &Name<'static>,
        trust: &Trust<'_>,
        now: Instant,
    ) -> Result<Kept, Need> {
        match self.zones.get(zone) {
            Some(Kept {
                zone: Zone::Secure { expires_at, .. },
                ..
            }) if *expires_at <= now => {
                self.zones.remove(zone);
            }
            Some(kept) => return Ok(kept.clone()),
            None => {}
        }
        // Not kept: an operator's choice is not a zone cut, and `holds` reads the zones kept.
        if trust.negative.covering(zone, trust.system_time).is_some() {
            return Ok(Kept::unproved(Zone::Insecure(Unsigned::Operator), now));
        }
        let chain = (trust.chains)(zone);
        if let Some(proved) = chain.get(zone, now) {
            let kept = kept_of(&proved, trust);
            self.zones.insert(zone.clone(), kept.clone());
            return Ok(kept);
        }
        let established = match zone.is_root() {
            true => self.anchored(zone, trust, now),
            false => self.delegated(zone, trust, now),
        };
        // A zone of this server answered the DS or the DNSKEY question of this zone. Not kept, as
        // an operator's choice is not: the zones change with a revision, and no proof is behind
        // this state.
        let Established {
            zone: state,
            lives,
            parent,
            above: rests,
        } = match established {
            Err(Need::Local) => return Ok(Kept::unproved(Zone::Insecure(Unsigned::Operator), now)),
            other => other?,
        };
        let link = match &state {
            Zone::Secure { keys, .. } => Some(Link::Secure {
                keys: keys.set().clone(),
            }),
            Zone::Insecure(reason) => Some(Link::Insecure(*reason)),
            // A spent budget is this resolution's, not the zone's: the budget is shared by every
            // set of the resolution. So the store keeps nothing of it.
            Zone::Bogus(Fault::Budget(_)) | Zone::Indeterminate(_) => None,
            Zone::Bogus(fault) => Some(Link::Bogus(*fault)),
            Zone::Inside(apex) => Some(Link::Inside { apex: apex.clone() }),
        };
        let lives = match &state {
            Zone::Bogus(_) => trust.failure_ttl,
            _ => lives.unwrap_or(trust.failure_ttl),
        };
        // A proof judged by a clock nobody confirmed is judged again soon.
        let lives = match trust.wall {
            Wall::Unconfirmed(_) => lives.min(INDETERMINATE_TTL),
            Wall::Checked(_) | Wall::Implausible => lives,
        };
        // What rests on a reply lives no longer than the TTL of that reply from its receipt, so a
        // chase that read a reply late does not start its life again. A Bogus link keeps
        // `failure_ttl`: it is a memory of a failure, not a proof from the reply.
        let (state, lives) = match (self.evidence_end(zone), state) {
            (Some(end), state) if !matches!(state, Zone::Bogus(_)) => {
                let left = end.saturating_duration_since(now);
                let state = match state {
                    Zone::Secure { keys, expires_at } => Zone::Secure {
                        keys,
                        expires_at: expires_at.min(end),
                    },
                    other => other,
                };
                (state, lives.min(left))
            }
            (_, state) => (state, lives),
        };
        // What rests on a parent state lives no longer than the proof of that state, which the
        // chase used, whatever parent link the store holds at the write.
        let lives = rests
            .ends
            .map_or(lives, |end| lives.min(end.saturating_duration_since(now)));
        // After every cap, a Secure state ends with its lifetime, so the state this chase judges
        // by ends with the link it would store.
        let state = match state {
            Zone::Secure { keys, expires_at } => Zone::Secure {
                keys,
                expires_at: expires_at.min(now + lives),
            },
            other => other,
        };
        // A flush since this resolution started drops the link, as it drops every other write of
        // such a resolution. The answer still goes to the clients that asked. So does a flush of
        // the store of a reply the link rests on, since its leader began to ask: the probe of a
        // negative trust anchor flushes the links below its name that way. The store checks both
        // under the lock of its write, the link under an anchor included.
        // The epochs of its own replies, and of what the state above it rests on.
        let mut fence = rests.fence;
        for bound in self.evidence(zone) {
            fence.add(bound.epoch());
        }
        let grounds = Grounds {
            fence: &fence,
            seen: trust.seen,
        };
        if let Some(link) = link {
            // The parent's link from the store of the route that holds the parent, where that is
            // another store than this zone's.
            let elsewhere = parent.as_ref().and_then(|parent| {
                let store = (trust.chains)(parent);
                (!std::ptr::eq(store, chain))
                    .then(|| store.get(parent, now))
                    .flatten()
            });
            let above = match (&parent, &elsewhere) {
                (None, _) => Above::Anchor,
                (Some(parent), Some(held)) => Above::Held(parent, held),
                (Some(parent), None) => Above::Zone(parent),
            };
            chain.insert(zone.clone(), link, lives, above, grounds, now);
        }
        // What the store holds is what this chase uses, so both judge by one expiry. A link the
        // store refused, such as one whose parent another route holds, lives for this chase alone.
        // A link read back rests on the store it was read in, and on what this chase proved it
        // from.
        let kept = match chain.get(zone, now) {
            Some(proved) => {
                let mut kept = kept_of(&proved, trust);
                kept.basis.fence.join(&fence);
                kept
            }
            None => Kept {
                zone: state,
                basis: Basis {
                    ends: Some(now + lives),
                    fence,
                },
            },
        };
        self.zones.insert(zone.clone(), kept.clone());
        Ok(kept)
    }

    /// The root's key set, proved by an anchor. One of its keys matches an anchor and signed it, or
    /// the root is Bogus with `DnskeyMissing`.
    fn anchored(
        &mut self,
        zone: &Name<'static>,
        trust: &Trust<'_>,
        now: Instant,
    ) -> Result<Established, Need> {
        let set = self.key_set(zone)?;
        let missing = || Established::alone(Zone::Bogus(Fault::DnskeyMissing), None);
        let Some(candidates) = set.and_then(|set| CandidateKeys::new(&set, trust.support)) else {
            return Ok(missing());
        };
        let entry = match candidates.match_anchor(&trust.anchors.dnskeys()) {
            DsMatch::Matched(entry) => entry,
            DsMatch::Unsupported(_) | DsMatch::Unmatched(_) => return Ok(missing()),
        };
        Ok(
            match entry.authenticate(serial_of(trust.wall), &mut self.budget) {
                Ok((keys, verified)) => {
                    let lives = seconds(verified.ttl);
                    Established::alone(secure(keys, lives, now), Some(lives))
                }
                Err(unverified) => Established::alone(zone_fault(unverified, trust.wall), None),
            },
        )
    }

    /// A zone below the root. An Insecure zone above it the chase already knows decides at once.
    /// Otherwise the DS evidence decides: the walk's cut, then the reply to `Z DS`. Evidence from
    /// the cut that fails its check is dropped, and the parent is asked. So a forged referral does
    /// not hold a zone Bogus after the attacker is gone.
    fn delegated(
        &mut self,
        zone: &Name<'static>,
        trust: &Trust<'_>,
        now: Instant,
    ) -> Result<Established, Need> {
        if let Some(found) = self.insecure_above(zone, trust, now) {
            return Ok(found);
        }
        if !self.distrusted.contains(zone)
            && let Some((signer, evidence, ends)) = cut_evidence(zone, trust, now)
        {
            let found = self.by_evidence(zone, evidence, trust, now)?;
            if !matches!(found.zone, Zone::Bogus(_)) {
                return Ok(found.resting_until(ends));
            }
            if let Some(cuts) = trust.cuts {
                cuts.forget_signer(zone, &signer);
            }
            self.distrusted.insert(zone.clone());
        }
        let reply = self.reply(zone, RecordType::DS)?;
        if !matches!(reply.rcode(), Rcode::NOERROR | Rcode::NXDOMAIN) {
            return Err(Need::Unresolvable);
        }
        let evidence = match answer_set(reply, zone, RecordType::DS) {
            Some(ds) => DsEvidence::Ds(ds),
            None => {
                // The parent's SOA: above the zone, and the deepest such.
                let soa = zone
                    .parent()
                    .and_then(|parent| deepest_soa(reply.authorities.iter(), &parent));
                DsEvidence::Denial {
                    evidence: denial_evidence(reply, &Name::root(), None).unwrap_or_default(),
                    soa,
                }
            }
        };
        self.by_evidence(zone, evidence, trust, now)
    }

    /// The nearest zone above `zone` that this chase or the store knows, where it is Insecure.
    /// Every zone below an Insecure one is Insecure too, so no question is needed.
    fn insecure_above(
        &self,
        zone: &Name<'static>,
        trust: &Trust<'_>,
        now: Instant,
    ) -> Option<Established> {
        let mut at = zone.parent().map(Name::into_owned);
        while let Some(name) = at {
            // A state this chase keeps has no lifetime of its own here, which is `failure_ttl`. One
            // that the store holds lives as long as its link. Both end by the proof above them.
            let known = match self.zones.get(&name) {
                Some(kept) => Some((kept.clone(), None)),
                None => (trust.chains)(&name).get(&name, now).map(|proved| {
                    let left = proved.expires_at().saturating_duration_since(now);
                    (kept_of(&proved, trust), Some(left))
                }),
            };
            match known {
                Some((
                    Kept {
                        zone: Zone::Inside(_),
                        ..
                    },
                    _,
                ))
                | None => at = name.parent().map(Name::into_owned),
                Some((
                    Kept {
                        zone: Zone::Insecure(reason),
                        basis,
                    },
                    left,
                )) => {
                    return Some(Established::under(
                        Zone::Insecure(reason),
                        left,
                        name,
                        basis,
                    ));
                }
                Some(_) => return None,
            }
        }
        None
    }

    fn by_evidence(
        &mut self,
        zone: &Name<'static>,
        evidence: DsEvidence,
        trust: &Trust<'_>,
        now: Instant,
    ) -> Result<Established, Need> {
        match evidence {
            DsEvidence::Ds(ds) => self.by_ds(zone, &ds, trust, now),
            DsEvidence::Denial { evidence, soa } => {
                self.by_denial(zone, &evidence, soa.as_ref(), trust, now)
            }
        }
    }

    /// A DS set for `zone`. Its signer P is established first. P Insecure makes the zone Insecure,
    /// and P Bogus makes it Bogus. With P Secure, the keys of P check the DS set, and the DS set
    /// names the keys of the zone.
    fn by_ds(
        &mut self,
        zone: &Name<'static>,
        ds: &RecordSet,
        trust: &Trust<'_>,
        now: Instant,
    ) -> Result<Established, Need> {
        // The longest signer above the zone, because DS lives in the parent.
        let parent = ds
            .signatures()
            .iter()
            .map(|rrsig| rrsig.signer_name())
            .filter(|signer| *signer != zone && zone.is_subdomain_of(signer))
            .max_by_key(|signer| signer.label_count())
            .cloned();
        let Some(parent) = parent else {
            let (apex, kept) = self.parent_state(zone, None, trust, now)?;
            let state = match kept.zone {
                Zone::Secure { .. } if ds.signatures().is_empty() => {
                    Zone::Bogus(Fault::RrsigsMissing)
                }
                Zone::Secure { .. } => Zone::Bogus(Fault::SignerOutside),
                other => other,
            };
            return Ok(Established::under(state, None, apex, kept.basis));
        };
        if let Some(fence) = self.crosses_a_cut(zone, &parent, trust, now) {
            return Ok(Established::across(fence));
        }
        let Kept { zone: above, basis } = self.establish_kept(&parent, trust, now)?;
        let keys = match above {
            Zone::Secure { keys, .. } => keys,
            // No child hangs under a name that is no zone, but the Bogus rests on the state that
            // says so.
            Zone::Inside(_) => return Ok(Established::across(basis.fence)),
            other => return Ok(Established::under(other, None, parent, basis)),
        };
        // A DS set of this zone in which no record has a supported algorithm and digest type makes
        // the zone Insecure once the keys of P check it (RFC 4035 section 5.2, RFC 6840 section
        // 5.2). The DNSKEY set plays no part, so it is not asked for: an empty or failed DNSKEY
        // answer cannot turn the zone Bogus or unresolvable. A set of another owner, type or
        // class takes the path below, where the DS match fails closed.
        let own = *ds.name() == *zone && ds.rtype() == RecordType::DS && ds.class() == Class::IN;
        if let Some(why) = own.then(|| trust.support.unsupported_ds(ds)).flatten() {
            let (state, lives) = match keys.verify(ds, serial_of(trust.wall), &mut self.budget) {
                Ok(checked) => (Zone::Insecure(unsigned_by(why)), Some(seconds(checked.ttl))),
                Err(unverified) => (zone_fault(unverified, trust.wall), None),
            };
            return Ok(Established::under(state, lives, parent, basis));
        }
        // The key set is asked for before the DS set is checked, so a chase that goes on after
        // the question checks the DS signature once.
        let set = self.key_set(zone)?;
        let checked = match keys.verify(ds, serial_of(trust.wall), &mut self.budget) {
            Ok(verified) => verified,
            Err(unverified) => {
                let state = zone_fault(unverified, trust.wall);
                return Ok(Established::under(state, None, parent, basis));
            }
        };
        let ds_lives = seconds(checked.ttl);
        let Some(candidates) = set.and_then(|set| CandidateKeys::new(&set, trust.support)) else {
            let state = Zone::Bogus(Fault::DnskeyMissing);
            return Ok(Established::under(state, None, parent, basis));
        };
        let state = match candidates.match_ds(ds) {
            DsMatch::Matched(entry) => {
                match entry.authenticate(serial_of(trust.wall), &mut self.budget) {
                    Ok((keys, verified)) => {
                        let lives = ds_lives.min(seconds(verified.ttl));
                        let state = secure(keys, lives, now);
                        return Ok(Established::under(state, Some(lives), parent, basis));
                    }
                    Err(unverified) => zone_fault(unverified, trust.wall),
                }
            }
            DsMatch::Unsupported(why) => Zone::Insecure(unsigned_by(why)),
            DsMatch::Unmatched(Unmatched::NotZoneKey) => Zone::Bogus(Fault::NoZoneKey),
            DsMatch::Unmatched(Unmatched::KeySize(bits)) => Zone::Bogus(Fault::KeySize(bits)),
            DsMatch::Unmatched(Unmatched::DigestMismatch) => Zone::Bogus(Fault::DsMismatch),
            // No key this server can use has the digest of a DS record.
            DsMatch::Unmatched(
                Unmatched::NoKey | Unmatched::Revoked | Unmatched::Malformed | Unmatched::Algorithm,
            ) => Zone::Bogus(Fault::DnskeyMissing),
        };
        Ok(Established::under(state, Some(ds_lives), parent, basis))
    }

    /// A denial of DS at `zone`, which the parent P reads with its keys. A cut with no DS makes the
    /// zone Insecure. No cut makes it `Inside { apex: P }`. A proof signed by the zone itself is the
    /// wrong side of the cut (RFC 4035 section 5.2), and an unsigned reply from a Secure P is Bogus.
    fn by_denial(
        &mut self,
        zone: &Name<'static>,
        evidence: &Evidence,
        soa: Option<&Name<'static>>,
        trust: &Trust<'_>,
        now: Instant,
    ) -> Result<Established, Need> {
        let claim = Claim::Unsigned { cut: zone };
        let Some(parent) = denial::proof_zone(&claim, evidence).cloned() else {
            let (apex, Kept { zone: state, basis }) = self.parent_state(zone, soa, trust, now)?;
            let own_side = evidence.sets().iter().any(|set| {
                set.signatures()
                    .iter()
                    .any(|rrsig| rrsig.signer_name() == zone)
            });
            if matches!(state, Zone::Secure { .. }) {
                count(tally_missing(&claim, evidence));
            }
            let state = match state {
                Zone::Secure { .. } if own_side => Zone::Bogus(Fault::NsecMissing),
                Zone::Secure { .. } => Zone::Bogus(Fault::RrsigsMissing),
                other => other,
            };
            return Ok(Established::under(state, None, apex, basis));
        };
        if let Some(fence) = self.crosses_a_cut(zone, &parent, trust, now) {
            return Ok(Established::across(fence));
        }
        let Kept { zone: above, basis } = self.establish_kept(&parent, trust, now)?;
        let keys = match above {
            Zone::Secure { keys, .. } => keys,
            // No child hangs under a name that is no zone, but the Bogus rests on the state that
            // says so.
            Zone::Inside(_) => return Ok(Established::across(basis.fence)),
            other => return Ok(Established::under(other, None, parent, basis)),
        };
        let proved = |proof: Proof, parent: Name<'static>| -> Established {
            let (state, ttl) = match proof {
                Proof::Proven { ttl } => (Zone::Insecure(Unsigned::Proved), ttl),
                Proof::OptOut { ttl } => (Zone::Insecure(Unsigned::OptOut), ttl),
            };
            Established::under(state, Some(seconds(ttl)), parent, basis.clone())
        };
        // The proof that decides is counted. A cut the records do not prove leads to the second
        // claim, so the first counts only where it decides.
        let checked = self.check(claim, evidence, &keys, trust);
        if !matches!(checked, Err(Failure::Unproven(_))) {
            count(tally_of(&claim, evidence, &checked));
        }
        Ok(match checked {
            Ok((proof, _)) => proved(proof, parent),
            // The records say this is no cut, and the proof that the name holds no DS says the
            // parent holds it.
            Err(Failure::Unproven(_)) => {
                let claim = Claim::NoData {
                    name: zone,
                    qtype: RecordType::DS,
                };
                let checked = self.check(claim, evidence, &keys, trust);
                count(tally_of(&claim, evidence, &checked));
                match checked.map(|(proof, _)| proof) {
                    Ok(Proof::Proven { ttl }) => Established::under(
                        Zone::Inside(parent.clone()),
                        Some(seconds(ttl)),
                        parent,
                        basis.clone(),
                    ),
                    Ok(proof) => proved(proof, parent),
                    Err(failure) => {
                        let state = state_zone(failed(failure, trust.wall));
                        Established::under(state, None, parent, basis.clone())
                    }
                }
            }
            Err(failure) => {
                let state = state_zone(failed(failure, trust.wall));
                Established::under(state, None, parent, basis.clone())
            }
        })
    }

    /// The zone above `zone` and its state, for DS evidence that nobody signed: the apex the reply's
    /// SOA names, or the zone of the name one label up.
    fn parent_state(
        &mut self,
        zone: &Name<'static>,
        soa: Option<&Name<'static>>,
        trust: &Trust<'_>,
        now: Instant,
    ) -> Result<(Name<'static>, Kept), Need> {
        let parent = match soa {
            Some(owner) if owner != zone && zone.is_subdomain_of(owner) => owner.clone(),
            _ => zone
                .parent()
                .map(Name::into_owned)
                .ok_or(Need::Unresolvable)?,
        };
        self.establish_apex(&parent, trust, now)
    }

    /// The DNSKEY set at `zone`, or `None` where the reply holds none. No reply, or a failure code,
    /// is unresolvable.
    fn key_set(&self, zone: &Name<'static>) -> Result<Option<RecordSet>, Need> {
        let reply = self.reply(zone, RecordType::DNSKEY)?;
        if !matches!(reply.rcode(), Rcode::NOERROR | Rcode::NXDOMAIN) {
            return Err(Need::Unresolvable);
        }
        Ok(answer_set(reply, zone, RecordType::DNSKEY))
    }

    /// The bounds of the replies that `zone` rests on in this chase: its DS reply and its DNSKEY
    /// reply, where a driver gave their bounds.
    fn evidence(&self, zone: &Name<'static>) -> impl Iterator<Item = &ReplyBound> {
        [RecordType::DS, RecordType::DNSKEY]
            .into_iter()
            .filter_map(|rtype| match self.heard.get(&(zone.clone(), rtype)) {
                Some(Some((_, bound))) => bound.as_ref(),
                _ => None,
            })
    }

    /// The earliest end of TTL of the replies that `zone` rests on in this chase.
    fn evidence_end(&self, zone: &Name<'static>) -> Option<Instant> {
        self.evidence(zone).map(ReplyBound::expires_at).min()
    }

    /// The reply to `name type`, or the question to ask for it. No reply is unresolvable.
    fn reply(&self, name: &Name<'static>, rtype: RecordType) -> Result<&Message<'static>, Need> {
        if self.local.contains(&(name.clone(), rtype)) {
            return Err(Need::Local);
        }
        match self.heard.get(&(name.clone(), rtype)) {
            Some(Some((reply, _))) => Ok(reply),
            Some(None) => Err(Need::Unresolvable),
            None => Err(Need::Ask(Question {
                name: name.clone(),
                qtype: rtype,
                qclass: Class::IN,
            })),
        }
    }
}

/// The DS evidence for one zone.
enum DsEvidence {
    Ds(RecordSet),
    Denial {
        evidence: Evidence,
        soa: Option<Name<'static>>,
    },
}

/// The DS evidence the walk's cut holds for `zone`, where it holds a live one, with the `Signer`
/// it came from and the end of the evidence there.
fn cut_evidence(
    zone: &Name<'_>,
    trust: &Trust<'_>,
    now: Instant,
) -> Option<(Signer, DsEvidence, Instant)> {
    let delegation = trust.cuts?.closest(zone, RecordType::NS, now)?;
    if delegation.apex() != zone {
        return None;
    }
    let signer = delegation.signer().clone();
    let (evidence, ends) = match &signer {
        Signer::Signed { ds } => Some((DsEvidence::Ds(ds.value().clone()), ds.expires_at())),
        Signer::Unsigned { evidence } => Some((
            DsEvidence::Denial {
                evidence: evidence.value().clone(),
                soa: None,
            },
            evidence.expires_at(),
        )),
        Signer::Unknown => None,
    }?;
    Some((signer, evidence, ends))
}

/// Why a zone is Insecure whose DS set names no key this server can use.
fn unsigned_by(why: UnsupportedWhy) -> Unsigned {
    match why {
        UnsupportedWhy::Algorithm(_) => Unsigned::Algorithm,
        UnsupportedWhy::Digest(_) => Unsigned::Digest,
    }
}

/// A Secure zone with `keys`, for `lives`.
fn secure(keys: ZoneKeys, lives: Duration, now: Instant) -> Zone {
    Zone::Secure {
        keys: Arc::new(keys),
        expires_at: now + lives,
    }
}

/// The state of a link the store holds, which rests on that link until it ends, and on the epoch
/// of the store it was read in.
fn kept_of(proved: &Proved, trust: &Trust<'_>) -> Kept {
    Kept {
        zone: state_of(proved.link(), proved.expires_at(), trust),
        basis: Basis {
            ends: Some(proved.expires_at()),
            fence: fence_of(proved.epoch()),
        },
    }
}

/// A fence of the one epoch `epoch`.
fn fence_of(epoch: &Epoch) -> Fence {
    let mut fence = Fence::default();
    fence.add(epoch);
    fence
}

/// The state of a link the store holds.
fn state_of(link: &Link, expires_at: Instant, trust: &Trust<'_>) -> Zone {
    match link {
        Link::Secure { keys } => match ZoneKeys::from_secure(keys, trust.support) {
            Some(keys) => Zone::Secure {
                keys: Arc::new(keys),
                expires_at,
            },
            None => Zone::Bogus(Fault::DnskeyMissing),
        },
        Link::Insecure(reason) => Zone::Insecure(*reason),
        Link::Bogus(fault) => Zone::Bogus(*fault),
        Link::Inside { apex } => Zone::Inside(apex.clone()),
    }
}

/// The state a zone that is not Secure gives the sets it holds.
fn unsigned_state(zone: &Zone) -> Validation {
    match zone {
        Zone::Secure { .. } => Validation::Secure,
        Zone::Insecure(reason) => Validation::Insecure(*reason),
        Zone::Bogus(fault) => Validation::Bogus(*fault),
        Zone::Indeterminate(reason) => Validation::Indeterminate(*reason),
        Zone::Inside(_) => Validation::Bogus(Fault::SignerOutside),
    }
}

/// The state of a proof that failed, as the state of a zone.
fn state_zone(state: Validation) -> Zone {
    match state {
        Validation::Insecure(reason) => Zone::Insecure(reason),
        Validation::Indeterminate(reason) => Zone::Indeterminate(reason),
        Validation::Bogus(fault) => Zone::Bogus(fault),
        Validation::Secure | Validation::Unchecked => Zone::Bogus(Fault::NsecMissing),
    }
}

/// The tally of a proof that a Secure zone owes and that no signed set offers.
fn tally_missing(claim: &Claim<'_>, evidence: &Evidence) -> Tally {
    let missing: Result<(Proof, ()), _> = Err(Failure::Unproven(Unproven::Missing));
    tally_of(claim, evidence, &missing)
}

/// The tally of a checked proof: the records the zone gave, and what the check found.
fn tally_of<T>(
    claim: &Claim<'_>,
    evidence: &Evidence,
    checked: &Result<(Proof, T), Failure>,
) -> Tally {
    let result = checked
        .as_ref()
        .map(|(proof, _)| *proof)
        .map_err(|failure| *failure);
    (denial::record(claim, evidence), denial::outcome(&result))
}

/// Count a proof in `dns_dnssec_proofs_total`.
fn count((record, outcome): Tally) {
    counter!(telemetry::DNSSEC_PROOFS, "record" => record, "outcome" => outcome).increment(1);
}

/// A proof that failed, as a state.
fn failed(failure: Failure, wall: Wall) -> Validation {
    match failure {
        Failure::Unproven(unproven) => denial::validation(&Err(unproven)),
        Failure::Unverified(unverified) => fault_state(unverified, wall),
    }
}

/// A failed signature check, as the state of a zone.
fn zone_fault(unverified: Unverified, wall: Wall) -> Zone {
    state_zone(fault_state(unverified, wall))
}

/// A failed signature check, as the state of a set. Under an unconfirmed clock, a failure on the
/// times alone is the clock's, not the zone's.
fn fault_state(unverified: Unverified, wall: Wall) -> Validation {
    let on_the_times = matches!(unverified, Unverified::Expired | Unverified::NotYetValid);
    if on_the_times && matches!(wall, Wall::Unconfirmed(_)) {
        return Validation::Indeterminate(Undecided::Clock);
    }
    Validation::Bogus(match unverified {
        Unverified::NoSignature => Fault::RrsigsMissing,
        Unverified::NoKey => Fault::DnskeyMissing,
        Unverified::Malformed | Unverified::Invalid => Fault::Signature,
        Unverified::Expired => Fault::Expired,
        Unverified::NotYetValid => Fault::NotYetValid,
        Unverified::Spent(limit) => Fault::Budget(limit),
    })
}

/// The time of the wall. `Wall::Implausible` judges nothing, and `Chase::judge` stops before any
/// check, so its zero is never read.
fn serial_of(wall: Wall) -> SerialTime {
    match wall {
        Wall::Checked(now) | Wall::Unconfirmed(now) => now,
        Wall::Implausible => SerialTime::new(0),
    }
}

/// A Secure lifetime, capped by the link it rests on, and by [`INDETERMINATE_TTL`] under an
/// unconfirmed clock.
fn cap(ttl: Ttl, link_expires: Instant, now: Instant, wall: Wall) -> Ttl {
    let mut left = link_expires.saturating_duration_since(now);
    if matches!(wall, Wall::Unconfirmed(_)) {
        left = left.min(INDETERMINATE_TTL);
    }
    let left = u32::try_from(left.as_secs()).unwrap_or(u32::MAX);
    Ttl::new(ttl.seconds().min(left)).unwrap_or(Ttl::ZERO)
}

fn seconds(ttl: Ttl) -> Duration {
    Duration::from_secs(u64::from(ttl.seconds()))
}

/// The RFC 2308 section 5 lifetime of an SOA set: the least of its TTL and its minimum field.
fn rfc_2308(soa: &RecordSet) -> Ttl {
    match soa.rdata().first() {
        Some(RData::Soa(record)) => soa.ttl().min(Ttl::new(record.minimum).unwrap_or(Ttl::ZERO)),
        _ => soa.ttl(),
    }
}

/// The records of a section grouped into sets by owner, class and type, each with the RRSIG
/// records over it, in the order each set first appears. RRSIG records are not a set of their own.
/// A map finds each group, so the pass is linear in the section.
pub(crate) fn sets_of(records: &[Record<'_>]) -> Vec<RecordSet> {
    type Group = (Vec<Record<'static>>, Vec<Record<'static>>);
    let mut groups: Vec<Group> = Vec::new();
    let mut index: HashMap<(Name<'static>, Class, RecordType), usize> = HashMap::new();
    for record in records {
        let (rtype, signature) = match &record.rdata {
            RData::Rrsig(rrsig) => (rrsig.type_covered(), true),
            _ => (record.record_type(), false),
        };
        let key = (record.name.clone().into_owned(), record.class, rtype);
        let at = *index.entry(key).or_insert_with(|| {
            groups.push((Vec::new(), Vec::new()));
            groups.len() - 1
        });
        let owned = record.clone().into_owned();
        match signature {
            true => groups[at].1.push(owned),
            false => groups[at].0.push(owned),
        }
    }
    groups
        .into_iter()
        .filter_map(|(records, signatures)| RecordSet::new(records)?.with_signatures(signatures))
        .collect()
}

/// The owner of the deepest SOA record at or above `name`, so an SOA of a zone further up hides
/// nothing.
fn deepest_soa<'r>(
    records: impl Iterator<Item = &'r Record<'r>>,
    name: &Name<'_>,
) -> Option<Name<'static>> {
    records
        .filter(|record| {
            record.record_type() == RecordType::SOA && name.is_subdomain_of(&record.name)
        })
        .max_by_key(|record| record.name.label_count())
        .map(|record| record.name.clone().into_owned())
}

/// The set of `rtype` at `owner` in the answer section, with its signatures.
fn answer_set(reply: &Message<'_>, owner: &Name<'_>, rtype: RecordType) -> Option<RecordSet> {
    let at: Vec<Record<'_>> = reply
        .answers
        .iter()
        .filter(|record| record.name == *owner)
        .cloned()
        .collect();
    sets_of(&at).into_iter().find(|set| set.rtype() == rtype)
}

/// A tree signed for the tests of this file, of the walk, and of the crates that drive a chase:
/// one key per zone, which signs everything the zone holds. The `test-signing` feature lends it to
/// other crates as `resolver::testing`.
#[cfg(any(test, feature = "test-signing"))]
#[allow(clippy::unwrap_used)]
pub mod testing {
    use super::*;
    use crate::anchors::AnchorKey;
    use crate::crypto::digest;
    use crate::crypto::testing::Signer as Key;
    use crate::signature::signed_for_test;
    use dns_proto::{Algorithm, DigestType, Dnskey, DnskeyFlags, Ds};
    use std::time::UNIX_EPOCH;

    /// The time the fixed trees are judged at, in seconds since 1970.
    pub const NOW: u32 = 1_790_000_000;

    /// A zone signed for the test.
    pub struct Signed {
        pub apex: Name<'static>,
        key: Key,
        pub dnskey: Dnskey<'static>,
        /// The inception and the expiration of every signature `sign` makes.
        window: (u32, u32),
    }

    impl Signed {
        /// A zone whose signatures hold an hour before [`NOW`] and a day after it.
        pub fn new(apex: &str) -> Self {
            Self::within(apex, (NOW - 3_600, NOW + 86_400))
        }

        /// A zone whose signatures hold an hour before the clock of this machine and a day after.
        pub fn around_now(apex: &str) -> Self {
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_secs();
            let now = u32::try_from(now).unwrap();
            Self::within(apex, (now - 3_600, now + 86_400))
        }

        fn within(apex: &str, window: (u32, u32)) -> Self {
            let key = Key::new();
            let dnskey = Dnskey::new(
                DnskeyFlags::new(257),
                Dnskey::PROTOCOL,
                Algorithm::ED25519,
                key.public_key(),
            );
            Self {
                apex: Name::from_text(apex).unwrap(),
                key,
                dnskey,
                window,
            }
        }

        /// The records of one set, with the signature over it, valid from `window.0` to
        /// `window.1`.
        pub fn sign_within(
            &self,
            records: Vec<Record<'static>>,
            window: (u32, u32),
        ) -> Vec<Record<'static>> {
            let set = RecordSet::new(records).unwrap();
            let ttl = set.ttl();
            let signed = signed_for_test(set, &self.key, self.dnskey.key_tag(), &self.apex, window);
            let mut out = signed.to_records(ttl);
            out.extend(signed.signature_records(ttl));
            out
        }

        pub fn sign(&self, records: Vec<Record<'static>>) -> Vec<Record<'static>> {
            self.sign_within(records, self.window)
        }

        fn at_apex(&self, rdata: RData<'static>) -> Record<'static> {
            Record::new(
                self.apex.clone(),
                Class::IN,
                Ttl::new(3_600).unwrap(),
                rdata,
            )
        }

        /// The zone's DNSKEY set, signed.
        pub fn key_set(&self) -> Vec<Record<'static>> {
            self.sign(vec![self.at_apex(RData::Dnskey(self.dnskey.clone()))])
        }

        /// The zone's DNSKEY set with its key revoked, the REVOKE bit set, and signed by that key
        /// under its new tag. That is how a zone revokes a key (RFC 5011 section 2.1).
        pub fn revoked_key_set(&self) -> Vec<Record<'static>> {
            // The REVOKE bit is bit 8, `0x0080` (RFC 5011 section 2.1).
            let revoked = Dnskey::new(
                DnskeyFlags::new(self.dnskey.flags().value() | 0x0080),
                self.dnskey.protocol(),
                self.dnskey.algorithm(),
                self.dnskey.public_key().to_vec(),
            );
            let set = RecordSet::new(vec![self.at_apex(RData::Dnskey(revoked.clone()))]).unwrap();
            let ttl = set.ttl();
            let signed =
                signed_for_test(set, &self.key, revoked.key_tag(), &self.apex, self.window);
            let mut out = signed.to_records(ttl);
            out.extend(signed.signature_records(ttl));
            out
        }

        /// The DS record the parent holds for this zone's key.
        pub fn ds(&self) -> Record<'static> {
            let mut data = Vec::new();
            self.apex.write_canonical(&mut data);
            RData::Dnskey(self.dnskey.clone()).write(&mut data);
            let computed = digest(DigestType::SHA256, &data).unwrap();
            let ds = Ds::new(
                self.dnskey.key_tag(),
                Algorithm::ED25519,
                DigestType::SHA256,
                computed.as_ref().to_vec(),
            );
            self.at_apex(RData::Ds(ds))
        }

        /// This zone's key as the only trust anchor.
        pub fn anchor(&self) -> TrustAnchors {
            TrustAnchors::keys(vec![AnchorKey::of(&self.dnskey)])
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use crate::delegation::{Delegation, Known, Source};
    use dns_proto::{DigestType, Ds, Nsec, Nsec3, Nsec3Hash, Opcode, Soa, TypeBitmap};
    use std::time::UNIX_EPOCH;
    use tadoru_core::NegativeAnchor;

    use super::testing::{NOW, Signed};

    const HOUR: Duration = Duration::from_secs(3_600);

    fn name(text: &str) -> Name<'static> {
        Name::from_text(text).unwrap()
    }

    fn record(owner: &str, rdata: RData<'static>) -> Record<'static> {
        Record::new(name(owner), Class::IN, Ttl::new(3_600).unwrap(), rdata)
    }

    fn a(owner: &str) -> Record<'static> {
        record(owner, RData::A([192, 0, 2, 1].into()))
    }

    fn soa(apex: &str) -> Record<'static> {
        record(
            apex,
            RData::Soa(Soa {
                mname: name("ns1.example"),
                rname: name("hostmaster.example"),
                serial: dns_proto::Serial::new(1),
                refresh: 3_600,
                retry: 600,
                expire: 86_400,
                minimum: 300,
            }),
        )
    }

    fn nsec(owner: &str, next: &str, types: &[RecordType]) -> Record<'static> {
        let mut all = types.to_vec();
        all.extend([RecordType::NSEC, RecordType::RRSIG]);
        record(
            owner,
            RData::Nsec(Nsec {
                next_domain_name: name(next),
                type_bit_maps: TypeBitmap::from_types(&all),
            }),
        )
    }

    /// An NSEC3 record of `zone`, with a TTL of 60 seconds. `owner` and `next` are hashes in
    /// base32hex.
    fn nsec3_at(
        zone: &str,
        flags: u8,
        owner: &str,
        next: &str,
        types: &[RecordType],
    ) -> Record<'static> {
        nsec3_of(zone, flags, 12, owner, next, types)
    }

    /// [`nsec3_at`] with `iterations` in place of 12.
    fn nsec3_of(
        zone: &str,
        flags: u8,
        iterations: u16,
        owner: &str,
        next: &str,
        types: &[RecordType],
    ) -> Record<'static> {
        let next = Nsec3::hash_from_base32hex(next.as_bytes()).unwrap();
        let data = Nsec3::new(
            Nsec3Hash::SHA1,
            flags,
            iterations,
            vec![0xAA, 0xBB, 0xCC, 0xDD],
            next,
            TypeBitmap::from_types(types),
        )
        .unwrap();
        let owner = if zone == "." {
            name(owner)
        } else {
            name(&format!("{owner}.{zone}"))
        };
        Record::new(owner, Class::IN, Ttl::new(60).unwrap(), RData::Nsec3(data))
    }

    /// An NSEC3 record of the RFC 5155 appendix A zone, with a TTL of 60 seconds. `owner` and
    /// `next` are hashes in base32hex.
    fn nsec3(flags: u8, owner: &str, next: &str, types: &[RecordType]) -> Record<'static> {
        nsec3_at("example", flags, owner, next, types)
    }

    fn dname(owner: &str, target: &str) -> Record<'static> {
        record(owner, RData::Dname(name(target)))
    }

    /// A zone signed for the test, with one key that signs everything.
    fn message(
        qname: &str,
        qtype: RecordType,
        rcode: Rcode,
        answers: Vec<Record<'static>>,
        authorities: Vec<Record<'static>>,
    ) -> Message<'static> {
        let query = Message::query(
            1,
            Opcode::QUERY,
            Question {
                name: name(qname),
                qtype,
                qclass: Class::IN,
            },
        );
        let mut reply = Message::response_to(&query, 4096).into_owned();
        reply.set_rcode(rcode);
        reply.answers = answers;
        reply.authorities = authorities;
        reply
    }

    fn question(qname: &str, qtype: RecordType) -> Question<'static> {
        Question {
            name: name(qname),
            qtype,
            qclass: Class::IN,
        }
    }

    /// A signed root, `example` signed below it, and the replies to the chain questions.
    struct World {
        root: Signed,
        example: Signed,
        replies: HashMap<(Name<'static>, RecordType), Message<'static>>,
        /// The reply to any question the map does not hold, where there is one.
        fallback: Option<Message<'static>>,
        chain: Chain,
        anchors: TrustAnchors,
        negative: NegativeAnchors,
        /// The apex of a zone this server holds as primary, where there is one. A chain question
        /// goes there by the route `Policy::chain_route` reads: a DS question by the parent of
        /// its name, every other by its name.
        local: Option<Name<'static>>,
        wall: Wall,
    }

    impl World {
        fn new() -> Self {
            let root = Signed::new(".");
            let example = Signed::new("example");
            let mut world = Self {
                anchors: root.anchor(),
                root,
                example,
                replies: HashMap::new(),
                fallback: None,
                chain: Chain::default(),
                negative: NegativeAnchors::default(),
                local: None,
                wall: Wall::Checked(SerialTime::from_unix(u64::from(NOW))),
            };
            let root_keys = world.root.key_set();
            world.answer(".", RecordType::DNSKEY, root_keys);
            let ds = world.root.sign(vec![world.example.ds()]);
            world.answer("example", RecordType::DS, ds);
            let keys = world.example.key_set();
            world.answer("example", RecordType::DNSKEY, keys);
            world
        }

        fn answer(&mut self, owner: &str, qtype: RecordType, answers: Vec<Record<'static>>) {
            let reply = message(owner, qtype, Rcode::NOERROR, answers, vec![]);
            self.replies.insert((name(owner), qtype), reply);
        }

        fn reply(&mut self, owner: &str, qtype: RecordType, reply: Message<'static>) {
            self.replies.insert((name(owner), qtype), reply);
        }

        /// Drive the chase to its end, as a driver does, and answer what it ended with and the
        /// questions it asked.
        fn run(
            &self,
            chase: &mut Chase,
            cuts: Option<&Delegations>,
        ) -> (Chased, Vec<Question<'static>>) {
            let lookup = |_: &Name<'_>| &self.chain;
            let trust = Trust {
                anchors: &self.anchors,
                chains: &lookup,
                cuts,
                wall: self.wall,
                negative: &self.negative,
                system_time: UNIX_EPOCH + Duration::from_secs(u64::from(NOW)),
                support: Support::default(),
                failure_ttl: Duration::from_secs(60),
                seen: None,
            };
            let now = Instant::now();
            let mut asked = Vec::new();
            loop {
                match chase.next(&trust, now) {
                    Chased::Ask(question) => {
                        if self.routes_locally(&question) {
                            chase.hear_local(&question);
                            asked.push(question);
                            continue;
                        }
                        let key = (question.name.clone(), question.qtype);
                        let reply = self.replies.get(&key).or(self.fallback.as_ref());
                        chase.hear(&question, reply, None);
                        asked.push(question);
                        assert!(asked.len() <= MOST_QUESTIONS, "the budget holds");
                    }
                    other => return (other, asked),
                }
            }
        }

        /// Whether the route of a chain question is the local zone.
        fn routes_locally(&self, question: &Question<'_>) -> bool {
            let Some(apex) = &self.local else {
                return false;
            };
            let routed = match question.qtype == RecordType::DS {
                true => question
                    .name
                    .parent()
                    .map_or_else(Name::root, Name::into_owned),
                false => question.name.clone().into_owned(),
            };
            routed.is_subdomain_of(apex)
        }

        /// [`World::run`], with each reply heard with `bound` and each step at `now`, as a driver
        /// that read the replies earlier than it steps.
        fn run_heard(&self, chase: &mut Chase, now: Instant, bound: Option<ReplyBound>) -> Chased {
            let lookup = |_: &Name<'_>| &self.chain;
            let trust = Trust {
                anchors: &self.anchors,
                chains: &lookup,
                cuts: None,
                wall: self.wall,
                negative: &self.negative,
                system_time: UNIX_EPOCH + Duration::from_secs(u64::from(NOW)),
                support: Support::default(),
                failure_ttl: Duration::from_secs(60),
                seen: None,
            };
            loop {
                match chase.next(&trust, now) {
                    Chased::Ask(question) => {
                        let key = (question.name.clone(), question.qtype);
                        chase.hear(&question, self.replies.get(&key), bound.clone());
                    }
                    other => return other,
                }
            }
        }

        /// Drive `chase` to its end at `now` under `trust`, hearing each reply of this world with
        /// the bound that `bound` gives its question. `between` sees each question before its
        /// reply is heard, which is where a test changes the store under the chase.
        fn drive(
            &self,
            chase: &mut Chase,
            trust: &Trust<'_>,
            now: Instant,
            bound: impl Fn(&Question<'_>) -> Option<ReplyBound>,
            mut between: impl FnMut(&Question<'static>),
        ) -> Chased {
            loop {
                match chase.next(trust, now) {
                    Chased::Ask(asked) => {
                        between(&asked);
                        let key = (asked.name.clone(), asked.qtype);
                        chase.hear(&asked, self.replies.get(&key), bound(&asked));
                    }
                    other => return other,
                }
            }
        }

        /// The trust of [`World::run`], with the store of this world, on `wall`.
        fn trust<'a>(
            &'a self,
            lookup: &'a dyn Fn(&Name<'_>) -> &'a Chain,
            wall: Wall,
        ) -> Trust<'a> {
            Trust {
                anchors: &self.anchors,
                chains: lookup,
                cuts: None,
                wall,
                negative: &self.negative,
                system_time: UNIX_EPOCH + Duration::from_secs(u64::from(NOW)),
                support: Support::default(),
                failure_ttl: Duration::from_secs(60),
                seen: None,
            }
        }

        /// The verdict on `reply` to `qname qtype`, and the questions asked.
        fn judge(
            &self,
            reply: &Message<'_>,
            speaker: Speaker,
        ) -> (Verdict, Vec<Question<'static>>) {
            let asked = &reply.questions[0];
            let mut chase = Chase::new(reply, asked, speaker);
            match self.run(&mut chase, None) {
                (Chased::Done(verdict), questions) => (verdict, questions),
                (other, _) => panic!("the chase ended with {other:?}"),
            }
        }
    }

    /// A link lives no longer than the TTL of the replies it rests on, counted from their receipt,
    /// however late the step that proves it runs. The key sets of the test world
    /// give a link of 3600 seconds. Heard to run out 5 seconds after the step, both links end then.
    /// Heard to have run out before the step, or with a TTL of 0 (run out at the step itself),
    /// neither link is stored. The verdict is Secure in every case: the chase uses what it heard.
    /// Control: no end given, and the links live their TTL. Break: drop the cap in `establish`,
    /// and the links live 3600 seconds in every case.
    #[test]
    fn a_link_lives_no_longer_than_the_replies_it_rests_on() {
        let now = Instant::now();
        let five = Duration::from_secs(5);
        let cases = [
            (None, Some(now + Duration::from_secs(3600))),
            (Some(now + five), Some(now + five)),
            (Some(now - five), None),
            (Some(now), None),
        ];
        for (expires_at, link_ends) in cases {
            let world = World::new();
            let reply = www(&world);
            let mut chase = Chase::new(&reply, &reply.questions[0], Speaker::Resolver);
            let bound = expires_at.map(|end| ReplyBound::new(end, &world.chain));
            let ended = world.run_heard(&mut chase, now, bound);
            let Chased::Done(verdict) = ended else {
                panic!("{expires_at:?}: the chase ended with {ended:?}");
            };
            assert_eq!(verdict.validation, Validation::Secure, "{expires_at:?}");
            for apex in [".", "example"] {
                assert_eq!(
                    world
                        .chain
                        .get(&name(apex), now)
                        .map(|proved| proved.expires_at()),
                    link_ends,
                    "{expires_at:?}: the link of {apex}"
                );
            }
        }
    }

    /// A link is not stored where the store of a reply it rests on was flushed since the reply's
    /// leader began to ask, as the probe of a negative trust anchor flushes the links below its
    /// name. The verdict is Secure: the chase uses what it heard.
    /// Control: no flush, and both links are stored. Break: drop the check of the epoch at the
    /// write in `establish`, and the links are stored after the flush.
    #[test]
    fn a_link_is_not_stored_from_evidence_of_before_a_flush_of_its_store() {
        let now = Instant::now();
        for flushed in [false, true] {
            let world = World::new();
            let bound = ReplyBound::new(now + Duration::from_secs(300), &world.chain);
            if flushed {
                world
                    .chain
                    .flush(&tadoru_core::cached::Flush::Below(name("elsewhere")));
            }
            let reply = www(&world);
            let mut chase = Chase::new(&reply, &reply.questions[0], Speaker::Resolver);
            let ended = world.run_heard(&mut chase, now, Some(bound));
            let Chased::Done(verdict) = ended else {
                panic!("{flushed}: the chase ended with {ended:?}");
            };
            assert_eq!(verdict.validation, Validation::Secure, "{flushed}");
            for apex in [".", "example"] {
                assert_eq!(
                    world.chain.get(&name(apex), now).is_some(),
                    !flushed,
                    "{flushed}: the link of {apex}"
                );
            }
        }
    }

    /// A child is not stored from a parent state that the chase read before a flush of its store,
    /// where the flush puts the parent back before the write. The store holds `example` Insecure,
    /// and the chase reads it for the first set of the answer. At the SOA question of the second
    /// set, between that read and the write of `sub.example`, the test flushes `example` as the
    /// probe of a negative trust anchor does, and puts `example` back: Insecure, or Secure as a
    /// probe that proved it finds it. The flush moves the epoch of the store alone, or the count of
    /// the server too. The chase proves `sub.example` Insecure from the state it kept, and the
    /// store holds no link of `sub.example`. Control: no flush, and the link is stored. Break: give
    /// a state that the chase read from the store an empty fence (`kept_of`), and the cases with
    /// the epoch alone store it.
    #[test]
    fn a_child_of_a_parent_flushed_and_proved_again_is_not_stored() {
        let now = Instant::now();
        let cases = [
            (None, false),
            (Some(false), false),
            (Some(true), false),
            (Some(false), true),
            (Some(true), true),
        ];
        for (flushed, secure) in cases {
            let mut world = World::new();
            for (owner, apex) in [("a.example", "example"), ("b.sub.example", "sub.example")] {
                let reply = message(
                    owner,
                    RecordType::SOA,
                    Rcode::NOERROR,
                    vec![],
                    vec![soa(apex)],
                );
                world.reply(owner, RecordType::SOA, reply);
            }
            let world = world;
            let put = |secure: bool| {
                let link = match secure {
                    true => secure_link(&world.example),
                    false => Link::Insecure(Unsigned::Proved),
                };
                let lives = Duration::from_secs(300);
                let under = Above::Anchor;
                assert!(world.chain.insert(
                    name("example"),
                    link,
                    lives,
                    under,
                    Grounds::NONE,
                    now
                ));
            };
            put(false);
            let reply = message(
                "a.example",
                RecordType::A,
                Rcode::NOERROR,
                vec![a("a.example"), a("b.sub.example")],
                vec![],
            );
            let flushes = tadoru_core::Flushes::default();
            let lookup = |_: &Name<'_>| &world.chain;
            let trust = Trust {
                seen: Some((flushes.seen(), &flushes)),
                ..world.trust(&lookup, world.wall)
            };
            let mut chase = Chase::new(&reply, &reply.questions[0], Speaker::Resolver);
            let barrier = question("b.sub.example", RecordType::SOA);
            let mut crossed = false;
            let ended = world.drive(
                &mut chase,
                &trust,
                now,
                |_| None,
                |asked| {
                    let Some(counted) = flushed.filter(|_| *asked == barrier) else {
                        return;
                    };
                    let running = counted.then(|| flushes.begin());
                    world
                        .chain
                        .flush(&tadoru_core::cached::Flush::Below(name("example")));
                    drop(running);
                    put(secure);
                    crossed = true;
                },
            );
            let case = format!("{flushed:?} {secure}");
            assert!(matches!(ended, Chased::Done(_)), "{case}: {ended:?}");
            assert_eq!(
                crossed,
                flushed.is_some(),
                "{case}: the barrier was crossed"
            );
            assert_eq!(
                world.chain.get(&name("sub.example"), now).is_some(),
                flushed.is_none(),
                "{case}: the link of sub.example"
            );
        }
    }

    /// The DNSKEY set of `signed`, as a Secure link holds it.
    fn secure_link(signed: &Signed) -> Link {
        let keys = sets_of(&signed.key_set())
            .into_iter()
            .find(|set| set.rtype() == RecordType::DNSKEY)
            .unwrap();
        Link::Secure { keys }
    }

    /// A Bogus link that DS evidence signed across a cut makes is not stored where the store that
    /// says the cut is there was flushed between the read of the cut and the write. The cut,
    /// `sub.example` Secure, is in a store of its own, and every other link in the store of the
    /// world. The DS set of `x.sub.example` is signed by `example`, a replay across the cut. The
    /// chase runs on a thread and pauses before the write of `x.sub.example`. There the test
    /// flushes the store of the cut and puts the cut back, which leaves the store of the write and
    /// its epoch as they were. The verdict is Bogus, and the store holds no link of
    /// `x.sub.example`. Control: no flush, and the Bogus link is stored. Break: `cut_at` gives an
    /// empty fence for a link of a store, and the Bogus link is stored after the flush.
    #[test]
    fn a_bogus_link_from_a_cut_of_before_a_flush_is_not_stored() {
        let now = Instant::now();
        let deep = name("x.sub.example");
        for flushed in [false, true] {
            let mut world = World::new();
            let sub = Signed::new("sub.example");
            let target = Signed::new("x.sub.example");
            let replayed = world.example.sign(vec![target.ds()]);
            world.answer("x.sub.example", RecordType::DS, replayed);
            world.answer("x.sub.example", RecordType::DNSKEY, target.key_set());
            let world = world;
            let cuts = Chain::default();
            let put = || {
                let link = secure_link(&sub);
                let under = Above::Anchor;
                assert!(cuts.insert(name("sub.example"), link, HOUR, under, Grounds::NONE, now));
            };
            put();
            let reply = message(
                "www.x.sub.example",
                RecordType::A,
                Rcode::NOERROR,
                target.sign(vec![a("www.x.sub.example")]),
                vec![],
            );
            let ended = std::thread::scope(|scope| {
                let pause = crate::chain::pause::Pause::before_write(&world.chain, &deep);
                let chasing = scope.spawn(|| {
                    let sub_example = name("sub.example");
                    let lookup = |zone: &Name<'_>| match *zone == sub_example {
                        true => &cuts,
                        false => &world.chain,
                    };
                    let trust = world.trust(&lookup, world.wall);
                    let mut chase =
                        Chase::new(&reply, &reply.questions[0], Speaker::Zone(deep.clone()));
                    world.drive(&mut chase, &trust, now, |_| None, |_| {})
                });
                pause.reached();
                if flushed {
                    cuts.flush(&tadoru_core::cached::Flush::Below(name("sub.example")));
                    put();
                }
                pause.release();
                chasing.join().unwrap()
            });
            let Chased::Done(verdict) = ended else {
                panic!("{flushed}: the chase ended with {ended:?}");
            };
            assert_eq!(verdict.validation, Validation::Bogus(Fault::SignerOutside));
            assert_eq!(
                world
                    .chain
                    .get(&deep, now)
                    .map(|proved| proved.link().clone()),
                (!flushed).then_some(Link::Bogus(Fault::SignerOutside)),
                "{flushed}: the link of x.sub.example"
            );
        }
    }

    /// The DS evidence of `x.sub.example` in [`under_a_kept_inside`].
    #[derive(Debug, Clone, Copy)]
    enum Below {
        /// A DS set signed by `sub.example`.
        Signed,
        /// An NSEC denial signed by `sub.example`.
        Denied,
        /// A NODATA reply with no proof, judged under the zone above it.
        Unproved,
    }

    /// A chase that keeps `sub.example` as `Inside` `example`, read from the store, and then proves
    /// `x.sub.example` from DS evidence that it hears after the question, as `below` says. Where
    /// `flushed`, the test flushes `example` at that question, as the probe of a negative trust
    /// anchor does, and puts `example` back Secure, as a probe that proved it finds it. The bound
    /// of each reply is read when the chase hears it, after the flush, so the evidence of the child
    /// itself is fresh. Answers the link that the store holds at `x.sub.example`.
    fn under_a_kept_inside(below: Below, flushed: bool) -> Option<Link> {
        let now = Instant::now();
        let mut world = World::new();
        let sub = Signed::new("sub.example");
        let deep = Signed::new("x.sub.example");
        let evidence = match below {
            Below::Signed => message(
                "x.sub.example",
                RecordType::DS,
                Rcode::NOERROR,
                sub.sign(vec![deep.ds()]),
                vec![],
            ),
            Below::Denied => message(
                "x.sub.example",
                RecordType::DS,
                Rcode::NOERROR,
                vec![],
                sub.sign(vec![nsec(
                    "x.sub.example",
                    "z.sub.example",
                    &[RecordType::NS],
                )]),
            ),
            Below::Unproved => message(
                "x.sub.example",
                RecordType::DS,
                Rcode::NOERROR,
                vec![],
                vec![],
            ),
        };
        world.reply("x.sub.example", RecordType::DS, evidence);
        let world = world;
        let example = || {
            let link = secure_link(&world.example);
            assert!(world.chain.insert(
                name("example"),
                link,
                HOUR,
                Above::Anchor,
                Grounds::NONE,
                now
            ));
        };
        example();
        let inside = Link::Inside {
            apex: name("example"),
        };
        let under = Above::Zone(&name("example"));
        assert!(
            world
                .chain
                .insert(name("sub.example"), inside, HOUR, under, Grounds::NONE, now)
        );
        let mut answers = sub.sign(vec![a("a.sub.example")]);
        answers.extend(deep.sign(vec![a("www.x.sub.example")]));
        let reply = message(
            "a.sub.example",
            RecordType::A,
            Rcode::NOERROR,
            answers,
            vec![],
        );
        let mut chase = Chase::new(&reply, &reply.questions[0], Speaker::Resolver);
        let lookup = |_: &Name<'_>| &world.chain;
        let trust = world.trust(&lookup, world.wall);
        let barrier = question("x.sub.example", RecordType::DS);
        let mut crossed = false;
        let bound = |_: &Question<'_>| Some(ReplyBound::new(now + HOUR, &world.chain));
        let ended = world.drive(&mut chase, &trust, now, bound, |asked| {
            if flushed && *asked == barrier {
                world
                    .chain
                    .flush(&tadoru_core::cached::Flush::Below(name("example")));
                example();
                crossed = true;
            }
        });
        assert!(
            matches!(ended, Chased::Done(_)),
            "{below:?} {flushed}: {ended:?}"
        );
        assert_eq!(crossed, flushed, "{below:?}: the barrier was crossed");
        world
            .chain
            .get(&name("x.sub.example"), now)
            .map(|proved| proved.link().clone())
    }

    /// A Bogus child of a parent that the chase kept as `Inside` is not stored where a flush came
    /// between the read of the parent and the write, though the evidence of the child is fresh.
    /// The DS set of `x.sub.example` is signed by `sub.example`,
    /// which the chase read from the store as no zone, so `by_ds` makes the child Bogus. Control: no
    /// flush, and the Bogus link is stored. Break: give that Bogus no fence (`Established::alone`
    /// in the `Inside` arm of `by_ds`), and it is stored after the flush.
    #[test]
    fn a_bogus_child_by_ds_of_a_kept_inside_parent_is_not_stored_after_a_flush() {
        let bogus = Some(Link::Bogus(Fault::SignerOutside));
        assert_eq!(under_a_kept_inside(Below::Signed, false), bogus, "control");
        assert_eq!(
            under_a_kept_inside(Below::Signed, true),
            None,
            "after the flush"
        );
    }

    /// The same for a denial: the NSEC proof of no DS at `x.sub.example` is signed by `sub.example`,
    /// so `by_denial` makes the child Bogus. Control: no flush, and the Bogus
    /// link is stored. Break: `Established::alone` in the `Inside` arm of `by_denial`.
    #[test]
    fn a_bogus_child_by_denial_of_a_kept_inside_parent_is_not_stored_after_a_flush() {
        let bogus = Some(Link::Bogus(Fault::SignerOutside));
        assert_eq!(under_a_kept_inside(Below::Denied, false), bogus, "control");
        assert_eq!(
            under_a_kept_inside(Below::Denied, true),
            None,
            "after the flush"
        );
    }

    /// A child judged under the zone that `establish_apex` reaches through a kept `Inside` state
    /// rests on that state too. The DS reply of `x.sub.example`
    /// holds no proof, so the chase judges it under the zone above, `sub.example`, which it kept as
    /// `Inside` `example`, and reads `example` from the store after the flush: Secure, so the child
    /// is Bogus. Control: no flush, and the Bogus link is stored. Break: drop the join of the fences
    /// of the `Inside` states followed in `establish_apex`, and it is stored after the flush.
    #[test]
    fn a_bogus_child_under_a_followed_inside_state_is_not_stored_after_a_flush() {
        let bogus = Some(Link::Bogus(Fault::RrsigsMissing));
        assert_eq!(
            under_a_kept_inside(Below::Unproved, false),
            bogus,
            "control"
        );
        assert_eq!(
            under_a_kept_inside(Below::Unproved, true),
            None,
            "after the flush"
        );
    }

    /// A child ends by the parent proof that the chase used, whatever parent link the store holds
    /// when the chase writes the child.
    ///
    /// Case a, Secure by DS. The reply to `. DNSKEY` runs out in 60 seconds (T1), and every other in
    /// an hour. At the question for the keys of `example`, the root is stored and `example` is not
    /// yet. There the test stores another root link, of an hour (T2). `example` ends at T1, and the
    /// answer under it lives 60 seconds.
    ///
    /// Case b, Insecure from a kept parent. The chase reads `example` Insecure from the store, for
    /// 30 seconds (T1). At the SOA question of a name in `sub.example`, the test stores another such
    /// link, of an hour. `sub.example` ends at T1, not at `failure_ttl` (60 seconds).
    ///
    /// Control: no other link, and the same ends. Break: drop the cap by the parent state in
    /// `establish_kept`. Case a then ends at T2, and case b at 60 seconds.
    #[test]
    fn a_child_ends_by_the_parent_keys_that_proved_it() {
        let now = Instant::now();
        let after = |seconds: u64| now + Duration::from_secs(seconds);
        for replaced in [false, true] {
            let world = World::new();
            let reply = www(&world);
            let mut chase = Chase::new(&reply, &reply.questions[0], Speaker::Resolver);
            let lookup = |_: &Name<'_>| &world.chain;
            let trust = world.trust(&lookup, world.wall);
            let root_keys = question(".", RecordType::DNSKEY);
            let example_keys = question("example", RecordType::DNSKEY);
            let bound = |asked: &Question<'_>| {
                let lives = if *asked == root_keys { 60 } else { 3_600 };
                Some(ReplyBound::new(after(lives), &world.chain))
            };
            let mut crossed = false;
            let ended = world.drive(&mut chase, &trust, now, bound, |asked| {
                if replaced && *asked == example_keys {
                    let link = secure_link(&world.root);
                    assert!(world.chain.insert(
                        Name::root(),
                        link,
                        HOUR,
                        Above::Anchor,
                        Grounds::NONE,
                        now
                    ));
                    crossed = true;
                }
            });
            assert_eq!(crossed, replaced, "the barrier was crossed");
            let Chased::Done(verdict) = ended else {
                panic!("{replaced}: the chase ended with {ended:?}");
            };
            assert_eq!(verdict.validation, Validation::Secure, "{replaced}");
            assert_eq!(
                verdict.sets[0].ttl,
                Some(Ttl::new(60).unwrap()),
                "{replaced}"
            );
            let ends = |apex: &str| world.chain.get(&name(apex), now).map(|p| p.expires_at());
            let root = if replaced { after(3_600) } else { after(60) };
            assert_eq!(ends("."), Some(root), "{replaced}: the root link");
            assert_eq!(ends("example"), Some(after(60)), "{replaced}: case a");
        }
        for replaced in [false, true] {
            let mut world = World::new();
            for (owner, apex) in [("a.example", "example"), ("b.sub.example", "sub.example")] {
                let soa = message(
                    owner,
                    RecordType::SOA,
                    Rcode::NOERROR,
                    vec![],
                    vec![soa(apex)],
                );
                world.reply(owner, RecordType::SOA, soa);
            }
            let world = world;
            let insecure = |lives: Duration| {
                let link = Link::Insecure(Unsigned::Proved);
                assert!(world.chain.insert(
                    name("example"),
                    link,
                    lives,
                    Above::Anchor,
                    Grounds::NONE,
                    now
                ));
            };
            insecure(Duration::from_secs(30));
            let answers = vec![a("a.example"), a("b.sub.example")];
            let reply = message("a.example", RecordType::A, Rcode::NOERROR, answers, vec![]);
            let mut chase = Chase::new(&reply, &reply.questions[0], Speaker::Resolver);
            let lookup = |_: &Name<'_>| &world.chain;
            let trust = world.trust(&lookup, world.wall);
            let barrier = question("b.sub.example", RecordType::SOA);
            let ended = world.drive(
                &mut chase,
                &trust,
                now,
                |_| None,
                |asked| {
                    if replaced && *asked == barrier {
                        insecure(HOUR);
                    }
                },
            );
            assert!(matches!(ended, Chased::Done(_)), "{replaced}: {ended:?}");
            assert_eq!(
                world
                    .chain
                    .get(&name("sub.example"), now)
                    .map(|p| p.expires_at()),
                Some(after(30)),
                "{replaced}: case b"
            );
        }
    }

    /// A Secure state that the store refused ends with the lifetime the chase gave it, after every
    /// cap, so the state that judges the answers ends with the link that the chase would store.
    /// The store is flushed after the replies were heard, so it refuses
    /// every link. On a clock nobody confirmed, `example` then ends in `INDETERMINATE_TTL`, 30
    /// seconds. Control: on a checked clock it ends in an hour, the TTL of its replies. Break: drop
    /// the last cap of the Secure end in `establish_kept`, and the unconfirmed case ends in an hour.
    #[test]
    fn a_refused_secure_state_ends_with_its_lifetime() {
        let now = Instant::now();
        let serial = SerialTime::from_unix(u64::from(NOW));
        for (wall, lives) in [
            (Wall::Checked(serial), 3_600),
            (Wall::Unconfirmed(serial), 30),
        ] {
            let world = World::new();
            let bound = ReplyBound::new(now + HOUR, &world.chain);
            world
                .chain
                .flush(&tadoru_core::cached::Flush::Below(name("elsewhere")));
            let reply = www(&world);
            let mut chase = Chase::new(&reply, &reply.questions[0], Speaker::Resolver);
            let lookup = |_: &Name<'_>| &world.chain;
            let trust = world.trust(&lookup, wall);
            let ended = world.drive(&mut chase, &trust, now, |_| Some(bound.clone()), |_| {});
            assert!(matches!(ended, Chased::Done(_)), "{wall:?}: {ended:?}");
            assert!(world.chain.get(&name("example"), now).is_none(), "{wall:?}");
            let kept = chase.zones.get(&name("example")).unwrap();
            let end = now + Duration::from_secs(lives);
            assert!(
                matches!(kept.zone, Zone::Secure { expires_at, .. } if expires_at == end),
                "{wall:?}: {:?}",
                kept.zone
            );
            assert_eq!(kept.basis.ends, Some(end), "{wall:?}");
        }
    }

    fn www(world: &World) -> Message<'static> {
        let answers = world.example.sign(vec![a("www.example")]);
        message(
            "www.example",
            RecordType::A,
            Rcode::NOERROR,
            answers,
            vec![],
        )
    }

    /// A zone this server holds at a signed public name takes the place of the signed zone. An
    /// unsigned answer below its apex reads Insecure as an operator's choice: the question for the
    /// owner's SOA goes to the local zone, which answers no chain question. Without the local zone,
    /// the same answer has no SOA to read and stays unresolved.
    #[test]
    fn an_unsigned_answer_in_a_local_zone_reads_insecure() {
        let reply = message(
            "www.example",
            RecordType::A,
            Rcode::NOERROR,
            vec![a("www.example")],
            vec![],
        );
        let mut world = World::new();
        world.local = Some(name("example"));
        let (verdict, asked) = world.judge(&reply, Speaker::Resolver);
        assert_eq!(verdict.validation, Validation::Insecure(Unsigned::Operator));
        assert_eq!(asked, [question("www.example", RecordType::SOA)]);

        world.local = None;
        let mut chase = Chase::new(&reply, &reply.questions[0], Speaker::Resolver);
        let (ended, _) = world.run(&mut chase, None);
        assert!(matches!(ended, Chased::Unresolvable), "{ended:?}");
    }

    /// A child below a local zone, answered by a forward at the cut: the DS question for the child
    /// goes by its parent to the local zone, so the child reads Insecure as an operator's choice.
    #[test]
    fn a_child_of_a_local_zone_reads_insecure() {
        let reply = message(
            "www.sub.example",
            RecordType::A,
            Rcode::NOERROR,
            vec![a("www.sub.example")],
            vec![],
        );
        let mut world = World::new();
        world.local = Some(name("example"));
        let (verdict, asked) = world.judge(&reply, Speaker::Zone(name("sub.example")));
        assert_eq!(verdict.validation, Validation::Insecure(Unsigned::Operator));
        assert!(
            asked.contains(&question("sub.example", RecordType::DS)),
            "{asked:?}"
        );
    }

    /// The DS set of a name is data of the zone above it. An unsigned DS answer at the apex of a
    /// local zone is judged under the parent, here the signed root, where a denial with no proof
    /// is Bogus. Review found an upstream DS answer for such an apex taken out of validation.
    #[test]
    fn a_ds_answer_at_a_local_apex_is_judged_under_the_parent() {
        let reply = message("example", RecordType::DS, Rcode::NOERROR, vec![], vec![]);
        let mut world = World::new();
        let root_soa = world.root.sign(vec![soa(".")]);
        world.answer(".", RecordType::SOA, root_soa);
        world.local = Some(name("example"));
        let (verdict, asked) = world.judge(&reply, Speaker::Resolver);
        assert!(
            matches!(verdict.validation, Validation::Bogus(_)),
            "{verdict:?}"
        );
        assert!(asked.contains(&question(".", RecordType::SOA)), "{asked:?}");
    }

    /// The same for an NXDOMAIN, whose denial carries no type of its own. Review found it read
    /// Insecure through the local zone.
    #[test]
    fn an_nxdomain_for_a_ds_question_at_a_local_apex_is_judged_under_the_parent() {
        let reply = message("example", RecordType::DS, Rcode::NXDOMAIN, vec![], vec![]);
        let mut world = World::new();
        let root_soa = world.root.sign(vec![soa(".")]);
        world.answer(".", RecordType::SOA, root_soa);
        world.local = Some(name("example"));
        let (verdict, _) = world.judge(&reply, Speaker::Resolver);
        assert!(
            matches!(verdict.validation, Validation::Bogus(_)),
            "{verdict:?}"
        );
    }

    /// The same where the reply carries an SOA at the apex itself, which names the zone below the
    /// DS data rather than the zone that holds it. Found by review.
    #[test]
    fn a_ds_denial_with_an_soa_at_a_local_apex_is_judged_under_the_parent() {
        let reply = message(
            "example",
            RecordType::DS,
            Rcode::NXDOMAIN,
            vec![],
            vec![soa("example")],
        );
        let mut world = World::new();
        let root_soa = world.root.sign(vec![soa(".")]);
        world.answer(".", RecordType::SOA, root_soa);
        world.local = Some(name("example"));
        let (verdict, _) = world.judge(&reply, Speaker::Resolver);
        assert!(
            matches!(verdict.validation, Validation::Bogus(_)),
            "{verdict:?}"
        );
    }

    /// DS data is data of the zone above its owner, with no local zone involved too. An unproved
    /// DS denial for a child of a signed zone is judged under that zone, where it is Bogus, and
    /// the SOA of the child is never asked. Review found it judged under the child, which reads
    /// Insecure where the child is unsigned.
    #[test]
    fn a_ds_denial_is_judged_under_the_zone_above_its_owner() {
        let reply = message(
            "child.example",
            RecordType::DS,
            Rcode::NOERROR,
            vec![],
            vec![],
        );
        let mut world = World::new();
        let example_soa = world.example.sign(vec![soa("example")]);
        world.answer("example", RecordType::SOA, example_soa);
        let (verdict, asked) = world.judge(&reply, Speaker::Resolver);
        assert!(
            matches!(verdict.validation, Validation::Bogus(_)),
            "{verdict:?}"
        );
        assert!(
            !asked.contains(&question("child.example", RecordType::SOA)),
            "{asked:?}"
        );
    }

    /// DS data below the apex of a local zone is data of that zone, which reads Insecure as an
    /// operator's choice. Review found it left unresolved.
    #[test]
    fn a_ds_answer_below_a_local_apex_reads_insecure() {
        let reply = message(
            "x.sub.example",
            RecordType::DS,
            Rcode::NOERROR,
            vec![],
            vec![],
        );
        let mut world = World::new();
        world.local = Some(name("example"));
        let (verdict, _) = world.judge(&reply, Speaker::Resolver);
        assert_eq!(verdict.validation, Validation::Insecure(Unsigned::Operator));
    }

    /// A flush since this chase started keeps its links out of the store, the rule every other
    /// store keeps. The verdict still stands, so the clients that asked get the answer.
    #[test]
    fn a_flush_since_the_start_keeps_the_links_out() {
        let world = World::new();
        let flushes = tadoru_core::Flushes::default();
        let seen = flushes.seen();
        drop(flushes.begin());
        let reply = www(&world);
        let mut chase = Chase::new(&reply, &reply.questions[0], Speaker::Resolver);
        let lookup = |_: &Name<'_>| &world.chain;
        let trust = Trust {
            anchors: &world.anchors,
            chains: &lookup,
            cuts: None,
            wall: world.wall,
            negative: &world.negative,
            system_time: UNIX_EPOCH + Duration::from_secs(u64::from(NOW)),
            support: Support::default(),
            failure_ttl: Duration::from_secs(60),
            seen: Some((seen, &flushes)),
        };
        let now = Instant::now();
        loop {
            match chase.next(&trust, now) {
                Chased::Ask(question) => {
                    let heard = world.replies.get(&(question.name.clone(), question.qtype));
                    chase.hear(&question, heard, None);
                }
                Chased::Done(verdict) => {
                    assert_eq!(verdict.validation, Validation::Secure);
                    break;
                }
                other => panic!("{other:?}"),
            }
        }
        assert!(world.chain.is_empty(), "no link was stored");
    }

    /// A signed answer, cold: the root's keys by the anchor, the DS set of `example` by the root's
    /// keys, and the keys of `example` by the DS set. A second chase finds every link in the store.
    #[test]
    fn a_signed_answer_is_secure_and_the_store_keeps_the_chain() {
        let world = World::new();
        let (verdict, asked) = world.judge(&www(&world), Speaker::Resolver);
        assert_eq!(verdict.validation, Validation::Secure);
        let ttl = verdict.sets[0].ttl.expect("a Secure set has a TTL");
        assert!(ttl.seconds() <= 3_600, "{ttl:?}");
        let asked: Vec<(String, RecordType)> = asked
            .iter()
            .map(|q| (q.name.to_string(), q.qtype))
            .collect();
        assert_eq!(
            asked,
            [
                ("example.".to_string(), RecordType::DS),
                (".".to_string(), RecordType::DNSKEY),
                ("example.".to_string(), RecordType::DNSKEY),
            ]
        );
        let (again, asked) = world.judge(&www(&world), Speaker::Resolver);
        assert_eq!(again.validation, Validation::Secure);
        assert!(asked.is_empty(), "the store holds the chain: {asked:?}");
    }

    /// A set that the signature does not cover any more is Bogus with the fault of the signature.
    #[test]
    fn a_changed_record_is_bogus() {
        let world = World::new();
        let mut reply = www(&world);
        reply.answers[0] = record("www.example", RData::A([192, 0, 2, 99].into()));
        let (verdict, _) = world.judge(&reply, Speaker::Resolver);
        assert_eq!(verdict.validation, Validation::Bogus(Fault::Signature));
    }

    /// An unsigned set in a Secure zone is Bogus, and a set signed by a zone that cannot hold it is
    /// Bogus before any question.
    #[test]
    fn an_unsigned_set_or_an_outside_signer_is_bogus() {
        let mut world = World::new();
        let apex = message(
            "www.example",
            RecordType::SOA,
            Rcode::NOERROR,
            vec![],
            vec![soa("example")],
        );
        world.reply("www.example", RecordType::SOA, apex);
        let unsigned = message(
            "www.example",
            RecordType::A,
            Rcode::NOERROR,
            vec![a("www.example")],
            vec![],
        );
        let (verdict, asked) = world.judge(&unsigned, Speaker::Zone(name("example")));
        assert_eq!(verdict.validation, Validation::Bogus(Fault::RrsigsMissing));
        assert!(asked.contains(&question("www.example", RecordType::SOA)));

        let other = Signed::new("other");
        let outside = message(
            "www.example",
            RecordType::A,
            Rcode::NOERROR,
            other.sign(vec![a("www.example")]),
            vec![],
        );
        let (verdict, asked) = world.judge(&outside, Speaker::Resolver);
        assert_eq!(verdict.validation, Validation::Bogus(Fault::SignerOutside));
        assert!(asked.is_empty());

        // In the walk, the signer is the zone asked or below it.
        let (verdict, asked) = world.judge(&www(&world), Speaker::Zone(name("sub.example")));
        assert_eq!(verdict.validation, Validation::Bogus(Fault::SignerOutside));
        assert!(asked.is_empty());
    }

    /// A signature past its end is Bogus by a checked clock, and Indeterminate by an unconfirmed
    /// one. A Secure set lives 30 seconds at most by an unconfirmed clock.
    #[test]
    fn a_failure_on_the_times_follows_the_clock() {
        let mut world = World::new();
        let expired = message(
            "www.example",
            RecordType::A,
            Rcode::NOERROR,
            world
                .example
                .sign_within(vec![a("www.example")], (NOW - 7_200, NOW - 3_600)),
            vec![],
        );
        let (verdict, _) = world.judge(&expired, Speaker::Resolver);
        assert_eq!(verdict.validation, Validation::Bogus(Fault::Expired));

        world.wall = Wall::Unconfirmed(SerialTime::from_unix(u64::from(NOW)));
        let (verdict, _) = world.judge(&expired, Speaker::Resolver);
        assert_eq!(
            verdict.validation,
            Validation::Indeterminate(Undecided::Clock)
        );

        // A store the checked clock never filled.
        let mut world = World::new();
        world.wall = Wall::Unconfirmed(SerialTime::from_unix(u64::from(NOW)));
        let (verdict, _) = world.judge(&www(&world), Speaker::Resolver);
        assert_eq!(verdict.validation, Validation::Secure);
        assert_eq!(verdict.sets[0].ttl, Ttl::new(30));
        // The links that clock proved live no longer than the answer.
        let now = Instant::now();
        let link = world.chain.get(&name("example"), now).unwrap();
        assert!(link.expires_at() <= now + INDETERMINATE_TTL);
    }

    /// An empty list of anchors is not a deleted trust point. It trusts no key, so the root's key
    /// set does not validate and the answer is bogus.
    #[test]
    fn an_empty_list_of_anchors_is_bogus() {
        let mut world = World::new();
        world.anchors = TrustAnchors::keys(Vec::new());
        let (verdict, _) = world.judge(&www(&world), Speaker::Resolver);
        assert!(
            matches!(verdict.validation, Validation::Bogus(_)),
            "{:?}",
            verdict.validation
        );
    }

    /// Three causes judge nothing and ask nothing: an implausible clock, a deleted trust point and
    /// a negative trust anchor.
    #[test]
    fn three_causes_ask_nothing() {
        let mut world = World::new();
        world.wall = Wall::Implausible;
        let (verdict, asked) = world.judge(&www(&world), Speaker::Resolver);
        assert_eq!(
            verdict.validation,
            Validation::Indeterminate(Undecided::Clock)
        );
        assert!(asked.is_empty());

        let mut world = World::new();
        world.anchors = TrustAnchors::deleted();
        let (verdict, asked) = world.judge(&www(&world), Speaker::Resolver);
        assert_eq!(
            verdict.validation,
            Validation::Indeterminate(Undecided::Anchor)
        );
        assert!(asked.is_empty());

        let mut world = World::new();
        let until = UNIX_EPOCH + Duration::from_secs(u64::from(NOW) + 3_600);
        let entry = NegativeAnchor::new(name("example"), until, None, true);
        world.negative = NegativeAnchors::new(vec![entry.clone()]);
        let (verdict, asked) = world.judge(&www(&world), Speaker::Resolver);
        assert_eq!(verdict.validation, Validation::Insecure(Unsigned::Operator));
        assert!(asked.is_empty());
        // The verdict names the entry once, for code 33, however many sets it covered.
        assert_eq!(verdict.sets[0].negative.as_ref(), Some(&entry));
        let twice = Verdict::of(vec![verdict.sets[0].clone(), verdict.sets[0].clone()]);
        assert_eq!(twice.passed(), vec![&entry]);
    }

    /// The root proves `example` has no DS set, so its unsigned answer is Insecure. The forwarding
    /// mode finds the zone of the unsigned set by asking for its SOA.
    #[test]
    fn a_proven_unsigned_delegation_is_insecure() {
        let mut world = World::new();
        let mut authority = world.root.sign(vec![soa(".")]);
        authority.extend(
            world
                .root
                .sign(vec![nsec("example", ".", &[RecordType::NS])]),
        );
        world.reply(
            "example",
            RecordType::DS,
            message("example", RecordType::DS, Rcode::NOERROR, vec![], authority),
        );
        world.reply(
            "www.example",
            RecordType::SOA,
            message(
                "www.example",
                RecordType::SOA,
                Rcode::NOERROR,
                vec![],
                vec![soa("example")],
            ),
        );
        let unsigned = message(
            "www.example",
            RecordType::A,
            Rcode::NOERROR,
            vec![a("www.example")],
            vec![],
        );
        let (verdict, asked) = world.judge(&unsigned, Speaker::Resolver);
        assert_eq!(verdict.validation, Validation::Insecure(Unsigned::Proved));
        assert_eq!(asked[0], question("www.example", RecordType::SOA));
    }

    /// The same delegation as above, but the root denies the DS with an opt-out NSEC3 closest
    /// encloser proof (RFC 5155 appendix B.3) rather than a plain NSEC. A real unsigned delegation
    /// this shape, such as a large TLD's opt-out span, must read the same as the NSEC case: Insecure.
    #[test]
    fn a_proven_unsigned_delegation_by_nsec3_opt_out_is_insecure() {
        let mut world = World::new();
        let mut authority = world.root.sign(vec![soa(".")]);
        // The closest encloser of `example` at the root is the root itself, matched exactly.
        authority.extend(world.root.sign(vec![nsec3_at(
            ".",
            0,
            "4R3GVORKL1BFIJHFMC84GRAMDFULIRPB",
            "4R3GVORKL1BFIJHFMC84GRAMDFULIRPC",
            &[RecordType::SOA, RecordType::NS, RecordType::DNSKEY],
        )]));
        // The next closer name, `example`, is covered by an opt-out span rather than matched: the
        // root never signed a denial for this one delegation, the way a large TLD does not.
        authority.extend(world.root.sign(vec![nsec3_at(
            ".",
            1,
            "0P9MHAVEQVM6T7VBL5LOP2U3T2RP3TOL",
            "0P9MHAVEQVM6T7VBL5LOP2U3T2RP3TON",
            &[],
        )]));
        world.reply(
            "example",
            RecordType::DS,
            message("example", RecordType::DS, Rcode::NOERROR, vec![], authority),
        );
        world.reply(
            "www.example",
            RecordType::SOA,
            message(
                "www.example",
                RecordType::SOA,
                Rcode::NOERROR,
                vec![],
                vec![soa("example")],
            ),
        );
        let unsigned = message(
            "www.example",
            RecordType::A,
            Rcode::NOERROR,
            vec![a("www.example")],
            vec![],
        );
        let (verdict, asked) = world.judge(&unsigned, Speaker::Resolver);
        assert_eq!(verdict.validation, Validation::Insecure(Unsigned::OptOut));
        assert_eq!(asked[0], question("www.example", RecordType::SOA));
    }

    /// An unsigned CNAME in forwarding mode. The forwarder follows the alias for `owner SOA`, so
    /// that reply holds the chain and the SOA of the zone at its end, which is not above the owner.
    /// No CNAME owner is a zone apex, so the chase asks one label up, and finds `example`.
    #[test]
    fn an_unsigned_alias_finds_its_zone_one_label_up() {
        let mut world = World::new();
        let mut authority = world.root.sign(vec![soa(".")]);
        authority.extend(
            world
                .root
                .sign(vec![nsec("example", ".", &[RecordType::NS])]),
        );
        world.reply(
            "example",
            RecordType::DS,
            message("example", RecordType::DS, Rcode::NOERROR, vec![], authority),
        );
        let alias = record("www.example", RData::Cname(name("www.elsewhere")));
        world.reply(
            "www.example",
            RecordType::SOA,
            message(
                "www.example",
                RecordType::SOA,
                Rcode::NOERROR,
                vec![alias.clone()],
                vec![soa("elsewhere")],
            ),
        );
        world.reply(
            "example",
            RecordType::SOA,
            message(
                "example",
                RecordType::SOA,
                Rcode::NOERROR,
                vec![soa("example")],
                vec![],
            ),
        );
        let mut chase = Chase::sets(&[alias], Evidence::default(), Speaker::Resolver);
        let (Chased::Done(verdict), asked) = world.run(&mut chase, None) else {
            panic!("the chase ends")
        };
        assert_eq!(verdict.validation, Validation::Insecure(Unsigned::Proved));
        assert_eq!(asked[0], question("www.example", RecordType::SOA));
        assert_eq!(asked[1], question("example", RecordType::SOA));
    }

    /// The shape of `www.msn.com`, as a whole forwarded answer: an unsigned alias in `example` that
    /// leads to an unsigned name in `elsewhere`. The root proves both zones unsigned. Each set finds
    /// its own zone, so the answer is Insecure rather than unresolvable.
    #[test]
    fn a_forwarded_alias_into_another_unsigned_zone_is_insecure() {
        let mut world = World::new();
        for (zone, next) in [("example", "."), ("elsewhere", "example")] {
            let mut authority = world.root.sign(vec![soa(".")]);
            authority.extend(world.root.sign(vec![nsec(zone, next, &[RecordType::NS])]));
            world.reply(
                zone,
                RecordType::DS,
                message(zone, RecordType::DS, Rcode::NOERROR, vec![], authority),
            );
        }
        let alias = record("www.example", RData::Cname(name("www.elsewhere")));
        let replies = [
            ("www.example", vec![alias.clone()], vec![soa("elsewhere")]),
            ("example", vec![soa("example")], vec![]),
            ("www.elsewhere", vec![], vec![soa("elsewhere")]),
        ];
        for (owner, answers, authorities) in replies {
            world.reply(
                owner,
                RecordType::SOA,
                message(owner, RecordType::SOA, Rcode::NOERROR, answers, authorities),
            );
        }
        let unsigned = message(
            "www.example",
            RecordType::A,
            Rcode::NOERROR,
            vec![alias, a("www.elsewhere")],
            vec![],
        );
        let (verdict, asked) = world.judge(&unsigned, Speaker::Resolver);
        assert_eq!(verdict.validation, Validation::Insecure(Unsigned::Proved));
        assert!(asked.contains(&question("example", RecordType::SOA)));
    }

    /// A forwarder that puts a CNAME into the reply to `owner SOA` gains nothing. The walk goes up
    /// to `example`, which is Secure, so its unsigned data stays Bogus.
    #[test]
    fn a_forged_alias_in_the_soa_reply_does_not_make_signed_data_insecure() {
        let mut world = World::new();
        world.reply(
            "www.example",
            RecordType::SOA,
            message(
                "www.example",
                RecordType::SOA,
                Rcode::NOERROR,
                vec![record("www.example", RData::Cname(name("www.elsewhere")))],
                vec![soa("elsewhere")],
            ),
        );
        world.reply(
            "example",
            RecordType::SOA,
            message(
                "example",
                RecordType::SOA,
                Rcode::NOERROR,
                vec![soa("example")],
                vec![],
            ),
        );
        let unsigned = message(
            "www.example",
            RecordType::A,
            Rcode::NOERROR,
            vec![a("www.example")],
            vec![],
        );
        let (verdict, _) = world.judge(&unsigned, Speaker::Resolver);
        assert_eq!(verdict.validation, Validation::Bogus(Fault::RrsigsMissing));
    }

    /// A wildcard alias deep below its zone. The reply to `owner SOA` holds the alias and the SOA
    /// of `example`, which is above the owner, so the chase takes it and asks no more. Walking up
    /// label by label would spend the question budget on the wildcard's names.
    #[test]
    fn an_alias_whose_soa_reply_names_its_zone_asks_once() {
        let mut world = World::new();
        let mut authority = world.root.sign(vec![soa(".")]);
        authority.extend(
            world
                .root
                .sign(vec![nsec("example", ".", &[RecordType::NS])]),
        );
        world.reply(
            "example",
            RecordType::DS,
            message("example", RecordType::DS, Rcode::NOERROR, vec![], authority),
        );
        let deep: Vec<String> = (0..30).map(|n| format!("l{n}")).collect();
        let owner = format!("{}.example", deep.join("."));
        let alias = record(&owner, RData::Cname(name("target.example")));
        world.reply(
            &owner,
            RecordType::SOA,
            message(
                &owner,
                RecordType::SOA,
                Rcode::NOERROR,
                vec![alias.clone()],
                vec![soa("example")],
            ),
        );
        let mut chase = Chase::sets(&[alias], Evidence::default(), Speaker::Resolver);
        let (Chased::Done(verdict), asked) = world.run(&mut chase, None) else {
            panic!("the chase ends")
        };
        assert_eq!(verdict.validation, Validation::Insecure(Unsigned::Proved));
        let soa_questions = asked
            .iter()
            .filter(|asked| asked.qtype == RecordType::SOA)
            .count();
        assert_eq!(soa_questions, 1, "{asked:?}");
    }

    /// Two hops below the anchor, the shape of a real unsigned leaf such as a CDN's edge zone below
    /// a signed TLD: the root establishes `example` Secure by DS, and `example` itself then proves
    /// `leaf.example` an opt-out insecure delegation. `establish` must recurse through the Secure
    /// hop rather than stop at it, or the leaf is checked against the wrong zone's state.
    #[test]
    fn an_opt_out_leaf_two_hops_below_the_anchor_is_insecure() {
        let mut world = World::new();
        let mut authority = world.example.sign(vec![soa("example")]);
        // The closest encloser of `leaf.example` at `example` is `example` itself, matched.
        authority.extend(world.example.sign(vec![nsec3(
            0,
            "0P9MHAVEQVM6T7VBL5LOP2U3T2RP3TOM",
            "0P9MHAVEQVM6T7VBL5LOP2U3T2RP3TON",
            &[RecordType::SOA, RecordType::NS, RecordType::DNSKEY],
        )]));
        // The next closer name, `leaf.example`, is covered by an opt-out span rather than matched.
        authority.extend(world.example.sign(vec![nsec3(
            1,
            "4MQILD6ILHT9I78H1C2DMCH1RD72A4FE",
            "4MQILD6ILHT9I78H1C2DMCH1RD72A4FG",
            &[],
        )]));
        world.reply(
            "leaf.example",
            RecordType::DS,
            message(
                "leaf.example",
                RecordType::DS,
                Rcode::NOERROR,
                vec![],
                authority,
            ),
        );
        world.reply(
            "www.leaf.example",
            RecordType::SOA,
            message(
                "www.leaf.example",
                RecordType::SOA,
                Rcode::NOERROR,
                vec![],
                vec![soa("leaf.example")],
            ),
        );
        let unsigned = message(
            "www.leaf.example",
            RecordType::A,
            Rcode::NOERROR,
            vec![a("www.leaf.example")],
            vec![],
        );
        let (verdict, asked) = world.judge(&unsigned, Speaker::Resolver);
        assert_eq!(verdict.validation, Validation::Insecure(Unsigned::OptOut));
        assert_eq!(asked[0], question("www.leaf.example", RecordType::SOA));
    }

    /// A server of the signed `example` also serves the unsigned child `child.example`, and it
    /// answers for the child with AA set. The reply to `owner SOA` names the child's apex, and the
    /// parent proves the child unsigned, so the set is Insecure rather than Bogus.
    #[test]
    fn a_parent_server_answering_for_an_unsigned_child() {
        let mut world = World::new();
        world.reply(
            "www.child.example",
            RecordType::SOA,
            message(
                "www.child.example",
                RecordType::SOA,
                Rcode::NOERROR,
                vec![],
                vec![soa("child.example")],
            ),
        );
        let proof = world.example.sign(vec![nsec(
            "child.example",
            "www.example",
            &[RecordType::NS],
        )]);
        world.reply(
            "child.example",
            RecordType::DS,
            message(
                "child.example",
                RecordType::DS,
                Rcode::NOERROR,
                vec![],
                proof,
            ),
        );
        let unsigned = message(
            "www.child.example",
            RecordType::A,
            Rcode::NOERROR,
            vec![a("www.child.example")],
            vec![],
        );
        let (verdict, _) = world.judge(&unsigned, Speaker::Zone(name("example")));
        assert_eq!(verdict.validation, Validation::Insecure(Unsigned::Proved));
    }

    /// A false apex proves nothing. The parent proves that `sub.example` is no cut, so the chase
    /// goes up to `example`, which is Secure, and the unsigned set is Bogus.
    #[test]
    fn a_name_that_is_no_cut_is_inside_its_parent() {
        let mut world = World::new();
        let proof = world
            .example
            .sign(vec![nsec("sub.example", "www.example", &[RecordType::A])]);
        world.reply(
            "sub.example",
            RecordType::DS,
            message("sub.example", RecordType::DS, Rcode::NOERROR, vec![], proof),
        );
        world.reply(
            "x.sub.example",
            RecordType::SOA,
            message(
                "x.sub.example",
                RecordType::SOA,
                Rcode::NOERROR,
                vec![],
                vec![soa("sub.example")],
            ),
        );
        let unsigned = message(
            "x.sub.example",
            RecordType::A,
            Rcode::NOERROR,
            vec![a("x.sub.example")],
            vec![],
        );
        let (verdict, _) = world.judge(&unsigned, Speaker::Resolver);
        assert_eq!(verdict.validation, Validation::Bogus(Fault::RrsigsMissing));
        let now = Instant::now();
        assert!(matches!(
            world.chain.get(&name("sub.example"), now).map(|proved| proved.link().clone()),
            Some(Link::Inside { apex }) if apex == name("example")
        ));
    }

    /// A DS set that names no key of the zone is Bogus, and one of a digest this server does not
    /// compute is Insecure.
    #[test]
    fn the_ds_match_decides() {
        let mut world = World::new();
        let wrong = Signed::new("example").ds();
        let ds = world.root.sign(vec![wrong]);
        world.answer("example", RecordType::DS, ds);
        let (verdict, _) = world.judge(&www(&world), Speaker::Resolver);
        assert_eq!(
            verdict.validation,
            Validation::Bogus(Fault::DnskeyMissing),
            "no key has the tag of the DS"
        );

        let mut world = World::new();
        let RData::Ds(good) = world.example.ds().rdata else {
            unreachable!()
        };
        let mut digest = good.digest().to_vec();
        digest[0] ^= 0xFF;
        let changed = Ds::new(good.key_tag(), good.algorithm(), good.digest_type(), digest);
        let ds = world.root.sign(vec![record("example", RData::Ds(changed))]);
        world.answer("example", RecordType::DS, ds);
        let (verdict, _) = world.judge(&www(&world), Speaker::Resolver);
        assert_eq!(
            verdict.validation,
            Validation::Bogus(Fault::DsMismatch),
            "a key has the tag, and not the digest"
        );

        let mut world = World::new();
        let RData::Ds(good) = world.example.ds().rdata else {
            unreachable!()
        };
        let unknown = Ds::new(
            good.key_tag(),
            good.algorithm(),
            DigestType::new(200),
            good.digest().to_vec(),
        );
        let ds = world.root.sign(vec![record("example", RData::Ds(unknown))]);
        world.answer("example", RecordType::DS, ds);
        let (verdict, _) = world.judge(&www(&world), Speaker::Resolver);
        assert_eq!(verdict.validation, Validation::Insecure(Unsigned::Digest));
    }

    /// A DS record of `example` with the tag of its key, `algorithm`, `digest_type` and a digest
    /// that names no key.
    fn ds_of(world: &World, algorithm: u8, digest_type: u8) -> Record<'static> {
        use dns_proto::Algorithm;
        let ds = Ds::new(
            world.example.dnskey.key_tag(),
            Algorithm::new(algorithm),
            DigestType::new(digest_type),
            vec![0; 32],
        );
        record("example", RData::Ds(ds))
    }

    /// Ed448 (algorithm 16) with SHA-256: the algorithm is unsupported.
    const ED448: (u8, u8) = (16, 2);
    /// Ed25519 (algorithm 15) with digest type 200: the digest is unsupported.
    const DIGEST_200: (u8, u8) = (15, 200);

    /// What the DNSKEY question of `example` meets.
    #[derive(Debug, Clone, Copy)]
    enum KeyAnswer {
        /// An answer with no DNSKEY set.
        Empty,
        /// No reply: the question fails.
        Failed,
        /// The key set of `example`, whose key the good DS names.
        Good,
        /// A key set of another key, signed by it.
        Other,
    }

    impl World {
        fn keys(&mut self, keys: KeyAnswer) {
            match keys {
                KeyAnswer::Empty => self.answer("example", RecordType::DNSKEY, vec![]),
                KeyAnswer::Failed => {
                    self.replies.remove(&(name("example"), RecordType::DNSKEY));
                }
                KeyAnswer::Good => {}
                KeyAnswer::Other => {
                    let other = Signed::new("example").key_set();
                    self.answer("example", RecordType::DNSKEY, other);
                }
            }
        }

        /// The state of `www.example` (`None` where the chase is unresolvable), and the questions.
        fn www_state(&self) -> (Option<Validation>, Vec<Question<'static>>) {
            let reply = www(self);
            let mut chase = Chase::new(&reply, &reply.questions[0], Speaker::Resolver);
            match self.run(&mut chase, None) {
                (Chased::Done(verdict), asked) => (Some(verdict.validation), asked),
                (Chased::Unresolvable, asked) => (None, asked),
                (other, _) => panic!("the chase ended with {other:?}"),
            }
        }

        fn link_of(&self, apex: &str) -> Option<Link> {
            self.chain
                .get(&name(apex), Instant::now())
                .map(|proved| proved.link().clone())
        }
    }

    /// A DS set in which no record has a supported algorithm and digest type makes the zone
    /// Insecure from the DS set alone (RFC 4035 section 5.2, RFC 6840 section 5.2). The DNSKEY
    /// question is not asked, so an empty or failed DNSKEY answer cannot turn it Bogus or
    /// unresolvable. The store keeps the Insecure link. The first record gives the reason.
    #[test]
    fn a_ds_set_of_unsupported_records_alone_is_insecure_without_the_key_set() {
        let cases = [
            (vec![ED448], Unsigned::Algorithm),
            (vec![DIGEST_200], Unsigned::Digest),
            (vec![ED448, DIGEST_200], Unsigned::Algorithm),
            (vec![DIGEST_200, ED448], Unsigned::Digest),
        ];
        for (records, reason) in cases {
            for keys in [KeyAnswer::Empty, KeyAnswer::Failed, KeyAnswer::Good] {
                let mut world = World::new();
                let ds = records
                    .iter()
                    .map(|(algorithm, digest)| ds_of(&world, *algorithm, *digest))
                    .collect();
                world.answer("example", RecordType::DS, world.root.sign(ds));
                world.keys(keys);
                let (state, asked) = world.www_state();
                let case = format!("{records:?} {keys:?}");
                assert_eq!(state, Some(Validation::Insecure(reason)), "{case}");
                assert!(
                    !asked.contains(&question("example", RecordType::DNSKEY)),
                    "{case}: {asked:?}"
                );
                assert_eq!(
                    world.link_of("example"),
                    Some(Link::Insecure(reason)),
                    "{case}"
                );
            }
        }
    }

    /// A DS set of unsupported records makes the zone Insecure only once the keys of the parent
    /// check it. A set with no signature, one whose record changed under its signature, and a
    /// signed mixed set whose supported record a reply stripped are each Bogus, with no DNSKEY
    /// question and no Insecure link. A mixed set whose unsupported record was stripped checks its
    /// signature after the DNSKEY question, as before.
    #[test]
    fn an_unsupported_ds_set_is_checked_before_it_makes_the_zone_insecure() {
        let unsigned = |world: &World| vec![ds_of(world, ED448.0, ED448.1)];
        // The signature is over Ed448 with SHA-256, and the record says SHA-384.
        let changed = |world: &World| {
            let mut signed = world.root.sign(vec![ds_of(world, ED448.0, ED448.1)]);
            signed[0] = ds_of(world, ED448.0, 4);
            signed
        };
        let without = |world: &World, kept: (u8, u8)| {
            let dropped = match kept == ED448 {
                true => world.example.ds(),
                false => ds_of(world, ED448.0, ED448.1),
            };
            let both = vec![ds_of(world, ED448.0, ED448.1), world.example.ds()];
            let mut signed = world.root.sign(both);
            signed.retain(|record| record.rdata != dropped.rdata);
            signed
        };
        type Make = Box<dyn Fn(&World) -> Vec<Record<'static>>>;
        let cases: [(&str, Make, Fault); 3] = [
            ("no signature", Box::new(unsigned), Fault::RrsigsMissing),
            ("a changed record", Box::new(changed), Fault::Signature),
            (
                "the supported record stripped",
                Box::new(move |world: &World| without(world, ED448)),
                Fault::Signature,
            ),
        ];
        for (case, make, fault) in cases {
            let mut world = World::new();
            world.answer("example", RecordType::DS, make(&world));
            world.keys(KeyAnswer::Failed);
            let (state, asked) = world.www_state();
            assert_eq!(state, Some(Validation::Bogus(fault)), "{case}");
            assert!(
                !asked.contains(&question("example", RecordType::DNSKEY)),
                "{case}: {asked:?}"
            );
            assert!(
                !matches!(world.link_of("example"), Some(Link::Insecure(_))),
                "{case}"
            );
        }
        let mut world = World::new();
        world.answer("example", RecordType::DS, without(&world, (15, 2)));
        let (state, asked) = world.www_state();
        assert_eq!(state, Some(Validation::Bogus(Fault::Signature)));
        assert!(asked.contains(&question("example", RecordType::DNSKEY)));
    }

    /// A mixed DS set still needs its supported key: beside the good DS of `example`, a DS of an
    /// unsupported algorithm or an unsupported digest, in either order, changes nothing. A key set
    /// without the key, an empty one or a failed question stays Bogus or unresolvable, and the good
    /// key set is Secure. The DNSKEY question is asked in each case.
    #[test]
    fn a_mixed_ds_set_still_needs_its_supported_key() {
        let cases = [
            (
                KeyAnswer::Other,
                Some(Validation::Bogus(Fault::DnskeyMissing)),
            ),
            (
                KeyAnswer::Empty,
                Some(Validation::Bogus(Fault::DnskeyMissing)),
            ),
            (KeyAnswer::Failed, None),
            (KeyAnswer::Good, Some(Validation::Secure)),
        ];
        for unsupported in [ED448, DIGEST_200] {
            for first in [false, true] {
                for (keys, expected) in cases {
                    let mut world = World::new();
                    let beside = ds_of(&world, unsupported.0, unsupported.1);
                    let ds = match first {
                        true => vec![beside, world.example.ds()],
                        false => vec![world.example.ds(), beside],
                    };
                    world.answer("example", RecordType::DS, world.root.sign(ds));
                    world.keys(keys);
                    let (state, asked) = world.www_state();
                    let case = format!("{unsupported:?} first {first} {keys:?}");
                    assert_eq!(state, expected, "{case}");
                    assert!(
                        asked.contains(&question("example", RecordType::DNSKEY)),
                        "{case}"
                    );
                    if expected != Some(Validation::Secure) {
                        assert!(
                            !matches!(world.link_of("example"), Some(Link::Insecure(_))),
                            "{case}"
                        );
                    }
                }
            }
        }
    }

    /// The Insecure link of an unsupported DS set lives no longer than the DS reply, the signature
    /// over the DS set, and the parent state it rests on. A DNSKEY reply that ends early changes
    /// nothing, because the chase never asks for it. A DS reply that has run out at the step
    /// leaves no link. Control: the TTL of the DS set, an hour.
    #[test]
    fn an_unsupported_ds_link_lives_by_its_ds_reply_its_signature_and_its_parent() {
        let now = Instant::now();
        let after = |seconds: u64| now + Duration::from_secs(seconds);
        let ds_reply = question("example", RecordType::DS);
        let root_keys = question(".", RecordType::DNSKEY);
        let example_keys = question("example", RecordType::DNSKEY);
        // The question whose reply ends early, when it ends, the end of the signature over the DS
        // set after `NOW`, and the end of the link.
        let cases = [
            (None, 86_400, Some(after(3_600))),
            (Some((&ds_reply, after(5))), 86_400, Some(after(5))),
            (Some((&ds_reply, now)), 86_400, None),
            (Some((&root_keys, after(60))), 86_400, Some(after(60))),
            (Some((&example_keys, after(5))), 86_400, Some(after(3_600))),
            (None, 100, Some(after(100))),
        ];
        for (early, signature_ends, link_ends) in cases {
            let mut world = World::new();
            let ds = vec![ds_of(&world, ED448.0, ED448.1)];
            let signed = world
                .root
                .sign_within(ds, (NOW - 3_600, NOW + signature_ends));
            world.answer("example", RecordType::DS, signed);
            let reply = www(&world);
            let mut chase = Chase::new(&reply, &reply.questions[0], Speaker::Resolver);
            let lookup = |_: &Name<'_>| &world.chain;
            let trust = world.trust(&lookup, world.wall);
            let bound = |asked: &Question<'_>| {
                let end = match early {
                    Some((question, end)) if question == asked => end,
                    _ => after(3_600),
                };
                Some(ReplyBound::new(end, &world.chain))
            };
            let ended = world.drive(&mut chase, &trust, now, bound, |_| {});
            let case = format!("{early:?} {signature_ends}");
            let Chased::Done(verdict) = ended else {
                panic!("{case}: the chase ended with {ended:?}");
            };
            assert_eq!(
                verdict.validation,
                Validation::Insecure(Unsigned::Algorithm),
                "{case}"
            );
            assert_eq!(
                world
                    .chain
                    .get(&name("example"), now)
                    .map(|proved| proved.expires_at()),
                link_ends,
                "{case}"
            );
        }
    }

    /// The Insecure link of an unsupported DS set rests on the epoch of its DS reply. The store is
    /// flushed after the DS reply was heard and before the question for the root's keys, so the
    /// root's link, heard after the flush, is stored, and the link of `example` is not. The verdict
    /// stands. Control: no flush, and both links are stored.
    #[test]
    fn an_unsupported_ds_link_is_not_stored_after_a_flush_since_its_ds_reply() {
        let now = Instant::now();
        let root_keys = question(".", RecordType::DNSKEY);
        for flushed in [false, true] {
            let mut world = World::new();
            let ds = vec![ds_of(&world, ED448.0, ED448.1)];
            world.answer("example", RecordType::DS, world.root.sign(ds));
            let reply = www(&world);
            let mut chase = Chase::new(&reply, &reply.questions[0], Speaker::Resolver);
            let lookup = |_: &Name<'_>| &world.chain;
            let trust = world.trust(&lookup, world.wall);
            let bound = |_: &Question<'_>| Some(ReplyBound::new(now + HOUR, &world.chain));
            let mut crossed = false;
            let ended = world.drive(&mut chase, &trust, now, bound, |asked| {
                if flushed && *asked == root_keys {
                    world
                        .chain
                        .flush(&tadoru_core::cached::Flush::Below(name("elsewhere")));
                    crossed = true;
                }
            });
            assert_eq!(
                crossed, flushed,
                "the root's keys are asked after the DS reply"
            );
            let Chased::Done(verdict) = ended else {
                panic!("{flushed}: the chase ended with {ended:?}");
            };
            assert_eq!(
                verdict.validation,
                Validation::Insecure(Unsigned::Algorithm),
                "{flushed}"
            );
            assert!(world.chain.get(&Name::root(), now).is_some(), "{flushed}");
            assert_eq!(
                world.chain.get(&name("example"), now).is_some(),
                !flushed,
                "{flushed}"
            );
        }
    }

    /// The Insecure link of an unsupported DS set rests on the parent state that the chase read,
    /// not on the parent link that the store holds at the write. The store holds `example` Secure
    /// for 300 seconds, and the first set of the answer reads it. At the DS question of
    /// `x.example`, the test puts `example` back for an hour, or flushes the store and then puts
    /// it back, as the probe of a negative trust anchor does. The link of `x.example` then ends
    /// with the state read, in 300 seconds, or is not stored after the flush. Control: nothing
    /// changes at the question, and the link ends in 300 seconds.
    #[test]
    fn an_unsupported_ds_link_rests_on_the_parent_state_the_chase_read() {
        let now = Instant::now();
        let after = |seconds: u64| now + Duration::from_secs(seconds);
        for (replaced, flushed, link_ends) in [
            (false, false, Some(after(300))),
            (true, false, Some(after(300))),
            (true, true, None),
        ] {
            let mut world = World::new();
            let deep = Signed::new("x.example");
            let ds = Ds::new(
                deep.dnskey.key_tag(),
                dns_proto::Algorithm::new(ED448.0),
                DigestType::new(ED448.1),
                vec![0; 32],
            );
            let ds = world.example.sign(vec![record("x.example", RData::Ds(ds))]);
            world.answer("x.example", RecordType::DS, ds);
            let world = world;
            let put = |lives: Duration| {
                let link = secure_link(&world.example);
                let under = Above::Anchor;
                assert!(world.chain.insert(
                    name("example"),
                    link,
                    lives,
                    under,
                    Grounds::NONE,
                    now
                ));
            };
            put(Duration::from_secs(300));
            let mut answers = world.example.sign(vec![a("a.example")]);
            answers.extend(deep.sign(vec![a("www.x.example")]));
            let reply = message("a.example", RecordType::A, Rcode::NOERROR, answers, vec![]);
            let mut chase = Chase::new(&reply, &reply.questions[0], Speaker::Resolver);
            let lookup = |_: &Name<'_>| &world.chain;
            let trust = world.trust(&lookup, world.wall);
            let barrier = question("x.example", RecordType::DS);
            let bound = |_: &Question<'_>| Some(ReplyBound::new(now + HOUR, &world.chain));
            let mut crossed = false;
            let ended = world.drive(&mut chase, &trust, now, bound, |asked| {
                if replaced && *asked == barrier {
                    if flushed {
                        world
                            .chain
                            .flush(&tadoru_core::cached::Flush::Below(name("example")));
                    }
                    put(HOUR);
                    crossed = true;
                }
            });
            let case = format!("replaced {replaced} flushed {flushed}");
            assert_eq!(crossed, replaced, "{case}: the barrier was crossed");
            let Chased::Done(verdict) = ended else {
                panic!("{case}: the chase ended with {ended:?}");
            };
            let states: Vec<Validation> = verdict.sets.iter().map(|set| set.validation).collect();
            assert_eq!(
                states,
                [
                    Validation::Secure,
                    Validation::Insecure(Unsigned::Algorithm)
                ],
                "{case}"
            );
            assert_eq!(
                world
                    .chain
                    .get(&name("x.example"), now)
                    .map(|proved| proved.expires_at()),
                link_ends,
                "{case}"
            );
        }
    }

    /// The DNSKEY question of `example` would go to a zone this server holds, but a DS set of
    /// unsupported records alone asks no DNSKEY question. So the zone reads Insecure by the
    /// algorithm from the signed DS set of the root, and the store keeps it. Control: the good DS
    /// set asks the local zone, and reads Insecure as an operator's choice, with no link. A DS
    /// question that goes to the local zone still reads Insecure as an operator's choice.
    #[test]
    fn a_local_route_of_the_key_set_does_not_change_an_unsupported_ds_set() {
        let mut world = World::new();
        let ds = vec![ds_of(&world, ED448.0, ED448.1)];
        world.answer("example", RecordType::DS, world.root.sign(ds));
        world.local = Some(name("example"));
        let (state, asked) = world.www_state();
        assert_eq!(state, Some(Validation::Insecure(Unsigned::Algorithm)));
        assert!(!asked.contains(&question("example", RecordType::DNSKEY)));
        assert_eq!(
            world.link_of("example"),
            Some(Link::Insecure(Unsigned::Algorithm))
        );

        let mut world = World::new();
        world.local = Some(name("example"));
        let (state, asked) = world.www_state();
        assert_eq!(state, Some(Validation::Insecure(Unsigned::Operator)));
        assert!(asked.contains(&question("example", RecordType::DNSKEY)));
        assert_eq!(world.link_of("example"), None);

        let mut world = World::new();
        let child = Signed::new("sub.example");
        let ds = Ds::new(
            child.dnskey.key_tag(),
            dns_proto::Algorithm::new(ED448.0),
            DigestType::new(ED448.1),
            vec![0; 32],
        );
        let ds = world
            .example
            .sign(vec![record("sub.example", RData::Ds(ds))]);
        world.answer("sub.example", RecordType::DS, ds);
        world.local = Some(name("example"));
        let reply = message(
            "www.sub.example",
            RecordType::A,
            Rcode::NOERROR,
            child.sign(vec![a("www.sub.example")]),
            vec![],
        );
        let (verdict, asked) = world.judge(&reply, Speaker::Resolver);
        assert_eq!(verdict.validation, Validation::Insecure(Unsigned::Operator));
        assert!(asked.contains(&question("sub.example", RecordType::DS)));
    }

    /// A DS set of another class than IN is not the DS set the chase asked for. It takes the path
    /// of a DS set with a usable record: the DNSKEY question, and a DS match that fails closed as
    /// Bogus. Control: the same records of class IN read Insecure with no DNSKEY question.
    #[test]
    fn a_ds_set_of_another_class_takes_the_key_set_path() {
        let mut world = World::new();
        let Record { rdata, ttl, .. } = ds_of(&world, ED448.0, ED448.1);
        let chaos = Record::new(name("example"), Class::CH, ttl, rdata);
        world.answer("example", RecordType::DS, world.root.sign(vec![chaos]));
        let (state, asked) = world.www_state();
        assert_eq!(state, Some(Validation::Bogus(Fault::DnskeyMissing)));
        assert!(asked.contains(&question("example", RecordType::DNSKEY)));
    }

    /// A state proved from the walk's cut lives no longer than the cut keeps its DS evidence, though
    /// the records live an hour. The cut keeps the evidence of `example` for 5 more seconds: a DS
    /// set of Ed448 alone (Insecure), the good DS set (Secure), or the root's NSEC that proves
    /// `example` has no DS (Insecure). Each link ends with the evidence, and no DS question is
    /// asked. Control: the cut keeps the evidence for an hour, and each link ends in an hour.
    #[test]
    fn a_state_from_the_cut_ends_with_its_evidence() {
        let now = Instant::now();
        let cases = [
            ("Ed448 alone", Validation::Insecure(Unsigned::Algorithm)),
            ("the good DS", Validation::Secure),
            ("a denial", Validation::Insecure(Unsigned::Proved)),
        ];
        let mut wrong = Vec::new();
        for held in [Duration::from_secs(5), HOUR] {
            for (case, expected) in cases {
                let world = World::new();
                let signed = |ds: Record<'static>| {
                    let reply = message(
                        "example",
                        RecordType::DS,
                        Rcode::NOERROR,
                        world.root.sign(vec![ds]),
                        vec![],
                    );
                    let set = answer_set(&reply, &name("example"), RecordType::DS).unwrap();
                    Signer::Signed {
                        ds: Known::new(set, now + held, Source::Parent),
                    }
                };
                let signer = match case {
                    "Ed448 alone" => signed(ds_of(&world, ED448.0, ED448.1)),
                    "the good DS" => signed(world.example.ds()),
                    _ => {
                        let nsec = nsec("example", ".", &[RecordType::NS]);
                        let denial = sets_of(&world.root.sign(vec![nsec]));
                        let evidence = Evidence::new(denial, vec![]).unwrap();
                        Signer::Unsigned {
                            evidence: Known::new(evidence, now + held, Source::Parent),
                        }
                    }
                };
                let cuts = Delegations::new(1 << 20);
                let servers =
                    RecordSet::new(vec![record("example", RData::Ns(name("ns1.example")))])
                        .unwrap();
                let address = RecordSet::new(vec![a("ns1.example")]).unwrap();
                let delegation = Delegation::new(
                    name("example"),
                    Known::new(servers, now + HOUR, Source::Parent),
                    vec![Known::new(address, now + HOUR, Source::Additional)],
                )
                .unwrap()
                .with_signer(signer)
                .unwrap();
                assert!(cuts.insert(delegation, &Name::root(), now));
                let reply = www(&world);
                let mut chase =
                    Chase::new(&reply, &reply.questions[0], Speaker::Zone(name("example")));
                let lookup = |_: &Name<'_>| &world.chain;
                let trust = Trust {
                    cuts: Some(&cuts),
                    ..world.trust(&lookup, world.wall)
                };
                let mut asked = Vec::new();
                let ended = world.drive(
                    &mut chase,
                    &trust,
                    now,
                    |_| None,
                    |question| {
                        asked.push(question.clone());
                    },
                );
                let case = format!("{case}, held {held:?}");
                let Chased::Done(verdict) = ended else {
                    panic!("{case}: the chase ended with {ended:?}");
                };
                assert_eq!(verdict.validation, expected, "{case}");
                assert!(
                    !asked.contains(&question("example", RecordType::DS)),
                    "{case}: {asked:?}"
                );
                let ends = world
                    .chain
                    .get(&name("example"), now)
                    .map(|proved| proved.expires_at());
                if ends != Some(now + held) {
                    wrong.push(format!("{case}: ends {:?}", ends.map(|end| end - now)));
                }
            }
        }
        assert!(wrong.is_empty(), "{wrong:#?}");
    }

    /// The check of an unsupported DS set follows the clock where it fails on the times. A
    /// signature that ended an hour ago is Bogus on a checked clock. On a clock nobody confirmed it
    /// is Indeterminate, and the store keeps no link. Neither asks for the DNSKEY set.
    #[test]
    fn an_expired_unsupported_ds_set_follows_the_clock() {
        let serial = SerialTime::from_unix(u64::from(NOW));
        let cases = [
            (
                Wall::Checked(serial),
                Validation::Bogus(Fault::Expired),
                Some(Link::Bogus(Fault::Expired)),
            ),
            (
                Wall::Unconfirmed(serial),
                Validation::Indeterminate(Undecided::Clock),
                None,
            ),
        ];
        for (wall, expected, link) in cases {
            let mut world = World::new();
            world.wall = wall;
            let ds = vec![ds_of(&world, ED448.0, ED448.1)];
            let signed = world.root.sign_within(ds, (NOW - 7_200, NOW - 3_600));
            world.answer("example", RecordType::DS, signed);
            let (state, asked) = world.www_state();
            assert_eq!(state, Some(expected), "{wall:?}");
            assert!(
                !asked.contains(&question("example", RecordType::DNSKEY)),
                "{wall:?}: {asked:?}"
            );
            assert_eq!(world.link_of("example"), link, "{wall:?}");
        }
    }

    /// A DS that names an RSA key of 768 bits makes the zone Bogus with its own fault, so the
    /// Extended DNS Error can name the size. The first version gave `DsMismatch`, which says
    /// nothing of the size. Found by the troubleshooting task.
    #[test]
    fn a_ds_that_names_a_short_rsa_key_is_key_size() {
        use crate::crypto::digest;
        use dns_proto::{Algorithm, Dnskey, DnskeyFlags};

        let mut world = World::new();
        let short = Dnskey::new(
            DnskeyFlags::new(257),
            3,
            Algorithm::RSASHA256,
            [&[3, 1, 0, 1][..], &[0xFF; 96]].concat(),
        );
        let key = record("example", RData::Dnskey(short.clone()));
        let mut data = Vec::new();
        name("example").write_canonical(&mut data);
        key.rdata.write(&mut data);
        let computed = digest(DigestType::SHA256, &data).unwrap();
        let ds = Ds::new(
            short.key_tag(),
            Algorithm::RSASHA256,
            DigestType::SHA256,
            computed.as_ref().to_vec(),
        );
        let signed = world.root.sign(vec![record("example", RData::Ds(ds))]);
        world.answer("example", RecordType::DS, signed);
        world.answer("example", RecordType::DNSKEY, vec![key]);
        let (verdict, _) = world.judge(&www(&world), Speaker::Resolver);
        assert_eq!(verdict.validation, Validation::Bogus(Fault::KeySize(768)));
    }

    /// NXDOMAIN proved by one NSEC that covers the name and the wildcard, with the SOA checked. The
    /// lifetime is the least of the proof's and the RFC 2308 one, 300 seconds.
    #[test]
    fn a_proven_denial_is_secure() {
        let world = World::new();
        // An SOA of a zone further up comes first, and the deepest one is still the one read.
        let mut authority = vec![soa(".")];
        authority.extend(world.example.sign(vec![soa("example")]));
        authority.extend(world.example.sign(vec![nsec(
            "example",
            "www.example",
            &[RecordType::SOA, RecordType::NS, RecordType::DNSKEY],
        )]));
        let denial = message(
            "nx.example",
            RecordType::A,
            Rcode::NXDOMAIN,
            vec![],
            authority,
        );
        let (verdict, _) = world.judge(&denial, Speaker::Zone(name("example")));
        assert_eq!(verdict.validation, Validation::Secure);
        assert_eq!(verdict.sets[0].rtype, None, "the whole name");
        assert_eq!(verdict.sets[0].ttl, Ttl::new(300));

        // The same denial with no NSEC proves nothing.
        let bare = message(
            "nx.example",
            RecordType::A,
            Rcode::NXDOMAIN,
            vec![],
            world.example.sign(vec![soa("example")]),
        );
        let (verdict, _) = world.judge(&bare, Speaker::Zone(name("example")));
        assert_eq!(verdict.validation, Validation::Bogus(Fault::NsecMissing));
    }

    /// Each proof checked against a zone's keys counts once, by its records and its outcome. A cut
    /// that the records do not prove counts only the second claim, the one that decides.
    #[test]
    fn a_checked_proof_counts_by_its_records_and_outcome() {
        let recorder = metrics_exporter_prometheus::PrometheusBuilder::new().build_recorder();
        let handle = recorder.handle();
        let count = |record: &str, outcome: &str| {
            let labels = format!("{{record=\"{record}\",outcome=\"{outcome}\"}}");
            handle
                .render()
                .lines()
                .find_map(|line| {
                    line.strip_prefix(&format!("{}{labels} ", telemetry::DNSSEC_PROOFS))
                })
                .map_or(0, |value| value.parse::<u64>().unwrap())
        };
        metrics::with_local_recorder(&recorder, || {
            let mut world = World::new();
            let mut authority = world.example.sign(vec![soa("example")]);
            authority.extend(world.example.sign(vec![nsec(
                "example",
                "www.example",
                &[RecordType::SOA, RecordType::NS, RecordType::DNSKEY],
            )]));
            let denial = message(
                "nx.example",
                RecordType::A,
                Rcode::NXDOMAIN,
                vec![],
                authority,
            );
            world.judge(&denial, Speaker::Zone(name("example")));
            assert_eq!(count("nsec", "proven"), 1);

            let bare = message(
                "nx.example",
                RecordType::A,
                Rcode::NXDOMAIN,
                vec![],
                world.example.sign(vec![soa("example")]),
            );
            world.judge(&bare, Speaker::Zone(name("example")));
            assert_eq!(count("none", "missing"), 1);

            // The NXDOMAIN of RFC 5155 appendix B.1, with the opt-out flag on its records.
            let mut authority = world.example.sign(vec![soa("example")]);
            for (owner, next, types) in [
                (
                    "0p9mhaveqvm6t7vbl5lop2u3t2rp3tom",
                    "2t7b4g4vsa5smi47k61mv5bv1a22bojr",
                    &[RecordType::SOA, RecordType::NS, RecordType::DNSKEY][..],
                ),
                (
                    "35mthgpgcu1qg68fab165klnsnk3dpvl",
                    "b4um86eghhds6nea196smvmlo4ors995",
                    &[RecordType::NS, RecordType::DS][..],
                ),
                (
                    "b4um86eghhds6nea196smvmlo4ors995",
                    "gjeqe526plbf1g8mklp59enfd789njgi",
                    &[RecordType::MX][..],
                ),
            ] {
                authority.extend(world.example.sign(vec![nsec3(1, owner, next, types)]));
            }
            let opt_out = message(
                "a.c.x.w.example",
                RecordType::A,
                Rcode::NXDOMAIN,
                vec![],
                authority,
            );
            world.judge(&opt_out, Speaker::Zone(name("example")));
            assert_eq!(count("nsec3", "opt_out"), 1);

            // `sub.example` is no cut. The NSEC there proves no unsigned cut, and it proves that
            // the name holds no DS.
            let proof =
                world
                    .example
                    .sign(vec![nsec("sub.example", "www.example", &[RecordType::A])]);
            world.reply(
                "sub.example",
                RecordType::DS,
                message("sub.example", RecordType::DS, Rcode::NOERROR, vec![], proof),
            );
            world.reply(
                "x.sub.example",
                RecordType::SOA,
                message(
                    "x.sub.example",
                    RecordType::SOA,
                    Rcode::NOERROR,
                    vec![],
                    vec![soa("sub.example")],
                ),
            );
            let unsigned = message(
                "x.sub.example",
                RecordType::A,
                Rcode::NOERROR,
                vec![a("x.sub.example")],
                vec![],
            );
            world.judge(&unsigned, Speaker::Resolver);
            assert_eq!(count("nsec", "proven"), 2, "the second claim decides");
            let text = handle.render();
            let series = text
                .lines()
                .filter(|line| line.starts_with(telemetry::DNSSEC_PROOFS))
                .count();
            assert_eq!(
                series, 3,
                "the first claim of the cut is not counted: {text}"
            );
        });
    }

    /// A proven denial gives the span store the sets its proof used, its zone and its SOA. An
    /// NSEC the proof did not use stays out. Under a clock the gate does not trust, and for a
    /// denial that proves nothing, the store gets nothing.
    #[test]
    fn a_proven_denial_gives_its_spans_under_a_trusted_clock() {
        let mut world = World::new();
        let mut authority = world.example.sign(vec![soa("example")]);
        authority.extend(world.example.sign(vec![nsec(
            "example",
            "www.example",
            &[RecordType::SOA, RecordType::NS, RecordType::DNSKEY],
        )]));
        authority.extend(
            world
                .example
                .sign(vec![nsec("zz.example", "example", &[RecordType::A])]),
        );
        let denial = message(
            "nx.example",
            RecordType::A,
            Rcode::NXDOMAIN,
            vec![],
            authority,
        );
        let (verdict, _) = world.judge(&denial, Speaker::Zone(name("example")));
        assert_eq!(verdict.validation, Validation::Secure);
        let spans = verdict.sets[0]
            .spans
            .as_deref()
            .expect("the sets of the proof");
        assert_eq!(spans.apex, name("example"));
        let owners: Vec<&Name<'_>> = spans.sets.iter().map(|set| set.name()).collect();
        assert_eq!(owners, [&name("example")], "only the set the proof used");
        assert!(spans.sets.iter().all(|set| !set.signatures().is_empty()));
        let soa_owner = spans.soa.as_ref().map(|soa| soa.name());
        assert_eq!(soa_owner, Some(&name("example")));
        assert_eq!(spans.wall, NOW);

        world.wall = Wall::Unconfirmed(SerialTime::from_unix(u64::from(NOW)));
        let (verdict, _) = world.judge(&denial, Speaker::Zone(name("example")));
        assert_eq!(verdict.validation, Validation::Secure);
        assert_eq!(verdict.sets[0].spans, None, "an unconfirmed clock");

        // A checked time that is not the one `system_time` reads gives no seconds to trust.
        world.wall = Wall::Checked(SerialTime::from_unix(u64::from(NOW) + 1));
        let (verdict, _) = world.judge(&denial, Speaker::Zone(name("example")));
        assert_eq!(verdict.validation, Validation::Secure);
        assert_eq!(verdict.sets[0].spans, None, "two clocks that disagree");

        world.wall = Wall::Checked(SerialTime::from_unix(u64::from(NOW)));
        let mut unproven = denial;
        unproven.authorities.retain(|record| record.name != name("example")
            || record.record_type() == RecordType::SOA
            || matches!(&record.rdata, RData::Rrsig(rrsig) if rrsig.type_covered() == RecordType::SOA));
        let (verdict, _) = world.judge(&unproven, Speaker::Zone(name("example")));
        assert_eq!(verdict.validation, Validation::Bogus(Fault::NsecMissing));
        assert_eq!(verdict.sets[0].spans, None, "a proof that failed");
    }

    /// The NXDOMAIN of RFC 5155 appendix B.1, with NSEC3 records that live 60 seconds, less than
    /// the 300 of the SOA. The denial lives 60 seconds with opt-out and without it.
    #[test]
    fn an_opt_out_denial_lives_as_long_as_its_proof() {
        let world = World::new();
        for (flags, state) in [
            (1, Validation::Insecure(Unsigned::OptOut)),
            (0, Validation::Secure),
        ] {
            let mut authority = world.example.sign(vec![soa("example")]);
            for (owner, next, types) in [
                (
                    "0p9mhaveqvm6t7vbl5lop2u3t2rp3tom",
                    "2t7b4g4vsa5smi47k61mv5bv1a22bojr",
                    &[RecordType::SOA, RecordType::NS, RecordType::DNSKEY][..],
                ),
                (
                    "35mthgpgcu1qg68fab165klnsnk3dpvl",
                    "b4um86eghhds6nea196smvmlo4ors995",
                    &[RecordType::NS, RecordType::DS][..],
                ),
                (
                    "b4um86eghhds6nea196smvmlo4ors995",
                    "gjeqe526plbf1g8mklp59enfd789njgi",
                    &[RecordType::MX][..],
                ),
            ] {
                authority.extend(world.example.sign(vec![nsec3(flags, owner, next, types)]));
            }
            let denial = message(
                "a.c.x.w.example",
                RecordType::A,
                Rcode::NXDOMAIN,
                vec![],
                authority,
            );
            let (verdict, _) = world.judge(&denial, Speaker::Zone(name("example")));
            assert_eq!(verdict.validation, state, "flags {flags}");
            assert_eq!(verdict.sets[0].rtype, None, "the whole name");
            assert_eq!(verdict.sets[0].ttl, Ttl::new(60), "flags {flags}");
            // The three records of the proof go to the span store with the flag they carry, so an
            // opt-out cover there answers no name.
            let spans = verdict.sets[0].spans.as_deref().expect("flags {flags}");
            assert_eq!(spans.sets.len(), 3, "flags {flags}");
            let flagged = spans.sets.iter().all(|set| {
                matches!(set.rdata().first(), Some(RData::Nsec3(record)) if record.opt_out() == (flags == 1))
            });
            assert!(flagged, "flags {flags}");

            // An SOA that its signature does not cover makes the denial Bogus, opt-out or not.
            let mut changed = denial;
            if let RData::Soa(data) = &mut changed.authorities[0].rdata {
                data.serial = dns_proto::Serial::new(2);
            }
            let (verdict, _) = world.judge(&changed, Speaker::Zone(name("example")));
            assert_eq!(
                verdict.validation,
                Validation::Bogus(Fault::Signature),
                "flags {flags}"
            );
        }
    }

    /// A wildcard set that two zones signed, with no proof, counts one missing proof. The root signs
    /// first, so the second signer needs a question after the first judged its proof, and the
    /// chase goes on. The proof counts when the set is stored, and only the proof that decides.
    #[test]
    fn a_wildcard_proof_counts_once_for_its_set() {
        let recorder = metrics_exporter_prometheus::PrometheusBuilder::new().build_recorder();
        let handle = recorder.handle();
        metrics::with_local_recorder(&recorder, || {
            let world = World::new();
            let mut signed = world.root.sign(vec![a("*.example")]);
            signed.extend(
                world
                    .example
                    .sign(vec![a("*.example")])
                    .into_iter()
                    .filter(|record| record.record_type() == RecordType::RRSIG),
            );
            let expanded = signed
                .into_iter()
                .map(|mut record| {
                    record.name = name("www2.example");
                    record
                })
                .collect();
            let bare = message(
                "www2.example",
                RecordType::A,
                Rcode::NOERROR,
                expanded,
                vec![],
            );
            let (verdict, _) = world.judge(&bare, Speaker::Resolver);
            assert_eq!(verdict.validation, Validation::Bogus(Fault::NsecMissing));
            let rendered = handle.render();
            let proofs: Vec<&str> = rendered
                .lines()
                .filter(|line| line.starts_with(telemetry::DNSSEC_PROOFS))
                .collect();
            assert_eq!(
                proofs,
                [format!(
                    "{}{{record=\"none\",outcome=\"missing\"}} 1",
                    telemetry::DNSSEC_PROOFS
                )]
            );
        });
    }

    /// A wildcard answer is Secure only with the proof that no closer name exists.
    #[test]
    fn a_wildcard_answer_needs_its_proof() {
        let world = World::new();
        let expanded: Vec<Record<'static>> = world
            .example
            .sign(vec![a("*.example")])
            .into_iter()
            .map(|mut record| {
                record.name = name("www2.example");
                record
            })
            .collect();
        let bare = message(
            "www2.example",
            RecordType::A,
            Rcode::NOERROR,
            expanded.clone(),
            vec![],
        );
        let (verdict, _) = world.judge(&bare, Speaker::Zone(name("example")));
        assert_eq!(verdict.validation, Validation::Bogus(Fault::NsecMissing));

        let proof = world
            .example
            .sign(vec![nsec("www.example", "example", &[RecordType::A])]);
        let proved = message(
            "www2.example",
            RecordType::A,
            Rcode::NOERROR,
            expanded,
            proof,
        );
        let (verdict, _) = world.judge(&proved, Speaker::Zone(name("example")));
        assert_eq!(verdict.validation, Validation::Secure);
        // The set carries the NSEC set that proved it, for a client with DO.
        let proof = &verdict.sets[0].proof;
        assert_eq!(proof.sets().len(), 1);
        assert_eq!(proof.sets()[0].name(), &name("www.example"));
        assert_eq!(proof.sets()[0].signatures().len(), 1);
    }

    /// The wildcard answer of RFC 5155 appendix B.4: a.z.w.example from *.w.example. An opt-out
    /// record covers the next closer name, so the answer is Insecure. It lives 60 seconds, as its
    /// proof does, and not the 3600 of its A record.
    #[test]
    fn an_opt_out_wildcard_answer_lives_as_long_as_its_proof() {
        let world = World::new();
        let expanded: Vec<Record<'static>> = world
            .example
            .sign(vec![a("*.w.example")])
            .into_iter()
            .map(|mut record| {
                record.name = name("a.z.w.example");
                record
            })
            .collect();
        let proof = world.example.sign(vec![nsec3(
            1,
            "q04jkcevqvmu85r014c7dkba38o0ji5r",
            "r53bq7cc2uvmubfu5ocmm6pers9tk9en",
            &[RecordType::A],
        )]);
        let reply = message(
            "a.z.w.example",
            RecordType::A,
            Rcode::NOERROR,
            expanded,
            proof,
        );
        let (verdict, _) = world.judge(&reply, Speaker::Zone(name("example")));
        assert_eq!(verdict.validation, Validation::Insecure(Unsigned::OptOut));
        assert_eq!(verdict.sets.len(), 1);
        assert_eq!(verdict.sets[0].ttl, Ttl::new(60));
        assert_eq!(verdict.sets[0].proof.sets().len(), 1);
    }

    /// A CNAME that a signed DNAME made carries no signature, and takes the DNAME's state.
    #[test]
    fn a_synthesized_alias_takes_the_state_of_its_dname() {
        let world = World::new();
        let mut answers = world
            .example
            .sign(vec![dname("d.example", "other.example")]);
        answers.push(record("x.d.example", RData::Cname(name("x.other.example"))));
        answers.extend(world.example.sign(vec![a("x.other.example")]));
        let reply = message(
            "x.d.example",
            RecordType::A,
            Rcode::NOERROR,
            answers,
            vec![],
        );
        let (verdict, _) = world.judge(&reply, Speaker::Zone(name("example")));
        assert_eq!(verdict.validation, Validation::Secure);
        assert_eq!(verdict.sets.len(), 3);
    }

    /// A signed DNAME with no CNAME beside it leads to its target, where the answer is (RFC 6672
    /// section 5.3.1). So the reply is Secure, and no denial is added at the asked name. The first
    /// reader of the chain followed only a CNAME. Found by review.
    #[test]
    fn a_dname_without_its_cname_leads_to_the_answer() {
        let world = World::new();
        let mut answers = world
            .example
            .sign(vec![dname("d.example", "other.example")]);
        answers.extend(world.example.sign(vec![a("x.other.example")]));
        let reply = message(
            "x.d.example",
            RecordType::A,
            Rcode::NOERROR,
            answers,
            vec![],
        );
        let (verdict, _) = world.judge(&reply, Speaker::Zone(name("example")));
        assert_eq!(verdict.validation, Validation::Secure);
        let judged: Vec<_> = verdict
            .sets
            .iter()
            .map(|judged| (judged.owner.clone(), judged.rtype))
            .collect();
        assert_eq!(
            judged,
            [
                (name("d.example"), Some(RecordType::DNAME)),
                (name("x.other.example"), Some(RecordType::A)),
            ]
        );
    }

    /// A set of another class is not judged. Here an unsigned CHAOS record sits beside a signed
    /// answer in class IN, and the answer stays Secure. Judging it made the answer Bogus. Found by
    /// review.
    #[test]
    fn a_set_of_another_class_is_not_judged() {
        let world = World::new();
        let mut answers = world.example.sign(vec![a("www.example")]);
        answers.push(Record::new(
            name("www.example"),
            Class::CH,
            Ttl::new(3_600).unwrap(),
            RData::A([192, 0, 2, 9].into()),
        ));
        let reply = message(
            "www.example",
            RecordType::A,
            Rcode::NOERROR,
            answers,
            vec![],
        );
        let (verdict, _) = world.judge(&reply, Speaker::Zone(name("example")));
        assert_eq!(verdict.validation, Validation::Secure);
        let judged: Vec<_> = verdict.sets.iter().map(|judged| judged.class).collect();
        assert_eq!(judged, [Class::IN]);
    }

    /// The aliases of a restart are judged as sets alone: no denial is added for the name they
    /// lead to.
    #[test]
    fn the_aliases_of_a_restart_add_no_denial() {
        let world = World::new();
        let records = world.example.sign(vec![record(
            "www.example",
            RData::Cname(name("www.elsewhere")),
        )]);
        let mut chase = Chase::sets(
            &records,
            Evidence::default(),
            Speaker::Zone(name("example")),
        );
        let Chased::Done(verdict) = world.run(&mut chase, None).0 else {
            panic!("the chase ends")
        };
        assert_eq!(verdict.sets.len(), 1);
        assert_eq!(verdict.validation, Validation::Secure);
    }

    /// An RRSIG question judges nothing, and its answer stays `Unchecked`.
    #[test]
    fn an_rrsig_question_judges_nothing() {
        let world = World::new();
        let answers = world.example.sign(vec![a("www.example")]);
        let reply = message(
            "www.example",
            RecordType::RRSIG,
            Rcode::NOERROR,
            answers,
            vec![],
        );
        let (verdict, asked) = world.judge(&reply, Speaker::Resolver);
        assert_eq!(verdict.validation, Validation::Unchecked);
        assert!(verdict.sets.is_empty() && asked.is_empty());
    }

    /// A chain question with no reply, or a failure code, makes the chase unresolvable.
    #[test]
    fn no_reply_is_unresolvable() {
        let mut world = World::new();
        world.replies.remove(&(name("example"), RecordType::DS));
        let reply = www(&world);
        let mut chase = Chase::new(&reply, &reply.questions[0], Speaker::Resolver);
        assert_eq!(world.run(&mut chase, None).0, Chased::Unresolvable);

        let failed = message("example", RecordType::DS, Rcode::SERVFAIL, vec![], vec![]);
        world.reply("example", RecordType::DS, failed);
        let mut chase = Chase::new(&reply, &reply.questions[0], Speaker::Resolver);
        assert_eq!(world.run(&mut chase, None).0, Chased::Unresolvable);
    }

    /// A chain that needs more than 24 questions is unresolvable after the 24th, and a question
    /// asked again before its reply counts once.
    #[test]
    fn the_question_budget_holds() {
        let mut world = World::new();
        world.fallback = Some(message(".", RecordType::DS, Rcode::NOERROR, vec![], vec![]));
        let deep: Vec<String> = (0..30).map(|n| format!("l{n}")).collect();
        let zone = format!("{}.example", deep.join("."));
        let owner = format!("www.{zone}");
        let unsigned = message(
            &owner,
            RecordType::A,
            Rcode::NOERROR,
            vec![a(&owner)],
            vec![],
        );
        let mut chase = Chase::new(
            &unsigned,
            &unsigned.questions[0],
            Speaker::Zone(name(&zone)),
        );
        let (end, asked) = world.run(&mut chase, None);
        assert_eq!(end, Chased::Unresolvable);
        assert_eq!(asked.len(), MOST_QUESTIONS);

        let reply = www(&world);
        let mut chase = Chase::new(&reply, &reply.questions[0], Speaker::Resolver);
        let lookup = |_: &Name<'_>| &world.chain;
        let trust = Trust {
            anchors: &world.anchors,
            chains: &lookup,
            cuts: None,
            wall: world.wall,
            negative: &world.negative,
            system_time: UNIX_EPOCH + Duration::from_secs(u64::from(NOW)),
            support: Support::default(),
            failure_ttl: Duration::from_secs(60),
            seen: None,
        };
        let now = Instant::now();
        let first = chase.next(&trust, now);
        assert_eq!(
            first,
            chase.next(&trust, now),
            "asked again, the same question"
        );
        assert_eq!(chase.asked, 1);
    }

    /// A chase that takes the count of an earlier one asks only what is left of the one budget, and
    /// gives back the count it reached.
    #[test]
    fn a_chase_spends_what_is_left_of_the_count() {
        let mut world = World::new();
        world.fallback = Some(message(".", RecordType::DS, Rcode::NOERROR, vec![], vec![]));
        let deep: Vec<String> = (0..30).map(|n| format!("l{n}")).collect();
        let zone = format!("{}.example", deep.join("."));
        let owner = format!("www.{zone}");
        let unsigned = message(
            &owner,
            RecordType::A,
            Rcode::NOERROR,
            vec![a(&owner)],
            vec![],
        );
        let mut chase = Chase::new(
            &unsigned,
            &unsigned.questions[0],
            Speaker::Zone(name(&zone)),
        )
        .with_asked(MOST_QUESTIONS - 3);
        let (end, asked) = world.run(&mut chase, None);
        assert_eq!(end, Chased::Unresolvable);
        assert_eq!(asked.len(), 3);
        assert_eq!(chase.asked(), MOST_QUESTIONS);
        let spent = Chase::new(&unsigned, &unsigned.questions[0], Speaker::Resolver)
            .with_asked(MOST_QUESTIONS + 5);
        assert_eq!(spent.asked(), MOST_QUESTIONS);
        // A share that a chase spent from reads as reduced, by its count or by its budget.
        assert!(!Share::default().is_reduced());
        let counted = Share {
            asked: 1,
            ..Share::default()
        };
        assert!(counted.is_reduced());
        let budgeted = Share {
            budget: CryptoBudget::spent(),
            ..Share::default()
        };
        assert!(budgeted.is_reduced());
    }

    /// DS evidence on the walk's cut that fails its check is dropped from the store, and the
    /// parent is asked. The real DS set then proves the zone.
    #[test]
    fn a_forged_cut_is_dropped_and_the_parent_asked() {
        let world = World::new();
        let now = Instant::now();
        let cuts = Delegations::new(1 << 20);
        let servers =
            RecordSet::new(vec![record("example", RData::Ns(name("ns1.example")))]).unwrap();
        let address = RecordSet::new(vec![a("ns1.example")]).unwrap();
        let forged = RecordSet::new(vec![Signed::new("example").ds()]).unwrap();
        let delegation = Delegation::new(
            name("example"),
            Known::new(servers, now + HOUR, Source::Parent),
            vec![Known::new(address, now + HOUR, Source::Additional)],
        )
        .unwrap()
        .with_signer(Signer::Signed {
            ds: Known::new(forged, now + HOUR, Source::Parent),
        })
        .unwrap();
        assert!(cuts.insert(delegation, &Name::root(), now));

        let reply = www(&world);
        let mut chase = Chase::new(&reply, &reply.questions[0], Speaker::Zone(name("example")));
        let (end, asked) = world.run(&mut chase, Some(&cuts));
        let Chased::Done(verdict) = end else {
            panic!("{end:?}")
        };
        assert_eq!(verdict.validation, Validation::Secure);
        assert!(asked.contains(&question("example", RecordType::DS)));
        let held = cuts.closest(&name("example"), RecordType::NS, now).unwrap();
        assert_eq!(held.signer(), &Signer::Unknown);
    }

    /// Only the evidence that failed is forgotten, so a chase that read an older copy does not drop
    /// newer evidence.
    #[test]
    fn only_the_failed_evidence_is_forgotten() {
        let world = World::new();
        let now = Instant::now();
        let cuts = Delegations::new(1 << 20);
        let servers =
            RecordSet::new(vec![record("example", RData::Ns(name("ns1.example")))]).unwrap();
        let address = RecordSet::new(vec![a("ns1.example")]).unwrap();
        let ds = RecordSet::new(vec![world.example.ds()]).unwrap();
        let signer = Signer::Signed {
            ds: Known::new(ds, now + HOUR, Source::Parent),
        };
        let delegation = Delegation::new(
            name("example"),
            Known::new(servers, now + HOUR, Source::Parent),
            vec![Known::new(address, now + HOUR, Source::Additional)],
        )
        .unwrap()
        .with_signer(signer.clone())
        .unwrap();
        assert!(cuts.insert(delegation, &Name::root(), now));
        let older = Signer::Signed {
            ds: Known::new(
                RecordSet::new(vec![Signed::new("example").ds()]).unwrap(),
                now + HOUR,
                Source::Parent,
            ),
        };
        cuts.forget_signer(&name("example"), &older);
        let held = cuts.closest(&name("example"), RecordType::NS, now).unwrap();
        assert_eq!(held.signer(), &signer);
    }

    /// An ANY question stops at a CNAME, so the CNAME alone answers it and no denial is added.
    #[test]
    fn an_any_question_stops_at_a_cname() {
        let world = World::new();
        let answers = world.example.sign(vec![record(
            "alias.example",
            RData::Cname(name("www.example")),
        )]);
        let reply = message(
            "alias.example",
            RecordType::ANY,
            Rcode::NOERROR,
            answers,
            vec![],
        );
        let (verdict, _) = world.judge(&reply, Speaker::Zone(name("example")));
        assert_eq!(verdict.sets.len(), 1);
        assert_eq!(verdict.validation, Validation::Secure);
    }

    /// An ANY question below a DNAME goes on to the target, because the CNAME the DNAME implies is
    /// not an alias the question stops at (RFC 6672 section 3.2). The target holds nothing here,
    /// so the reply is a denial of the target, which no NSEC proves. The first version let the
    /// implied CNAME answer the question, and judged the reply Secure. Found by review.
    #[test]
    fn an_any_question_below_a_dname_is_a_denial_of_the_target() {
        let mut world = World::new();
        let apex = message(
            "x.other.example",
            RecordType::SOA,
            Rcode::NOERROR,
            vec![],
            vec![soa("example")],
        );
        world.reply("x.other.example", RecordType::SOA, apex);
        let mut answers = world
            .example
            .sign(vec![dname("d.example", "other.example")]);
        answers.push(record("x.d.example", RData::Cname(name("x.other.example"))));
        let reply = message(
            "x.d.example",
            RecordType::ANY,
            Rcode::NOERROR,
            answers,
            vec![],
        );
        let (verdict, _) = world.judge(&reply, Speaker::Zone(name("example")));
        let denied: Vec<_> = verdict
            .sets
            .iter()
            .filter(|judged| judged.rtype == Some(RecordType::ANY))
            .map(|judged| judged.owner.clone())
            .collect();
        assert_eq!(denied, [name("x.other.example")]);
        assert_eq!(verdict.validation, Validation::Bogus(Fault::NsecMissing));
    }

    /// Two aliases of one name with two targets fork the chain, and the denial is about the name
    /// that forks, in both orders. The first version followed the first alias in the section, so
    /// one order was a Secure answer and the other a denial of the second target.
    #[test]
    fn two_aliases_of_one_name_are_a_denial_at_the_fork_in_both_orders() {
        let mut world = World::new();
        let apex = message(
            "www.example",
            RecordType::SOA,
            Rcode::NOERROR,
            vec![],
            vec![soa("example")],
        );
        world.reply("www.example", RecordType::SOA, apex);
        let aliases = world.example.sign(vec![
            record("www.example", RData::Cname(name("a.example"))),
            record("www.example", RData::Cname(name("b.example"))),
        ]);
        let address = world.example.sign(vec![a("a.example")]);
        let mut swapped = aliases.clone();
        swapped.swap(0, 1);
        for order in [aliases, swapped] {
            let mut answers = order;
            answers.extend(address.clone());
            let reply = message(
                "www.example",
                RecordType::A,
                Rcode::NOERROR,
                answers,
                vec![],
            );
            let (verdict, _) = world.judge(&reply, Speaker::Zone(name("example")));
            let denied: Vec<_> = verdict
                .sets
                .iter()
                .filter(|judged| {
                    judged.rtype == Some(RecordType::A) && judged.owner != name("a.example")
                })
                .map(|judged| judged.owner.clone())
                .collect();
            assert_eq!(denied, [name("www.example")]);
            assert_eq!(verdict.validation, Validation::Bogus(Fault::NsecMissing));
        }
    }

    /// A set of the type at another name answers nothing, so the reply is judged as a denial too.
    #[test]
    fn a_set_at_another_name_answers_nothing() {
        let mut world = World::new();
        let apex = message(
            "www.example",
            RecordType::SOA,
            Rcode::NOERROR,
            vec![],
            vec![soa("example")],
        );
        world.reply("www.example", RecordType::SOA, apex);
        let answers = world.example.sign(vec![a("other.example")]);
        let reply = message(
            "www.example",
            RecordType::A,
            Rcode::NOERROR,
            answers,
            vec![],
        );
        let (verdict, _) = world.judge(&reply, Speaker::Zone(name("example")));
        assert_eq!(verdict.sets.len(), 2);
        assert_eq!(verdict.validation, Validation::Bogus(Fault::NsecMissing));
    }

    /// A DS set signed by a zone above a cut the store knows is that cut's zone's data, and a
    /// signature over it from further up is a replay.
    #[test]
    fn a_ds_signed_across_a_known_cut_is_bogus() {
        let mut world = World::new();
        let deep = Signed::new("x.sub.example");
        let replayed = world.example.sign(vec![deep.ds()]);
        world.answer("x.sub.example", RecordType::DS, replayed);
        world.answer("x.sub.example", RecordType::DNSKEY, deep.key_set());
        let now = Instant::now();
        let cuts = Delegations::new(1 << 20);
        let servers = RecordSet::new(vec![record(
            "sub.example",
            RData::Ns(name("ns1.sub.example")),
        )])
        .unwrap();
        let address = RecordSet::new(vec![a("ns1.sub.example")]).unwrap();
        let delegation = Delegation::new(
            name("sub.example"),
            Known::new(servers, now + HOUR, Source::Parent),
            vec![Known::new(address, now + HOUR, Source::Additional)],
        )
        .unwrap();
        assert!(cuts.insert(delegation, &name("example"), now));

        let reply = message(
            "www.x.sub.example",
            RecordType::A,
            Rcode::NOERROR,
            deep.sign(vec![a("www.x.sub.example")]),
            vec![],
        );
        let mut chase = Chase::new(
            &reply,
            &reply.questions[0],
            Speaker::Zone(name("x.sub.example")),
        );
        let Chased::Done(verdict) = world.run(&mut chase, Some(&cuts)).0 else {
            panic!("the chase ends")
        };
        assert_eq!(verdict.validation, Validation::Bogus(Fault::SignerOutside));
    }

    /// A reply to `example DS` that strips the DS set and keeps the root's NSEC of `example`, with
    /// NS and DS set, proves no unsigned cut: the NSEC says the DS set exists. Nor does it prove
    /// that `example` holds no DS. So the zone is Bogus, never Insecure.
    #[test]
    fn a_stripped_ds_beside_its_nsec_is_bogus() {
        let mut world = World::new();
        let mut authority = world.root.sign(vec![soa(".")]);
        authority.extend(world.root.sign(vec![nsec(
            "example",
            ".",
            &[RecordType::NS, RecordType::DS],
        )]));
        world.reply(
            "example",
            RecordType::DS,
            message("example", RecordType::DS, Rcode::NOERROR, vec![], authority),
        );
        let (verdict, _) = world.judge(&www(&world), Speaker::Resolver);
        assert_eq!(verdict.validation, Validation::Bogus(Fault::NsecMissing));
    }

    /// The hash of `owner` in the parameters of [`nsec3_at`], in base32hex.
    fn hashed(owner: &str) -> String {
        const DIGITS: &[u8; 32] = b"0123456789abcdefghijklmnopqrstuv";
        let hash = crate::nsec3::nsec3_hash(&name(owner), &[0xAA, 0xBB, 0xCC, 0xDD], 12).unwrap();
        let (mut out, mut buffer, mut bits) = (String::new(), 0u32, 0u32);
        for byte in hash {
            buffer = (buffer << 8) | u32::from(byte);
            bits += 8;
            while bits >= 5 {
                bits -= 5;
                out.push(char::from(DIGITS[((buffer >> bits) & 31) as usize]));
            }
        }
        out
    }

    /// A chase that does not know the cut `sub.example`, a signed delegation of `example`, asks for
    /// the DS of `a.sub.example`. The reply replays the opt-out NSEC3 chain of `example`, whose
    /// record of `sub.example` has NS and DS set, and whose other span covers `a.sub.example`. The
    /// closest encloser is then the parent side of a cut, which proves nothing below it (RFC 6840
    /// section 4.1). So the zone is Bogus, not Insecure by opt-out.
    #[test]
    fn a_denial_replayed_across_a_cut_the_chase_does_not_know_is_bogus() {
        let mut world = World::new();
        let deep = Signed::new("a.sub.example");
        let mut links = [
            (
                hashed("example"),
                vec![RecordType::SOA, RecordType::NS, RecordType::DNSKEY],
            ),
            (hashed("sub.example"), vec![RecordType::NS, RecordType::DS]),
        ];
        links.sort_by(|one, other| one.0.cmp(&other.0));
        let mut authority = world.example.sign(vec![soa("example")]);
        for (at, (owner, types)) in links.iter().enumerate() {
            let next = &links[(at + 1) % links.len()].0;
            authority.extend(world.example.sign(vec![nsec3(1, owner, next, types)]));
        }
        world.reply(
            "a.sub.example",
            RecordType::DS,
            message(
                "a.sub.example",
                RecordType::DS,
                Rcode::NOERROR,
                vec![],
                authority,
            ),
        );
        world.answer("a.sub.example", RecordType::DNSKEY, deep.key_set());
        let reply = message(
            "www.a.sub.example",
            RecordType::A,
            Rcode::NOERROR,
            deep.sign(vec![a("www.a.sub.example")]),
            vec![],
        );
        let (verdict, _) = world.judge(&reply, Speaker::Resolver);
        assert_eq!(verdict.validation, Validation::Bogus(Fault::NsecMissing));
    }

    /// A parent whose NSEC3 records take more than 150 iterations makes its child Insecure with
    /// the reason of the iterations, once one such record passed its signature (RFC 9276 section
    /// 3.2). No hash runs. The same record with no signature, or with a byte changed under its
    /// signature, is Bogus: a reply cannot make a signed zone Insecure with a record of its own.
    #[test]
    fn a_parent_of_too_many_iterations_makes_the_child_insecure() {
        let heavy = |next: &str| {
            nsec3_of(
                "example",
                0,
                200,
                "0P9MHAVEQVM6T7VBL5LOP2U3T2RP3TOM",
                next,
                &[RecordType::SOA, RecordType::NS, RecordType::DNSKEY],
            )
        };
        for case in ["signed", "no signature", "a changed byte"] {
            let mut world = World::new();
            let mut authority = world.example.sign(vec![soa("example")]);
            match case {
                "signed" => authority.extend(
                    world
                        .example
                        .sign(vec![heavy("0P9MHAVEQVM6T7VBL5LOP2U3T2RP3TON")]),
                ),
                "no signature" => authority.push(heavy("0P9MHAVEQVM6T7VBL5LOP2U3T2RP3TON")),
                _ => {
                    let mut signed = world
                        .example
                        .sign(vec![heavy("0P9MHAVEQVM6T7VBL5LOP2U3T2RP3TON")]);
                    // The next hash ends in O, not N, under the signature over N.
                    signed[0] = heavy("0P9MHAVEQVM6T7VBL5LOP2U3T2RP3TOO");
                    authority.extend(signed);
                }
            }
            world.reply(
                "leaf.example",
                RecordType::DS,
                message(
                    "leaf.example",
                    RecordType::DS,
                    Rcode::NOERROR,
                    vec![],
                    authority,
                ),
            );
            world.reply(
                "www.leaf.example",
                RecordType::SOA,
                message(
                    "www.leaf.example",
                    RecordType::SOA,
                    Rcode::NOERROR,
                    vec![],
                    vec![soa("leaf.example")],
                ),
            );
            let unsigned = message(
                "www.leaf.example",
                RecordType::A,
                Rcode::NOERROR,
                vec![a("www.leaf.example")],
                vec![],
            );
            let mut chase = Chase::new(&unsigned, &unsigned.questions[0], Speaker::Resolver);
            let (Chased::Done(verdict), _) = world.run(&mut chase, None) else {
                panic!("{case}: the chase ends");
            };
            match case {
                "signed" => {
                    assert_eq!(
                        verdict.validation,
                        Validation::Insecure(Unsigned::Iterations)
                    );
                    assert_eq!(chase.budget.hashes(), 0, "no hash runs");
                }
                _ => assert!(
                    matches!(verdict.validation, Validation::Bogus(_)),
                    "{case}: {:?}",
                    verdict.validation
                ),
            }
        }
    }

    /// A spent crypto budget is this resolution's, so the store keeps no link of it.
    #[test]
    fn a_spent_budget_leaves_no_link() {
        let world = World::new();
        let limits = crate::signature::CryptoLimits {
            calls: 2,
            ..crate::signature::CryptoLimits::default()
        };
        let reply = www(&world);
        let mut chase = Chase::new(&reply, &reply.questions[0], Speaker::Resolver)
            .with_budget(CryptoBudget::new(limits));
        let Chased::Done(verdict) = world.run(&mut chase, None).0 else {
            panic!("the chase ends")
        };
        assert_eq!(
            verdict.validation,
            Validation::Bogus(Fault::Budget(tadoru_core::CryptoLimit::Calls))
        );
        assert!(world.chain.get(&name("example"), Instant::now()).is_none());
    }

    /// A step runs on a thread of the blocking pool, not on the worker that waits for it, and the
    /// chase comes back with what the step did to it.
    #[tokio::test(flavor = "current_thread")]
    async fn a_step_runs_off_the_worker() {
        let worker = std::thread::current().id();
        let chase = Chase::sets(&[], Evidence::default(), Speaker::Resolver);
        let far = tokio::time::Instant::now() + Duration::from_secs(60);
        let (chase, chased) = chase
            .next_blocking(far, move |chase| {
                assert_ne!(std::thread::current().id(), worker);
                chase.asked = 7;
                Chased::Unresolvable
            })
            .await
            .unwrap();
        assert_eq!(chased, Chased::Unresolvable);
        assert_eq!(chase.asked, 7, "the chase the step changed came back");
    }

    /// A panic in a step goes on in the task that waits for it.
    #[tokio::test]
    async fn a_panic_in_a_step_reaches_the_caller() {
        let waiting = tokio::spawn(async {
            let far = tokio::time::Instant::now() + Duration::from_secs(60);
            Chase::sets(&[], Evidence::default(), Speaker::Resolver)
                .next_blocking(far, |_| panic!("in the step"))
                .await
        });
        // The test reads the payload to show that the panic reached the caller whole.
        #[allow(clippy::disallowed_methods)]
        let panic = waiting.await.unwrap_err().into_panic();
        assert_eq!(panic.downcast_ref::<&str>(), Some(&"in the step"));
    }

    /// A step that is still running at the deadline gives the caller a chase whose budget is
    /// spent, so a full pool holds no resolution past its deadline, and nothing goes on with a
    /// fresh budget.
    #[tokio::test]
    async fn a_late_step_leaves_a_spent_budget() {
        let (release, wait) = std::sync::mpsc::channel::<()>();
        let deadline = tokio::time::Instant::now() + Duration::from_millis(50);
        let late = Chase::sets(&[], Evidence::default(), Speaker::Resolver)
            .next_blocking(deadline, move |_| {
                let _ = wait.recv();
                Chased::Unresolvable
            })
            .await
            .unwrap_err();
        release.send(()).unwrap();
        let budget = (*late).into_budget();
        assert_eq!(budget.stopped(), Some(tadoru_core::CryptoLimit::Calls));
        assert_eq!(budget.calls(), 0);
    }
}
