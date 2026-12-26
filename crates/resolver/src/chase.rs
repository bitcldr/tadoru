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
use crate::keys::{
    CandidateKeys, DsMatch, EntryKeys, Support, Unmatched, UnsupportedWhy, ZoneKeys,
};
use crate::local_root::{CopyGeneration, Installed};
use crate::serial_time::SerialTime;
use crate::signature::{CryptoBudget, Expansion, Unverified, Verified};
use crate::step::dname_target;
use crate::telemetry;
use crate::wall::{Wall, grace_name};
use tadoru_core::hops::HopProofs;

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
    /// The time signatures are judged against, as it was at `read_at`.
    pub wall: Wall,
    /// The negative trust anchors that stand.
    pub negative: &'a NegativeAnchors,
    /// The system time `wall` was read at, which the negative anchors end by.
    pub system_time: SystemTime,
    /// The monotonic instant of that reading, or one before it. A step that runs later adds what
    /// passed since, so no wait for a reply makes the life of a signature longer. The gap between
    /// the two readings can only take a signature that much before its inception, and never makes a
    /// life longer.
    pub read_at: Instant,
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
    /// answer. [`Trust::read_at`] says when.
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
    /// What decided the state, where the chase says it ([`Chase::with_decider`]). `None` where no
    /// zone did: a negative trust anchor, a clock or an anchor that judges nothing, or a zone that
    /// this server holds.
    pub by: Option<Box<DecidedBy>>,
}

/// What decided the state of a set or of a denial.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DecidedBy {
    /// The keys of this Secure zone, which checked the signatures.
    Keys(Name<'static>),
    /// The state of this zone, which holds the data and is not Secure, or owes a signature that the
    /// reply lacks. A zone that inherited its state gives the zone above it that decided it.
    /// `until` is when the proof of that state ends, also for a state that a chain store gave.
    Zone {
        name: Name<'static>,
        until: Option<Instant>,
    },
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

/// A set that the root signs whose own check failed, read from the local copy of the root `copy`:
/// the DNSKEY set of `.` against the anchors, a set of the root zone in a reply of the copy with
/// the keys of `.` Secure, or the DS evidence of a TLD, its DS set or the NSEC that denies one,
/// checked by the keys of `.`. A state that a set takes from a zone above it gives none: so do a
/// fault of the keys of a TLD against a DS set that passed, and a spent budget.
#[derive(Debug, Clone)]
pub struct CopyFailure {
    pub owner: Name<'static>,
    pub rtype: RecordType,
    pub fault: Fault,
    /// The copy that gave the set, with the index that the walk read.
    pub copy: Arc<Installed>,
}

impl PartialEq for CopyFailure {
    fn eq(&self, other: &Self) -> bool {
        (self.owner == other.owner && self.rtype == other.rtype && self.fault == other.fault)
            && Arc::ptr_eq(&self.copy, &other.copy)
    }
}

impl Eq for CopyFailure {}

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
    /// The sets that prove each alias of an earlier reply, one list for each alias, which stand in
    /// place of `evidence` for that alias.
    earlier: Option<Box<HopProofs>>,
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
    /// The checks of sets of the item under judgement that failed, so a chase that goes on after
    /// the question of another signer does not spend them again.
    failed_checks: Vec<FailedCheck>,
    /// What decided the item under judgement, which `judge_anew` takes.
    by: Option<Box<DecidedBy>>,
    /// Whether the chase says what decided each item ([`Chase::with_decider`]).
    names_decider: bool,
    /// The local copy of the root that gave the reply under judgement, where one gave it.
    copy: Option<Arc<Installed>>,
    /// The first set that the root signs which failed from a copy, where one did.
    failed_copy: Option<CopyFailure>,
    /// The zone whose key set is the answer under judgement ([`Chase::holding_keys`]).
    own_keys: Option<Name<'static>>,
    /// That key set, with the check that a key of the DS set or of an anchor passed over it. The
    /// judgement of the answer reads it, so one set is charged for once. Boxed, because a chase is
    /// part of large futures.
    own_checked: Option<Box<(RecordSet, Verified)>>,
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
                ..Basis::default()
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
    /// The unsigned or failed zone above this one that decided the state, where the zone took it.
    decider: Option<Arc<Name<'static>>>,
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
    /// The generation of the local copy of the root that gave the DS evidence of the walk's cut
    /// that decided the state, where a copy gave it. The replies of the chase carry their own.
    copy: Option<CopyGeneration>,
    /// Whether the state is the failure of DS evidence that the root signed, a DS set of a TLD or
    /// the NSEC that denies one, rather than of the keys of the zone.
    root_signed: bool,
    /// Whether the state is the failure of the keys of the zone, under DS evidence that passed.
    keys_failed: bool,
    /// The zone that decided the state, where it is that of `parent` ([`Established::inherited`]).
    decider: Option<Arc<Name<'static>>>,
}

impl Established {
    /// A state that rests on nothing above it: an anchor, or a cut it crosses.
    fn alone(zone: Zone, lives: Option<Duration>) -> Self {
        Self {
            zone,
            lives,
            parent: None,
            above: Basis::default(),
            copy: None,
            root_signed: false,
            keys_failed: false,
            decider: None,
        }
    }

    /// The Bogus of DS evidence whose signer is outside: signed across a cut, or by a name that is
    /// no zone. It rests on `fence`, the fence of what says so, and on no parent.
    fn across(fence: Fence) -> Self {
        Self {
            above: Basis {
                fence,
                ..Basis::default()
            },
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

    /// The same state, decided by evidence of the local copy of the root of `copy`, where that is
    /// `Some`.
    fn with_copy(mut self, copy: Option<CopyGeneration>) -> Self {
        self.copy = copy;
        self
    }

    /// The state of `parent`, which `zone` takes because no chain goes on below it.
    fn inherited(zone: Zone, lives: Option<Duration>, parent: Name<'static>, above: Basis) -> Self {
        let decider = above.decider.clone();
        Self {
            decider: Some(decider.unwrap_or_else(|| Arc::new(parent.clone()))),
            ..Self::under(zone, lives, parent, above)
        }
    }

    /// A state proved from `parent`, whose state the chase holds as `above`.
    fn under(zone: Zone, lives: Option<Duration>, parent: Name<'static>, above: Basis) -> Self {
        Self {
            zone,
            lives,
            parent: Some(parent),
            above,
            copy: None,
            root_signed: false,
            keys_failed: false,
            decider: None,
        }
    }

    /// The same state, the failure of DS evidence that `signer` signed, which marks it where
    /// `signer` is the root.
    fn signed_by(mut self, signer: &Name<'_>) -> Self {
        self.root_signed = signer.is_root();
        self
    }
}

/// A proof that passed, with the keys that checked it and the end of their link.
/// The state of one set, the TTL a Secure set is allowed, and the proof of a set a wildcard made.
type Judgement = (Validation, Option<Ttl>, Evidence);

/// A denial proof as `dns_dnssec_proofs_total` labels it: the records and the outcome.
type Tally = (&'static str, &'static str);

/// A set whose signatures by one zone, or whose wildcard proof, failed the check with `keys`.
#[derive(Debug)]
struct FailedCheck {
    set: RecordSet,
    /// The keys that checked it. Newer keys of the same zone check the set again.
    keys: Arc<ZoneKeys>,
    state: Validation,
    /// The wildcard proof that failed, for its count.
    tally: Option<Tally>,
}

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

    /// The same chase, where the aliases of the reply came from earlier replies too: `proofs`
    /// holds the NSEC and NSEC3 sets of those, so each alias is judged on the sets of its own reply.
    #[must_use]
    pub fn with_earlier(mut self, proofs: Option<&HopProofs>) -> Self {
        self.earlier = proofs.cloned().map(Box::new);
        self
    }

    fn of(items: Vec<Item>, evidence: Evidence, speaker: Speaker) -> Self {
        Self {
            judged: vec![None; items.len()],
            items,
            speaker,
            evidence,
            earlier: None,
            heard: HashMap::new(),
            local: HashSet::new(),
            zones: HashMap::new(),
            distrusted: HashSet::new(),
            asked: 0,
            pending: None,
            budget: CryptoBudget::default(),
            tally: None,
            failed_checks: Vec::new(),
            by: None,
            names_decider: false,
            copy: None,
            failed_copy: None,
            own_keys: None,
            own_checked: None,
        }
    }

    /// The same chase, where `reply`, the reply under judgement, answers `asked`, the question for
    /// the DNSKEY set of a zone, with that set. The chain of the zone needs the same set, and reads
    /// it here in place of asking for it, held to the DS set or the anchor as any other
    /// (RFC 4035 section 5.2). A reply with no such set changes nothing. `bound` is the bound of
    /// the reply, as [`Chase::hear`] takes it.
    ///
    /// Where the set does not prove the zone, the zone is Bogus for this chase, and the store keeps
    /// nothing of it. A second reply to the same question is then judged on its own keys, and an
    /// answer that somebody forged does not hold the zone Bogus.
    #[must_use]
    pub fn holding_keys(
        mut self,
        asked: &Question<'_>,
        reply: &Message<'_>,
        bound: ReplyBound,
    ) -> Self {
        let keys = asked.qtype == RecordType::DNSKEY && asked.qclass == Class::IN;
        if keys && answer_set(reply, &asked.name, RecordType::DNSKEY).is_some() {
            self.hear(asked, Some(reply), Some(bound));
            self.own_keys = Some(asked.name.clone().into_owned());
        }
        self
    }

    /// The same chase, of a reply that the local copy of the root `copy` gave, where that is
    /// `Some`. A copy answers for the root zone alone, so each set of such a reply is the root's.
    #[must_use]
    pub fn with_copy(self, copy: Option<Arc<Installed>>) -> Self {
        Self { copy, ..self }
    }

    /// The same chase, which also says what decided each item, in [`Judged::by`]. A chase for a
    /// client has no use for it and does not pay for the names.
    #[must_use]
    pub fn with_decider(self) -> Self {
        Self {
            names_decider: true,
            ..self
        }
    }

    fn decided(&mut self, by: impl FnOnce() -> DecidedBy) {
        self.by = self.names_decider.then(|| Box::new(by()));
    }

    /// The first set that the root signs which failed from a copy in this chase, where one did.
    /// The walk withdraws that copy where it is still in force and the verdict is Bogus.
    pub fn copy_failure(&self) -> Option<&CopyFailure> {
        self.failed_copy.as_ref()
    }

    /// Note that `owner rtype`, a set that the root signs, came from the copy `copy` and failed its
    /// own check with `zone`. A spent budget is the resolution's, so it notes nothing, nor does a
    /// set that no copy gave.
    fn note_copy(
        &mut self,
        owner: &Name<'static>,
        rtype: RecordType,
        zone: &Zone,
        copy: Option<&Arc<Installed>>,
    ) {
        let (Zone::Bogus(fault), Some(copy)) = (zone, copy) else {
            return;
        };
        if matches!(fault, Fault::Budget(_)) || self.failed_copy.is_some() {
            return;
        }
        self.failed_copy = Some(CopyFailure {
            owner: owner.clone(),
            rtype,
            fault: *fault,
            copy: Arc::clone(copy),
        });
    }

    /// The copy that gave the reply to `name rtype`, where a copy gave it.
    fn copy_of(&self, name: &Name<'static>, rtype: RecordType) -> Option<Arc<Installed>> {
        match self.heard.get(&(name.clone(), rtype)) {
            Some(Some((_, Some(bound)))) => bound.copy_read().cloned(),
            _ => None,
        }
    }

    /// The same chase, spending from `budget`, the crypto budget of the whole resolution.
    #[must_use]
    pub fn with_budget(self, budget: CryptoBudget) -> Self {
        Self { budget, ..self }
    }

    /// The keys that the chase holds for the Secure zone `zone`: those that it judged by, also
    /// where its store keeps no link of them.
    pub(crate) fn keys_of(&self, zone: &Name<'static>) -> Option<Arc<ZoneKeys>> {
        match &self.zones.get(zone)?.zone {
            Zone::Secure { keys, .. } => Some(Arc::clone(keys)),
            _ => None,
        }
    }

    /// When the first item was judged, for work that goes on with the clock of that judgment.
    pub(crate) fn judged_at(&self) -> Option<Instant> {
        let (_, at) = self.judged.first()?.as_ref()?;
        Some(*at)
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
        let gone = now.saturating_duration_since(trust.read_at);
        let trust = &Trust {
            wall: trust.wall.after(trust.system_time, gone),
            ..*trust
        };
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
        self.by = None;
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
        // Each set of a reply of the copy is the root's, which the keys of `.` sign. With those
        // keys Secure, a Bogus set failed its own check. Else it took the state of `.`, which says
        // nothing of the copy. A denial names the owner of its first NSEC set, a name of the root
        // zone, and not the name that the client asked, which the log line and the read show.
        let root_secure = matches!(
            self.zones.get(&Name::root()),
            Some(Kept {
                zone: Zone::Secure { .. },
                ..
            })
        );
        if let (Validation::Bogus(fault), true) = (validation, root_secure) {
            let (at, covered) = match &item {
                Item::Set(set) => (set.name().clone(), set.rtype()),
                Item::Denial { evidence, .. } => (
                    (evidence.sets().first()).map_or_else(Name::root, |set| set.name().clone()),
                    RecordType::NSEC,
                ),
            };
            let copy = self.copy.clone();
            self.note_copy(&at, covered, &Zone::Bogus(fault), copy.as_ref());
        }
        let judged = Judged {
            owner,
            class,
            rtype,
            validation,
            ttl,
            negative,
            proof,
            spans,
            by: self.by.take(),
        };
        self.judged[index] = Some((judged.clone(), now));
        self.failed_checks.clear();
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
            let (tally, by) = (self.tally.take(), self.by.take());
            if state.0 == Validation::Secure {
                (self.tally, self.by) = (tally, by);
                return Ok(state);
            }
            first.get_or_insert((state, tally, by));
        }
        let Some((state, tally, by)) = first else {
            return Ok((
                Validation::Bogus(Fault::RrsigsMissing),
                None,
                Evidence::default(),
            ));
        };
        (self.tally, self.by) = (tally, by);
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
        let (keys, expires_at) = match self.deciding(signer, trust, now)? {
            Zone::Secure { keys, expires_at } => (keys, expires_at),
            Zone::Inside(_) => return Ok(alone(Validation::Bogus(Fault::SignerOutside))),
            other => return Ok(alone(unsigned_state(&other))),
        };
        let known = (self.failed_checks.iter())
            .find(|failed| Arc::ptr_eq(&failed.keys, &keys) && failed.set == *set);
        if let Some(failed) = known {
            self.tally = failed.tally;
            return Ok(alone(failed.state));
        }
        // The key set that proved its own zone passed its check there.
        let checked = (self.own_checked.as_deref())
            .filter(|(own, _)| own == set && signer == set.name())
            .map(|(_, verified)| verified.clone());
        let verified = match checked.map_or_else(
            || keys.verify(set, serial_of(trust.wall), &mut self.budget),
            Ok,
        ) {
            Ok(verified) => verified,
            Err(unverified) => {
                let state = fault_state(unverified, trust.wall);
                self.note_failed_check(set, &keys, state);
                return Ok(alone(state));
            }
        };
        let mut ttl = verified.ttl;
        let mut proof = Evidence::default();
        if let Expansion::Wildcard { closest_encloser } = &verified.expansion {
            // A wildcard made the set, so the reply must prove that no closer name exists.
            let claim = Claim::Wildcard {
                name: set.name(),
                closest_encloser,
            };
            let evidence = (self.earlier.as_deref())
                .and_then(|proofs| proofs.of(set.name(), set.class(), set.rtype()))
                .unwrap_or(&self.evidence)
                .clone();
            // The zone that signed the answer proves it, with the keys that verified it. The
            // evidence picks no zone here: a foreign signature on it could name an unsigned zone
            // below, and the answer would then read Insecure with no proof at all.
            let checked = self.check(claim, &evidence, &keys, trust);
            self.tally = Some(tally_of(signer, &evidence, &checked));
            let (checked, used) = match checked {
                Ok(proved) => proved,
                Err(failure) => {
                    let state = failed(failure, trust.wall);
                    self.note_failed_check(set, &keys, state);
                    return Ok(alone(state));
                }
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

    /// Keep that the check of `set` with `keys` failed with `state`, with the proof that `tally`
    /// counts where one failed, until the item under judgement is stored.
    fn note_failed_check(&mut self, set: &RecordSet, keys: &Arc<ZoneKeys>, state: Validation) {
        self.failed_checks.push(FailedCheck {
            set: set.clone(),
            keys: Arc::clone(keys),
            state,
            tally: self.tally,
        });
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
            self.by = judged.by;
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
            return self.deciding_above(&apex, trust, now);
        }
        let asked = match &self.speaker {
            Speaker::Zone(asked) => asked.clone(),
            Speaker::Resolver => {
                let apex = match local(self.soa_apex(&at)) {
                    Ok(found) => found?.ok_or(Need::Unresolvable)?,
                    Err(decided) => return decided,
                };
                return self.deciding_above(&apex, trust, now);
            }
        };
        let (apex, Kept { zone: state, basis }) = self.establish_apex(&asked, trust, now)?;
        self.decided_by_state(&apex, &state, &basis, trust, now);
        if !matches!(state, Zone::Secure { .. }) || at == apex {
            return Ok(state);
        }
        let found = match local(self.soa_apex(&at)) {
            Ok(found) => found?,
            Err(decided) => {
                self.by = None;
                return decided;
            }
        };
        match found {
            Some(found) if found != apex && found.is_subdomain_of(&apex) => {
                self.deciding_above(&found, trust, now)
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
                        self.tally = Some(tally_missing());
                        (denial::validation(&Err(Unproven::Missing)), None, None)
                    }
                    other => (unsigned_state(&other), None, None),
                },
            );
        }
        let (proof, keys, expires_at, used) = match self.prove(claim, evidence, trust, now)? {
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
            .checked_seconds(trust.system_time + now.saturating_duration_since(trust.read_at))
            .map(|wall| DenialSets {
                apex: keys.zone().clone(),
                sets: used.into_iter().cloned().collect(),
                soa: soa.cloned(),
                wall,
            });
        Ok((state, Some(cap(ttl, expires_at, now, trust.wall)), spans))
    }

    /// Establish the zone of a proof, then plan and check it with that zone's keys. The outer
    /// `Err` is what the chase needs first, and the inner one the state where the proof fails. The
    /// proof comes from the zone asked or below it, where the walk asked.
    fn prove<'e>(
        &mut self,
        claim: Claim<'_>,
        evidence: &'e Evidence,
        trust: &Trust<'_>,
        now: Instant,
    ) -> Result<Result<Checked<'e>, Validation>, Need> {
        let Some(zone) = denial::proof_zone(&claim, evidence).cloned() else {
            self.tally = Some(tally_missing());
            return Ok(Err(denial::validation(&Err(Unproven::Missing))));
        };
        if let Speaker::Zone(asked) = &self.speaker
            && !zone.is_subdomain_of(asked)
        {
            return Ok(Err(Validation::Bogus(Fault::SignerOutside)));
        }
        let (keys, expires_at) = match self.deciding(&zone, trust, now)? {
            Zone::Secure { keys, expires_at } => (keys, expires_at),
            Zone::Inside(_) => return Ok(Err(Validation::Bogus(Fault::SignerOutside))),
            other => return Ok(Err(unsigned_state(&other))),
        };
        let checked = self.check(claim, evidence, &keys, trust);
        self.tally = Some(tally_of(keys.zone(), evidence, &checked));
        Ok(match checked {
            Ok((proof, used)) => Ok((proof, keys, expires_at, used)),
            Err(failure) => Err(failed(failure, trust.wall)),
        })
    }

    /// Plan a proof in the zone of `keys` and check its signatures with them, and give the sets it
    /// used. `verify` consumes the plan, so the sets are read before it runs.
    fn check<'e>(
        &mut self,
        claim: Claim<'_>,
        evidence: &'e Evidence,
        keys: &ZoneKeys,
        trust: &Trust<'_>,
    ) -> Result<(Proof, Vec<&'e RecordSet>), Failure> {
        let plan = denial::plan_in(keys.zone(), claim, evidence, &mut self.budget)
            .map_err(Failure::Unproven)?;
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

    /// The state of the zone `signer`, by [`Chase::establish_kept`], which decides the item under
    /// judgement: by its keys where it is Secure, and by its state else.
    fn deciding(
        &mut self,
        signer: &Name<'static>,
        trust: &Trust<'_>,
        now: Instant,
    ) -> Result<Zone, Need> {
        let Kept { zone, basis } = self.establish_kept(signer, trust, now)?;
        match &zone {
            Zone::Secure { .. } => self.decided(|| DecidedBy::Keys(signer.clone())),
            _ => self.decided_by_state(signer, &zone, &basis, trust, now),
        }
        Ok(zone)
    }

    /// Say that the state `zone` of `name` decides the item under judgement. A state that `name`
    /// inherited names the zone above it that decided it, and lives no longer than the proof there.
    /// Where neither this chase nor the store knows that proof any more, nothing decides.
    fn decided_by_state(
        &mut self,
        name: &Name<'static>,
        zone: &Zone,
        basis: &Basis,
        trust: &Trust<'_>,
        now: Instant,
    ) {
        self.by = None;
        if !self.names_decider {
            return;
        }
        let decided = match &basis.decider {
            None => Some((name, basis.ends)),
            Some(above) => self
                .known(above, trust, now)
                .filter(|(kept, _)| {
                    kept.basis.decider.is_none()
                        && unsigned_state(&kept.zone) == unsigned_state(zone)
                })
                .map(|(kept, _)| {
                    let ends = basis.ends.into_iter().chain(kept.basis.ends);
                    (above.as_ref(), ends.min())
                }),
        };
        self.by = decided.map(|(name, until)| {
            let name = name.clone();
            Box::new(DecidedBy::Zone { name, until })
        });
    }

    /// The state of the zone that holds `name`, by [`Chase::establish_apex`], which decides the item
    /// under judgement.
    fn deciding_above(
        &mut self,
        name: &Name<'static>,
        trust: &Trust<'_>,
        now: Instant,
    ) -> Result<Zone, Need> {
        let (name, Kept { zone, basis }) = self.establish_apex(name, trust, now)?;
        self.decided_by_state(&name, &zone, &basis, trust, now);
        Ok(zone)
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
            copy,
            root_signed,
            keys_failed: _,
            decider,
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
            // Nor does it where the answer under judgement gave the keys ([`Self::holding_keys`]).
            Zone::Bogus(_) if self.own_keys.as_ref() == Some(zone) => None,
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
            decider: decider.as_ref(),
        };
        // The link keeps the copy of the root that gave its evidence: the DS evidence of the cut, or
        // its own replies. The earliest, where two copies gave it, as the walk keeps it.
        let copy = (self.evidence(zone).filter_map(ReplyBound::copy))
            .chain(copy)
            .min();
        // The keys of the root against the anchors, or DS evidence that the root signed, each with
        // the copy that gave its reply. A link that the store held notes nothing: what failed
        // there is a state that a chase decided before.
        let rtype = match (zone.is_root(), root_signed) {
            (true, _) => Some(RecordType::DNSKEY),
            (false, true) => Some(RecordType::DS),
            (false, false) => None,
        };
        if let Some(rtype) = rtype {
            let read = self.copy_of(zone, rtype);
            self.note_copy(zone, rtype, &state, read.as_ref());
        }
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
            chain.insert_with(zone.clone(), link, lives, above, grounds, copy, now);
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
                    decider,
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
        Ok(match self.authenticate(zone, entry, trust) {
            Ok((keys, verified)) => {
                let lives = seconds(verified.ttl);
                Established::alone(secure(keys, lives, now), Some(lives))
            }
            Err(unverified) => Established::alone(zone_fault(unverified, trust.wall), None),
        })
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
            // Keys that failed under evidence that passed say nothing against the evidence. The
            // cut keeps it, and the parent is not asked for it again.
            if !matches!(found.zone, Zone::Bogus(_)) || found.keys_failed {
                return Ok(found.resting_until(ends).with_copy(signer.copy()));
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
            match self.known(&name, trust, now) {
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
                    return Some(Established::inherited(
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

    /// The live state of `name` that this chase keeps, or that the store holds with what is left of
    /// its life.
    fn known(
        &self,
        name: &Name<'static>,
        trust: &Trust<'_>,
        now: Instant,
    ) -> Option<(Kept, Option<Duration>)> {
        match self.zones.get(name) {
            Some(kept) => Some((kept.clone(), None)),
            None => (trust.chains)(name).get(name, now).map(|proved| {
                let left = proved.expires_at().saturating_duration_since(now);
                (kept_of(&proved, trust), Some(left))
            }),
        }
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
            let (state, failed) = match kept.zone {
                Zone::Secure { .. } if ds.signatures().is_empty() => {
                    (Zone::Bogus(Fault::RrsigsMissing), true)
                }
                Zone::Secure { .. } => (Zone::Bogus(Fault::SignerOutside), true),
                other => (other, false),
            };
            return Ok(match failed {
                true => Established::under(state, None, apex.clone(), kept.basis).signed_by(&apex),
                false => Established::inherited(state, None, apex, kept.basis),
            });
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
            other => return Ok(Established::inherited(other, None, parent, basis)),
        };
        // A DS set of this zone in which no record has a supported algorithm and digest type makes
        // the zone Insecure once the keys of P check it (RFC 4035 section 5.2, RFC 6840 section
        // 5.2). The DNSKEY set plays no part, so it is not asked for: an empty or failed DNSKEY
        // answer cannot turn the zone Bogus or unresolvable. A set of another owner, type or
        // class takes the path below, where the DS match fails closed.
        let own = *ds.name() == *zone && ds.rtype() == RecordType::DS && ds.class() == Class::IN;
        if let Some(why) = own.then(|| trust.support.unsupported_ds(ds)).flatten() {
            return Ok(
                match keys.verify(ds, serial_of(trust.wall), &mut self.budget) {
                    Ok(checked) => {
                        let lives = Some(seconds(checked.ttl));
                        Established::under(Zone::Insecure(unsigned_by(why)), lives, parent, basis)
                    }
                    Err(unverified) => {
                        let state = zone_fault(unverified, trust.wall);
                        Established::under(state, None, parent.clone(), basis).signed_by(&parent)
                    }
                },
            );
        }
        // The key set is asked for before the DS set is checked, so a chase that goes on after
        // the question checks the DS signature once.
        let set = self.key_set(zone)?;
        let checked = match keys.verify(ds, serial_of(trust.wall), &mut self.budget) {
            Ok(verified) => verified,
            Err(unverified) => {
                let state = zone_fault(unverified, trust.wall);
                let failed = Established::under(state, None, parent.clone(), basis);
                return Ok(failed.signed_by(&parent));
            }
        };
        let ds_lives = seconds(checked.ttl);
        // No key set at all is the failure of the child. A newer DS set of the parent helps nothing.
        let Some(candidates) = set.and_then(|set| CandidateKeys::new(&set, trust.support)) else {
            let state = Zone::Bogus(Fault::DnskeyMissing);
            return Ok(Established {
                keys_failed: true,
                ..Established::under(state, None, parent, basis)
            });
        };
        // Keys that the DS set does not name can be newer than the DS set of the cut, so the parent
        // is asked for a newer one. But not for the answer under judgement: a parent that does not
        // reply would then hide it, also from a client that set CD.
        let mut keys_failed = self.own_keys.as_ref() == Some(zone);
        let state = match candidates.match_ds(ds) {
            DsMatch::Matched(entry) => match self.authenticate(zone, entry, trust) {
                Ok((keys, verified)) => {
                    let lives = ds_lives.min(seconds(verified.ttl));
                    let state = secure(keys, lives, now);
                    return Ok(Established::under(state, Some(lives), parent, basis));
                }
                Err(unverified) => {
                    keys_failed = true;
                    zone_fault(unverified, trust.wall)
                }
            },
            DsMatch::Unsupported(why) => Zone::Insecure(unsigned_by(why)),
            DsMatch::Unmatched(Unmatched::NotZoneKey) => Zone::Bogus(Fault::NoZoneKey),
            DsMatch::Unmatched(Unmatched::KeySize(bits)) => Zone::Bogus(Fault::KeySize(bits)),
            DsMatch::Unmatched(Unmatched::DigestMismatch) => Zone::Bogus(Fault::DsMismatch),
            // No key this server can use has the digest of a DS record.
            DsMatch::Unmatched(
                Unmatched::NoKey | Unmatched::Revoked | Unmatched::Malformed | Unmatched::Algorithm,
            ) => Zone::Bogus(Fault::DnskeyMissing),
        };
        Ok(Established {
            keys_failed,
            ..Established::under(state, Some(ds_lives), parent, basis)
        })
    }

    /// Check the key set of `zone` with the keys of it that a DS set or an anchor matched. Where
    /// the answer under judgement is that set, the check is kept for its own judgement.
    fn authenticate(
        &mut self,
        zone: &Name<'static>,
        entry: EntryKeys,
        trust: &Trust<'_>,
    ) -> Result<(ZoneKeys, Verified), Unverified> {
        let (keys, verified) = entry.authenticate(serial_of(trust.wall), &mut self.budget)?;
        if self.own_keys.as_ref() == Some(zone) {
            self.own_checked = Some(Box::new((keys.set().clone(), verified.clone())));
        }
        Ok((keys, verified))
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
                count(tally_missing());
            }
            let (state, failed) = match state {
                Zone::Secure { .. } if own_side => (Zone::Bogus(Fault::NsecMissing), true),
                Zone::Secure { .. } => (Zone::Bogus(Fault::RrsigsMissing), true),
                other => (other, false),
            };
            return Ok(match failed {
                true => Established::under(state, None, apex.clone(), basis).signed_by(&apex),
                false => Established::inherited(state, None, apex, basis),
            });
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
            other => return Ok(Established::inherited(other, None, parent, basis)),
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
            count(tally_of(keys.zone(), evidence, &checked));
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
                count(tally_of(keys.zone(), evidence, &checked));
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
                        Established::under(state, None, parent.clone(), basis.clone())
                            .signed_by(&parent)
                    }
                }
            }
            Err(failure) => {
                let state = state_zone(failed(failure, trust.wall));
                Established::under(state, None, parent.clone(), basis.clone()).signed_by(&parent)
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
            decider: proved.decider().cloned(),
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
fn tally_missing() -> Tally {
    ("none", Unproven::Missing.label())
}

/// The tally of a checked proof in `zone`: the records the zone gave, and what the check found.
fn tally_of<T>(
    zone: &Name<'_>,
    evidence: &Evidence,
    checked: &Result<(Proof, T), Failure>,
) -> Tally {
    let result = checked
        .as_ref()
        .map(|(proof, _)| *proof)
        .map_err(|failure| *failure);
    (denial::record(zone, evidence), denial::outcome(&result))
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

        /// One signature by the zone's key over `records`, with this original TTL.
        pub fn signature(
            &self,
            records: Vec<Record<'static>>,
            original_ttl: u32,
        ) -> Record<'static> {
            let set = RecordSet::new(records).unwrap();
            crate::signature::signature_for_test(
                &set,
                &self.key,
                self.dnskey.key_tag(),
                &self.apex,
                self.window,
                original_ttl,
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
mod tests;
