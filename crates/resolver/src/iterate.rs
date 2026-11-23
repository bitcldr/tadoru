//! The walk from the root: ask, read, act, repeat.
//!
//! [`Iteration`] holds what every resolution shares: the transport, the store of delegations and
//! the bounds. All of it is immutable, so one value serves every query at once. What changes
//! during one resolution is in [`Walk`], which [`Iteration::resolve`] makes and lends to every
//! nested address lookup.

use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use cache::Cache;
use dns_proto::{
    Class, Message, Name, Opcode, Question, RData, Rcode, Record, RecordType, Rewrite, Ttl,
};
use metrics::counter;
use tadoru_core::{CacheKey, Generation, Kept, NegativeAnswer, RecordSet, Validation, Value};
use tokio::time::Instant;

use crate::allowance::{Allowance, BoundStep, Ceiling, Reserved};
use crate::chase::{Chase, Chased, Judged, Share, Speaker, Trust, Validator, Verdict};
use crate::client::{Ask, Exchange, OnMismatch, Sends, UpstreamClient};
use crate::delegation::{Delegation, Known, Source, address_of, sendable};
use crate::delegations::Delegations;
use crate::error::UpstreamError;
use crate::minimise::{Disbelieved, Minimiser, Mode};
use crate::offer::Offer;
use crate::path::{Outcome, Path, Purpose};
use crate::priming::{Priming, PrimingError, ROOT_HINTS};
use crate::request::{Recursion, Request};
use crate::resolution::{error_outcome, outcome_of};
use crate::selection::{Family, Led, Server, ServerHealth, servers_of};
use crate::signature::CryptoBudget;
use crate::step::{
    Asked, Denial, DenialKind, Intermediate, Query, Reading, Step, Stray, Useless, dname_target,
    own_servers,
};
use crate::stub::ProbeReply;
use crate::telemetry::{
    ECS_MISMATCHES, ECS_SENT, ECS_UNSUPPORTED, HEDGED, LAME_ANSWERS, MINIMISATION_FALLBACKS,
    MINIMISED, THROTTLED, UNWALKABLE_ANSWERS,
};
use crate::upstream::{UpstreamAddress, UpstreamProtocol};
use crate::walk::{Bound, Collected, Limits, Walk};
use crate::wall::Wall;

mod group;

use group::{Dropped, Fate, Group, Member};

/// The port a name server listens on (RFC 1035 section 4.2).
const DNS_PORT: u16 = 53;

/// The most servers one probe of a negative trust anchor asks, one address each, so a zone with
/// many servers costs a bounded count of queries.
const PROBED_SERVERS: usize = 8;

/// Resolves a question by walking from the closest known zone down to the one that holds it.
#[derive(Debug, Clone)]
pub struct Iteration {
    /// What the reader makes of an alias that leads nowhere. `Stray::Refuse` for every walk but
    /// the walks of a probe, which keep the reading before the reader refused it
    /// (`Stray::Deny`), so who lifts a negative trust anchor does not move with the reader.
    stray: Stray,
    pub(crate) client: UpstreamClient,
    pub(crate) delegations: Arc<Delegations>,
    pub(crate) limits: Limits,
    /// How long a zone whose every server failed is remembered as failing.
    failure: Duration,
    /// The hints, the single-flight and the cooldown of root priming.
    /// Shared, because one priming serves every query and every clone of this value.
    pub(crate) priming: Arc<Priming>,
    /// How fast each name server address answered, which orders the servers of a zone.
    /// Shared by every clone and carried across a reload.
    pub(crate) health: Arc<ServerHealth>,
    /// How long a lame server is left alone for the zone it failed (RFC 4697 section 2.2.1).
    lame_interval: Duration,
    /// Whether a slow first name server earns a second query to another.
    hedge: bool,
    /// How many name servers the first exchange with a zone asks at once (`recursion_parallel`).
    parallel: Parallel,
    /// Suffixes whose servers never hear part of a client's address, beside the ones this build
    /// knows.
    subnet_exclusions: Vec<Name<'static>>,
    /// Which family the walk reaches a name server over.
    pub(crate) family: Family,
    /// How much of the name each server on the way down is told.
    minimiser: Minimiser,
    /// The shortened names whose denial the `relaxed` mode disbelieved, so the next name under
    /// one goes to its zone whole at once. Shared by every clone.
    disbelieved: Arc<Disbelieved>,
    /// The answer cache and the generation its keys are under, where the caller lends them.
    ///
    /// Read for a shortened name before it is asked about, and written with a denial a shortened
    /// query met. A denial carries no address and no alias, so nothing written here can reach a
    /// client past the rebinding test, which is why the walk writes nothing else to this cache.
    cache: Option<(Arc<Cache>, Generation)>,
    /// How many flushes ran, which the pipeline lends so a walk that started before a flush stores
    /// nothing after it. Priming is outside the rule: it
    /// writes the root's cut alone, from the root's own servers, and the root does not move.
    flushes: Option<Arc<tadoru_core::Flushes>>,
    /// What the walk validates with, where validation is on.
    pub(crate) validator: Option<Arc<Validator>>,
    /// The start of the stub zone that this walk serves, where it serves one. Such a walk starts at
    /// the servers of the stub and never goes above its apex: where its store holds no zone for a
    /// name inside the stub, it takes the start itself, and it never primes the root. Nothing it
    /// learns is written at the apex, so the start always wins (`crate::stub`).
    bound: Option<Arc<crate::stub::StubStart>>,
    /// The ordinary route of a walk bound to a stub, which finds the address of a server of the
    /// stub named outside it. `None` for a walk that is not bound, and for a bound walk of a server
    /// with no ordinary route, which then does not ask such a server.
    outside: Option<Arc<crate::stub::Outside>>,
    /// The private names of this server, where this walk is the ordinary route of a stub: the walk
    /// asks about no name at or below one of them, and it follows no alias
    /// (`crate::stub::Outside`). `None` for every other walk.
    fence: Option<Arc<[Name<'static>]>>,
    /// Where a query to one address goes. Every name server listens on port 53, and a test sends
    /// the query to a server of its own instead.
    #[cfg(any(test, all(debug_assertions, feature = "test-routes")))]
    routes: Vec<(IpAddr, SocketAddr)>,
    /// One permit for each member of a hedge whose exchange ended, for tests alone, so a test waits
    /// until the walk saw an end before it lets the next reply go.
    #[cfg(test)]
    member_ends: Option<Arc<tokio::sync::Semaphore>>,
    /// The end of the grace of each group, for tests alone: one permit ends one grace, in place of
    /// the deadline of the clock.
    #[cfg(test)]
    grace_gate: Option<Arc<tokio::sync::Semaphore>>,
}

/// Why a resolution ended without an answer.
///
/// Two kinds, and [`IterationError::is_network`] tells them apart. A failure the network caused
/// is cached, so the next query does not repeat it (RFC 9520 section 3.2). A failure this server
/// caused says nothing about the name, and caching it denies a name that works.
#[derive(Debug, thiserror::Error)]
pub enum IterationError {
    /// The store holds no usable root, and priming could not put one there.
    #[error("no root: {0}")]
    Priming(PrimingError),
    /// Every server of a zone was asked, and none said anything useful.
    #[error("no server of {zone} answered usefully")]
    Unresolvable { zone: Name<'static> },
    /// Every server of a zone was asked, none said anything useful, and one of them sent an
    /// answer whose alias chain cannot be walked: two links at one name, or a name that is an alias
    /// and owns other data.
    #[error(
        "no server of {zone} answered usefully, and one sent an alias chain that cannot be walked"
    )]
    Unwalkable { zone: Name<'static> },
    /// An alias chain came back to a name it passed through, across zones.
    #[error("the alias chain loops")]
    AliasLoop,
    /// A bound of [`Limits`] was reached.
    #[error("the resolution reached its bound on {}", .0.label())]
    Spent(Bound),
    /// The caller's deadline passed.
    #[error("the resolution deadline passed")]
    DeadlineSpent,
    /// The socket budget is full, which is this server at capacity.
    #[error("all {limit} query sockets are in use")]
    NoSocketsLeft { limit: usize },
    /// A name above the apex of the stub that the walk serves, or a server of the stub whose name
    /// is outside it. The walk of a stub never goes to the root.
    #[error("the walk of the stub {apex} does not reach a name outside the stub")]
    OutsideStub { apex: Name<'static> },
    /// A name at or below `private`, a private name of this server, which the ordinary route of a
    /// stub does not ask about (`crate::stub::Outside`).
    #[error("the ordinary route of a stub does not ask about {private}, a private name")]
    PrivateName { private: Name<'static> },
    /// The servers that the stub at `apex` learned are past their expire, so the walk asks none of
    /// them: they can be gone.
    #[error("the servers that the stub {apex} learned are past their expire")]
    StubExpired { apex: Name<'static> },
}

impl IterationError {
    /// Whether the network caused this failure, which is the failure worth caching.
    ///
    /// Two of the bounds are the network's as well. A chain of more aliases than the bound, and
    /// more replies the rules refuse than the bound, are what the servers sent, and the next query
    /// meets the same. The first version called every bound this server's own, so a zone that sent
    /// fifteen refused replies was cached and one that sent sixteen was not. Found by review. The
    /// query and lookup bounds stay this server's, because a timeout spends them as well.
    pub const fn is_network(&self) -> bool {
        matches!(
            self,
            Self::Unresolvable { .. }
                | Self::Unwalkable { .. }
                | Self::AliasLoop
                | Self::Spent(Bound::Aliases | Bound::Refused)
        )
    }

    /// A stable label for metrics, so a counter does not move when a message is reworded.
    pub const fn label(&self) -> &'static str {
        match self {
            Self::Priming(_) => "priming",
            Self::Unresolvable { .. } => "unresolvable",
            Self::Unwalkable { .. } => "unwalkable",
            Self::AliasLoop => "alias_loop",
            Self::Spent(bound) => bound.label(),
            Self::DeadlineSpent => "deadline_spent",
            Self::NoSocketsLeft { .. } => "no_sockets_left",
            Self::OutsideStub { .. } => "outside_stub",
            Self::PrivateName { .. } => "private_name",
            Self::StubExpired { .. } => "stub_expired",
        }
    }
}

/// Why the alias chain of an authoritative reply cannot be walked: two links at one name, or a name
/// that is an alias and owns other data. Read on the reply as it arrived, before `Step::read` keeps
/// the records it follows and drops the rest, and so before the walk validates or stores anything of
/// it. Such a reply is one the rules refuse, and the next server of the zone is asked. A chain past
/// the bound inside one reply is not refused here: the walk follows it on from where it stops, under
/// its own bound on aliases. Found by review.
///
/// It reads the names `Step::read` reads, in the zone asked ([`crate::AliasWalk::in_zone`]), and
/// every response code that is not a failure code. It has no side effect, so the hedge reads it on
/// a reply it may never read for its data, and the probe on a reply it judges alone. The first
/// version ran in the loop of `ask_zone` alone, so the hedge called a crowded reply useful and
/// dropped the clean one, and the probe validated what the walk refuses. Found by review.
pub(crate) fn unwalkable(reply: &Message<'_>, asked: Asked<'_>) -> Option<crate::Unreadable> {
    match reply.flags.authoritative() {
        true => chain_fault(reply, asked),
        false => None,
    }
}

/// The same, whether or not AA is set, for a reply whose records a chase reads whole: the reply to
/// a chain question of a priming. Nothing in a reply with a failure code, or with no alias, is read.
pub(crate) fn chain_fault(reply: &Message<'_>, asked: Asked<'_>) -> Option<crate::Unreadable> {
    if crate::is_failure_code(reply.rcode())
        || !reply
            .answers
            .iter()
            .any(|record| matches!(record.record_type(), RecordType::CNAME | RecordType::DNAME))
    {
        return None;
    }
    match crate::AliasWalk::in_zone(&reply.answers, asked).fault() {
        Some(fault @ (crate::Unreadable::Ambiguous | crate::Unreadable::Crowded)) => Some(fault),
        Some(crate::Unreadable::TooLong) | None => None,
    }
}

/// [`unwalkable`], counted and logged, for a reply the walk reads.
fn unwalkable_reply(reply: &Message<'_>, asked: Asked<'_>, socket: SocketAddr) -> bool {
    let Some(fault) = unwalkable(reply, asked) else {
        return false;
    };
    counter!(UNWALKABLE_ANSWERS, "fault" => fault.label()).increment(1);
    tracing::debug!(%socket, fault = fault.label(), "name server sent an alias chain that cannot be walked");
    true
}

/// What one shortened query said, in the terms the walk acts on (RFC 9156 section 3, step 6).
enum Short {
    /// A zone cut at the shortened name: go on from there.
    Referred(Delegation),
    /// The zone asked holds the shortened name, so there is no cut there. Ask the real question,
    /// and shorten no more for this name (RFC 9156 section 3, step 6c).
    Stop,
    /// The cache says the shortened name exists, so it needs no query. Go on shortening from
    /// there (RFC 9156 section 3, step 5, back to step 3). Found by review: the first version
    /// stopped shortening here, and the whole name then went to the zone asked.
    Skip,
    /// The fallback of the `relaxed` mode: ask the whole name once at this zone, and go on
    /// shortening below it where the answer is a referral.
    Whole,
    /// The shortened name does not exist, so no name below it does either (RFC 8020).
    Gone(Denial),
    /// A DNAME above the shortened name rewrites the name the walk resolves as well. Restart at
    /// `target`, with the DNAME and the CNAME it implies for the client's answer.
    Rewritten {
        records: Vec<Record<'static>>,
        target: Name<'static>,
    },
    /// That rewrite passes 255 octets, which is YXDOMAIN.
    TooLong(Vec<Record<'static>>),
}

/// How one walk ended.
enum Resolved {
    /// The records the client reads: the aliases, then the records of the type asked for. `zone`
    /// is the apex of the zone whose server answered.
    Answer {
        records: Vec<Record<'static>>,
        zone: Name<'static>,
        /// The NSEC and NSEC3 sets of the reply that gave the answer, which prove a wildcard.
        evidence: tadoru_core::Evidence,
    },
    /// A denial of the end of the chain, with the aliases that led there.
    Denial {
        denial: Denial,
        records: Vec<Record<'static>>,
    },
    /// A DNAME made the name too long, which is YXDOMAIN, with the records that led there.
    TooLong(Vec<Record<'static>>),
}

impl Resolved {
    /// Whether this is a denial that its server sent bare ([`Denial::bare`]).
    fn is_bare(&self) -> bool {
        matches!(self, Self::Denial { denial, .. } if denial.is_bare())
    }
}

/// What a walk answers: the reply, and its verdict where the walk validates.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Walked {
    pub reply: Message<'static>,
    /// The state of each set of the answer, judged where each reply was read. `None` where the
    /// walk does not validate.
    pub verdict: Option<Verdict>,
    /// When the earliest reply arrived whose records the answer holds, taken before its chase. A
    /// time to live counts from then (RFC 1035 section 3.2.1). `None` where no reply gave records.
    pub arrived: Option<std::time::Instant>,
    /// Whether the reply is a denial that its server sent bare: no SOA of any kind, nothing in its
    /// answer section, and no referral (`step::Denial::bare`). `reply` drops an SOA that the reader
    /// refused, so it cannot say this itself.
    bare: bool,
}

impl Walked {
    /// What the cache keeps of the reply, as [`crate::cacheable`] reads it, less a denial with no SOA
    /// that its server did not send bare. Such a reply held an SOA of another zone or class, or
    /// records that the reader left out, and it keeps no denial, as a forwarded one does not.
    pub fn cacheable(&self, question: &Question<'_>) -> crate::Cacheable {
        let mut kept = crate::cacheable(&self.reply, question);
        if !self.bare
            && kept
                .denial
                .as_ref()
                .is_some_and(|denial| denial.denial.soa.is_none())
        {
            kept.denial = None;
        }
        kept
    }
}

/// How a chain question got its reply.
enum Flight {
    /// This walk asked for everybody. It hands the reply over with the leader once its chase
    /// stored the links.
    Led(
        crate::inflight::Leader<crate::chain::Heard>,
        Arc<crate::chain::ChainReply>,
    ),
    /// Another walk asked, or this one asked alone.
    Heard(Arc<crate::chain::ChainReply>),
}

/// What one validating resolution carries from reply to reply.
struct Judging {
    /// Read once for the answer, so every signature of it is judged against one moment.
    wall: Wall,
    system_time: std::time::SystemTime,
    validator: Arc<Validator>,
    /// The state of each set judged so far, in the order the walk took them.
    sets: Vec<Judged>,
    /// The crypto budget of the whole resolution, which every chase of it spends.
    budget: CryptoBudget,
    /// The chain questions that the chases of a client question spent before this walk, where the
    /// walk answers a later half of it and shares its count. `None` for every other walk,
    /// whose chases count each on their own.
    asked: Option<usize>,
    /// The count of flushes this resolution started under, so a link it proves is dropped where a
    /// flush ran since.
    seen: Option<tadoru_core::Seen>,
    /// Each set the answer holds so far, by owner, class and type.
    held: std::collections::HashMap<(Name<'static>, Class, RecordType), RecordSet>,
}

impl Judging {
    /// The judging of one answer to `name`, with the wall clock read once for it.
    fn new(validator: &Arc<Validator>, name: &Name<'_>, seen: Option<tadoru_core::Seen>) -> Self {
        let system_time = std::time::SystemTime::now();
        Self {
            seen,
            wall: validator.wall(name, system_time, std::time::Instant::now()),
            system_time,
            validator: Arc::clone(validator),
            sets: Vec::new(),
            budget: CryptoBudget::default(),
            asked: None,
            held: std::collections::HashMap::new(),
        }
    }

    /// The same judging, spending from `share`, the count and the crypto budget of a client question.
    fn sharing(self, share: Share) -> Self {
        Self {
            budget: share.budget,
            asked: Some(share.asked),
            ..self
        }
    }

    /// Whether each set of `records` is new to the answer, or the same as the copy it holds. A
    /// chain can meet one DNAME twice, for two names below it, and that is the same set.
    fn admit(&mut self, records: &[Record<'static>]) -> bool {
        for set in crate::chase::sets_of(records) {
            let key = (set.name().clone(), set.class(), set.rtype());
            match self.held.get(&key) {
                Some(held) => {
                    let same = held.count() == set.count()
                        && set.rdata().iter().all(|rdata| held.rdata().contains(rdata));
                    if !same {
                        return false;
                    }
                }
                None => {
                    self.held.insert(key, set);
                }
            }
        }
        true
    }
}

/// A future of one walk, boxed because a walk nests: an address lookup is a walk of its own.
type Walking<'a> = Pin<Box<dyn Future<Output = Result<Resolved, IterationError>> + Send + 'a>>;

/// Whether every server of a zone was asked and stayed silent for the whole of its timeout.
struct Silence {
    asked: bool,
    heard: bool,
    missed: bool,
}

impl Silence {
    const fn new() -> Self {
        Self {
            asked: false,
            heard: false,
            missed: false,
        }
    }

    /// A server replied, or a wait said nothing about whether it would have.
    fn heard(&mut self) {
        self.asked = true;
        self.heard = true;
    }

    /// A server was asked.
    fn asked(&mut self) {
        self.asked = true;
    }

    /// A server was not asked.
    fn missed(&mut self) {
        self.missed = true;
    }

    fn is_whole(&self) -> bool {
        self.asked && !self.heard && !self.missed
    }
}

impl Iteration {
    /// How long a failed zone is remembered where nobody says otherwise. The pipeline's
    /// `failure_ttl` has the same default, and the pipeline passes its setting through
    /// [`Iteration::with_failure`].
    pub const DEFAULT_FAILURE: Duration = Duration::from_secs(60);

    /// How long a lame server is left alone where nobody says otherwise: thirty minutes, the
    /// least RFC 4697 section 2.2.1 recommends. `lame_interval_minutes` in `server.toml` has the
    /// same default.
    pub const DEFAULT_LAME_INTERVAL: Duration = Duration::from_secs(30 * 60);

    pub fn new(client: UpstreamClient, delegations: Arc<Delegations>, limits: Limits) -> Self {
        Self {
            stray: Stray::Refuse,
            client,
            delegations,
            limits,
            failure: Self::DEFAULT_FAILURE,
            priming: Arc::new(Priming::new(ROOT_HINTS.to_vec())),
            health: Arc::default(),
            lame_interval: Self::DEFAULT_LAME_INTERVAL,
            hedge: true,
            parallel: Parallel::One,
            subnet_exclusions: Vec::new(),
            family: Family::Enabled,
            minimiser: Minimiser::default(),
            disbelieved: Arc::default(),
            cache: None,
            flushes: None,
            validator: None,
            bound: None,
            outside: None,
            fence: None,
            #[cfg(any(test, all(debug_assertions, feature = "test-routes")))]
            routes: Vec::new(),
            #[cfg(test)]
            member_ends: None,
            #[cfg(test)]
            grace_gate: None,
        }
    }

    /// This walk, bound to the stub of `start` with `delegations` as its store: no root, no answer
    /// cache, no validation and no DO bit, and the rest of its settings as they are
    /// (`crate::stub`). The DO bit and the validator go and come back together, so a private server
    /// that knows no EDNS still answers a walk that validates nothing.
    pub(crate) fn bound_to(
        &self,
        start: Arc<crate::stub::StubStart>,
        delegations: Arc<Delegations>,
        outside: Option<Arc<crate::stub::Outside>>,
    ) -> Self {
        Self {
            client: self.client.clone().with_dnssec(false),
            delegations,
            disbelieved: Arc::default(),
            cache: None,
            validator: None,
            bound: Some(start),
            outside,
            ..self.clone()
        }
    }

    /// This walk with `routes` for the servers of its stub named under a private name, where it
    /// has an ordinary route.
    pub(crate) fn with_outside_routes(
        mut self,
        routes: Vec<(Name<'static>, crate::stub::PrivateRoute)>,
    ) -> Self {
        if let Some(outside) = self.outside.take() {
            let outside = crate::stub::Outside::clone(&outside).with_routes(routes);
            self.outside = Some(Arc::new(outside));
        }
        self
    }

    /// This walk with `delegations` as its store, for a walk of a stub that a reload keeps.
    pub(crate) fn with_store(self, delegations: Arc<Delegations>) -> Self {
        Self {
            delegations,
            ..self
        }
    }

    /// This walk as the ordinary route of a stub, which asks about no name at or below one of
    /// `private` and follows no alias (`crate::stub::Outside`).
    pub(crate) fn fenced(&self, private: Arc<[Name<'static>]>) -> Self {
        Self {
            fence: Some(private),
            ..self.clone()
        }
    }

    /// Whether a delegation at `apex` stays out of the store: the apex of the stub this walk is
    /// bound to, whose start is pinned.
    fn pins(&self, apex: &Name<'_>) -> bool {
        self.bound
            .as_ref()
            .is_some_and(|start| start.apex() == apex)
    }

    /// The same, leaving a lame server alone for `interval` for the zone it failed.
    #[must_use]
    pub fn with_lame_interval(mut self, interval: Duration) -> Self {
        self.lame_interval = interval;
        self
    }

    /// The same, asking a second name server where the first is slow, or never.
    #[must_use]
    pub fn with_hedge(mut self, hedge: bool) -> Self {
        self.hedge = hedge;
        self
    }

    /// The same, asking `parallel` name servers of a zone at once at the first exchange with it.
    /// With [`Parallel::One`], the walk asks one, and `hedge` acts. With more, the first exchange
    /// is a group, and `hedge` adds nothing there.
    #[must_use]
    pub fn with_parallel(mut self, parallel: Parallel) -> Self {
        self.parallel = parallel;
        self
    }

    /// How many name servers the first exchange with a zone asks at once, as
    /// [`Iteration::with_parallel`] set it.
    pub const fn parallel(&self) -> Parallel {
        self.parallel
    }

    /// How many name servers the first exchange of `walk` asks at once: the setting, or one where
    /// no client waits on the question of `walk`, such as a prefetch. The offer
    /// of the question says so, and it reaches every walk of the question: a lookup of the address
    /// of a name server, inside this walk or through a stub, and each chain question of its chase.
    fn parallel_of(&self, walk: &Walk) -> Parallel {
        match walk.budget().offer().waited_on() {
            true => self.parallel,
            false => Parallel::One,
        }
    }

    /// The same, never telling a server of a zone at one of `suffixes` part of a client's address.
    #[must_use]
    pub fn with_subnet_exclusions(mut self, suffixes: Vec<Name<'static>>) -> Self {
        self.subnet_exclusions = suffixes;
        self
    }

    /// The same, reaching name servers over `family`.
    #[must_use]
    pub fn with_family(mut self, family: Family) -> Self {
        self.family = family;
        self
    }

    /// The same, remembering a failed zone for `failure`.
    pub fn with_failure(mut self, failure: Duration) -> Self {
        self.failure = failure;
        self
    }

    /// The same, priming from `hints` rather than from [`ROOT_HINTS`]. An operator with a root of
    /// their own names its servers here. An empty list is the configuration reader's to refuse,
    /// because a recursive mode with no way to a root answers nothing. The walk that the stub zones
    /// of a forwarding server are bound to takes an empty list, because a walk bound to a stub never
    /// primes (`crate::stub`).
    pub fn with_hints(mut self, hints: Vec<IpAddr>) -> Self {
        let retry_floor = self.priming.retry_floor;
        let mut priming = Priming::new(hints);
        priming.retry_floor = retry_floor;
        self.priming = Arc::new(priming);
        self
    }

    /// The same, sending a query for `address` to `socket` instead of to port 53 there.
    ///
    /// For a test that serves a namespace on loopback, which the walk never asks, so it names its
    /// servers by documentation addresses and routes them here. Built only for this crate's own
    /// tests and under the `test-routes` feature in a build with debug assertions, which only a
    /// dev-dependency turns on.
    #[cfg(any(test, all(debug_assertions, feature = "test-routes")))]
    #[must_use]
    pub fn with_route(mut self, address: IpAddr, socket: SocketAddr) -> Self {
        self.routes.push((address, socket));
        self
    }

    /// A build without debug assertions holds no hook above. A twin of its name makes such a build
    /// fail to compile where the gate is lost.
    #[cfg(all(not(test), not(debug_assertions), feature = "test-routes"))]
    #[allow(dead_code)]
    fn with_route(self) -> Self {
        self
    }

    /// The same, holding a failed priming off the next one for `floor`.
    pub fn with_retry_floor(mut self, floor: Duration) -> Self {
        let mut priming = Priming::new(self.priming.hints.clone());
        priming.retry_floor = floor;
        self.priming = Arc::new(priming);
        self
    }

    /// The same, carrying the priming state of `previous` where it primes from the same hints into
    /// the same store: the single-flight, and the cooldown after a failure.
    ///
    /// A reload builds a new `Iteration`, and a new priming state forgets a failure a moment ago,
    /// so every reload during an outage cost a round of timeouts. It also let a priming start
    /// beside one already running. Found by review.
    ///
    /// The speed of each name server is carried always. It is a property of the machines, and no
    /// setting changes it.
    ///
    /// The shortened names the `relaxed` mode disbelieved are carried where the store of zone cuts
    /// is the same one, because they are what the servers of those zones said. A new store is a
    /// new root, and what its zones say is another question. Review found a reload forgetting them.
    #[must_use]
    pub fn keeping(mut self, previous: &Self) -> Self {
        self.health = Arc::clone(&previous.health);
        let same_store = Arc::ptr_eq(&previous.delegations, &self.delegations);
        if same_store {
            self.disbelieved = Arc::clone(&previous.disbelieved);
        }
        let same = previous.priming.hints == self.priming.hints
            && previous.priming.retry_floor == self.priming.retry_floor
            && same_store;
        if same {
            self.priming = Arc::clone(&previous.priming);
        }
        self
    }

    /// The same, offering 1232 at most for a minute to a server that lost a larger datagram,
    /// reading and writing `marks` ([`UpstreamClient::with_payload_marks`]). The walk of a stub and
    /// priming take the client of their walk, so they read it too. The forwarders of a stub take
    /// the forwarding `Resolution`, which gets the table through
    /// [`crate::Resolution::with_payload_marks`].
    #[must_use]
    pub fn with_payload_marks(mut self, marks: Arc<crate::PayloadMarks>) -> Self {
        self.client = self.client.with_payload_marks(marks);
        self
    }

    /// The same, shortening names by `minimiser`.
    #[must_use]
    pub fn with_minimiser(mut self, minimiser: Minimiser) -> Self {
        self.minimiser = minimiser;
        self
    }

    /// The same, reading and writing `cache` under `generation` for the names a shortened query
    /// asks about. The pipeline lends its own, with the generation of the policy it builds.
    #[must_use]
    pub fn caching(mut self, cache: Arc<Cache>, generation: Generation) -> Self {
        self.cache = Some((cache, generation));
        self
    }

    /// The same, dropping each write of a walk that started before a flush the count shows.
    #[must_use]
    pub fn with_flushes(mut self, flushes: Arc<tadoru_core::Flushes>) -> Self {
        self.flushes = Some(flushes);
        self
    }

    /// The same, judging each reply the walk takes by the chain of trust, with `validator`.
    #[must_use]
    ///
    /// Every query the walk sends then carries DO and CD, and no retry drops the OPT record.
    pub fn with_validator(mut self, validator: Arc<Validator>) -> Self {
        self.validator = Some(validator);
        self.client = self.client.with_dnssec(true);
        self
    }

    /// Whether `walk` may still write: no count was lent, or no flush ran since it started.
    fn unflushed(&self, walk: &Walk) -> bool {
        match (&self.flushes, walk.seen()) {
            (Some(flushes), Some(seen)) => !flushes.since(seen),
            _ => true,
        }
    }

    /// How much of the name each server on the way down is told.
    pub const fn minimiser(&self) -> Minimiser {
        self.minimiser
    }

    /// How fast each name server address answered, and which failed, shared by every clone of this
    /// walk and carried across a reload by [`Iteration::keeping`].
    pub fn health(&self) -> &Arc<ServerHealth> {
        &self.health
    }

    /// The addresses priming asks.
    pub fn hints(&self) -> &[IpAddr] {
        &self.priming.hints
    }

    /// The suffixes whose servers never hear part of a client's address.
    pub fn subnet_exclusions(&self) -> &[Name<'static>] {
        &self.subnet_exclusions
    }

    pub fn delegations(&self) -> &Arc<Delegations> {
        &self.delegations
    }

    /// Walk to the answer for `request`, and answer with a reply as a name server would send it.
    ///
    /// The reply holds the question, the response code, the answer section and, for a denial, the
    /// SOA in the authority section. So the caller reads it the way it reads a forwarded reply,
    /// and the answer cache stores it by the same rules. Its header flags mean nothing, because
    /// the caller writes its own.
    ///
    /// Where the walk validates, each reply it takes is judged where it is read, and the verdict
    /// holds the state of every set of the answer. The wall clock is read once for the answer.
    pub async fn resolve(
        &self,
        request: &Request<'_>,
        deadline: Instant,
    ) -> Result<Walked, IterationError> {
        self.resolve_traced(request, deadline, &mut Path::off())
            .await
    }

    /// [`Iteration::resolve`], recording each exchange of the walk in `path`, on an error too.
    pub async fn resolve_traced(
        &self,
        request: &Request<'_>,
        deadline: Instant,
        path: &mut Path,
    ) -> Result<Walked, IterationError> {
        self.resolve_offering(request, deadline, &Offer::default(), path)
            .await
    }

    /// [`Iteration::resolve_traced`], its datagrams offering what `offer`, the state of the client
    /// question, says: the walk of a stub whose reply the pipeline chases shares it with the chase.
    pub async fn resolve_offering(
        &self,
        request: &Request<'_>,
        deadline: Instant,
        offer: &Offer,
        path: &mut Path,
    ) -> Result<Walked, IterationError> {
        let seen = self.flushes.as_ref().map(|flushes| flushes.seen());
        let mut walk = Walk::new(self.limits)
            .offering(offer)
            .seeing(seen)
            .tracing(path.nested());
        let mut judging = self
            .validator
            .as_ref()
            .map(|validator| Judging::new(validator, &request.question.name, walk.seen()));
        let resolved = self
            .walk(&mut walk, request, deadline, judging.as_mut())
            .await;
        path.absorb(walk.take_path(), Purpose::Answer);
        let resolved = resolved?;
        let bare = resolved.is_bare();
        let mut reply = reply_of(request, resolved);
        // The widest SCOPE a server returned to the client subnet option, carried back on the
        // option that went out, so the caller can store the answer under that network.
        // A walk whose option no server echoed returns none,
        // which is SCOPE 0.
        if let (Some(option), Some(scope)) = (request.client_subnet, walk.subnet_scope()) {
            let edns = dns_proto::Edns::new(dns_proto::Edns::DEFAULT_PAYLOAD_SIZE)
                .with_client_subnet(Some(&option.with_scope(scope)));
            reply.edns = Some(edns);
        }
        Ok(Walked {
            reply,
            verdict: judging.map(|judging| Verdict::of(judging.sets)),
            arrived: walk.arrived(),
            bare,
        })
    }

    /// [`Iteration::resolve`], spending from `share`, the chain questions and the crypto budget of
    /// a client question whose aliases crossed routes before this walk, and giving back what is
    /// left. The walk keeps its own bound of queries besides. A walk that validates nothing gives
    /// the share back as it came. Each exchange of the walk is recorded in `path`, and each
    /// datagram offers what `offer`, the state of that client question, says, with a validator or
    /// without.
    pub async fn resolve_sharing(
        &self,
        request: &Request<'_>,
        deadline: Instant,
        share: Share,
        offer: &Offer,
        path: &mut Path,
    ) -> (Result<Walked, IterationError>, Share) {
        let Some(validator) = self.validator.as_ref() else {
            let walked = self.resolve_offering(request, deadline, offer, path).await;
            return (walked, share);
        };
        let seen = self.flushes.as_ref().map(|flushes| flushes.seen());
        let mut walk = Walk::new(self.limits)
            .offering(offer)
            .seeing(seen)
            .tracing(path.nested());
        let mut judging =
            Judging::new(validator, &request.question.name, walk.seen()).sharing(share);
        let resolved = self
            .walk(&mut walk, request, deadline, Some(&mut judging))
            .await;
        path.absorb(walk.take_path(), Purpose::Answer);
        let back = Share {
            asked: judging.asked.unwrap_or(0),
            budget: std::mem::take(&mut judging.budget),
        };
        let resolved = match resolved {
            Ok(resolved) => resolved,
            Err(error) => return (Err(error), back),
        };
        let bare = resolved.is_bare();
        let mut reply = reply_of(request, resolved);
        if let (Some(option), Some(scope)) = (request.client_subnet, walk.subnet_scope()) {
            let edns = dns_proto::Edns::new(dns_proto::Edns::DEFAULT_PAYLOAD_SIZE)
                .with_client_subnet(Some(&option.with_scope(scope)));
            reply.edns = Some(edns);
        }
        let walked = Walked {
            reply,
            verdict: Some(Verdict::of(judging.sets)),
            arrived: walk.arrived(),
            bare,
        };
        (Ok(walked), back)
    }

    /// Walk to the reply for one chain question of another driver, and judge nothing of it: the
    /// chase that asked checks the sets itself. The forwarding driver asks the walk this way for a
    /// chain question its route sends to the walk.
    ///
    /// Each exchange of the walk is recorded in `path`, on an error too. Its datagrams offer what
    /// `offer`, the state of the client question of the chase, says.
    pub async fn resolve_unjudged(
        &self,
        request: &Request<'_>,
        deadline: Instant,
        offer: &Offer,
        path: &mut Path,
    ) -> Result<Message<'static>, IterationError> {
        let seen = self.flushes.as_ref().map(|flushes| flushes.seen());
        let mut walk = Walk::new(self.limits)
            .offering(offer)
            .seeing(seen)
            .tracing(path.nested());
        let resolved = self.walk(&mut walk, request, deadline, None).await;
        path.absorb(walk.take_path(), Purpose::Answer);
        Ok(reply_of(request, resolved?))
    }

    /// Ask each server of the zone that holds `name` for the SOA record at `name`, and judge each
    /// reply alone. The NTA task asks this before it lifts a negative trust anchor.
    ///
    /// Answers one state per reply, and `None` for a server that gave no reply the walk can judge.
    /// The first state comes from an ordinary walk to the name, which also puts the zone in the
    /// store. Each state after it comes from one server of the zone that the store knows, up to
    /// [`PROBED_SERVERS`], asked at once. Each server is asked at the first address in the health
    /// order. A server known by name alone is not looked up. RFC 7646 section 4 asks for a check
    /// of every server of the zone, because a zone with one fixed server and one broken server
    /// otherwise lifts on one reply.
    ///
    /// Each server is judged on its own reply, but with the links of the chain store. So the
    /// check covers the signatures that each server gives, over the keys that the walk proved.
    /// A server that gives other keys and the same signatures passes.
    ///
    /// The probe ignores every negative trust anchor, and it reads and writes no answer cache.
    /// Empty where the walk does not validate.
    pub async fn probe(&self, name: &Name<'static>, deadline: Instant) -> Vec<Option<Validation>> {
        let Some(validator) = self.validator.as_deref() else {
            return Vec::new();
        };
        let probing = Self {
            cache: None,
            validator: Some(Arc::new(validator.ignoring_negative_anchors())),
            stray: Stray::Deny,
            ..self.clone()
        };
        let request = Request {
            dnssec_ok: true,
            ..Request::new(Question {
                name: name.clone(),
                qtype: RecordType::SOA,
                qclass: Class::IN,
            })
        };
        // A probe is work of the server, so each walk of it sends no group, as the walk of a
        // prefetch does. It still asks each server of the zone below, at once.
        let walked = probing
            .resolve_offering(
                &request,
                deadline,
                &Offer::default().unwaited(),
                &mut Path::off(),
            )
            .await
            .ok();
        let mut states = vec![
            walked
                .and_then(|walked| walked.verdict)
                .map(|verdict| verdict.validation),
        ];
        let Some((zone, addresses)) = probing.probed_servers(name) else {
            return states;
        };
        // At once rather than in turn, so a silent server does not spend the deadline of the
        // servers after it.
        let mut asking = tokio::task::JoinSet::new();
        for address in addresses {
            let (probing, zone, request) = (probing.clone(), zone.clone(), request.clone());
            asking.spawn(async move { probing.probe_at(&zone, &request, address, deadline).await });
        }
        while let Some(state) = asking.join_next().await {
            // A task that panicked gave no reply the walk can judge.
            states.push(state.ok().flatten());
        }
        states
    }

    /// The reply of each server of the zone that holds `name` to the SOA question at `name`, with
    /// DO and CD set, judged by nobody. It is the probe of [`Iteration::probe`] for a route that
    /// judges what its walk brings back itself, the route of a stub, whose chain runs above the
    /// apex the walk never asks.
    ///
    /// The first reply comes from an ordinary walk to the name, and each after it from one server
    /// of the zone, read as the walk reads it, as in [`Iteration::probe`]. `None` for a server
    /// that gave no reply the walk can act on.
    pub(crate) async fn probe_replies(
        &self,
        name: &Name<'static>,
        deadline: Instant,
    ) -> Vec<ProbeReply> {
        let probing = Self {
            cache: None,
            stray: Stray::Deny,
            ..self.clone()
        };
        let request = Request {
            dnssec_ok: true,
            checking_disabled: true,
            ..Request::new(Question {
                name: name.clone(),
                qtype: RecordType::SOA,
                qclass: Class::IN,
            })
        };
        // A probe is work of the server, so each walk of it sends no group, as the walk of a
        // prefetch does. It still asks each server of the zone below, at once.
        let walked = probing
            .resolve_offering(
                &request,
                deadline,
                &Offer::default().unwaited(),
                &mut Path::off(),
            )
            .await
            .ok();
        let mut replies =
            vec![ProbeReply::of(walked.map(|walked| walked.reply).filter(
                |reply| !crate::resolution::is_failure_code(reply.rcode()),
            ))];
        let Some((zone, addresses)) = probing.probed_servers(name) else {
            return replies;
        };
        let mut asking = tokio::task::JoinSet::new();
        for address in addresses {
            let (probing, zone, request) = (probing.clone(), zone.clone(), request.clone());
            asking.spawn(async move {
                let Some((_, step)) = probing.probe_step(&zone, &request, address, deadline).await
                else {
                    return ProbeReply::Silent;
                };
                // A restart is an alias whose reply does not settle its target.
                match step {
                    Step::Restart { .. } => ProbeReply::Alias,
                    step => ProbeReply::of(reply_of_step(&request, step, zone.apex())),
                }
            });
        }
        while let Some(reply) = asking.join_next().await {
            // A task that panicked gave no reply the walk can read.
            replies.push(reply.unwrap_or(ProbeReply::Silent));
        }
        replies
    }

    /// The zone that holds `name` in the store, and the first address of each of its servers in
    /// the health order, [`PROBED_SERVERS`] at most. `None` where the store holds no zone for it.
    fn probed_servers(&self, name: &Name<'_>) -> Option<(Delegation, Vec<IpAddr>)> {
        let now = std::time::Instant::now();
        let zone = self.delegations.closest(name, RecordType::SOA, now)?;
        let addresses = self
            .health
            .order_in(
                &zone,
                self.delegations.turn(zone.apex()),
                now,
                self.lame_interval,
                self.family,
            )
            .into_iter()
            .filter_map(|server| server.addresses.first().copied())
            .take(PROBED_SERVERS)
            .collect();
        Some((zone, addresses))
    }

    /// The state of the reply of the server at `address` to `request`, judged with its own
    /// evidence and the zone as its speaker. `None` where no reply came, where the reply says
    /// nothing the walk can act on, and where the chase ran out of its bounds or the deadline.
    async fn probe_at(
        &self,
        zone: &Delegation,
        request: &Request<'_>,
        address: IpAddr,
        deadline: Instant,
    ) -> Option<Validation> {
        let validator = self.validator.as_ref()?;
        let (mut walk, step) = self.probe_step(zone, request, address, deadline).await?;
        let chase = chase_of_step(&step, &request.question, zone.apex())?;
        let mut judging = Judging::new(validator, &request.question.name, walk.seen());
        self.validate(
            &mut walk,
            &mut judging,
            chase,
            step_records(&step),
            deadline,
        )
        .await
        .ok()
        .map(|verdict| verdict.validation)
    }

    /// The step that the reply of the server at `address` to `request` makes, read as the walk
    /// reads it, with the walk that read it. `None` where no reply came, where the reply says
    /// nothing the walk can act on, and where the deadline passed. The probes call it on a walk
    /// with `Stray::Deny`, so an alias that leads nowhere gives the NODATA it gave before the
    /// reader refused it.
    async fn probe_step(
        &self,
        zone: &Delegation,
        request: &Request<'_>,
        address: IpAddr,
        deadline: Instant,
    ) -> Option<(Walk, Step)> {
        // Work of the server: the chain questions of its judgement ask one server at a time.
        let mut walk = Walk::new(self.limits)
            .offering(&Offer::default().unwaited())
            .seeing(self.flushes.as_ref().map(|flushes| flushes.seen()));
        walk.permit().ok()?;
        let now = Instant::now();
        if now >= deadline {
            return None;
        }
        let socket = self.socket(address);
        let exchange = self
            .client
            .exchange_counted(
                Ask {
                    request,
                    protocol: UpstreamProtocol::Udp,
                    address: &UpstreamAddress::plain(socket),
                    deadline: deadline.min(now + self.client.timeout()),
                    recursion: Recursion::Clear,
                    on_mismatch: OnMismatch::MoveOn,
                },
                &Sends::within(Allowance::FULL).spending(walk.budget()),
            )
            .await;
        // The budget of the walk counted the exchange as it went out, before the reply is read or
        // validated, so the chase that validates it spends from what is left. The first version
        // never charged it, and the chase could take a walk past its bound. Found by review.
        walk.charge(socket, &request.question, exchange.used);
        let reply = exchange.reply.ok()?;
        let asked = Asked {
            name: &request.question.name,
            qtype: request.question.qtype,
            zone: zone.apex(),
            query: Query::Whole,
        };
        // The reply the walk would refuse gives no state: its sets can each be signed, and the
        // reader keeps the alias and drops the rest, so the probe would call Secure what the walk
        // never serves. Found by review.
        if unwalkable_reply(&reply, asked, socket) {
            return None;
        }
        let step = self
            .judge(
                &mut walk,
                &reply,
                asked,
                zone,
                request,
                Query::Whole,
                address,
                socket,
                std::time::Instant::now(),
            )
            .ok()??;
        Some((walk, step))
    }

    /// One walk, from the closest zone the store knows down to an answer or a denial.
    ///
    /// An alias sends it back to the store for the target, because the zone that held the alias
    /// does not hold its target. The records collected on the way are this walk's own. A nested
    /// lookup makes its own collection, so its aliases never reach the client.
    ///
    /// `judging` is where the walk validates. A nested lookup and a chain question pass `None`:
    /// their replies are not the client's answer, and the chase checks the sets it asked for
    /// itself.
    fn walk<'a>(
        &'a self,
        walk: &'a mut Walk,
        request: &'a Request<'a>,
        deadline: Instant,
        mut judging: Option<&'a mut Judging>,
    ) -> Walking<'a> {
        Box::pin(async move {
            let qtype = request.question.qtype;
            let mut collected = Collected::default();
            let mut effective: Name<'static> = request.question.name.clone().into_owned();
            loop {
                let now = std::time::Instant::now();
                // A walk of a stub stops at a name outside the stub. Where an alias led there, the
                // chain so far is the answer, and the caller chases the rest on the route of that
                // name. The store of the stub has nothing to say about it.
                if let Some(start) = &self.bound
                    && !effective.is_subdomain_of(start.apex())
                {
                    let records = collected.into_records();
                    if records.is_empty() {
                        return Err(IterationError::OutsideStub {
                            apex: start.apex().clone(),
                        });
                    }
                    return Ok(Resolved::Answer {
                        records,
                        zone: start.apex().clone(),
                        evidence: tadoru_core::Evidence::default(),
                    });
                }
                // The ordinary route of a stub asks about no private name of this server, whether it
                // is a server of the stub or a server on the way to it. Review found the public walk
                // asking the root for one.
                if let Some(private) = self.fence.as_deref().and_then(|fence| {
                    fence
                        .iter()
                        .find(|private| effective.is_subdomain_of(private))
                }) {
                    return Err(IterationError::PrivateName {
                        private: private.clone(),
                    });
                }
                // The root comes from priming, which answers from the store where it holds a live
                // one. Every other zone comes from the store alone.
                let mut zone = match self.delegations.closest(&effective, qtype, now) {
                    Some(zone) if !zone.apex().is_root() => zone,
                    // The walk of a stub has no root to go to, and the name is inside the stub, so
                    // the start answers for it where the store lost it.
                    _ if let Some(start) = &self.bound => {
                        let Some(pinned) = start.delegation(now) else {
                            return Err(IterationError::OutsideStub {
                                apex: start.apex().clone(),
                            });
                        };
                        let _held = self.delegations.insert(pinned.clone(), start.apex(), now);
                        pinned
                    }
                    _ => {
                        // A failed root is not primed again while its mark lasts, because priming
                        // asks the root's servers. Found by review.
                        if let Some(failed) =
                            self.delegations
                                .failing_zone(&effective, &Name::root(), now)
                        {
                            return Err(IterationError::Unresolvable { zone: failed });
                        }
                        self.root(walk, deadline)
                            .await
                            .map_err(IterationError::Priming)?
                    }
                };
                // A zone whose every server failed a moment ago fails again at once, rather than
                // costing a timeout for every name in it (RFC 9520 section 3.2). So does a name
                // in a failed zone below the closest one, whose delegation died: asking its
                // parent about it is the flood section 3.3 forbids. Review found the first
                // version reading the closest zone alone.
                if let Some(failed) = self.delegations.failing_zone(&effective, zone.apex(), now) {
                    return Err(IterationError::Unresolvable { zone: failed });
                }
                // Whether this name is still being shortened (RFC 9156). Every restart starts the
                // schedule again, because the name it resolves is a new one.
                let mut shortening = self.minimiser.mode() != Mode::Off;
                let mut sent: u8 = 0;
                // The name the schedule counts labels from: the zone asked, or a shortened name
                // below it that the cache says exists, which is step 5 going back to step 3.
                let mut base: Name<'static> = zone.apex().clone();
                // Whether the next query carries the whole name once, which is the fallback. A
                // referral it gets starts the shortening again one zone deeper, so the zones below
                // the broken one still hear one label at a time.
                let mut whole_once = false;
                // One zone cut deeper each turn, until a server says something other than a
                // referral. The reader refuses a referral that is not deeper, so this ends.
                let target = loop {
                    if shortening
                        && !whole_once
                        && let Some(child) = self.minimiser.next(&base, &effective, sent)
                    {
                        sent = sent.saturating_add(1);
                        match self
                            .shortened(
                                walk,
                                &zone,
                                &child,
                                &effective,
                                request,
                                deadline,
                                judging.as_deref_mut(),
                            )
                            .await?
                        {
                            Short::Referred(below) => {
                                zone = self.descend(walk, below, zone.apex(), &effective, qtype);
                                base = zone.apex().clone();
                            }
                            Short::Stop => shortening = false,
                            Short::Skip => base = child,
                            Short::Whole => whole_once = true,
                            // `shortened` judged it already, where the walk validates.
                            Short::Gone(denial) => {
                                return Ok(Resolved::Denial {
                                    denial,
                                    records: collected.into_records(),
                                });
                            }
                            Short::Rewritten { records, target } => {
                                walk.follow(1).map_err(IterationError::Spent)?;
                                if let Some(judging) = judging.as_deref_mut() {
                                    let chase = chase_of_sets(&records, None, zone.apex());
                                    let verdict = self
                                        .validate(walk, judging, chase, &records, deadline)
                                        .await?;
                                    judging.sets.extend(verdict.sets);
                                }
                                collected.extend(records);
                                break target;
                            }
                            Short::TooLong(records) => {
                                if let Some(judging) = judging.as_deref_mut() {
                                    let chase = chase_of_sets(&records, None, zone.apex());
                                    let verdict = self
                                        .validate(walk, judging, chase, &records, deadline)
                                        .await?;
                                    judging.sets.extend(verdict.sets);
                                }
                                collected.extend(records);
                                return Ok(Resolved::TooLong(collected.into_records()));
                            }
                        }
                        continue;
                    }
                    whole_once = false;
                    let asking = Request {
                        question: Question {
                            name: effective.clone(),
                            qtype,
                            qclass: Class::IN,
                        },
                        ..*request
                    };
                    let Heard {
                        mut step,
                        from,
                        arrived,
                    } = self
                        .ask(walk, &zone, &asking, Query::Whole, None, deadline)
                        .await?;
                    // The reply is judged where it is read, with its own evidence, and the zone
                    // asked as its speaker.
                    if let Some(judging) = judging.as_deref_mut()
                        && let Some(chase) = chase_of_step(&step, &asking.question, zone.apex())
                    {
                        // What the answer held before this reply, for a second reply that
                        // replaces it.
                        let held = judging.held.clone();
                        let mut verdict = Some(
                            self.validate(walk, judging, chase, step_records(&step), deadline)
                                .await?,
                        );
                        if verdict.as_ref().is_some_and(lacks_records) {
                            let first = std::mem::replace(&mut judging.held, held);
                            match self
                                .ask_again(
                                    walk,
                                    judging,
                                    &zone,
                                    &asking,
                                    Query::Whole,
                                    from,
                                    deadline,
                                )
                                .await?
                            {
                                Some((again, judged)) => (step, verdict) = (again, judged),
                                None => judging.held = first,
                            }
                        }
                        if let Some(verdict) = verdict {
                            judging.sets.extend(verdict.sets);
                        }
                    }
                    // Where `ask_again` replaced the step, its reply arrived later. The time of the
                    // first reply still holds, so the records lose a little more than they spent,
                    // and never less.
                    if !matches!(step, Step::Referred(_)) {
                        walk.note_arrived(arrived);
                    }
                    match step {
                        Step::Answered { records, evidence } => {
                            collected.extend(records);
                            return Ok(Resolved::Answer {
                                records: collected.into_records(),
                                zone: zone.apex().clone(),
                                evidence,
                            });
                        }
                        Step::Denied { denial, records } => {
                            collected.extend(records);
                            return Ok(Resolved::Denial {
                                denial,
                                records: collected.into_records(),
                            });
                        }
                        Step::TooLong { records } => {
                            collected.extend(records);
                            return Ok(Resolved::TooLong(collected.into_records()));
                        }
                        Step::Restart {
                            effective, records, ..
                        } => {
                            collected.extend(records);
                            break effective;
                        }
                        Step::Referred(child) => {
                            zone = self.descend(walk, child, zone.apex(), &effective, qtype);
                            base = zone.apex().clone();
                        }
                        // `ask` answers a whole query with one of the five above and nothing else.
                        Step::StopShortening(_) | Step::Useless(_) => {
                            return Err(IterationError::Unresolvable {
                                zone: zone.apex().clone(),
                            });
                        }
                    }
                };
                // A restart at a name the chain passed through is a loop across zones. The alias
                // bound ends it as well, but only after twelve more rounds of queries.
                if target == request.question.name || collected.passed(&target) {
                    return Err(IterationError::AliasLoop);
                }
                // The ordinary route of a stub follows no alias. Nor does the lookup of the address
                // of a server. The address of a server named by an alias is not used (RFC 2181
                // section 10.3), and the target can be a private name, or fail after the alias and
                // hide it. So the chain so far is the answer. Found by review.
                if self.fence.is_some()
                    || (matches!(qtype, RecordType::A | RecordType::AAAA)
                        && walk.looks_up(&request.question.name))
                {
                    return Ok(Resolved::Answer {
                        records: collected.into_records(),
                        zone: zone.apex().clone(),
                        evidence: tadoru_core::Evidence::default(),
                    });
                }
                effective = target;
            }
        })
    }

    /// Ask the servers of `zone` about `child`, a shortened form of `effective`, and say what the
    /// walk does next.
    ///
    /// The query carries the fixed type and none of the client's flags, because nothing about it
    /// is the client's (RFC 9156 section 2.1). The cache is read first, with the client's type,
    /// which is step 5 of section 3: a cached denial of the shortened name answers the client,
    /// and a cached answer means there is no cut there. A query with the DO or CD bit reads no
    /// cache, the same as the pipeline holds it.
    ///
    /// A denial of the shortened name is where the modes part. `strict` believes it, stores it,
    /// and answers the client with it. `relaxed` asks the whole name once at the same zone,
    /// because a name in the middle of a chain often exists only for the names below it, and
    /// some servers deny such a name. The denial it disbelieves is not stored. A zone whose
    /// servers all failed the short name gets the same one fallback, and at most one runs per
    /// resolution, so a zone that denies every step costs one whole name on the wire rather than
    /// one per step.
    ///
    /// Where the walk validates, the denial is judged first. A denial DNSSEC proved is believed in
    /// both modes and stored, and the fallback is not spent. Only a Secure or Insecure denial is
    /// written to the cache.
    #[allow(clippy::too_many_arguments)]
    async fn shortened(
        &self,
        walk: &mut Walk,
        zone: &Delegation,
        child: &Name<'static>,
        effective: &Name<'_>,
        request: &Request<'_>,
        deadline: Instant,
        mut judging: Option<&mut Judging>,
    ) -> Result<Short, IterationError> {
        // The cache holds no state yet, so a walk that validates reads none of it.
        if !(request.dnssec_ok || request.checking_disabled)
            && self.validator.is_none()
            && let Some(known) = self.cached_child(child, request.question.qtype)
        {
            // The cache gave its records the time left at this moment.
            if matches!(known, Short::Gone(_)) {
                walk.note_arrived(std::time::Instant::now());
            }
            return Ok(known);
        }
        let fall_back = |walk: &mut Walk| {
            let allowed = self.minimiser.mode() == Mode::Relaxed && walk.fall_back();
            if allowed {
                counter!(MINIMISATION_FALLBACKS).increment(1);
                // The shortened name is a part of the client's name, so it follows `store_names`.
                tracing::debug!(
                    zone = %zone.apex(),
                    name = request.store_names.then_some(tracing::field::display(child)),
                    "a shortened name failed, so the whole name goes to the zone once"
                );
            }
            allowed
        };
        // A shortened name this zone denied a moment ago, and the mode disbelieved, is not asked
        // again. The whole name goes at once, as the fallback would have sent it after one more
        // denial. Where this resolution spent its one fallback, the shortened query goes out and
        // its denial is believed, as it always was.
        if self.minimiser.mode() == Mode::Relaxed
            && self
                .disbelieved
                .holds(zone.apex(), child, std::time::Instant::now())
            && fall_back(walk)
        {
            return Ok(Short::Whole);
        }
        counter!(MINIMISED).increment(1);
        let shortened = Question {
            name: child.clone(),
            qtype: self.minimiser.qtype(),
            qclass: Class::IN,
        };
        let asking = Request {
            store_names: request.store_names,
            ..Request::new(shortened.clone())
        };
        let (step, from, arrived) = match self
            .ask(walk, zone, &asking, Query::Shortened, None, deadline)
            .await
        {
            Ok(Heard {
                step,
                from,
                arrived,
            }) => (step, from, arrived),
            // A zone whose servers all failed the short name, and nothing else. A bound spent on
            // the way ends the resolution, as it does everywhere. Found by review.
            Err(
                error @ (IterationError::Unresolvable { .. } | IterationError::Unwalkable { .. }),
            ) => {
                return match fall_back(walk) {
                    true => Ok(Short::Whole),
                    false => Err(error),
                };
            }
            Err(error) => return Err(error),
        };
        Ok(match step {
            Step::Referred(below) => Short::Referred(below),
            Step::StopShortening(Intermediate::NoData(denial)) => {
                // Not the client's answer, so a chain that fails here costs the write alone. The
                // resolution's own bounds and its deadline still end it.
                let verdict = match judging {
                    Some(judging) => {
                        let chase = chase_of_denial(&shortened, &denial, &[], zone.apex());
                        match self.validate(walk, judging, chase, &[], deadline).await {
                            Ok(verdict) => Some(verdict),
                            Err(error) if ends_the_walk(&error) => return Err(error),
                            Err(_) => None,
                        }
                    }
                    None => None,
                };
                if let Some(kept) = self.writable(verdict.as_ref()) {
                    let qtype = Some(self.minimiser.qtype());
                    self.remember(walk, &denial, qtype, kept, verdict.as_ref(), arrived);
                }
                Short::Stop
            }
            Step::StopShortening(Intermediate::Records(records)) => {
                match records
                    .iter()
                    .find(|record| record.record_type() == RecordType::DNAME)
                {
                    // A DNAME with no target, or one the name is not below, adds nothing.
                    Some(dname) => match rewritten(dname, &records, effective) {
                        Short::Stop => Short::Stop,
                        short => {
                            walk.note_arrived(arrived);
                            short
                        }
                    },
                    None => Short::Stop,
                }
            }
            Step::TooLong { records } => {
                walk.note_arrived(arrived);
                Short::TooLong(records)
            }
            Step::Denied { mut denial, .. } => {
                // The client's answer where it is believed, so it is judged as the walk judges
                // every answer. A denial that lacks its proof asks one more server, as the whole
                // name does. Found by review.
                let mut verdict = None;
                if let Some(judging) = judging.as_deref_mut() {
                    let held = judging.held.clone();
                    let chase = chase_of_denial(&shortened, &denial, &[], zone.apex());
                    verdict = Some(self.validate(walk, judging, chase, &[], deadline).await?);
                    if verdict.as_ref().is_some_and(lacks_records) {
                        let first = std::mem::replace(&mut judging.held, held);
                        let again = self.ask_again(
                            walk,
                            judging,
                            zone,
                            &asking,
                            Query::Shortened,
                            from,
                            deadline,
                        );
                        match again.await? {
                            Some((Step::Denied { denial: again, .. }, Some(judged))) => {
                                (denial, verdict) = (again, Some(judged));
                            }
                            // Another kind of reply to the shortened name keeps the first, which
                            // the fallback below still reads.
                            _ => judging.held = first,
                        }
                    }
                }
                let proven = verdict
                    .as_ref()
                    .is_some_and(|verdict| verdict.validation == Validation::Secure);
                if !proven && fall_back(walk) {
                    // The zone chooses the lifetime, so it is capped. Three hours is the most RFC 2308
                    // section 5 advises for a negative answer. Review found a zone able to ask for
                    // a hundred years.
                    if let Some(ttl) = negative_ttl(&denial) {
                        let seconds = u64::from(ttl.seconds()).min(MOST_DISBELIEF.as_secs());
                        let until = std::time::Instant::now() + Duration::from_secs(seconds);
                        self.disbelieved.note(zone.apex(), child, until);
                    }
                    return Ok(Short::Whole);
                }
                // Believed: where DNSSEC proved it, in `strict` mode always, and in `relaxed` mode
                // once the one fallback of this resolution is spent. `relaxed` stores only a
                // proven one, because it has already disbelieved one denial and does not trust the
                // next as far as the cache.
                let stored = proven || self.minimiser.mode() == Mode::Strict;
                if stored && let Some(kept) = self.writable(verdict.as_ref()) {
                    self.remember(walk, &denial, None, kept, verdict.as_ref(), arrived);
                }
                if let (Some(judging), Some(verdict)) = (judging, verdict) {
                    judging.sets.extend(verdict.sets);
                }
                walk.note_arrived(arrived);
                Short::Gone(denial)
            }
            // A shortened query gets none of these, and asking the real question is the safe
            // reading of one that did.
            Step::Answered { .. } | Step::Restart { .. } | Step::Useless(_) => Short::Stop,
        })
    }

    /// What the cache holds for a shortened name, with the client's type: a denial of the name,
    /// or an answer that proves the zone asked holds it.
    fn cached_child(&self, child: &Name<'static>, qtype: RecordType) -> Option<Short> {
        let (cache, generation) = self.cache.as_ref()?;
        let key = CacheKey::new(child.clone(), Class::IN, *generation);
        let now = std::time::Instant::now();
        if let Some(hit) = cache.denial(&key, now)
            && let Value::NameDoesNotExist(denied) = hit.value
        {
            return Some(Short::Gone(gone_of(child, *denied, hit.ttl)));
        }
        match cache.get(&key, qtype, now)?.value {
            Value::Positive(_) | Value::NoRecordsOfThisType(_) => Some(Short::Skip),
            Value::NameDoesNotExist(_) | Value::Failed | Value::Bogus(_) => None,
        }
    }

    /// Store a denial a shortened query met, under the name that went out, where it has an SOA to
    /// give it a lifetime (RFC 2308 section 5). `rtype` is the type it denies, or `None` for a
    /// name that does not exist.
    ///
    /// A walk that validates judges the denial first, and [`Iteration::writable`] gives the state
    /// it is written with. The lifetime its proof allows caps the RFC 2308 one in the cache, so the
    /// cache does not hold a denial past its signatures. The sets of a proof that held go to the
    /// span store, on the ordinary route, because a walk serves no `[[forward]]`. A NXDOMAIN verdict
    /// also joins the answer's, so the writer of the answer fills the same spans again. Both count
    /// down from `arrived`, the moment the reply came, as the lifetime of the proof does.
    fn remember(
        &self,
        walk: &Walk,
        denial: &Denial,
        rtype: Option<RecordType>,
        kept: Kept,
        verdict: Option<&Verdict>,
        arrived: std::time::Instant,
    ) {
        let (Some((cache, generation)), Some(ttl), Some(record)) =
            (&self.cache, negative_ttl(denial), soa_of(denial))
        else {
            return;
        };
        if !self.unflushed(walk) {
            return;
        }
        // The proof goes with it: the NSEC and NSEC3 sets, and the signatures over the SOA.
        let soa_signatures = denial
            .soa
            .as_ref()
            .map(|soa| soa.signature_records(soa.ttl()))
            .unwrap_or_default();
        let evidence = tadoru_core::Evidence::new(denial.evidence.sets().to_vec(), soa_signatures);
        let unproved = tadoru_core::Denial::new(record);
        let proved = evidence.and_then(|evidence| unproved.clone().with_evidence(evidence));
        let answer = NegativeAnswer {
            name: denial.name.clone(),
            class: Class::IN,
            rtype,
            ttl,
            denial: proved.unwrap_or(unproved),
        };
        cache.deny(*generation, &answer, kept, arrived);
        // With `aggressive_nsec` off, the span store stays empty.
        if let Some(verdict) = verdict
            && self
                .validator
                .as_ref()
                .is_some_and(|validator| validator.aggressive)
        {
            crate::synthesis::learn(
                cache,
                *generation,
                verdict,
                &tadoru_core::Via::Upstream,
                arrived,
            );
        }
    }

    /// The state a denial with this verdict is written to the cache with, or `None` where it is
    /// not written. `Unchecked` where the walk does not validate. Otherwise its state with the
    /// lifetime its proof allows, and nothing for Bogus, which only a failure entry holds.
    /// A walk that validates and judged nothing,
    /// which is a nested lookup, writes nothing.
    fn writable(&self, verdict: Option<&Verdict>) -> Option<Kept> {
        match (&self.validator, verdict) {
            (None, _) => Some(Kept::UNCHECKED),
            (Some(_), Some(verdict)) => {
                let kept = verdict.validation.kept()?;
                Some(least_ttl(verdict).map_or(kept, |most| kept.with_ttl(most)))
            }
            (Some(_), None) => None,
        }
    }

    /// Store a referral, and answer with the delegation the walk asks next.
    ///
    /// The store merges the referral with what it holds, by rank, so the copy it answers with can
    /// be better than the referral: an NS set the zone gave about itself outranks the parent's.
    /// Where the store holds nothing for the child after the insert, the walk goes on with the
    /// referral as it arrived. A DS question is the common case, because the store answers it from
    /// the parent.
    fn descend(
        &self,
        walk: &Walk,
        child: Delegation,
        told_by: &Name<'_>,
        effective: &Name<'_>,
        qtype: RecordType,
    ) -> Delegation {
        let now = std::time::Instant::now();
        // Where a flush ran since the walk started, the referral is not stored, and the walk goes
        // on with it as it arrived.
        if !self.unflushed(walk) || self.pins(child.apex()) {
            return child;
        }
        self.delegations.insert(child.clone(), told_by, now);
        match self.delegations.closest(effective, qtype, now) {
            Some(known) if known.apex().is_subdomain_of(child.apex()) => known,
            _ => child,
        }
    }

    /// Ask one more server of `zone`, where the reply of the server at `from` was Bogus because it
    /// lacked records, and judge the second reply. RFC 4035 section 5.4 says to ask again where a
    /// reply lacks the records a proof needs. A secondary that did not load the signed zone yet,
    /// or a box on the path that strips records, gives such a reply, and another server of the
    /// zone can hold them.
    ///
    /// Answers with the second reply and its verdict, which is `None` where the reply is not
    /// judged, such as a referral. Answers `None` to keep the first reply: no other server
    /// replied, a bound or the deadline ran out, or the chase of the second reply failed. The walk
    /// takes one more reply and no third. A server that does not reply is passed over, as in any
    /// ask. A second reply that is Bogus too stands. The aliases of both replies count against
    /// the alias bound, which is the safe side of it.
    ///
    /// A spent bound keeps the first reply rather than end the resolution. The first reply is Bogus
    /// on its own evidence, and an extra question that found nothing does not make it less so.
    #[allow(clippy::too_many_arguments)]
    async fn ask_again(
        &self,
        walk: &mut Walk,
        judging: &mut Judging,
        zone: &Delegation,
        asking: &Request<'_>,
        query: Query,
        from: IpAddr,
        deadline: Instant,
    ) -> Result<Option<(Step, Option<Verdict>)>, IterationError> {
        tracing::debug!(
            zone = %zone.apex(),
            server = %from,
            "a reply lacked the records its proof needs, so one more server is asked"
        );
        // An error that ends the walk goes on, so a deadline spent here is not the first reply
        // kept. Any other error keeps the first reply. Found by review.
        let Heard { step, .. } = match self
            .ask(walk, zone, asking, query, Some(from), deadline)
            .await
        {
            Ok(heard) => heard,
            Err(error) if ends_the_walk(&error) => return Err(error),
            Err(_) => return Ok(None),
        };
        let Some(chase) = chase_of_step(&step, &asking.question, zone.apex()) else {
            return Ok(Some((step, None)));
        };
        match self
            .validate(walk, judging, chase, step_records(&step), deadline)
            .await
        {
            Ok(verdict) => Ok(Some((step, Some(verdict)))),
            Err(error) if ends_the_walk(&error) => Err(error),
            Err(_) => Ok(None),
        }
    }

    /// Ask the servers of `zone` until one says something the walk can act on.
    ///
    /// Answers with an answer, a denial, an alias or a referral. A server that says nothing useful
    /// costs one refused reply and the next server gets the question. A server that does not answer
    /// at one address is asked at its next address.
    ///
    /// `passing` is the address of a server whose reply the walk asks again about. Every address
    /// of that server is passed over, because a reply is what the server holds.
    async fn ask(
        &self,
        walk: &mut Walk,
        zone: &Delegation,
        asking: &Request<'_>,
        query: Query,
        passing: Option<IpAddr>,
        deadline: Instant,
    ) -> Result<Heard, IterationError> {
        let asked = Asked {
            name: &asking.question.name,
            qtype: asking.question.qtype,
            zone: zone.apex(),
            query,
        };
        // A zone another resolution found failing since this walk started is not asked either, and
        // neither is its parent about a name inside it. The name asked is the shortened one where
        // the query is shortened, which is the zone itself when it failed. Found by review.
        if let Some(failed) = self.delegations.failing_zone(
            &asking.question.name,
            zone.apex(),
            std::time::Instant::now(),
        ) {
            return Err(IterationError::Unresolvable { zone: failed });
        }
        // Whether every server was asked, and every one stayed silent for the whole of its timeout.
        // That is the one outcome that says the zone is down rather than this name.
        let mut silence = Silence::new();
        let (mut servers, led) = self.health.order_led(
            zone,
            self.delegations.turn(zone.apex()),
            std::time::Instant::now(),
            self.lame_interval,
            self.family,
        );
        // The server passed over replied, so the zone is not silent. That holds where the order
        // left the server out too. Found by review.
        if passing.is_some() {
            silence.heard();
        }
        let passed = |addresses: &[IpAddr]| passing.is_some_and(|from| addresses.contains(&from));
        servers.retain(|server| !passed(&server.addresses));
        // Where every server needs a lookup, a looked-up address is the only way in, lame or not.
        let only_lookups = servers.iter().all(|server| server.addresses.is_empty());
        // A reply in another case moves the walk to the next server, and the sequence that tells an
        // attacker from a server that rewrites the case runs once, where no server answered: on
        // the first server that mismatched. A zone with one server
        // runs it at once. Review found the first version escalating on the last server listed,
        // so a silent last server left the zone unresolvable.
        let lone = servers.len() == 1;
        let on_mismatch = match lone {
            true => OnMismatch::Escalate,
            false => OnMismatch::MoveOn,
        };
        let mut escalate: Option<(IpAddr, SocketAddr)> = None;
        // A server of the zone sent an answer whose alias chain cannot be walked, which says why the
        // zone failed where no server said anything useful.
        let mut unwalkable = false;
        // Whether a server of this zone may hear the client's subnet at all (RFC 7871 section 12.1).
        let subnet_zone = asking.client_subnet.is_some()
            && crate::subnet::may_carry(zone.apex(), &self.subnet_exclusions);
        let plain = Request {
            client_subnet: None,
            ..asking.clone()
        };
        let mut plan = self.plan_for(&servers, led, walk, asking, query, subnet_zone);
        // The members of the first exchange whose replies the walk did not read, in member order.
        let mut lost: Vec<Lost> = Vec::new();
        // The members of a group that a socket refusal stopped before they sent anything, the lead
        // too. Each is asked again alone, before the next server, so a `break` out of a server and
        // a lead already passed skip none of them. `retried` holds those asked so, and whether that
        // retry heard a reply, which the loop reads where it meets them later.
        let mut stopped: std::collections::VecDeque<Candidate<'_>> =
            std::collections::VecDeque::new();
        let mut retried: Vec<(IpAddr, bool)> = Vec::new();
        // With `Two` or `Three`, a socket refusal is a shortage of this machine that can pass: the
        // walk marks the address and goes on. A mark goes where its address later gets a socket.
        // One still set at the end ends the walk with `NoSocketsLeft`, which is no failure of the
        // network, so the zone is not marked failing. With `One`, a refusal ends the walk at once,
        // as before.
        let marks_refusals = self.parallel_of(walk) != Parallel::One;
        let mut refused: Vec<IpAddr> = Vec::new();
        let mut refused_limit: Option<usize> = None;
        // A server with no address that leads while servers with one follow it leads on an
        // explore turn. Its lookup gets one timeout, the price of exploring a slow server, so
        // the servers after it still have the rest of the deadline. Found by review.
        let exploring = servers
            .first()
            .is_some_and(|lead| lead.addresses.is_empty())
            && servers.iter().any(|server| !server.addresses.is_empty());
        // The first address of this zone whose datagram of more than 1232 bytes was lost, and the
        // address of the one retry at 1232 once it is asked. Where every server was asked and none
        // answered, that address is asked once more: the one exception to one whole question per
        // address. The retry spends from the same deadline, budget and allowance, and its reply is
        // read as any other.
        let mut lost_large: Option<(&Name<'static>, IpAddr)> = None;
        let mut again: Option<IpAddr> = None;
        let mut servers = std::collections::VecDeque::from(servers);
        let mut at = 0;
        loop {
            let again_alone = stopped.pop_front();
            if let Some(member) = again_alone {
                retried.push((member.address, false));
            }
            let server = match again_alone
                .map(Candidate::alone)
                .or_else(|| servers.pop_front())
            {
                Some(server) => server,
                None => match lost_large.take() {
                    Some((name, address)) => {
                        again = Some(address);
                        Server {
                            name,
                            addresses: vec![address],
                        }
                    }
                    None => break,
                },
            };
            let first = at == 0;
            at += 1;
            let addresses = match server.addresses.is_empty() {
                true => {
                    let until = match exploring && first {
                        true => deadline.min(Instant::now() + self.client.timeout()),
                        false => deadline,
                    };
                    let mut found = self
                        .address_of(walk, zone.apex(), server.name, deadline, until)
                        .await?;
                    // A lookup can find an address marked lame for this zone, such as glue that
                    // expired, or one that is down, and the order never saw it. Found by review.
                    if !only_lookups {
                        let now = std::time::Instant::now();
                        found.retain(|address| {
                            !self
                                .health
                                .lame(zone.apex(), *address, now, self.lame_interval)
                                && !self.health.down(*address)
                        });
                    }
                    found
                }
                false => server.addresses,
            };
            // A server named outside the zone shows its addresses only after the lookup.
            if passed(&addresses) {
                continue;
            }
            let mut tried = false;
            for address in addresses {
                let socket = self.socket(address);
                // The retry at 1232 is the one exchange past the rule of one whole question per
                // address below, and it can go to the half of a hedge that lost.
                let retry = again == Some(address);
                // The losing half of a hedge was asked already, and the hedge booked its reply, its
                // refusal and its case when it settled. So the loop passes it here. Asking it again
                // sent a shortened query twice. Found by review.
                if let Some(gone) = lost.iter().find(|gone| gone.address == address && !retry) {
                    tried = true;
                    if !gone.heard {
                        continue;
                    }
                    break;
                }
                // A member that a socket refusal stopped was asked again alone already. Where that
                // retry heard a reply, the server answered, so the loop goes on to the next server,
                // as it does after a member that lost and replied.
                if again_alone.is_none()
                    && !retry
                    && let Some((_, heard)) = retried.iter().find(|(at, _)| *at == address)
                {
                    tried = true;
                    if *heard {
                        break;
                    }
                    continue;
                }
                // A shortened query and a whole one can carry the same name and type and still be
                // two questions, read by two sets of rules. So only a whole one is held to one
                // exchange per address, and a shortened one spends from the budget alone. Found by
                // review: a shortened query otherwise stopped the walk from asking the same name
                // whole after an alias.
                if query == Query::Whole && walk.asked(socket, &asking.question) && !retry {
                    continue;
                }
                // A shortened query with the same name, type and class spent from the same
                // allowance, and the address may have no datagram left for the question.
                let allowance = walk.allowance(socket, &asking.question);
                if allowance.left(UpstreamProtocol::Udp) == 0 {
                    BoundStep::Initial.refused();
                    continue;
                }
                walk.permit().map_err(IterationError::Spent)?;
                let now = Instant::now();
                if now >= deadline {
                    return Err(IterationError::DeadlineSpent);
                }
                let full = now + self.client.timeout();
                let until = deadline.min(full);
                // The first exchange of the zone can hedge. Whichever reply wins is the one the
                // rest of this loop reads, so `address` and `socket` name the server that sent it.
                // The budget is asked again here, because a lookup before this can have spent
                // the room for two. Found by review.
                // Each member of a hedge is a step: the one the walk reads here, and each other as
                // `lose` found it, in member order, which is the order they started.
                let mut losers: Vec<(Member, Exchanged, Outcome)> = Vec::new();
                let mut read_at = Member::LEAD;
                let mut no_sockets = None;
                // Where a hedge ran: when its reply read arrived, and its place in the order the
                // members ended, which the booking of the members that lost reads.
                let mut hedged: Option<(std::time::Instant, Option<usize>)> = None;
                let raced = match plan.take() {
                    Some(Plan::Hedge(hedge))
                        if hedge.lead == address && walk.permits(2).is_ok() =>
                    {
                        let sent = Outgoing {
                            asking,
                            asked,
                            query,
                            on_mismatch,
                            deadline,
                        };
                        Some(
                            self.race(walk, &sent, (address, socket), hedge, (until, full))
                                .await?,
                        )
                    }
                    // The members of a group send no client subnet: the plan holds none where one
                    // of them could carry it.
                    Some(Plan::Group(members))
                        if members.first().is_some_and(|lead| lead.address == address) =>
                    {
                        match self.admit(walk, members, &asking.question, query) {
                            Some((members, mut reserved)) => {
                                let sent = Outgoing {
                                    asking: &plain,
                                    asked,
                                    query,
                                    on_mismatch,
                                    deadline,
                                };
                                let raced = self
                                    .group(walk, &sent, &members, (until, full), &mut reserved)
                                    .await?;
                                for (member, limit) in &raced.stopped {
                                    if let Some(member) = members.get(member.place()) {
                                        stopped.push_back(*member);
                                        if !refused.contains(&member.address) {
                                            refused.push(member.address);
                                        }
                                        refused_limit = Some(*limit);
                                    }
                                }
                                Some(raced)
                            }
                            None => None,
                        }
                    }
                    _ => None,
                };
                let (address, socket, exchange, took) = match raced {
                    Some(raced) => {
                        losers = raced
                            .lost
                            .iter()
                            .filter_map(|(member, lost)| {
                                lost.step.map(|(step, outcome)| (*member, step, outcome))
                            })
                            .collect();
                        no_sockets = raced.no_sockets;
                        read_at = raced.read_at;
                        hedged = Some((raced.arrived, raced.read_arrival));
                        lost = raced.lost.into_iter().map(|(_, lost)| lost).collect();
                        (raced.address, raced.socket, raced.exchange, raced.took)
                    }
                    _ => {
                        // A server known not to support the option does not hear the address,
                        // and one with no record hears it once, which is the probe.
                        let carries = subnet_zone
                            && !self
                                .health
                                .subnet_unsupported(address, std::time::Instant::now());
                        let sent = match carries {
                            true => asking,
                            false => &plain,
                        };
                        let exchange = self
                            .client
                            .exchange_counted(
                                Ask {
                                    request: sent,
                                    protocol: UpstreamProtocol::Udp,
                                    address: &UpstreamAddress::plain(socket),
                                    deadline: until,
                                    recursion: Recursion::Clear,
                                    on_mismatch,
                                },
                                // A wait that no deadline of the walk cut is the one whose loss
                                // marks its server.
                                &Sends::within(allowance)
                                    .spending(walk.budget())
                                    .uncut(until == full),
                            )
                            .await;
                        let exchange = match carries {
                            true => {
                                // The first exchange is a step where the retry without the
                                // option cannot follow it, because the bound of the walk is
                                // spent.
                                let first = Exchanged::of(
                                    &exchange,
                                    socket,
                                    UpstreamProtocol::Udp,
                                    now.elapsed(),
                                );
                                let said = outcome_of(&exchange.reply);
                                match self
                                    .checked_subnet(
                                        walk,
                                        asking,
                                        &plain,
                                        address,
                                        exchange,
                                        until,
                                        on_mismatch,
                                        allowance,
                                    )
                                    .await
                                {
                                    Ok(exchange) => exchange,
                                    Err(error) => {
                                        if let Some(first) = first {
                                            first.record(walk, zone.apex(), asking, said);
                                        }
                                        return Err(error);
                                    }
                                }
                            }
                            false => exchange,
                        };
                        (address, socket, exchange, now.elapsed())
                    }
                };
                // The step of this exchange, recorded once what its reply was is known.
                let step = Pending {
                    read: (
                        read_at,
                        Exchanged::of(&exchange, socket, UpstreamProtocol::Udp, took),
                    ),
                    lost: losers,
                };
                // A refusal of the socket before anything left: the address was not asked, so the
                // walk can ask it again.
                let refused_unsent = exchange.used.total() == 0
                    && matches!(exchange.reply, Err(UpstreamError::NoSocketsLeft { .. }));
                match query {
                    Query::Whole if marks_refusals && refused_unsent => {}
                    Query::Whole => walk.charge(socket, &asking.question, exchange.used),
                    Query::Shortened => walk.spend_on(socket, &asking.question, exchange.used),
                }
                if marks_refusals
                    && !matches!(exchange.reply, Err(UpstreamError::NoSocketsLeft { .. }))
                {
                    refused.retain(|at| *at != address);
                }
                if again_alone.is_some_and(|member| member.address == address)
                    && let Some((_, heard)) = retried.iter_mut().find(|(at, _)| *at == address)
                {
                    *heard = exchange.reply.is_ok() || replied(&exchange);
                }
                // The first address of the zone whose own datagram of more than 1232 bytes got no
                // reply: the half of the exchange that the walk reads, or the half of a hedge
                // beside it. The address is asked again at 1232 where no other is left. A half
                // that got TC and then lost its stream lost no datagram, so it is not the one.
                if again.is_none() && lost_large.is_none() {
                    let gone = lost.iter().find(|gone| gone.lost_large);
                    lost_large = match (exchange.lost_large, gone) {
                        (true, _) => Some((server.name, address)),
                        (false, Some(gone)) => Some((server.name, gone.address)),
                        (false, None) => None,
                    };
                }
                // The half of a hedge that lost found no socket, and this one said nothing useful.
                if let Some(limit) = no_sockets {
                    step.record(walk, zone.apex(), asking, outcome_of(&exchange.reply));
                    return Err(IterationError::NoSocketsLeft { limit });
                }
                // The bound of the walk stopped the exchange. No other server can relieve it.
                if spent_bound(&exchange) {
                    step.record(walk, zone.apex(), asking, outcome_of(&exchange.reply));
                    return Err(IterationError::Spent(Bound::Queries));
                }
                // The members of a hedge that lost are booked once, here, in the order they ended:
                // a reply says the zone is not silent, a reply the rules refuse counts against the
                // bound, and the first reply in another case is the one to escalate. The reply read
                // is booked by the rest of this loop, once. One that lost and ended in the grace
                // still says the zone is not silent, and nothing more: it is no refusal and no
                // server to escalate. Before, the loop booked a member that lost only where it met
                // its address, so a walk that returned first never booked it.
                if let Some((_, read_arrival)) = hedged {
                    let mut ended: Vec<(usize, Option<&Lost>)> = lost
                        .iter()
                        .filter_map(|gone| gone.arrival.map(|at| (at, Some(gone))))
                        .collect();
                    ended.extend(read_arrival.map(|at| (at, None)));
                    ended.sort_by_key(|(at, _)| *at);
                    for (_, gone) in ended {
                        let Some(gone) = gone else {
                            if matches!(exchange.reply, Err(UpstreamError::CaseMismatch { .. }))
                                && !lone
                                && escalate.is_none()
                            {
                                escalate = Some((address, socket));
                            }
                            continue;
                        };
                        if gone.heard {
                            silence.heard();
                        }
                        // A member of a group that sent its datagram and then found no socket for
                        // its stream was asked, and is marked.
                        if marks_refusals && let Some(limit) = gone.no_sockets {
                            if !refused.contains(&gone.address) {
                                refused.push(gone.address);
                            }
                            refused_limit = Some(limit);
                        }
                        if gone.mismatched && !gone.in_grace && !lone && escalate.is_none() {
                            escalate = Some((gone.address, self.socket(gone.address)));
                        }
                        if gone.rejected
                            && !gone.in_grace
                            && let Err(bound) = walk.refuse()
                        {
                            step.record(walk, zone.apex(), asking, outcome_of(&exchange.reply));
                            return Err(IterationError::Spent(bound));
                        }
                    }
                }
                tried = true;
                // A second attempt inside one exchange follows a reply: a truncated datagram, or a
                // server that refused the OPT record. So such a server replied, whatever the second
                // attempt did. Found by review. So did one whose second attempt the bound withheld.
                let replied = replied(&exchange);
                if replied {
                    silence.heard();
                }
                let reply = match exchange.reply {
                    Ok(reply) => reply,
                    // Ours rather than the server's, so another address cannot relieve it. An
                    // exchange whose retry found no socket after its first query left is a step.
                    Err(UpstreamError::NoSocketsLeft { limit }) => {
                        // The half of a hedge beside it can be a step too.
                        step.record(walk, zone.apex(), asking, Outcome::Failed);
                        if !marks_refusals {
                            return Err(IterationError::NoSocketsLeft { limit });
                        }
                        // Marked, and the walk goes on. A read that sent nothing, such as the lead
                        // of a group that no member answered, is asked again alone, once.
                        if !refused.contains(&address) {
                            refused.push(address);
                        }
                        refused_limit = Some(limit);
                        if refused_unsent && !retried.iter().any(|(at, _)| *at == address) {
                            stopped.push_back(Candidate {
                                name: server.name,
                                address,
                            });
                        }
                        continue;
                    }
                    Err(error) => {
                        step.record(walk, zone.apex(), asking, error_outcome(&error));
                        tracing::debug!(%error, %socket, "name server did not answer");
                        // A second attempt follows a reply, so a timeout after it is not silence.
                        // Review found a server that truncates and then drops TCP put to rest.
                        match (told(&error, until < full), replied) {
                            (Told::Silence, false) => self.silent(address),
                            (Told::Silence | Told::UselessReply, _) => {
                                self.sample(address, self.client.timeout());
                            }
                            (Told::Unreachable, _) => self.health.record_failure(
                                address,
                                self.client.timeout(),
                                std::time::Instant::now(),
                            ),
                            (Told::Nothing, _) => {}
                        }
                        match &error {
                            // A wait the resolution's deadline cut short says nothing about the
                            // server, and neither does a reply that arrived and did not parse.
                            // Found by review. So does the retry at 1232: a zone is marked failing
                            // only where the retry waited its whole time too. A server that answers
                            // a moment past the deadline is alive.
                            UpstreamError::TimedOut { .. } if until < full => silence.heard(),
                            UpstreamError::Unparsable { .. } => silence.heard(),
                            // The bound withheld a query after a reply, such as the stream after a
                            // truncated datagram. The server replied. One that the bound stopped
                            // before anything left says nothing.
                            UpstreamError::Bounded { replied: true, .. } => silence.heard(),
                            // The server replied, in another case. It is given up for this
                            // question, and the next server gets it. The reply counts against
                            // the refused-reply bound like any reply the rules refuse. Found by
                            // review.
                            UpstreamError::CaseMismatch { .. } => {
                                silence.heard();
                                if !lone && escalate.is_none() {
                                    escalate = Some((address, socket));
                                }
                                walk.refuse().map_err(IterationError::Spent)?;
                                break;
                            }
                            // A reply that did not echo the client subnet is dropped whole, and
                            // counts as a reply the rules refuse (RFC 7871 section 11.2). So does a
                            // refusal of EDNS where the walk validates: the server replied, and it
                            // cannot give signatures.
                            UpstreamError::SubnetMismatch { .. }
                            | UpstreamError::EdnsRefused { .. } => {
                                silence.heard();
                                walk.refuse().map_err(IterationError::Spent)?;
                                break;
                            }
                            _ => {}
                        }
                        continue;
                    }
                };
                // The end of the exchange of the reply, and not the end of a grace after it.
                let arrived = hedged.map_or_else(std::time::Instant::now, |(arrived, _)| arrived);
                silence.heard();
                let judged = match unwalkable_reply(&reply, asked, socket) {
                    true => {
                        unwalkable = true;
                        step.record(walk, zone.apex(), asking, Outcome::Unusable);
                        None
                    }
                    false => {
                        let judged = self.judge(
                            walk, &reply, asked, zone, asking, query, address, socket, arrived,
                        );
                        // A reply that ends the walk, such as one past the bound of aliases, is
                        // a reply the walk could not use.
                        let outcome = match &judged {
                            Ok(judged) => read_outcome(&reply, asked, judged.as_ref()),
                            Err(_) => Outcome::Unusable,
                        };
                        step.record(walk, zone.apex(), asking, outcome);
                        judged?
                    }
                };
                if let Some(step) = judged {
                    self.sample(address, took);
                    self.delegations.answered(zone.apex());
                    return Ok(Heard {
                        step,
                        from: address,
                        arrived,
                    });
                }
                // A reply that says nothing useful is worth what silence is worth. A server that
                // answers SERVFAIL at once was otherwise the fastest, and led nine turns in ten.
                // Found by review.
                self.sample(address, self.client.timeout());
                walk.refuse().map_err(IterationError::Spent)?;
                // The next server rather than the next address of this one. A reply is what the
                // server holds, and asking it again at another address reads the same zone.
                break;
            }
            // A server this resolution did not ask, because it had no address or every address
            // was asked already, is a server nobody knows to be down. Found by review.
            match tried {
                true => silence.asked(),
                false => silence.missed(),
            }
        }
        // No server answered, and one of them replied in another case. That server gets the rest
        // of the sequence now: over TCP with a fresh case, and then in the caller's case. Silent
        // servers after it can spend the deadline first, and then the zone fails as a silent zone
        // does.
        let escalating = escalate.and_then(|(address, socket)| {
            let allowance = walk.allowance(socket, &asking.question);
            match allowance.left(UpstreamProtocol::Tcp) {
                // The rest of the case sequence goes over TCP, and the address has none left.
                0 => {
                    BoundStep::Case.refused();
                    None
                }
                _ => Some((address, socket, allowance)),
            }
        });
        if let Some((address, socket, allowance)) = escalating {
            walk.permit().map_err(IterationError::Spent)?;
            let now = Instant::now();
            if now < deadline {
                // The same rule for the client subnet as the first exchange, and the same checks on
                // its reply. The first version sent `asking` whatever the zone was, and read the
                // reply unchecked. Found by review.
                let carries = subnet_zone
                    && !self
                        .health
                        .subnet_unsupported(address, std::time::Instant::now());
                let sent = match carries {
                    true => asking,
                    false => &plain,
                };
                let until = deadline.min(now + self.client.timeout());
                let exchange = self
                    .client
                    .exchange_after_mismatch(
                        sent,
                        &UpstreamAddress::plain(socket),
                        until,
                        Recursion::Clear,
                        &Sends::within(allowance).spending(walk.budget()),
                    )
                    .await;
                let exchange = match carries {
                    true => {
                        let first =
                            Exchanged::of(&exchange, socket, UpstreamProtocol::Tcp, now.elapsed());
                        let said = outcome_of(&exchange.reply);
                        match self
                            .checked_subnet(
                                walk,
                                asking,
                                &plain,
                                address,
                                exchange,
                                until,
                                OnMismatch::Escalate,
                                allowance,
                            )
                            .await
                        {
                            Ok(exchange) => exchange,
                            Err(error) => {
                                if let Some(first) = first {
                                    first.record(walk, zone.apex(), asking, said);
                                }
                                return Err(error);
                            }
                        }
                    }
                    false => exchange,
                };
                walk.spend_on(socket, &asking.question, exchange.used);
                // The rest of the case sequence, over TCP, is one exchange and one step.
                let step = Exchanged::of(&exchange, socket, UpstreamProtocol::Tcp, now.elapsed());
                if spent_bound(&exchange) {
                    if let Some(step) = step {
                        step.record(walk, zone.apex(), asking, outcome_of(&exchange.reply));
                    }
                    return Err(IterationError::Spent(Bound::Queries));
                }
                if let Err(error) = &exchange.reply
                    && let Some(step) = step
                {
                    step.record(walk, zone.apex(), asking, error_outcome(error));
                }
                // A refusal of the socket of the escalation marks its address too, so the zone ends
                // with no socket rather than as the network's failure.
                if marks_refusals
                    && let Err(UpstreamError::NoSocketsLeft { limit }) = &exchange.reply
                {
                    if !refused.contains(&address) {
                        refused.push(address);
                    }
                    refused_limit = Some(*limit);
                }
                if let Ok(reply) = exchange.reply {
                    let arrived = std::time::Instant::now();
                    silence.heard();
                    let judged = match unwalkable_reply(&reply, asked, socket) {
                        true => {
                            unwalkable = true;
                            if let Some(step) = step {
                                step.record(walk, zone.apex(), asking, Outcome::Unusable);
                            }
                            None
                        }
                        false => {
                            let judged = self.judge(
                                walk, &reply, asked, zone, asking, query, address, socket, arrived,
                            );
                            let outcome = match &judged {
                                Ok(judged) => read_outcome(&reply, asked, judged.as_ref()),
                                Err(_) => Outcome::Unusable,
                            };
                            if let Some(step) = step {
                                step.record(walk, zone.apex(), asking, outcome);
                            }
                            judged?
                        }
                    };
                    if let Some(step) = judged {
                        return Ok(Heard {
                            step,
                            from: address,
                            arrived,
                        });
                    }
                    walk.refuse().map_err(IterationError::Spent)?;
                }
            }
        }
        // Every server was asked and none said anything useful, which is the network's failure.
        // The zone is remembered as failing only where every server was asked and stayed silent. A
        // zone that replied with nothing useful for this name can still serve the next one, and
        // remembering it would turn one broken name into a broken zone. The mark is tied to the
        // NS set asked, so a walk that started before a new referral arrived cannot mark the
        // servers that referral named.
        // A walk whose own deadline ran out on the way failed for its own reason. Reporting the
        // zone as unresolvable caches the name as the network's failure. Found by review.
        if Instant::now() >= deadline {
            return Err(IterationError::DeadlineSpent);
        }
        // An address that a socket refusal stopped, and that never got a socket after it, leaves
        // the zone unanswered by this machine's shortage: no failure of the network, and no mark of
        // the zone.
        if let Some(limit) = refused_limit
            && !refused.is_empty()
        {
            return Err(IterationError::NoSocketsLeft { limit });
        }
        // Only the real question marks a zone. A zone silent for a shortened name can answer the
        // whole one, and the fallback of the `relaxed` mode asks exactly that. Found by review.
        if query == Query::Whole && silence.is_whole() && self.unflushed(walk) {
            let now = std::time::Instant::now();
            self.delegations
                .fail(zone.apex(), zone.servers().value(), now, self.failure);
        }
        match unwalkable {
            true => Err(IterationError::Unwalkable {
                zone: zone.apex().clone(),
            }),
            false => Err(IterationError::Unresolvable {
                zone: zone.apex().clone(),
            }),
        }
    }

    /// Leave `address` alone for `zone`, because it answered for the zone as though it did not
    /// hold it. The first answer per server and zone in each interval gets a line, because the
    /// owner of the zone is the one who can fix it.
    fn note_lame(&self, zone: &Name<'static>, address: IpAddr, now: std::time::Instant) {
        counter!(LAME_ANSWERS).increment(1);
        if self
            .health
            .mark_lame(zone, address, now, self.lame_interval)
        {
            tracing::info!(
                %zone,
                server = %address,
                "a name server answered for a zone it does not hold, so it is left alone for that \
                 zone"
            );
        }
    }

    /// The three checks on a reply to a query that carried a client subnet (RFC 7871 sections 7.3
    /// and 11.2).
    ///
    /// A reply whose option does not echo the FAMILY, SOURCE and ADDRESS that went out is dropped
    /// whole, as a field an attacker has to guess. A REFUSED means the server dislikes the option,
    /// so the query goes once more without it, and the server is marked as not supporting it. A
    /// reply with no option means SCOPE 0, and the server is marked the same way, for a day. A
    /// reply that echoes the option records its SCOPE on the walk, which is what the answer is
    /// stored under.
    #[allow(clippy::too_many_arguments)]
    async fn checked_subnet(
        &self,
        walk: &mut Walk,
        sent: &Request<'_>,
        plain: &Request<'_>,
        address: IpAddr,
        exchange: Exchange,
        until: Instant,
        on_mismatch: OnMismatch,
        allowance: Allowance,
    ) -> Result<Exchange, IterationError> {
        counter!(ECS_SENT).increment(1);
        let Some(option) = sent.client_subnet else {
            return Ok(exchange);
        };
        let Ok(reply) = &exchange.reply else {
            return Ok(exchange);
        };
        let now = std::time::Instant::now();
        let unsupported = |walk: &mut Walk| {
            walk.note_subnet_scope(0);
            if self.health.mark_subnet(address, false, now) {
                counter!(ECS_UNSUPPORTED).increment(1);
            }
        };
        // A FORMERR or NOTIMP with no OPT record is a server that refused the record, which the
        // client no longer drops for a query with the option (`UpstreamClient::edns_required`).
        // So the question goes again without the option, as for REFUSED, and that exchange may
        // drop the record. Before, the client dropped the record and the option with it.
        //
        // Such a server is marked as not taking the option only after the question without it
        // answered. A refusal of the record is no proof about the option: the same refusal of the
        // retry, a retry the allowance withheld, or a forged datagram would otherwise turn the
        // option off for that server for a day.
        let refused_edns =
            matches!(reply.rcode(), Rcode::FORMERR | Rcode::NOTIMP) && reply.edns.is_none();
        if reply.rcode() == Rcode::REFUSED || refused_edns {
            if !refused_edns {
                unsupported(walk);
            }
            // The same question again, so it spends from what the first exchange left. Without
            // that, the retry took a full allowance of its own, and one address could receive ten
            // queries for one question. Found while planning the allowance.
            let left = allowance.after(exchange.used);
            if left.left(UpstreamProtocol::Udp) == 0 {
                BoundStep::Subnet.refused();
                return Ok(exchange);
            }
            walk.permit().map_err(IterationError::Spent)?;
            let sends = Sends::within(left)
                .spending(walk.budget())
                .opening(BoundStep::Subnet);
            let retry = self
                .client
                .exchange_counted(
                    Ask {
                        request: plain,
                        protocol: UpstreamProtocol::Udp,
                        address: &UpstreamAddress::plain(self.socket(address)),
                        deadline: until,
                        recursion: Recursion::Clear,
                        on_mismatch,
                    },
                    &sends,
                )
                .await;
            if refused_edns
                && retry
                    .reply
                    .as_ref()
                    .is_ok_and(|reply| !crate::is_failure_code(reply.rcode()))
            {
                unsupported(walk);
            }
            return Ok(Exchange {
                queries: exchange.queries + retry.queries,
                used: exchange.used.and(retry.used),
                reply: retry.reply,
                replied: exchange.replied || retry.replied,
                lost_large: exchange.lost_large || retry.lost_large,
            });
        }
        match reply.edns.as_ref().and_then(dns_proto::Edns::client_subnet) {
            None => {
                unsupported(walk);
                Ok(exchange)
            }
            Some(Ok(echoed))
                if echoed.address() == option.address() && echoed.source() == option.source() =>
            {
                self.health.mark_subnet(address, true, now);
                walk.note_subnet_scope(echoed.scope());
                Ok(exchange)
            }
            Some(_) => {
                counter!(ECS_MISMATCHES).increment(1);
                Ok(Exchange {
                    queries: exchange.queries,
                    used: exchange.used,
                    reply: Err(UpstreamError::SubnetMismatch {
                        address: tadoru_core::Destination::Address(self.socket(address)),
                    }),
                    replied: exchange.replied,
                    lost_large: exchange.lost_large,
                })
            }
        }
    }

    /// The plan of the first exchange with `servers`: the hedge of [`Parallel::One`], or a group of
    /// up to [`Parallel::count`] members. The members are the first distinct addresses of the order
    /// that [`admits`] lets in, of servers whose address is known. Three addresses of one name
    /// server can be the three. No group goes where a member could carry the subnet of the client,
    /// and none on a turn of exploration, whose lead goes alone and so gets its sample.
    fn plan_for<'s>(
        &self,
        servers: &[Server<'s>],
        led: Led,
        walk: &Walk,
        asking: &Request<'_>,
        query: Query,
        subnet_zone: bool,
    ) -> Option<Plan<'s>> {
        let count = match self.parallel_of(walk) {
            Parallel::One => {
                return self
                    .hedge_for(servers, walk, asking, query)
                    .map(Plan::Hedge);
            }
            _ if subnet_zone || led == Led::Explore => return None,
            parallel => parallel.count(),
        };
        let mut members: Vec<Candidate<'s>> = Vec::new();
        for server in servers {
            for address in &server.addresses {
                if members.len() >= count
                    || members.iter().any(|member| member.address == *address)
                    || !admits(walk, self.socket(*address), &asking.question, query)
                {
                    continue;
                }
                members.push(Candidate {
                    name: server.name,
                    address: *address,
                });
            }
        }
        (members.len() >= 2).then_some(Plan::Group(members))
    }

    /// The members of a group at its send: those that [`admits`] still lets in, cut to the queries
    /// the budget holds, with the guard of their first queries, which it takes now
    /// ([`Budget::reserve`]). So the room that admitted a member is the room it sends with. `None`,
    /// with nothing taken, where fewer than two are left.
    fn admit<'s>(
        &self,
        walk: &Walk,
        mut members: Vec<Candidate<'s>>,
        question: &Question<'_>,
        query: Query,
    ) -> Option<(Vec<Candidate<'s>>, Reserved)> {
        members.retain(|member| admits(walk, self.socket(member.address), question, query));
        let wanted = u32::try_from(members.len()).unwrap_or(u32::MAX);
        let reserved = walk.budget().reserve(wanted);
        members.truncate(usize::try_from(reserved.count()).unwrap_or(usize::MAX));
        // Fewer than two: the drop of the guard gives back what it took.
        (members.len() >= 2).then_some((members, reserved))
    }

    /// Ask the members of a group at once. Answers the member whose reply the walk reads, with that
    /// reply, as [`Iteration::race`] does. A member with no sample, and the probe of an address
    /// whose rest ended, get the grace, so each is measured. A member with a sample that is still
    /// out at the read drops with no sample. A member that a socket refusal stopped before it sent
    /// anything is in [`Raced::stopped`], for the walk to ask again alone. Each member holds one
    /// query of `reserved` as its first query ([`Iteration::admit`]).
    async fn group(
        &self,
        walk: &mut Walk,
        sent: &Outgoing<'_, '_>,
        members: &[Candidate<'_>],
        (until, full): (Instant, Instant),
        reserved: &mut Reserved,
    ) -> Result<Raced, IterationError> {
        let planned: Vec<Planned> = members
            .iter()
            .map(|member| {
                let measured = self.health.latency(member.address).is_some()
                    && !self.health.down(member.address);
                Planned {
                    address: member.address,
                    socket: self.socket(member.address),
                    after: Duration::ZERO,
                    dropped: match measured {
                        true => Dropped::Unmeasured,
                        false => Dropped::Grace,
                    },
                }
            })
            .collect();
        self.members(walk, sent, &planned, (until, full), Some(reserved))
            .await
    }

    /// The hedge for the first exchange with `servers`, where one is allowed.
    ///
    /// Only the lead address hedges, and only where it has a sample, because the wait is measured
    /// against three times its own average. An address with no sample has no number to be three
    /// times. The second address is the next one in the order. The walk must have room for two
    /// exchanges at once, because the permit for the second is taken before the first reply is
    /// awaited.
    fn hedge_for(
        &self,
        servers: &[Server<'_>],
        walk: &Walk,
        asking: &Request<'_>,
        query: Query,
    ) -> Option<Hedge> {
        // A query that carries part of a client's address is not hedged. Its two halves can go to
        // servers that differ in whether they support the option, and the checks on the reply
        // read the one that went out.
        if !self.hedge || walk.permits(2).is_err() || asking.client_subnet.is_some() {
            return None;
        }
        // The first query to a server with no measurement races its two families at once, in the
        // `enabled` mode. It is the one hedge without a sample: the order has no number to choose
        // a family by, and one query of each learns it.
        if self.family == Family::Enabled
            && let Some(first) = servers.iter().find(|server| !server.addresses.is_empty())
            && let Some(lead) = first.addresses.first().copied()
            && self.health.latency(lead).is_none()
            && let Some(other) = first.addresses.iter().copied().find(|address| {
                address.is_ipv4() != lead.is_ipv4()
                    && self.health.latency(*address).is_none()
                    && admits(walk, self.socket(*address), &asking.question, query)
            })
        {
            return Some(Hedge {
                lead,
                second: other,
                after: Duration::ZERO,
            });
        }
        let mut addresses = servers
            .iter()
            .flat_map(|server| server.addresses.iter().copied());
        let lead = addresses.next()?;
        let average = self.health.latency(lead)?;
        // Another address than the lead. Two NS names can share one, and two exchanges at once
        // to one address are one server asked twice. Found by review.
        let second = addresses.find(|address| {
            *address != lead && admits(walk, self.socket(*address), &asking.question, query)
        })?;
        Some(Hedge {
            lead,
            second,
            after: average.saturating_mul(3),
        })
    }

    /// Ask the lead address, and where it takes three times its average, the second address as
    /// well. Answers the address whose reply the walk reads, with that reply.
    ///
    /// The first useful reply wins, in the sense of RFC 9520 section 2, so a SERVFAIL from one
    /// does not beat an answer from the other. Where neither is useful, the lead's reply is the
    /// one read. Any end of the lead before the second starts is the read, and the second then
    /// never starts. The other is the loser. A reply it sent is read for its sample alone, and
    /// never for its data. A loser still waiting is dropped, and it is charged the queries it sent.
    /// A lead dropped that way gets the time it waited as its sample, because its reply is at least
    /// that late. A second address dropped that way gets none, because it was only just asked.
    ///
    /// The race of two families measures its loser, which is the point of it: the next query needs
    /// a number for each family. So that loser gets three times the winner's time to answer, and
    /// where it does not, that wait is its sample, which sinks a family that does not work.
    ///
    /// The two halves run in one [`Group`], whose futures end inside this call. So a drop of the
    /// walk drops them, with every query they took and did not send.
    async fn race(
        &self,
        walk: &mut Walk,
        sent: &Outgoing<'_, '_>,
        (lead, lead_socket): (IpAddr, SocketAddr),
        plan: Hedge,
        (until, full): (Instant, Instant),
    ) -> Result<Raced, IterationError> {
        let planned = [
            Planned {
                address: lead,
                socket: lead_socket,
                after: Duration::ZERO,
                dropped: Dropped::Waited,
            },
            Planned {
                address: plan.second,
                socket: self.socket(plan.second),
                after: plan.after,
                dropped: match plan.after.is_zero() {
                    true => Dropped::Grace,
                    false => Dropped::Unmeasured,
                },
            },
        ];
        self.members(walk, sent, &planned, (until, full), None)
            .await
    }

    /// Run the members of the first exchange with a zone in one [`Group`], whose futures end
    /// inside this call, so a drop of the walk drops them with every query they took and did not
    /// send. Each member that lost goes to [`Iteration::lose`]. The lead runs until `until`, which
    /// the caller cut from `full`, a whole timeout, to the deadline of the walk. Each other member
    /// runs a whole timeout from its own start, cut to the same deadline.
    async fn members(
        &self,
        walk: &mut Walk,
        sent: &Outgoing<'_, '_>,
        planned: &[Planned],
        (until, full): (Instant, Instant),
        mut reserved: Option<&mut Reserved>,
    ) -> Result<Raced, IterationError> {
        // A group holds the first query of each member in `reserved`, and a hedge holds none.
        let kind = match reserved {
            Some(_) => Kind::Group,
            None => Kind::Hedge,
        };
        let question = &sent.asking.question;
        let allowances: Vec<Allowance> = planned
            .iter()
            .map(|member| walk.allowance(member.socket, question))
            .collect();
        let budget = walk.budget().clone();
        let timeout = self.client.timeout();
        let others: Vec<(Duration, Dropped)> = planned
            .iter()
            .skip(1)
            .map(|member| (member.after, member.dropped))
            .collect();
        let lead = planned[0].dropped;
        let group = Group::new(lead, &others, until, |member: Member| {
            // The group has the members of `planned`, in its order, and no other.
            let socket = planned[member.place()].socket;
            let allowance = allowances[member.place()];
            let (member_until, uncut) = match member == Member::LEAD {
                // The caller cut `until` to the deadline of the walk where that came sooner than a
                // whole timeout, `full`. A wait to `until` is a whole one where it is `full`, a
                // deadline that falls on it included, and only its loss marks the server.
                true => (until, until == full),
                false => {
                    if kind == Kind::Hedge {
                        counter!(HEDGED).increment(1);
                    }
                    let now = Instant::now();
                    (
                        sent.deadline.min(now + timeout),
                        now + timeout <= sent.deadline,
                    )
                }
            };
            let sends = Sends::within(allowance).spending(&budget).uncut(uncut);
            // A member of a group holds its first query of the budget already.
            let sends = Arc::new(match reserved.as_deref_mut() {
                Some(reserved) => sends.holding(reserved),
                None => sends,
            });
            // Whether the deadline of the walk cut the wait of this member, which `lose` reads.
            let cut = !uncut;
            let counted = Arc::clone(&sends);
            let client = &self.client;
            #[cfg(test)]
            let ends = self.member_ends.clone();
            let exchange = async move {
                let exchange = client
                    .exchange_counted(
                        Ask {
                            request: sent.asking,
                            protocol: UpstreamProtocol::Udp,
                            address: &UpstreamAddress::plain(socket),
                            deadline: member_until,
                            recursion: Recursion::Clear,
                            on_mismatch: sent.on_mismatch,
                        },
                        &counted,
                    )
                    .await;
                #[cfg(test)]
                if let Some(ends) = ends {
                    ends.add_permits(1);
                }
                exchange
            };
            (exchange, (sends, cut))
        });
        let mut group = group
            .read(|exchange: &Exchange| useful(&exchange.reply, sent, self.stray))
            .await;
        #[cfg(test)]
        match &self.grace_gate {
            Some(gate) => {
                group
                    .settle_until(async {
                        if let Ok(permit) = gate.acquire().await {
                            permit.forget();
                        }
                    })
                    .await;
            }
            None => group.settle().await,
        }
        #[cfg(not(test))]
        group.settle().await;
        let read = group.member;
        let arrivals = group.arrivals().to_vec();
        let read_useful = useful(&group.ended.exchange.reply, sent, self.stray);
        let mut lost = Vec::with_capacity(planned.len());
        let mut stopped = Vec::new();
        for (place, member_of) in planned.iter().enumerate() {
            let member = Member::at(place);
            if member == read {
                continue;
            }
            let (fate, tag) = group.take(member);
            let Some((sends, cut)) = tag else {
                continue;
            };
            let (done, waited, elapsed, in_grace) = match fate {
                // A member of a group that a socket refusal stopped before anything left is no
                // loser: the walk asks it again alone.
                Fate::Ended(ended)
                    if kind == Kind::Group
                        && ended.exchange.used.total() == 0
                        && matches!(
                            ended.exchange.reply,
                            Err(UpstreamError::NoSocketsLeft { .. })
                        ) =>
                {
                    if let Err(UpstreamError::NoSocketsLeft { limit }) = ended.exchange.reply {
                        stopped.push((member, limit));
                    }
                    continue;
                }
                Fate::Ended(ended) => (
                    Some((ended.exchange, ended.took)),
                    None,
                    ended.took,
                    ended.in_grace,
                ),
                Fate::Dropped { elapsed } => {
                    let waited = (member_of.dropped != Dropped::Unmeasured).then_some(elapsed);
                    (None, waited, elapsed, false)
                }
                Fate::Unstarted => continue,
            };
            let loser = Loser {
                address: member_of.address,
                socket: member_of.socket,
                sends: &sends,
                elapsed,
                cut,
            };
            let mut gone = self.lose(walk, sent, loser, done, waited);
            gone.in_grace = in_grace;
            gone.arrival = arrivals.iter().position(|arrived| *arrived == member);
            lost.push((member, gone));
        }
        // A loser of a hedge that could not get a socket is this server's own limit, and the read
        // said nothing useful either. Reading it as the zone's failure caches a failure the network
        // did not cause. Found by review. `ask` ends the walk with it, once it has recorded the
        // steps of both halves. A group marks such a member, and asks it again where it sent
        // nothing, so `ask` reads the refusal at the end of the zone.
        let no_sockets = match (kind, read_useful) {
            (Kind::Hedge, false) => lost.iter().find_map(|(_, gone)| gone.no_sockets),
            _ => None,
        };
        let ended = group.ended;
        let Planned {
            address, socket, ..
        } = planned[read.place()];
        Ok(Raced {
            address,
            socket,
            exchange: ended.exchange,
            took: ended.took,
            arrived: ended.arrived,
            read_at: read,
            read_arrival: arrivals.iter().position(|arrived| *arrived == read),
            lost,
            stopped,
            no_sockets,
        })
    }

    /// Charge and measure the loser of a hedge, and answer what the loop needs to know about it.
    /// `done` is its exchange where it finished, and `waited` the sample for one dropped while it
    /// waited, where it earns one. A loser that finished is measured as it is outside a hedge. It
    /// is never read for its data.
    ///
    /// A loser dropped while it waited is charged the queries of its [`Sends`] that left
    /// ([`Sends::left`]). It can have sent a datagram and then a stream before it was dropped. A
    /// query it took and had not sent yet is given back when it drops, and is not charged. A charge of one let later permits pass the
    /// bound, which review found. A charge of [`Exchange::MOST_QUERIES`] made each silent address
    /// cost four where it sent one, which a live run on a network without IPv6 found.
    fn lose(
        &self,
        walk: &mut Walk,
        sent: &Outgoing<'_, '_>,
        Loser {
            address,
            socket,
            sends,
            elapsed,
            cut,
        }: Loser<'_>,
        done: Option<(Exchange, Duration)>,
        waited: Option<Duration>,
    ) -> Lost {
        // What a half dropped while it waited sent: the queries whose bytes began to leave. A query
        // it took and had not sent yet, such as the stream after a truncated datagram while its
        // connection was still opening, never leaves, because the drop of the half gives it back.
        let used = done
            .as_ref()
            .map_or_else(|| sends.left(), |(exchange, _)| exchange.used);
        // A half that sent nothing was not asked, so the walk does not hold its address to the
        // question. A half that sent a datagram and then found no socket for its stream did ask.
        match sent.query {
            Query::Whole if used.total() > 0 => walk.charge(socket, &sent.asking.question, used),
            Query::Whole => {}
            Query::Shortened => walk.spend_on(socket, &sent.asking.question, used),
        }
        // The step of this half. One
        // dropped while it waited is lost, with the queries that left, where any did. One
        // that finished is lost where a reply came, which the walk never reads, and the word of its
        // error otherwise.
        let step = match &done {
            None => (used.total() > 0).then(|| {
                let dropped = Exchanged {
                    server: socket,
                    protocol: crate::resolution::carried_by(UpstreamProtocol::Udp, used),
                    queries: used.total(),
                    elapsed,
                };
                (dropped, Outcome::Lost)
            }),
            Some((exchange, took)) => Exchanged::of(exchange, socket, UpstreamProtocol::Udp, *took)
                .map(|finished| {
                    let outcome = match &exchange.reply {
                        Ok(_) => Outcome::Lost,
                        Err(error) => error_outcome(error),
                    };
                    (finished, outcome)
                }),
        };
        let mut lost = Lost {
            address,
            heard: false,
            rejected: false,
            in_grace: false,
            arrival: None,
            mismatched: false,
            no_sockets: None,
            lost_large: done
                .as_ref()
                .is_some_and(|(exchange, _)| exchange.lost_large),
            step,
        };
        let Some((exchange, took)) = done else {
            // A member dropped with nothing sent asked nothing, so its wait says nothing about its
            // server.
            if let Some(waited) = waited
                && used.total() > 0
            {
                self.health
                    .record_failure(address, waited, std::time::Instant::now());
            }
            return lost;
        };
        let replied = replied(&exchange);
        match exchange.reply {
            Ok(_) => {
                lost.heard = true;
                match useful(&exchange.reply, sent, self.stray) {
                    true => self.sample(address, took),
                    // A useless reply is worth what silence is worth.
                    false => {
                        lost.rejected = true;
                        self.sample(address, self.client.timeout());
                    }
                }
            }
            // A datagram with TC and then no socket for the stream is a reply all the same, but no
            // reply the rules refused.
            Err(UpstreamError::NoSocketsLeft { limit }) => {
                lost.no_sockets = Some(limit);
                lost.heard = replied;
            }
            Err(error) => {
                lost.mismatched = matches!(error, UpstreamError::CaseMismatch { .. });
                // A wait that the deadline of the walk cut says nothing about the server. Before,
                // it was read as a silence, and three such waits rested a server that answers.
                let told = told(&error, cut);
                lost.heard = replied || matches!(told, Told::UselessReply);
                // The replies that the read path refuses too, and no more: a datagram with TC whose
                // stream then failed replied, but the rules refused nothing.
                lost.rejected = matches!(
                    error,
                    UpstreamError::CaseMismatch { .. }
                        | UpstreamError::SubnetMismatch { .. }
                        | UpstreamError::EdnsRefused { .. }
                );
                match (told, replied) {
                    (Told::Silence, false) => self.silent(address),
                    (Told::Silence | Told::UselessReply, _) => {
                        self.sample(address, self.client.timeout());
                    }
                    (Told::Unreachable, _) => self.health.record_failure(
                        address,
                        self.client.timeout(),
                        std::time::Instant::now(),
                    ),
                    (Told::Nothing, _) => {}
                }
            }
        }
        lost
    }

    /// Record that `address` replied after `rtt`, into the table that orders the servers.
    fn sample(&self, address: IpAddr, rtt: Duration) {
        self.health.record(address, rtt, std::time::Instant::now());
    }

    /// Record that `address` sent nothing back. The third time in a row rests it for a minute.
    fn silent(&self, address: IpAddr) {
        let now = std::time::Instant::now();
        if self
            .health
            .record_silence(address, self.client.timeout(), now)
        {
            counter!(THROTTLED).increment(1);
            tracing::debug!(server = %address, "a name server stayed silent, so it rests for a minute");
        }
    }

    /// Read one reply of `zone`'s server at `socket`, and answer with the step the walk takes, or
    /// `None` where the server said nothing useful and the next one gets the question.
    #[allow(clippy::too_many_arguments)]
    fn judge(
        &self,
        walk: &mut Walk,
        reply: &Message<'_>,
        asked: Asked<'_>,
        zone: &Delegation,
        asking: &Request<'_>,
        query: Query,
        address: IpAddr,
        socket: SocketAddr,
        arrived: std::time::Instant,
    ) -> Result<Option<Step>, IterationError> {
        let Reading { step, followed } = Step::read_with(reply, asked, arrived, self.stray);
        // A zone that answered can name its own servers beside the answer. That set outranks the
        // parent's referral, so the next name in the zone goes to the servers the zone chose.
        if matches!(
            step,
            Step::Answered { .. } | Step::Denied { .. } | Step::Restart { .. }
        ) && self.unflushed(walk)
            && !self.pins(zone.apex())
            && let Some(own) = own_servers(reply, asked, arrived)
        {
            self.delegations.insert(own, zone.apex(), arrived);
        }
        match step {
            Step::Referred(child) if follows(&child, &asking.question) => {
                return Ok(Some(Step::Referred(child)));
            }
            Step::Referred(child) => {
                tracing::debug!(%socket, apex = %child.apex(), "referral refused");
            }
            Step::Useless(reason) => {
                tracing::debug!(%socket, ?reason, "name server said nothing useful");
                if reason.is_lame() {
                    self.note_lame(zone.apex(), address, arrived);
                }
                // A chain that the reader refused still says that the name asked is an alias,
                // which the lookup of the address of a server reads. Found by review.
                if matches!(reason, crate::step::Useless::BrokenChain)
                    && reply.answers.iter().any(|record| {
                        record.name == *asked.name && record.record_type() == RecordType::CNAME
                    })
                {
                    walk.note_alias(asked.name);
                }
            }
            // Only a shortened query gets this, and for one it is an answer.
            Step::StopShortening(said) if query == Query::Shortened => {
                return Ok(Some(Step::StopShortening(said)));
            }
            Step::StopShortening(_) => {}
            // The aliases this reply led through spend from the same bound as a restart.
            step => {
                walk.follow(followed).map_err(IterationError::Spent)?;
                return Ok(Some(step));
            }
        }
        Ok(None)
    }

    /// The addresses of a name server named outside its zone, found by a walk of their own.
    ///
    /// The walk borrows the caller's [`Walk`], so it spends from the same budget. It skips a name
    /// the resolution is already resolving, which ends a cycle between two zones. An address it
    /// finds is used and kept nowhere. Written to the answer cache, it reaches a client without
    /// the rebinding check the pipeline runs on every answer it stores, and a hostile zone chooses
    /// the address of its own name server.
    ///
    /// A failure the network caused leaves the server unusable, and another server of the set can
    /// still answer. A failure of this server's own ends the resolution.
    ///
    /// The lookup runs until `until`, which is `deadline` or sooner. A lookup cut short by its own
    /// `until` finds nothing and leaves the resolution its deadline. A lookup that ran and found
    /// nothing marks the name, so it takes no explore turn for a while. One that found addresses
    /// clears the mark. A lookup skipped because the walk already resolves that name marks
    /// nothing, because nothing was looked up. Found by review.
    async fn address_of(
        &self,
        walk: &mut Walk,
        apex: &Name<'static>,
        server: &Name<'static>,
        deadline: Instant,
        until: Instant,
    ) -> Result<Vec<IpAddr>, IterationError> {
        if !walk.begin_lookup(server).map_err(IterationError::Spent)? {
            return Ok(Vec::new());
        }
        // A server of a stub named outside it is looked up on the ordinary route, where the walk has
        // one. Without one, the walk of the stub meets the name outside, which the arm below reads.
        let found = match (&self.bound, self.outside.as_deref()) {
            (Some(start), Some(outside)) if !server.is_subdomain_of(start.apex()) => {
                self.look_up_outside(outside, walk, server, until).await
            }
            _ => self.look_up(walk, Some(apex), server, until).await,
        };
        walk.end_lookup(server);
        // A bound ends the whole resolution, whoever spent it. Recovering from a spent bound here let
        // the outer walk send queries after the refused-reply bound fired. Found by review.
        let found = match found {
            // A server of a stub whose name is outside the stub has no address that the walk of the
            // stub can find, so it is not asked, as a server with no address is not. Its health is
            // left alone: every clone shares it, and the public walk can find that address. Review
            // found the mark keeping the server out of the explore turns of the public walk.
            Err(IterationError::OutsideStub { .. }) => return Ok(Vec::new()),
            // A server named under a private name of this server is passed over by the ordinary
            // route of a stub, and its health is left alone for the same reason.
            Err(IterationError::PrivateName { .. }) => return Ok(Vec::new()),
            Err(IterationError::DeadlineSpent) if until < deadline => {
                tracing::debug!(%server, "name server address not found in its time");
                Ok(Vec::new())
            }
            Err(error) if error.is_network() && !matches!(error, IterationError::Spent(_)) => {
                tracing::debug!(%error, %server, "name server address not found");
                Ok(Vec::new())
            }
            found => found,
        };
        if let Ok(addresses) = &found {
            let now = std::time::Instant::now();
            match addresses.is_empty() {
                true => self.health.mark_unfound(server, now),
                false => self.health.mark_found(server),
            }
        }
        found
    }

    /// The interim family rule: ask for A records, then for AAAA records where there are none.
    ///
    /// The outbound network replaces this with its `enabled` mode, which asks both and takes
    /// whichever answers first. It lives in one function so that change replaces it rather than
    /// hunting for it.
    ///
    /// A name server whose name is an alias is dropped. RFC 2181 section 10.3 says an NS record
    /// points at a name with addresses, and an alias there has no meaning.
    ///
    /// The addresses found are kept in the delegation of the zone at `apex`, at the `Answer` rank,
    /// so the next walk into that zone asks the server without a lookup. They go nowhere else. In
    /// the answer cache they reach a client without the rebinding check the pipeline runs on every
    /// answer it stores.
    /// Judge one reply the walk took, asking each chain question as a nested walk on this
    /// resolution's budget, and answer its verdict.
    ///
    /// A chain question joins the single flight of the chain store, so fifty answers under one
    /// cold zone send one question for its keys. The leader hands the reply over only after its
    /// chase stored what the reply proved, so a waiter that wakes reads the store first. A chase
    /// past its question budget ends the resolution as `Spent(Bound::Chain)`, which is this
    /// server's bound and not the name's.
    ///
    /// `records` is what the step adds to the client's answer. A set there that differs from the
    /// copy of it the answer already holds ends the walk as an alias loop. The answer merges the
    /// two copies, and nobody signed them as one set.
    async fn validate(
        &self,
        walk: &mut Walk,
        judging: &mut Judging,
        chase: Chase,
        records: &[Record<'static>],
        deadline: Instant,
    ) -> Result<Verdict, IterationError> {
        if !judging.admit(records) {
            return Err(IterationError::AliasLoop);
        }
        let chase = chase.with_budget(std::mem::take(&mut judging.budget));
        let chase = match judging.asked {
            Some(asked) => chase.with_asked(asked),
            None => chase,
        };
        let (chase, verdict) = self.drive(walk, judging, chase, deadline).await;
        // Back on every exit, so a chase that fails leaves no fresh budget behind it.
        if let Some(asked) = judging.asked.as_mut() {
            *asked = chase.asked();
        }
        judging.budget = chase.into_budget();
        verdict
    }

    /// The loop of [`Iteration::validate`]: each step of the chase, and each chain question. The
    /// chase comes back on every exit.
    async fn drive(
        &self,
        walk: &mut Walk,
        judging: &Judging,
        mut chase: Chase,
        deadline: Instant,
    ) -> (Chase, Result<Verdict, IterationError>) {
        let validator = Arc::clone(&judging.validator);
        let anchors = validator.anchors.load();
        // One reading of the list for the whole answer, as of the anchors.
        let negative = validator.negative.load_full();
        // Each step runs on the blocking pool, so it owns what it reads (`Chase::next_blocking`).
        let step = |chase: Chase| {
            let validator = Arc::clone(&validator);
            let anchors = Arc::clone(&anchors);
            let negative = Arc::clone(&negative);
            let delegations = Arc::clone(&self.delegations);
            let flushes = self.flushes.clone();
            let (wall, system_time, seen) = (judging.wall, judging.system_time, judging.seen);
            chase.next_blocking(deadline, move |chase| {
                let chains = |_: &Name<'_>| &*validator.chain;
                let trust = Trust {
                    anchors: &anchors,
                    chains: &chains,
                    cuts: Some(&delegations),
                    wall,
                    negative: &negative,
                    system_time,
                    support: validator.support,
                    failure_ttl: validator.failure_ttl,
                    // A link this resolution proves is dropped where a flush ran since it started,
                    // as every other write of it is.
                    seen: seen.zip(flushes.as_deref()),
                };
                chase.next(&trust, std::time::Instant::now())
            })
        };
        // The count of flushes that guards the writes of this walk, which a chain reply carries, so
        // a chase of another count does not use it (`ChainReply::for_chase`).
        let flushes_seen = judging.seen.filter(|_| self.flushes.is_some());
        // A step the leader already took, so it stored its links before it handed the reply on.
        let mut taken: Option<Chased> = None;
        loop {
            if Instant::now() >= deadline {
                return (chase, Err(IterationError::DeadlineSpent));
            }
            let next = match taken.take() {
                Some(next) => next,
                None => match step(chase).await {
                    Ok((back, next)) => {
                        chase = back;
                        next
                    }
                    Err(late) => return (*late, Err(IterationError::DeadlineSpent)),
                },
            };
            let question = match next {
                Chased::Ask(question) => question,
                Chased::Done(verdict) => return (chase, Ok(verdict)),
                Chased::Unresolvable => return (chase, Err(IterationError::Spent(Bound::Chain))),
            };
            let reply = match self
                .chain_flight(walk, &validator, &question, flushes_seen, deadline)
                .await
            {
                Ok(reply) => reply,
                Err(error) => return (chase, Err(error)),
            };
            match reply {
                Flight::Led(leader, reply) => {
                    chase.hear(&question, Some(reply.message()), Some(reply.bound()));
                    if Instant::now() >= deadline {
                        return (chase, Err(IterationError::DeadlineSpent));
                    }
                    // A late step stored nothing yet, and the waiters judge the reply themselves.
                    let (back, next) = match step(chase).await {
                        Ok(stepped) => stepped,
                        Err(late) => {
                            leader.finish(Some(reply));
                            return (*late, Err(IterationError::DeadlineSpent));
                        }
                    };
                    chase = back;
                    taken = Some(next);
                    leader.finish(Some(reply));
                }
                Flight::Heard(reply) => {
                    chase.hear(&question, Some(reply.message()), Some(reply.bound()));
                }
            }
        }
    }

    /// The reply to one chain question through the single flight of the chain store. A waiter
    /// whose flight ended with nothing joins again, twice at most, and then asks on its own. A
    /// wait ends at the deadline. A reply of a leader of another count of flushes than `seen`, or
    /// past its TTL, is no evidence for this walk, which asks on its own.
    async fn chain_flight(
        &self,
        walk: &mut Walk,
        validator: &Validator,
        question: &Question<'static>,
        seen: Option<tadoru_core::Seen>,
        deadline: Instant,
    ) -> Result<Flight, IterationError> {
        let shared = |message, epoch| {
            Arc::new(crate::chain::ChainReply::new(
                message,
                std::time::Instant::now(),
                seen,
                epoch,
            ))
        };
        for _ in 0..3 {
            match validator.chain.ask(question) {
                crate::inflight::Joined::Leader(leader) => {
                    let epoch = validator.chain.epoch();
                    let reply = shared(self.chain_reply(walk, question, deadline).await?, epoch);
                    return Ok(Flight::Led(leader, reply));
                }
                crate::inflight::Joined::Waiter(mut waiting) => {
                    match tokio::time::timeout_at(deadline, waiting.recv()).await {
                        Ok(Some(Some(reply)))
                            if reply.for_chase(seen, std::time::Instant::now()).is_none() =>
                        {
                            break;
                        }
                        Ok(Some(Some(reply))) => return Ok(Flight::Heard(reply)),
                        // The leader heard nothing. That stays on the flight until the leader
                        // leaves, so this waits for that, or the next join read it again.
                        Ok(Some(None)) => {
                            if tokio::time::timeout_at(deadline, waiting.ended())
                                .await
                                .is_err()
                            {
                                return Err(IterationError::DeadlineSpent);
                            }
                            continue;
                        }
                        Ok(None) => continue,
                        Err(_) => return Err(IterationError::DeadlineSpent),
                    }
                }
                // The flights are full. The question goes out on this walk's budget alone.
                crate::inflight::Joined::Refused => break,
            }
        }
        let epoch = validator.chain.epoch();
        let reply = self.chain_reply(walk, question, deadline).await?;
        Ok(Flight::Heard(shared(reply, epoch)))
    }

    /// The reply to one chain question, from a nested walk with DO and CD set. The walk judges
    /// nothing of it, because the chase checks the sets it asked for itself.
    async fn chain_reply(
        &self,
        walk: &mut Walk,
        question: &Question<'static>,
        deadline: Instant,
    ) -> Result<Message<'static>, IterationError> {
        let request = Request {
            dnssec_ok: true,
            checking_disabled: true,
            ..Request::new(question.clone())
        };
        // The chase judges the sets of this reply, and the answer does not hold them. Its
        // exchanges are chain questions of the path, a lookup inside it a lookup.
        let held = walk.arrived();
        let asking = walk.replace_purpose(Purpose::Chain);
        let resolved = self.walk(walk, &request, deadline, None).await;
        walk.replace_purpose(asking);
        walk.restore_arrived(held);
        Ok(reply_of(&request, resolved?))
    }

    /// The addresses of the name server `server`, by the family rule of [`Iteration::families`].
    /// `keep` is the zone whose delegation keeps the addresses found, or `None` to keep them in no
    /// delegation, for the ordinary route of a stub.
    pub(crate) async fn look_up(
        &self,
        walk: &mut Walk,
        keep: Option<&Name<'static>>,
        server: &Name<'static>,
        deadline: Instant,
    ) -> Result<Vec<IpAddr>, IterationError> {
        let (families, both) = self.families();
        let mut all = Vec::new();
        // The sets found, each with the time it arrived, kept in the store once every family asked
        // agrees that the name exists, or once a later question fails, which denies nothing.
        let mut sets: Vec<(Name<'static>, RecordSet, std::time::Instant)> = Vec::new();
        for rtype in families.iter().copied() {
            let request = Request::new(Question {
                name: server.clone(),
                qtype: rtype,
                qclass: Class::IN,
            });
            // The address of a server is not part of the answer, so its reply leaves the time alone.
            // The time its own reply arrived is read on the way, and its set lives from then. Review
            // found the time the walk returned used, which can come later.
            let held = walk.arrived();
            walk.restore_arrived(None);
            // Its exchanges are lookups of the path, inside a chain question too.
            let asking = walk.replace_purpose(Purpose::Lookup);
            let resolved = self.walk(walk, &request, deadline, None).await;
            walk.replace_purpose(asking);
            let arrived = std::time::Instant::now();
            walk.restore_arrived(held);
            // A later question that fails denies nothing, so the sets an earlier one found are
            // kept. Review found an AAAA set dropped where the A question timed out, which left a
            // server with IPv6 alone unreachable.
            let resolved = match resolved {
                Ok(resolved) => resolved,
                // An error that an alias at the name caused, a loop or a chain past the bound, says
                // that the server is named by an alias, which takes the earlier sets back as an
                // alias in an answer does. Review found the set kept.
                Err(
                    error @ (IterationError::AliasLoop | IterationError::Spent(Bound::Aliases)),
                ) => return Err(error),
                // So does a reply that named the server as an alias in a chain that the reader
                // refused, whatever error the question then ended in.
                Err(error) if walk.aliased(server) => return Err(error),
                Err(error) => {
                    self.keep_found(walk, keep, sets);
                    return Err(error);
                }
            };
            let (records, answered_by, gone) = match resolved {
                Resolved::Answer { records, zone, .. } => (records, Some(zone), false),
                Resolved::Denial { denial, records } => {
                    (records, None, denial.kind == DenialKind::NoName)
                }
                Resolved::TooLong(records) => (records, None, true),
            };
            // A name that does not exist has no address of either family, so the second question
            // is not asked. Found by review. A server named by an alias is not used (RFC 2181
            // section 10.3). Where IPv6 comes first, either one also takes back the AAAA set that
            // the first question found, and the store keeps none of it. Review found the set kept.
            if gone
                || records
                    .iter()
                    .any(|record| record.record_type() == RecordType::CNAME)
            {
                return Ok(Vec::new());
            }
            let found: Vec<Record<'static>> = records
                .into_iter()
                .filter(|record| record.name == *server && record.record_type() == rtype)
                .collect();
            let addresses: Vec<IpAddr> = found
                .iter()
                .filter_map(|record| address_of(&record.rdata))
                .filter(|address| sendable(*address))
                .collect();
            // The whole set is kept, the addresses the walk never sends to included, because it is
            // what the zone says now and it replaces an older copy. Found by review.
            if let (Some(answered_by), Some(set)) = (answered_by, RecordSet::new(found)) {
                sets.push((answered_by, set, arrived));
            }
            all.extend(addresses);
            if !all.is_empty() && !both {
                break;
            }
        }
        self.keep_found(walk, keep, sets);
        Ok(all)
    }

    /// Keep the address sets that a lookup found in the delegation of `keep`, each from the time it
    /// arrived, so a set lives no longer than its TTL. Review found each set given the time of the
    /// last question. Nothing is kept for no zone, after a flush, or at the pinned start of a stub.
    fn keep_found(
        &self,
        walk: &Walk,
        keep: Option<&Name<'static>>,
        sets: Vec<(Name<'static>, RecordSet, std::time::Instant)>,
    ) {
        let Some(apex) = keep else {
            return;
        };
        if !self.unflushed(walk) || self.pins(apex) {
            return;
        }
        let now = std::time::Instant::now();
        for (answered_by, set, arrived) in sets {
            let known = Known::arrived(set, arrived, Source::Answer);
            self.delegations
                .keep_address(apex, known, &answered_by, now);
        }
    }

    /// The families a lookup of an address asks for, in the order of the mode, and whether it asks
    /// for both: IPv4 alone where IPv6 is off, and IPv6 first where it is preferred.
    /// `Preferred` asks for both, because it falls back to IPv4 where
    /// IPv6 fails, and a server found by its AAAA records alone has no IPv4 address to fall back
    /// to. Found by review. `Enabled` stops at the first family that has an address, which is the
    /// rule it had before.
    fn families(&self) -> (&'static [RecordType], bool) {
        match self.family {
            Family::Enabled => (&[RecordType::A, RecordType::AAAA], false),
            Family::Disabled => (&[RecordType::A], false),
            Family::Preferred => (&[RecordType::AAAA, RecordType::A], true),
        }
    }

    /// The addresses of `server`, a server of the stub of this walk named outside the stub, through
    /// the ordinary route `outside`, by the rules of [`Iteration::look_up`]. The lookup spends the
    /// bounds of this walk, and no delegation keeps what it finds, so nothing of it enters the
    /// store of the stub. A server named under a
    /// private name of this server is not looked up.
    async fn look_up_outside(
        &self,
        outside: &crate::stub::Outside,
        walk: &mut Walk,
        server: &Name<'static>,
        until: Instant,
    ) -> Result<Vec<IpAddr>, IterationError> {
        if let Some(private) = outside.private_of(server) {
            // The route of the private name, where the caller gave one, and with the bounds of
            // this walk.
            return match outside.route_of(server) {
                // The addresses of the families of the mode, in its order, as a lookup asks for
                // them: IPv6 first where it is preferred, and where the mode asks for one family
                // alone, the first that has an address. Review found the order of the zone kept,
                // and then IPv6 asked under `Enabled` after IPv4 failed.
                Some(crate::stub::PrivateRoute::Zone(addresses)) => {
                    let (families, both) = self.families();
                    let family = |address: &IpAddr| match address {
                        IpAddr::V4(_) => RecordType::A,
                        IpAddr::V6(_) => RecordType::AAAA,
                    };
                    let mut found = Vec::new();
                    for rtype in families.iter().copied() {
                        found.extend(
                            addresses
                                .iter()
                                .copied()
                                .filter(|address| family(address) == rtype && sendable(*address)),
                        );
                        if !both && !found.is_empty() {
                            break;
                        }
                    }
                    Ok(found)
                }
                Some(crate::stub::PrivateRoute::Forward(forwarders)) => {
                    self.ask_forwarders(forwarders, walk, server, until).await
                }
                Some(crate::stub::PrivateRoute::Stub(other)) => {
                    other.look_up_for(walk, server, until).await
                }
                None => Err(IterationError::PrivateName {
                    private: private.clone(),
                }),
            };
        }
        match outside.ordinary() {
            // The public walk, fenced by the private names, with the walk state of this resolution,
            // so its queries count against the same bounds. It writes what it learns on the way in
            // the public store, because those are public names.
            crate::stub::Ordinary::Walk(public) => public.look_up(walk, None, server, until).await,
            crate::stub::Ordinary::Forward(forwarders) => {
                self.ask_forwarders(forwarders, walk, server, until).await
            }
        }
    }

    /// The addresses of `server` from `forwarders`, by the rules of [`Iteration::look_up`], with
    /// the bounds of `walk`.
    async fn ask_forwarders(
        &self,
        forwarders: &crate::stub::Forwarders,
        walk: &mut Walk,
        server: &Name<'static>,
        until: Instant,
    ) -> Result<Vec<IpAddr>, IterationError> {
        let (families, both) = self.families();
        let mut all = Vec::new();
        for rtype in families.iter().copied() {
            // The resolution over the forwarders spends from the budget of the walk, query by
            // query, so it stops at the bound wherever it is, and a lookup the deadline cuts short
            // leaves counted what it sent. A reserve of every attempt before it starved the server
            // after it, and a charge of what it cost after it charged nothing for a lookup cut
            // short. Both found by review.
            walk.permit().map_err(IterationError::Spent)?;
            let request = Request::new(Question {
                name: server.clone(),
                qtype: rtype,
                qclass: Class::IN,
            });
            // The steps of the resolution are lookups of the walk's path. It ends at `until` itself,
            // rather than being cut from outside, so the attempt in flight there keeps its step.
            let mut child = walk.path_mut().nested();
            let replied = forwarders
                .resolution
                .resolve_spending(
                    &request,
                    &forwarders.upstreams,
                    &forwarders.health,
                    Some(walk.budget()),
                    until,
                    &mut child,
                )
                .await;
            walk.path_mut().absorb(child, Purpose::Lookup);
            let reply = match replied {
                // The deadline of the lookup ended it, whatever the attempt cut there said.
                Err(_) if Instant::now() >= until => return Err(IterationError::DeadlineSpent),
                Err(UpstreamError::Bounded {
                    ceiling: Ceiling::Resolution,
                    ..
                }) => return Err(IterationError::Spent(Bound::Queries)),
                // A full socket budget is this server at capacity, which says nothing about the
                // server. Review found it read as no address.
                Err(UpstreamError::NoSocketsLeft { limit }) => {
                    return Err(IterationError::NoSocketsLeft { limit });
                }
                Err(error) => {
                    tracing::debug!(%error, %server, "the forwarders gave no address of a server of a stub");
                    return Ok(all);
                }
                Ok(reply) => reply,
            };
            // A name that does not exist has no address of either family, and a server named by an
            // alias is not used (RFC 2181 section 10.3), whatever an earlier family found. Review
            // found an AAAA set kept where the A question then said otherwise.
            if reply.rcode() == Rcode::NXDOMAIN
                || reply
                    .answers
                    .iter()
                    .any(|record| record.record_type() == RecordType::CNAME)
            {
                return Ok(Vec::new());
            }
            // A failure code is what the last forwarder said when none answered, and it carries
            // no address that counts. Found by review. Past the deadline it is what an earlier
            // forwarder said before the deadline cut the one after it, so the deadline ended the
            // lookup, and the server is not marked as one with no address. Found by review.
            if reply.rcode() != Rcode::NOERROR {
                if Instant::now() >= until {
                    return Err(IterationError::DeadlineSpent);
                }
                return Ok(all);
            }
            all.extend(
                reply
                    .answers
                    .iter()
                    .filter(|record| {
                        record.name == *server
                            && record.class == Class::IN
                            && record.record_type() == rtype
                    })
                    .filter_map(|record| address_of(&record.rdata))
                    .filter(|address| sendable(*address)),
            );
            if !all.is_empty() && !both {
                return Ok(all);
            }
        }
        Ok(all)
    }

    /// Where a query to `address` goes.
    pub(crate) fn socket(&self, address: IpAddr) -> SocketAddr {
        #[cfg(any(test, all(debug_assertions, feature = "test-routes")))]
        if let Some((_, route)) = self.routes.iter().find(|(from, _)| *from == address) {
            return *route;
        }
        SocketAddr::new(address, DNS_PORT)
    }
}

/// The longest a disbelieved shortened name is remembered, whatever its denial says.
const MOST_DISBELIEF: Duration = Duration::from_secs(3 * 3600);

/// The denial of a shortened name that the cache holds, as the walk reads one, with `ttl` the time
/// to live that is left. Its SOA carries what is left. `Cache::denial` gives no bare denial, so the
/// denial read here has an SOA, and a bare one is never reused for a name below it.
///
/// Without its evidence: the stored sets carry the TTL they arrived with, and a replay must not give
/// them that lifetime again. The walk judges a denial where it reads it.
fn gone_of(child: &Name<'static>, denied: tadoru_core::Denial, ttl: Ttl) -> Denial {
    let soa = denied.soa.and_then(|mut soa| {
        soa.ttl = ttl;
        RecordSet::new(vec![soa])
    });
    Denial {
        name: child.clone(),
        kind: DenialKind::NoName,
        soa,
        evidence: tadoru_core::Evidence::default(),
        // Never bare: the cache gave it with its SOA.
        bare: false,
    }
}

/// The SOA record of a denial, where it carried one.
fn soa_of(denial: &Denial) -> Option<Record<'static>> {
    let soa = denial.soa.as_ref()?;
    soa.to_records(soa.ttl()).into_iter().next()
}

/// How long a denial lives: the lesser of the SOA's own lifetime and its MINIMUM field (RFC 2308
/// section 5). `None` for a denial without an SOA, which the walk does not store for a shortened
/// name. A bare denial of the name asked reaches the cache through the pipeline instead
/// (`Cache::insert_bare_denial`).
fn negative_ttl(denial: &Denial) -> Option<Ttl> {
    let record = soa_of(denial)?;
    let RData::Soa(fields) = &record.rdata else {
        return None;
    };
    Some(record.ttl.min(Ttl::new(fields.minimum)?))
}

/// How many name servers the first exchange with a zone asks at once: `recursion_parallel` in
/// `server.toml`. An enum, because the set is closed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Parallel {
    /// One at a time, with the hedge, as before the setting.
    #[default]
    One,
    Two,
    Three,
}

impl Parallel {
    /// How many it asks.
    pub const fn count(self) -> usize {
        match self {
            Self::One => 1,
            Self::Two => 2,
            Self::Three => 3,
        }
    }
}

/// What the first exchange with a zone sends beside its lead.
#[derive(Debug, Clone)]
enum Plan<'s> {
    Hedge(Hedge),
    /// The members of a group, the lead first.
    Group(Vec<Candidate<'s>>),
}

/// One member of a group: an address, and the name server it belongs to.
#[derive(Debug, Clone, Copy)]
struct Candidate<'s> {
    name: &'s Name<'static>,
    address: IpAddr,
}

impl<'s> Candidate<'s> {
    /// The server of this member, at this address alone, which the walk asks again after a socket
    /// refusal stopped the member.
    fn alone(self) -> Server<'s> {
        Server {
            name: self.name,
            addresses: vec![self.address],
        }
    }
}

/// One member as [`Iteration::members`] runs it.
#[derive(Debug, Clone, Copy)]
struct Planned {
    address: IpAddr,
    socket: SocketAddr,
    after: Duration,
    dropped: Dropped,
}

/// Whether the members are a hedge or a group.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    /// The hedge or the race of two families, with its rules of `Parallel::One`.
    Hedge,
    /// A group of `recursion_parallel`, whose members hold their first query of the budget.
    Group,
}

/// A second query the first exchange of a zone may send.
#[derive(Debug, Clone, Copy)]
struct Hedge {
    /// The address asked first.
    lead: IpAddr,
    /// The address asked beside it, where the lead is slow.
    second: IpAddr,
    /// How long the lead may take before the second is asked: three times its own average.
    after: Duration,
}

/// The step one server's reply gave, the address that server answered at, and when the reply
/// arrived.
struct Heard {
    step: Step,
    from: IpAddr,
    arrived: std::time::Instant,
}

/// The steps of one exchange of `ask` that wait for its reply to be read: the exchange, and each
/// member of a hedge that lost beside it, with what that member was. Each carries its place among
/// the members, which is the order they started. An exchange outside a hedge is member 0 alone.
#[derive(Debug, Clone)]
struct Pending {
    read: (Member, Option<Exchanged>),
    lost: Vec<(Member, Exchanged, Outcome)>,
}

impl Pending {
    /// Record the steps in member order, which is the order they started, the exchange as
    /// `outcome`.
    fn record(self, walk: &mut Walk, zone: &Name<'_>, asking: &Request<'_>, outcome: Outcome) {
        let (read_at, read) = self.read;
        let mut read = read.map(|step| (step, outcome));
        let mut losers = self.lost;
        losers.sort_by_key(|(member, ..)| *member);
        for (member, step, lost) in losers {
            if member > read_at
                && let Some((step, outcome)) = read.take()
            {
                step.record(walk, zone, asking, outcome);
            }
            step.record(walk, zone, asking, lost);
        }
        if let Some((step, outcome)) = read {
            step.record(walk, zone, asking, outcome);
        }
    }
}

/// What the walk keeps of one exchange until its reply is read: where it went and what it cost.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Exchanged {
    server: SocketAddr,
    protocol: UpstreamProtocol,
    queries: u32,
    elapsed: Duration,
}

impl Exchanged {
    /// `exchange` over `protocol` to `server`, where it is a step of the path: where a query left,
    /// a reply came, or the server cost the exchange its wait (`resolution::is_step`). The transport
    /// is the one that carried its last query.
    pub(crate) fn of(
        exchange: &Exchange,
        server: SocketAddr,
        protocol: UpstreamProtocol,
        elapsed: Duration,
    ) -> Option<Self> {
        crate::resolution::is_step(exchange).then(|| Self {
            server,
            protocol: crate::resolution::carried_by(protocol, exchange.used),
            queries: exchange.queries,
            elapsed,
        })
    }

    /// Record it in the path of `walk` as `outcome`: the question of `asking`, sent to a server
    /// of `zone`, with the purpose the walk has now.
    fn record(self, walk: &mut Walk, zone: &Name<'_>, asking: &Request<'_>, outcome: Outcome) {
        let purpose = walk.purpose();
        self.record_as(walk, zone, asking, outcome, purpose);
    }

    /// [`Exchanged::record`], with `purpose` rather than the walk's: the priming of the root,
    /// which is no part of the question whatever the walk is asking.
    pub(crate) fn record_as(
        self,
        walk: &mut Walk,
        zone: &Name<'_>,
        asking: &Request<'_>,
        outcome: Outcome,
        purpose: Purpose,
    ) {
        walk.path_mut().record(|| crate::path::Step {
            server: tadoru_core::Destination::Address(self.server),
            protocol: self.protocol,
            zone: Some(zone.clone().into_owned()),
            name: asking.question.name.clone().into_owned(),
            qtype: asking.question.qtype,
            outcome,
            queries: self.queries,
            elapsed: self.elapsed,
            purpose,
        });
    }
}

/// What a reply was to the walk, by what the walk read of it, `judged`: `None` where the rules
/// refused it or it cannot be walked. An answer or an alias the walk follows is an answer, a
/// referral is one, and a denial is no data or no name. A reply that the walk passed over is its
/// code where that is a failure code such as SERVFAIL, and unusable otherwise, such as a lame
/// referral.
///
/// One refused reply keeps the outcome it had before the walk refused it: an alias that leads
/// nowhere ([`Useless::Unrelated`]) was a NODATA, and the path and its metric label say so still,
/// so what an operator reads does not move with the reader. Found by review.
fn read_outcome(reply: &Message<'_>, asked: Asked<'_>, judged: Option<&Step>) -> Outcome {
    match judged {
        Some(Step::Referred(_)) => Outcome::Referral,
        Some(
            Step::Answered { .. }
            | Step::Restart { .. }
            | Step::StopShortening(Intermediate::Records(_)),
        ) => Outcome::Answer,
        Some(Step::StopShortening(Intermediate::NoData(_))) => Outcome::NoData,
        Some(Step::Denied { denial, .. }) => match denial.kind {
            DenialKind::NoName => Outcome::NxDomain,
            DenialKind::NoData => Outcome::NoData,
        },
        Some(Step::TooLong { .. }) => Outcome::of_reply(reply.rcode(), true),
        Some(Step::Useless(_)) | None if leads_nowhere(reply, asked) => Outcome::NoData,
        Some(Step::Useless(_)) | None => {
            match Outcome::of_reply(reply.rcode(), !reply.answers.is_empty()) {
                Outcome::Code(code) => Outcome::Code(code),
                _ => Outcome::Unusable,
            }
        }
    }
}

/// Whether the reader refuses `reply` as an alias that leads nowhere ([`Useless::Unrelated`]).
/// Read again, because the walk drops a step it refuses. Only a NOERROR with an alias in it can be
/// one, so any other reply costs no second read.
fn leads_nowhere(reply: &Message<'_>, asked: Asked<'_>) -> bool {
    reply.rcode() == Rcode::NOERROR
        && reply
            .answers
            .iter()
            .any(|record| matches!(record.record_type(), RecordType::CNAME | RecordType::DNAME))
        && matches!(
            Step::read(reply, asked, std::time::Instant::now()).step,
            Step::Useless(Useless::Unrelated)
        )
}

/// The reply of a hedge that the walk reads, and what became of the other half.
struct Raced {
    address: IpAddr,
    socket: SocketAddr,
    exchange: Exchange,
    took: Duration,
    /// When the reply read arrived: the end of its exchange, stamped before any grace.
    arrived: std::time::Instant,
    /// The member read.
    read_at: Member,
    /// The place of the member read in the order the members ended.
    read_arrival: Option<usize>,
    /// The members whose replies the walk does not read, in member order.
    lost: Vec<(Member, Lost)>,
    /// The members of a group that a socket refusal stopped before they sent anything, which the
    /// walk asks again alone, each with the limit of the socket budget that refused it.
    stopped: Vec<(Member, usize)>,
    /// The socket budget, where the half that lost found it full and the half read said nothing
    /// useful: the walk ends with this server's own limit, after it records both halves.
    no_sockets: Option<usize>,
}

/// The half of a hedge whose reply the walk does not read. `ask` books it once, when the hedge
/// settles. The loop meets its address later in the order, and passes it as asked rather than
/// asking it again.
struct Lost {
    address: IpAddr,
    /// Whether it replied, which says the zone is not silent.
    heard: bool,
    /// Whether that reply is one the rules refuse, which counts against the refused-reply bound.
    /// A useful reply that lost is none.
    rejected: bool,
    /// Whether it ended in the grace, after the read, where it is measured and nothing more.
    in_grace: bool,
    /// Its place in the order the members ended, where it ended.
    arrival: Option<usize>,
    /// Whether its reply came back in another case, which makes it the server to escalate.
    mismatched: bool,
    /// The socket budget, where it was full for this half.
    no_sockets: Option<usize>,
    /// Whether its datagram of more than 1232 bytes got no reply, which makes it the address to
    /// ask again at 1232 where no other is left.
    lost_large: bool,
    /// The step of this half, with what it was: `lost` where the walk did not read it, or the word
    /// of the error it ended in. `None` where it sent nothing.
    step: Option<(Exchanged, Outcome)>,
}

/// The half of a hedge that lost, as [`Iteration::lose`] charges it: where it went, and what it
/// sent before the walk stopped waiting for it.
struct Loser<'s> {
    address: IpAddr,
    socket: SocketAddr,
    sends: &'s Sends,
    /// How long it ran, where it was dropped while it waited.
    elapsed: Duration,
    /// Whether the deadline of the walk cut its wait short of a whole timeout. A timeout of such a
    /// wait says nothing about the server.
    cut: bool,
}

/// What one exchange of `ask` sends, which both halves of a hedge share.
struct Outgoing<'r, 'a> {
    asking: &'r Request<'r>,
    asked: Asked<'a>,
    query: Query,
    on_mismatch: OnMismatch,
    deadline: Instant,
}

/// Whether a reply is useful in the sense of RFC 9520 section 2: the data asked for, a referral
/// the walk follows, or a denial. Read without the side effects of `judge`, because the loser of
/// a hedge is never read for its data.
fn useful(
    reply: &Result<Message<'static>, UpstreamError>,
    sent: &Outgoing<'_, '_>,
    stray: Stray,
) -> bool {
    let Ok(reply) = reply else {
        return false;
    };
    // A reply the walk refuses for its alias chain is no answer, so it wins no race: the other half
    // is read where it is useful. Read as the data it holds, a crowded reply beat a clean one, and
    // the zone failed with the clean answer dropped. Found by review.
    if unwalkable(reply, sent.asked).is_some() {
        return false;
    }
    match Step::read_with(reply, sent.asked, std::time::Instant::now(), stray).step {
        Step::Useless(_) => false,
        Step::Referred(child) => follows(&child, &sent.asking.question),
        Step::StopShortening(_) => sent.query == Query::Shortened,
        _ => true,
    }
}

/// Whether the address at `socket` can be a member of the first exchange of `question` with a zone
/// in `walk`: a whole question goes once to each address, and the address needs a datagram left
/// ([`has_datagram`]). The one rule for each member that the hedge sends beside its lead.
fn admits(walk: &Walk, socket: SocketAddr, question: &Question<'_>, query: Query) -> bool {
    (query == Query::Shortened || !walk.asked(socket, question))
        && has_datagram(walk, socket, question)
}

/// Whether `socket` may still receive a datagram of `question` in `walk`. A hedge to an address with
/// none is a send the bound refuses at once, so the second address of a hedge needs one. Found by
/// review.
fn has_datagram(walk: &Walk, socket: SocketAddr, question: &Question<'_>) -> bool {
    walk.allowance(socket, question).left(UpstreamProtocol::Udp) > 0
}

/// Whether the bound of the resolution stopped `exchange`, so the walk ends with its bound spent.
fn spent_bound(exchange: &Exchange) -> bool {
    matches!(
        exchange.reply,
        Err(UpstreamError::Bounded {
            ceiling: Ceiling::Resolution,
            ..
        })
    )
}

/// Whether the server of `exchange` replied. A second query inside one exchange follows a reply,
/// and so does a query the bound withheld after one, such as the stream after a truncated datagram.
fn replied(exchange: &Exchange) -> bool {
    exchange.queries > 1
        || matches!(
            exchange.reply,
            Err(UpstreamError::Bounded { replied: true, .. })
        )
}

/// What a failed exchange says about its server.
enum Told {
    /// Nothing about the server, because the wait was ours to cut short.
    Nothing,
    /// Nothing came back: a wait that ran to the timeout. It counts toward a rest.
    Silence,
    /// A socket error, such as a refused connection. It sinks the server and never rests it,
    /// because the error can be this machine's own or a forged ICMP message.
    Unreachable,
    /// Something came back that the walk cannot use: a reply that did not parse, one in another
    /// case, or one cut over a stream. The machine is up, so it clears the silence count, but
    /// the sample is at the timeout. A server that rewrites the case otherwise stayed unmeasured,
    /// and an unmeasured server leads every choice. Found by review.
    UselessReply,
}

/// What `error` says about the server. A wait the resolution's deadline cut short says nothing,
/// and neither does a deadline spent before the attempt ran.
fn told(error: &UpstreamError, cut_short: bool) -> Told {
    match error {
        UpstreamError::TimedOut { .. } if cut_short => Told::Nothing,
        UpstreamError::TimedOut { .. } => Told::Silence,
        UpstreamError::Socket { .. } => Told::Unreachable,
        UpstreamError::DeadlineSpent { .. } | UpstreamError::NoSocketsLeft { .. } => Told::Nothing,
        // The bound withheld a query after a reply came, so the machine is up. One withheld before
        // anything left says nothing about the server.
        UpstreamError::Bounded { replied: true, .. } => Told::UselessReply,
        UpstreamError::Bounded { replied: false, .. } => Told::Nothing,
        _ => Told::UselessReply,
    }
}

/// The restart a DNAME above a shortened name implies for the name the walk resolves.
///
/// The DNAME rewrites every name below its owner, the walk's own name among them, so the
/// resolution starts again at the rewritten name (RFC 9156 section 3, step 6b). The client's
/// answer gains the DNAME and the CNAME it implies, which carries the DNAME's time to live
/// (RFC 6672 section 3.1).
fn rewritten(dname: &Record<'static>, records: &[Record<'static>], effective: &Name<'_>) -> Short {
    let Some(to) = dname_target(&dname.rdata) else {
        return Short::Stop;
    };
    // The DNAME goes on with the signatures over it, so the chase can judge it and a client that
    // set DO gets them. The CNAME it implies is made here and carries none (RFC 4035 section 3.2.3).
    let mut signed = vec![dname.clone()];
    signed.extend(
        records
            .iter()
            .filter(|record| {
                record.name == dname.name
                    && matches!(&record.rdata, RData::Rrsig(rrsig)
                        if rrsig.type_covered() == RecordType::DNAME)
            })
            .cloned(),
    );
    match effective.rewritten(&dname.name, &to) {
        Rewrite::Into(target) => {
            signed.push(Record::new(
                effective.clone().into_owned(),
                Class::IN,
                dname.ttl,
                RData::Cname(target.clone()),
            ));
            Short::Rewritten {
                records: signed,
                target,
            }
        }
        Rewrite::TooLong => Short::TooLong(signed),
        // The DNAME is about a name below its owner, and the walk's name is below the shortened
        // one. A DNAME that says otherwise is a record the real question reads for itself.
        Rewrite::NotBelow => Short::Stop,
    }
}

/// Whether the walk follows a referral that passed the reader.
///
/// Three more rules, each about what following it costs rather than about what the reply says.
/// The store has to take it on its counts, because following it spends what the counts bound. It
/// has to name a server the walk can reach, which is one with an address or one named outside the
/// zone. Its sets can be dead by the clock: a time to live of zero is data for this resolution
/// alone, and the store refuses it while the walk still uses it (RFC 1035 section 3.2.1). The
/// first version refused such a referral outright. Found by review.
///
/// And a DS question is never referred to the zone it names. The DS records of a zone live in its
/// parent (RFC 4035 section 3.1.4.1), so the parent answers the question, and a referral to the
/// child asks the one server that does not hold them. Found by review.
fn follows(child: &Delegation, question: &Question<'_>) -> bool {
    let ds_to_its_own_zone = question.qtype == RecordType::DS && *child.apex() == question.name;
    Delegations::admits(child) && !servers_of(child).is_empty() && !ds_to_its_own_zone
}

/// The reply a name server would have sent for what the walk found.
fn reply_of(request: &Request<'_>, resolved: Resolved) -> Message<'static> {
    let query = Message::query(0, Opcode::QUERY, request.question.clone().into_owned());
    let mut reply = Message::response_to(&query, 0);
    match resolved {
        Resolved::Answer {
            records, evidence, ..
        } => {
            reply.answers = records;
            reply.authorities = evidence.to_records();
        }
        Resolved::TooLong(records) => {
            reply.answers = records;
            reply.set_rcode(Rcode::YXDOMAIN);
        }
        Resolved::Denial { denial, records } => {
            reply.answers = records;
            reply.set_rcode(match denial.kind {
                DenialKind::NoName => Rcode::NXDOMAIN,
                DenialKind::NoData => Rcode::NOERROR,
            });
            if let Some(soa) = denial.soa {
                reply.authorities = soa.to_records(soa.ttl());
                reply.authorities.extend(soa.signature_records(soa.ttl()));
            }
            reply.authorities.extend(denial.evidence.to_records());
        }
    }
    reply
}

/// The chase of one step the walk took, from the zone `zone`, or `None` for a step that carries no
/// answer: a referral, or a reply that said nothing.
/// Whether `error` ends the whole walk, rather than the one proof that met it: the deadline, the
/// sockets, or the bound on queries or lookups.
fn ends_the_walk(error: &IterationError) -> bool {
    matches!(
        error,
        IterationError::DeadlineSpent
            | IterationError::NoSocketsLeft { .. }
            | IterationError::Spent(Bound::Queries | Bound::Lookups)
    )
}

fn chase_of_step(step: &Step, asked: &Question<'_>, zone: &Name<'static>) -> Option<Chase> {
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
fn reply_of_step(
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
fn lacks_records(verdict: &Verdict) -> bool {
    matches!(
        verdict.validation,
        Validation::Bogus(tadoru_core::Fault::RrsigsMissing | tadoru_core::Fault::NsecMissing)
    )
}

/// The least TTL a verdict allows, where any of its sets has one: the Secure ones, and those that
/// an opt-out proof made Insecure.
fn least_ttl(verdict: &Verdict) -> Option<Ttl> {
    verdict.sets.iter().filter_map(|judged| judged.ttl).min()
}

/// What one step adds to the client's answer.
fn step_records(step: &Step) -> &[Record<'static>] {
    match step {
        Step::Answered { records, .. }
        | Step::Denied { records, .. }
        | Step::Restart { records, .. }
        | Step::TooLong { records } => records,
        Step::Referred(_) | Step::StopShortening(_) | Step::Useless(_) => &[],
    }
}

/// The chase of a denial from `zone`, with the aliases of its reply.
fn chase_of_denial(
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
fn chase_of_sets(
    records: &[Record<'static>],
    evidence: Option<&tadoru_core::Evidence>,
    zone: &Name<'static>,
) -> Chase {
    let evidence = evidence.cloned().unwrap_or_default();
    Chase::sets(records, evidence, Speaker::Zone(zone.clone()))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    mod alias;
    mod alias_denial;
    mod alias_trust;
    mod bare;
    mod fallback;
    mod members;
    mod memory;
    mod sharing;

    use super::*;
    use dns_proto::Soa;
    use std::net::Ipv4Addr;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::net::UdpSocket;

    fn name(text: &str) -> Name<'static> {
        Name::from_text(text).expect("a name this test wrote")
    }

    /// The steps of the members of one exchange go into the path in member order, which is the
    /// order they started, wherever the member read sits among them, and in whatever order the
    /// members that lost are given. A read that sent nothing leaves no step. Breaks: record the
    /// read first. Record the members in the order given. Record the read after every member that
    /// lost.
    #[test]
    fn the_steps_of_an_exchange_go_in_member_order() {
        let server = |last: u8| SocketAddr::from((Ipv4Addr::new(192, 0, 2, last), 53));
        let exchanged = |last: u8| Exchanged {
            server: server(last),
            protocol: UpstreamProtocol::Udp,
            queries: 1,
            elapsed: Duration::from_millis(5),
        };
        let asking = Request::new(Question {
            name: name("www.example.com"),
            qtype: RecordType::A,
            qclass: Class::IN,
        });
        let recorded = |pending: Pending| {
            let mut walk = Walk::new(Limits::default()).tracing(Path::new());
            pending.record(&mut walk, &name("example.com"), &asking, Outcome::Answer);
            walk.take_path()
                .steps()
                .iter()
                .map(|step| (step.socket(), step.outcome))
                .collect::<Vec<_>>()
        };
        for read_at in 0..3_u8 {
            for reversed in [false, true] {
                let mut lost: Vec<_> = (0..3_u8)
                    .filter(|member| *member != read_at)
                    .map(|member| {
                        let at = Member::at(usize::from(member));
                        (at, exchanged(10 + member), Outcome::Lost)
                    })
                    .collect();
                if reversed {
                    lost.reverse();
                }
                let steps = recorded(Pending {
                    read: (
                        Member::at(usize::from(read_at)),
                        Some(exchanged(10 + read_at)),
                    ),
                    lost,
                });
                let outcome = |member: u8| match member == read_at {
                    true => Outcome::Answer,
                    false => Outcome::Lost,
                };
                assert_eq!(
                    steps,
                    vec![
                        (server(10), outcome(0)),
                        (server(11), outcome(1)),
                        (server(12), outcome(2)),
                    ],
                    "read at {read_at}, reversed {reversed}"
                );
            }
        }
        let steps = recorded(Pending {
            read: (Member::at(1), None),
            lost: vec![
                (Member::at(2), exchanged(12), Outcome::Timeout),
                (Member::LEAD, exchanged(10), Outcome::Lost),
            ],
        });
        assert_eq!(
            steps,
            vec![(server(10), Outcome::Lost), (server(12), Outcome::Timeout)]
        );
        // Outside a hedge the exchange is member 0 alone.
        let steps = recorded(Pending {
            read: (Member::LEAD, Some(exchanged(10))),
            lost: Vec::new(),
        });
        assert_eq!(steps, vec![(server(10), Outcome::Answer)]);
    }

    /// The walk's reply carries the proof of a denial: the SOA and its signatures, then each NSEC
    /// set and its signatures, so the cache and a client that set DO get them.
    #[test]
    fn the_reply_of_a_denial_carries_its_proof() {
        let ttl = Ttl::new(300).unwrap();
        let signature = |owner: &str, covered| {
            let rrsig = dns_proto::Rrsig::new(
                covered,
                dns_proto::Algorithm::ED25519,
                2,
                300,
                9,
                1,
                7,
                name("example.com"),
                vec![1; 64],
            );
            Record::new(name(owner), Class::IN, ttl, RData::Rrsig(rrsig))
        };
        let soa = Record::new(
            name("example.com"),
            Class::IN,
            ttl,
            RData::Soa(Soa {
                mname: name("ns.example.com"),
                rname: name("admin.example.com"),
                serial: dns_proto::Serial::new(1),
                refresh: 1,
                retry: 1,
                expire: 1,
                minimum: 300,
            }),
        );
        let soa = RecordSet::new(vec![soa])
            .unwrap()
            .with_signatures(vec![signature("example.com", RecordType::SOA)])
            .unwrap();
        let nsec = Record::new(
            name("a.example.com"),
            Class::IN,
            ttl,
            RData::Nsec(dns_proto::Nsec {
                next_domain_name: name("z.example.com"),
                type_bit_maps: dns_proto::TypeBitmap::from_types(&[RecordType::A]),
            }),
        );
        let nsec = RecordSet::new(vec![nsec])
            .unwrap()
            .with_signatures(vec![signature("a.example.com", RecordType::NSEC)])
            .unwrap();
        let denial = Denial {
            name: name("www.example.com"),
            kind: DenialKind::NoName,
            soa: Some(soa),
            evidence: tadoru_core::Evidence::new(vec![nsec], vec![]).unwrap(),
            bare: false,
        };
        let request = Request::new(Question {
            name: name("www.example.com"),
            qtype: RecordType::A,
            qclass: Class::IN,
        });
        let reply = reply_of(
            &request,
            Resolved::Denial {
                denial,
                records: vec![],
            },
        );
        let types: Vec<RecordType> = reply.authorities.iter().map(Record::record_type).collect();
        assert_eq!(
            types,
            [
                RecordType::SOA,
                RecordType::RRSIG,
                RecordType::NSEC,
                RecordType::RRSIG
            ]
        );
    }

    fn ttl(seconds: u32) -> Ttl {
        Ttl::new(seconds).expect("a lifetime this test wrote")
    }

    fn a(owner: &str, address: Ipv4Addr) -> Record<'static> {
        Record::new(name(owner), Class::IN, ttl(300), RData::A(address))
    }

    fn cname(owner: &str, target: &str) -> Record<'static> {
        Record::new(name(owner), Class::IN, ttl(300), RData::Cname(name(target)))
    }

    fn dname(owner: &str, target: &str) -> Record<'static> {
        Record::new(name(owner), Class::IN, ttl(300), RData::Dname(name(target)))
    }

    fn ns(owner: &str, target: &str) -> Record<'static> {
        Record::new(name(owner), Class::IN, ttl(3600), RData::Ns(name(target)))
    }

    fn soa(owner: &str) -> Record<'static> {
        Record::new(
            name(owner),
            Class::IN,
            ttl(300),
            RData::Soa(Soa {
                mname: name("ns1.example.com"),
                rname: name("hostmaster.example.com"),
                serial: dns_proto::Serial::new(1),
                refresh: 7200,
                retry: 3600,
                expire: 604_800,
                minimum: 60,
            }),
        )
    }

    /// The address a test gives a name server. The walk sends a query for it to the socket
    /// [`Namespace::route`] names instead.
    fn ip(last: u8) -> Ipv4Addr {
        Ipv4Addr::new(192, 0, 2, last)
    }

    /// What a test name server does with one query.
    type Table = dyn Fn(&Message<'_>) -> Option<Message<'static>> + Send + Sync;

    /// A name server on loopback that answers from a table this test wrote, and counts what it
    /// was asked.
    struct FakeServer {
        socket: SocketAddr,
        queries: Arc<AtomicUsize>,
        tasks: [tokio::task::JoinHandle<()>; 2],
    }

    impl FakeServer {
        /// A server on a loopback port, over UDP and over TCP on the same port, answering both
        /// from one table.
        async fn serve(table: Box<Table>) -> Self {
            let table: Arc<Table> = Arc::from(table);
            let (socket, listener) = crate::scripted::one_port().await;
            let address = socket.local_addr().unwrap();
            let queries = Arc::new(AtomicUsize::new(0));
            let counted = Arc::clone(&queries);
            let datagrams = Arc::clone(&table);
            let udp = tokio::spawn(async move {
                let mut buffer = vec![0u8; 4096];
                loop {
                    let Ok((len, from)) = socket.recv_from(&mut buffer).await else {
                        return;
                    };
                    let Ok(query) = Message::parse(&buffer[..len]) else {
                        continue;
                    };
                    // A reply that reaches this port, sent late to a client port of another test
                    // that the system then gave to this server, is no query.
                    if query.flags.kind() == dns_proto::MessageKind::Response {
                        continue;
                    }
                    counted.fetch_add(1, Ordering::SeqCst);
                    let Some(reply) = datagrams(&query) else {
                        continue;
                    };
                    let mut wire = Vec::new();
                    reply.write(&mut wire).unwrap();
                    let _ = socket.send_to(&wire, from).await;
                }
            });
            let counted = Arc::clone(&queries);
            let tcp = tokio::spawn(async move {
                use tokio::io::{AsyncReadExt, AsyncWriteExt};
                while let Ok((mut stream, _)) = listener.accept().await {
                    let mut prefix = [0u8; 2];
                    if stream.read_exact(&mut prefix).await.is_err() {
                        continue;
                    }
                    let mut body = vec![0u8; usize::from(u16::from_be_bytes(prefix))];
                    if stream.read_exact(&mut body).await.is_err() {
                        continue;
                    }
                    let Ok(query) = Message::parse(&body) else {
                        continue;
                    };
                    counted.fetch_add(1, Ordering::SeqCst);
                    let Some(reply) = table(&query) else {
                        continue;
                    };
                    let mut wire = Vec::new();
                    reply.write(&mut wire).unwrap();
                    let mut framed = u16::try_from(wire.len()).unwrap().to_be_bytes().to_vec();
                    framed.extend_from_slice(&wire);
                    let _ = stream.write_all(&framed).await;
                }
            });
            Self {
                socket: address,
                queries,
                tasks: [udp, tcp],
            }
        }

        fn queries(&self) -> usize {
            self.queries.load(Ordering::SeqCst)
        }
    }

    impl Drop for FakeServer {
        fn drop(&mut self) {
            for task in &self.tasks {
                task.abort();
            }
        }
    }

    /// The start of a reply to `query`, with AA as given and nothing in it.
    fn reply(query: &Message<'_>, aa: bool) -> Message<'static> {
        let mut reply = Message::response_to(query, 1232).into_owned();
        reply.flags = reply.flags.with_authoritative(aa);
        reply
    }

    /// A referral to `apex`, served by `servers` with the glue given.
    fn referral(
        query: &Message<'_>,
        apex: &str,
        servers: &[(&str, Option<Ipv4Addr>)],
    ) -> Message<'static> {
        let mut message = reply(query, false);
        for (server, glue) in servers {
            message.authorities.push(ns(apex, server));
            if let Some(address) = glue {
                message.additionals.push(a(server, *address));
            }
        }
        message
    }

    fn answer(query: &Message<'_>, records: Vec<Record<'static>>) -> Message<'static> {
        let mut message = reply(query, true);
        message.answers = records;
        message
    }

    fn nxdomain(query: &Message<'_>, zone: &str) -> Message<'static> {
        let mut message = reply(query, true);
        message.set_rcode(Rcode::NXDOMAIN);
        message.authorities.push(soa(zone));
        message
    }

    fn asked(query: &Message<'_>) -> (String, RecordType) {
        let question = &query.questions[0];
        // Lower case, because a name is one name in any case, and the case tests send a random one.
        let text = question.name.to_string().to_lowercase();
        (text.trim_end_matches('.').to_owned(), question.qtype)
    }

    /// Servers on loopback and a walk that reaches them, with the root seeded by hand.
    struct Namespace {
        iteration: Iteration,
    }

    impl Namespace {
        /// The root is at `ip(1)`, and `routes` maps each test address to the server behind it.
        fn new(routes: &[(Ipv4Addr, &FakeServer)], limits: Limits) -> Self {
            let client = UpstreamClient::new().with_timeout(Duration::from_millis(300));
            let delegations = Arc::new(Delegations::default());
            // Every other rule is tested with whole names, and `mod minimising` tests the shortened
            // ones with fixtures that answer each shortened name.
            let mut iteration = Iteration::new(client, Arc::clone(&delegations), limits)
                .with_minimiser(Minimiser::new(Mode::Off));
            iteration.routes = routes
                .iter()
                .map(|(address, server)| (IpAddr::V4(*address), server.socket))
                .collect();
            let root = Delegation::new(
                Name::root(),
                Known::new(
                    RecordSet::new(vec![ns(".", "a.root-servers.net")]).unwrap(),
                    std::time::Instant::now() + Duration::from_secs(3600),
                    Source::Answer,
                ),
                vec![Known::new(
                    RecordSet::new(vec![a("a.root-servers.net", ip(1))]).unwrap(),
                    std::time::Instant::now() + Duration::from_secs(3600),
                    Source::Additional,
                )],
            )
            .unwrap();
            assert!(delegations.insert(root, &Name::root(), std::time::Instant::now()));
            Self { iteration }
        }

        /// A store with nothing in it, which primes from `hints`.
        fn cold(routes: &[(Ipv4Addr, &FakeServer)], hints: &[Ipv4Addr], floor: Duration) -> Self {
            let client = UpstreamClient::new().with_timeout(Duration::from_millis(300));
            let delegations = Arc::new(Delegations::default());
            let mut iteration = Iteration::new(client, delegations, Limits::default())
                .with_hints(hints.iter().map(|hint| IpAddr::V4(*hint)).collect())
                .with_retry_floor(floor)
                .with_minimiser(Minimiser::new(Mode::Off));
            iteration.routes = routes
                .iter()
                .map(|(address, server)| (IpAddr::V4(*address), server.socket))
                .collect();
            Self { iteration }
        }

        /// The same, asking the hints in the order given, so a test knows which comes first.
        fn cold_in_order(
            routes: &[(Ipv4Addr, &FakeServer)],
            hints: &[Ipv4Addr],
            floor: Duration,
        ) -> Self {
            let mut namespace = Self::cold(routes, hints, floor);
            Arc::get_mut(&mut namespace.iteration.priming)
                .expect("nobody shares it yet")
                .shuffled = false;
            namespace
        }

        async fn resolve(
            &self,
            qname: &str,
            qtype: RecordType,
        ) -> Result<Message<'static>, IterationError> {
            self.resolve_within(qname, qtype, Duration::from_secs(3))
                .await
        }

        async fn resolve_within(
            &self,
            qname: &str,
            qtype: RecordType,
            within: Duration,
        ) -> Result<Message<'static>, IterationError> {
            let request = Request::new(Question {
                name: name(qname),
                qtype,
                qclass: Class::IN,
            });
            self.iteration
                .resolve(&request, Instant::now() + within)
                .await
                .map(|walked| walked.reply)
        }
    }

    /// What a walk validates with: `anchor` alone as the root's trust point, a clock a time
    /// client set, and an empty chain store.
    fn validator(anchor: crate::anchors::TrustAnchors) -> Arc<Validator> {
        let clock = tadoru_core::ClockGate::new(
            std::time::UNIX_EPOCH,
            std::time::Instant::now(),
            Duration::ZERO,
        );
        clock.witness();
        Arc::new(Validator {
            anchors: Arc::new(crate::anchors::Anchors::new(anchor)),
            chain: Arc::new(crate::chain::Chain::default()),
            clock: Arc::new(clock),
            grace_names: Vec::new(),
            negative: Arc::default(),
            support: crate::keys::Support::default(),
            failure_ttl: Duration::from_secs(60),
            aggressive: true,
        })
    }

    /// A signed root that refers `example` with its DS set, and a signed `example` that holds
    /// `www`, signed where `signed` says so. The walk validates with the root's key as its anchor.
    async fn signed_example(signed: bool) -> (FakeServer, FakeServer, Namespace) {
        let root_zone = crate::chase::testing::Signed::around_now(".");
        let example = crate::chase::testing::Signed::around_now("example");
        let root_keys = root_zone.key_set();
        let ds = root_zone.sign(vec![example.ds()]);
        let root = FakeServer::serve(Box::new(move |query| {
            Some(match asked(query) {
                (qname, RecordType::DNSKEY) if qname.is_empty() => answer(query, root_keys.clone()),
                _ => {
                    let mut message = referral(query, "example", &[("ns1.example", Some(ip(2)))]);
                    message.authorities.extend(ds.clone());
                    message
                }
            })
        }))
        .await;
        let keys = example.key_set();
        let www = match signed {
            true => example.sign(vec![a("www.example", ip(9))]),
            false => vec![a("www.example", ip(9))],
        };
        let zone = FakeServer::serve(Box::new(move |query| {
            Some(match asked(query) {
                (qname, RecordType::DNSKEY) if qname == "example" => answer(query, keys.clone()),
                (qname, RecordType::A) if qname == "www.example" => answer(query, www.clone()),
                _ => nxdomain(query, "example"),
            })
        }))
        .await;
        let mut namespace = Namespace::new(&[(ip(1), &root), (ip(2), &zone)], Limits::default());
        namespace.iteration = namespace
            .iteration
            .with_validator(validator(root_zone.anchor()));
        (root, zone, namespace)
    }

    /// A signed root that refers `example` to one server per entry of `keeps`, `ns1.example` first.
    /// Each server answers `www` and the SOA at the apex, and denies every other name. An entry of
    /// `true` keeps the signatures and the proof, and `false` strips them. Each server counts the A
    /// questions it hears, which are the client's. A chase also asks chain questions of any server
    /// of the zone.
    ///
    /// Each server after the first has a measured latency, and each one is slower than the one
    /// before it. So `ns1.example` is the only unmeasured server and leads on every turn, and the
    /// next server is the fastest one left.
    async fn split_example(
        keeps: &[bool],
    ) -> (FakeServer, Vec<(FakeServer, Arc<AtomicUsize>)>, Namespace) {
        split_example_crowding(keeps, None).await
    }

    /// The same, where the server at index `crowded` answers the SOA question at the apex with an
    /// alias there that owns the SOA as well, each set signed, and the SOA at the alias's target.
    async fn split_example_crowding(
        keeps: &[bool],
        crowded: Option<usize>,
    ) -> (FakeServer, Vec<(FakeServer, Arc<AtomicUsize>)>, Namespace) {
        let root_zone = crate::chase::testing::Signed::around_now(".");
        let example = crate::chase::testing::Signed::around_now("example");
        let root_keys = root_zone.key_set();
        let ds = root_zone.sign(vec![example.ds()]);
        let names: Vec<(String, Ipv4Addr)> = (0..keeps.len())
            .map(|at| (format!("ns{}.example", at + 1), ip(2 + at as u8)))
            .collect();
        let glue = names.clone();
        let root = FakeServer::serve(Box::new(move |query| {
            Some(match asked(query) {
                (qname, RecordType::DNSKEY) if qname.is_empty() => answer(query, root_keys.clone()),
                _ => {
                    let servers: Vec<(&str, Option<Ipv4Addr>)> = glue
                        .iter()
                        .map(|(server, address)| (server.as_str(), Some(*address)))
                        .collect();
                    let mut message = referral(query, "example", &servers);
                    message.authorities.extend(ds.clone());
                    message
                }
            })
        }))
        .await;
        let nsec = Record::new(
            name("example"),
            Class::IN,
            ttl(300),
            RData::Nsec(dns_proto::Nsec {
                next_domain_name: name("www.example"),
                type_bit_maps: dns_proto::TypeBitmap::from_types(&[
                    RecordType::SOA,
                    RecordType::NS,
                    RecordType::DNSKEY,
                    RecordType::NSEC,
                    RecordType::RRSIG,
                ]),
            }),
        );
        let mut servers = Vec::new();
        for (at, &keep) in keeps.iter().enumerate() {
            let keys = example.key_set();
            let (www, proof, mut apex) = match keep {
                true => {
                    let mut proof = example.sign(vec![soa("example")]);
                    proof.extend(example.sign(vec![nsec.clone()]));
                    let apex = example.sign(vec![soa("example")]);
                    (example.sign(vec![a("www.example", ip(9))]), proof, apex)
                }
                false => (
                    vec![a("www.example", ip(9))],
                    vec![soa("example")],
                    vec![soa("example")],
                ),
            };
            if crowded == Some(at) {
                apex = example.sign(vec![cname("example", "t.example")]);
                apex.extend(example.sign(vec![soa("example")]));
                apex.extend(example.sign(vec![soa("t.example")]));
            }
            let heard: Arc<AtomicUsize> = Arc::default();
            let counted = Arc::clone(&heard);
            let server = FakeServer::serve(Box::new(move |query| {
                Some(match asked(query) {
                    (qname, RecordType::DNSKEY) if qname == "example" => {
                        answer(query, keys.clone())
                    }
                    (qname, qtype) => {
                        if qtype == RecordType::A {
                            counted.fetch_add(1, Ordering::SeqCst);
                        }
                        match (qname.as_str(), qtype) {
                            ("www.example", RecordType::A) => answer(query, www.clone()),
                            ("example", RecordType::SOA) => answer(query, apex.clone()),
                            _ => {
                                let mut message = reply(query, true);
                                message.set_rcode(Rcode::NXDOMAIN);
                                message.authorities = proof.clone();
                                message
                            }
                        }
                    }
                })
            }))
            .await;
            servers.push((server, heard));
        }
        let mut routes = vec![(ip(1), &root)];
        routes.extend(
            names
                .iter()
                .zip(&servers)
                .map(|((_, address), (server, _))| (*address, server)),
        );
        let mut namespace = Namespace::new(&routes, Limits::default());
        namespace.iteration = namespace
            .iteration
            .with_validator(validator(root_zone.anchor()));
        for (at, (_, address)) in names.iter().enumerate().skip(1) {
            let rtt = Duration::from_millis(10 * at as u64);
            namespace
                .iteration
                .health
                .record(IpAddr::V4(*address), rtt, std::time::Instant::now());
        }
        (root, servers, namespace)
    }

    /// A reply that lacks its signatures costs one more server, and that server's signed answer
    /// stands. So does a denial that lacks its proof.
    #[tokio::test]
    async fn a_reply_that_lacks_records_asks_one_more_server() {
        for qname in ["www.example", "nx.example"] {
            let (_root, servers, namespace) = split_example(&[false, true]).await;
            let walked = walked(&namespace, qname).await;
            assert_eq!(
                walked.verdict.unwrap().validation,
                tadoru_core::Validation::Secure,
                "{qname}"
            );
            let heard: Vec<usize> = servers
                .iter()
                .map(|(_, heard)| heard.load(Ordering::SeqCst))
                .collect();
            assert_eq!(
                heard,
                [1, 1],
                "{qname}: the stripping server first, then the next"
            );
        }
    }

    /// Where the second reply lacks the records too, it stands, and a third server is not asked.
    /// A zone with one server keeps its one reply, as `an_unsigned_answer_in_a_signed_zone_is_bogus`
    /// shows.
    #[tokio::test]
    async fn one_more_server_is_asked_and_no_third() {
        let (_root, servers, namespace) = split_example(&[false, false, false]).await;
        let walked = walked(&namespace, "www.example").await;
        assert_eq!(
            walked.verdict.unwrap().validation,
            tadoru_core::Validation::Bogus(tadoru_core::Fault::RrsigsMissing)
        );
        let heard: Vec<usize> = servers
            .iter()
            .map(|(_, heard)| heard.load(Ordering::SeqCst))
            .collect();
        assert_eq!(heard, [1, 1, 0]);
        assert_eq!(
            walked.reply.answers.len(),
            1,
            "the address, and no signature"
        );
    }

    /// A shortened query whose denial lacks its proof asks one more server too. In the `strict`
    /// mode that denial is the client's answer, and the signed one from the second server stands.
    #[tokio::test]
    async fn a_shortened_denial_that_lacks_its_proof_asks_one_more_server() {
        let (_root, servers, namespace) = split_example(&[false, true]).await;
        let iteration = namespace
            .iteration
            .with_minimiser(Minimiser::new(Mode::Strict));
        let namespace = Namespace { iteration };
        let walked = walked(&namespace, "www.nx.example").await;
        assert_eq!(
            walked.verdict.unwrap().validation,
            tadoru_core::Validation::Secure
        );
        assert_eq!(walked.reply.rcode(), Rcode::NXDOMAIN);
        let heard: Vec<usize> = servers
            .iter()
            .map(|(_, heard)| heard.load(Ordering::SeqCst))
            .collect();
        assert_eq!(
            heard,
            [1, 1],
            "`nx.example` of each server, and never the whole name"
        );
    }

    /// The probe asks every server of the zone, and each fixed server answers Secure. The first
    /// state is the walk's own reply, and one state follows per address.
    #[tokio::test]
    async fn the_probe_asks_every_server_of_the_zone() {
        let (_root, _servers, namespace) = split_example(&[true, true]).await;
        let deadline = Instant::now() + Duration::from_secs(3);
        let states = namespace.iteration.probe(&name("example"), deadline).await;
        assert_eq!(states, vec![Some(Validation::Secure); 3]);
    }

    /// The walk of a probe is charged the exchange it sent before the reply is validated, so the
    /// chase that validates it spends from what is left. The first version reserved the exchange and
    /// never charged it, and the chase could take the walk past its bound. Found by review.
    #[tokio::test]
    async fn a_probe_is_charged_its_exchange_before_it_validates() {
        let (_root, _servers, namespace) = split_example(&[true]).await;
        let deadline = Instant::now() + Duration::from_secs(3);
        // The walk of the probe's first state fills the store with the zone.
        namespace.iteration.probe(&name("example"), deadline).await;
        let (zone, addresses) = namespace
            .iteration
            .probed_servers(&name("example"))
            .expect("the zone is in the store");
        let request = Request {
            dnssec_ok: true,
            checking_disabled: true,
            ..Request::new(Question {
                name: name("example"),
                qtype: RecordType::SOA,
                qclass: Class::IN,
            })
        };
        let (walk, _) = namespace
            .iteration
            .probe_step(&zone, &request, addresses[0], deadline)
            .await
            .expect("the server answers");
        assert_eq!(walk.spent().queries, 1, "the exchange of the probe");
        assert!(walk.asked(namespace.iteration.socket(addresses[0]), &request.question));
    }

    /// The probe of a negative trust anchor is work of the server. With `Three` and no hedge, on a
    /// cold chain, its walk to the name and the chain questions of its judgement send no group: the
    /// walk asks the SOA of one server and the keys of the zone of one server. The probe then asks
    /// the SOA of each server of the zone, so each state is still there, and each is Secure.
    /// Control: a walk that a client waits on sends its first exchange, the SOA, to all three.
    /// Break: probe with an offer of the default (the walk and its chain questions send groups).
    #[tokio::test]
    async fn a_probe_on_a_cold_chain_sends_no_group() {
        let (_root, servers, namespace) = split_example(&[true, true, true]).await;
        let iteration = namespace
            .iteration
            .with_parallel(Parallel::Three)
            .with_hedge(false);
        let deadline = Instant::now() + Duration::from_secs(3);
        let states = iteration.probe(&name("example"), deadline).await;
        assert_eq!(states, vec![Some(Validation::Secure); 4]);
        // The lead hears the SOA of the walk, the keys of the chain and its probe, and each other
        // server its probe alone.
        let heard: Vec<usize> = servers.iter().map(|(server, _)| server.queries()).collect();
        assert_eq!(heard, [3, 1, 1]);

        let (_root, servers, namespace) = split_example(&[true, true, true]).await;
        let iteration = namespace
            .iteration
            .with_parallel(Parallel::Three)
            .with_hedge(false);
        let mut walk = Walk::new(Limits::default());
        let request = Request::new(Question {
            name: name("example"),
            qtype: RecordType::SOA,
            qclass: Class::IN,
        });
        iteration
            .walk(&mut walk, &request, deadline, None)
            .await
            .expect("the walk answers");
        let heard: Vec<usize> = servers.iter().map(|(server, _)| server.queries()).collect();
        assert_eq!(heard, [1, 1, 1], "the control asks a group");
    }

    /// One broken server among fixed ones gives a Bogus state, so the entry stays (RFC 7646
    /// section 4). The walk's own reply comes from the fixed server that leads.
    #[tokio::test]
    async fn one_broken_server_gives_a_bogus_state() {
        let (_root, _servers, namespace) = split_example(&[true, false]).await;
        let deadline = Instant::now() + Duration::from_secs(3);
        let states = namespace.iteration.probe(&name("example"), deadline).await;
        assert_eq!(states.len(), 3);
        assert!(
            states.contains(&Some(Validation::Bogus(tadoru_core::Fault::RrsigsMissing))),
            "{states:?}"
        );
        assert!(states.contains(&Some(Validation::Secure)), "{states:?}");
    }

    /// The probe ignores the entry it probes. Under an active entry an answer is Insecure, and the
    /// probe of the same broken zone is Bogus. The published list stays as it was.
    #[tokio::test]
    async fn the_probe_ignores_the_negative_anchors() {
        let (_root, _servers, namespace) = split_example(&[false]).await;
        let validator = namespace.iteration.validator.clone().unwrap();
        let entry = tadoru_core::NegativeAnchor::new(
            name("example"),
            std::time::SystemTime::now() + Duration::from_secs(3_600),
            None,
            true,
        );
        let list = tadoru_core::NegativeAnchors::new(vec![entry]);
        validator.negative.store(Arc::new(list.clone()));
        assert!(matches!(
            walked(&namespace, "www.example")
                .await
                .verdict
                .unwrap()
                .validation,
            Validation::Insecure(tadoru_core::Unsigned::Operator)
        ));
        let deadline = Instant::now() + Duration::from_secs(3);
        let states = namespace.iteration.probe(&name("example"), deadline).await;
        assert!(!states.is_empty());
        assert!(
            states
                .iter()
                .all(|state| matches!(state, Some(Validation::Bogus(_)))),
            "{states:?}"
        );
        assert_eq!(**validator.negative.load(), list);
    }

    /// A server that gives no reply gives no state. The other servers still answer.
    #[tokio::test]
    async fn a_silent_server_gives_no_state() {
        let (_root, _servers, mut namespace) = split_example(&[true, true]).await;
        let silent = tokio::net::UdpSocket::bind(("127.0.0.1", 0)).await.unwrap();
        let second = IpAddr::V4(ip(3));
        for (address, socket) in &mut namespace.iteration.routes {
            if *address == second {
                *socket = silent.local_addr().unwrap();
            }
        }
        let deadline = Instant::now() + Duration::from_secs(3);
        let states = namespace.iteration.probe(&name("example"), deadline).await;
        assert_eq!(
            states,
            [Some(Validation::Secure), Some(Validation::Secure), None],
            "the walk, the leading server, and the silent one last"
        );
    }

    /// A server whose reply the walk refuses for its alias chain gives no state, though each set of
    /// it is signed. The apex owns an alias and an SOA, and the reader would keep the alias and drop
    /// the SOA beside it. The walk's own reply and the other server's are Secure. The first version
    /// judged the probe's reply as it came, and gave the crowded one a state. Found by review.
    #[tokio::test]
    async fn a_crowded_probe_gives_no_state() {
        let (_root, _servers, namespace) = split_example_crowding(&[true, true], Some(0)).await;
        let deadline = Instant::now() + Duration::from_secs(3);
        let mut states = namespace.iteration.probe(&name("example"), deadline).await;
        states.sort_by_key(Option::is_some);
        assert_eq!(
            states,
            [None, Some(Validation::Secure), Some(Validation::Secure)],
            "the crowded server, the walk, the clean server"
        );
    }

    /// A walk that does not validate has nothing to probe with.
    #[tokio::test]
    async fn a_walk_that_does_not_validate_probes_nothing() {
        let (_root, _servers, mut namespace) = split_example(&[true]).await;
        namespace.iteration.validator = None;
        let deadline = Instant::now() + Duration::from_secs(3);
        assert!(
            namespace
                .iteration
                .probe(&name("example"), deadline)
                .await
                .is_empty()
        );
    }

    /// A name server of the walk is asked with the recursion bit clear, the root and the server
    /// after a referral alike: it is not being asked to resolve. Break: send one step of the walk
    /// with `Recursion::Desired`.
    #[tokio::test]
    async fn a_walk_asks_each_name_server_with_recursion_clear() {
        let asked: Arc<std::sync::Mutex<Vec<bool>>> = Arc::default();
        let (at_root, at_com) = (Arc::clone(&asked), Arc::clone(&asked));
        let root = FakeServer::serve(Box::new(move |query| {
            at_root
                .lock()
                .unwrap()
                .push(query.flags.recursion_desired());
            Some(referral(query, "com", &[("ns.com", Some(ip(2)))]))
        }))
        .await;
        let com = FakeServer::serve(Box::new(move |query| {
            at_com.lock().unwrap().push(query.flags.recursion_desired());
            Some(answer(
                query,
                vec![a("host.com", Ipv4Addr::new(203, 0, 113, 5))],
            ))
        }))
        .await;
        let namespace = Namespace::new(&[(ip(1), &root), (ip(2), &com)], Limits::default());

        let reply = namespace.resolve("host.com", RecordType::A).await.unwrap();

        assert_eq!(reply.answers.len(), 1, "the walk reached the answer");
        assert_eq!(
            *asked.lock().unwrap(),
            [false, false],
            "one query at the root and one at the zone, neither with RD"
        );
    }

    /// The members of a group that asks two name servers at once carry the recursion bit clear as
    /// well. Break: send the members of the group with `Recursion::Desired`.
    #[tokio::test]
    async fn the_members_of_a_group_ask_with_recursion_clear() {
        let asked: Arc<std::sync::Mutex<Vec<bool>>> = Arc::default();
        let root = FakeServer::serve(Box::new(|query| {
            Some(referral(
                query,
                "com",
                &[("ns1.com", Some(ip(2))), ("ns2.com", Some(ip(3)))],
            ))
        }))
        .await;
        let mut zone = Vec::new();
        for _ in 0..2 {
            let record = Arc::clone(&asked);
            zone.push(
                FakeServer::serve(Box::new(move |query| {
                    record.lock().unwrap().push(query.flags.recursion_desired());
                    Some(answer(
                        query,
                        vec![a("host.com", Ipv4Addr::new(203, 0, 113, 5))],
                    ))
                }))
                .await,
            );
        }
        let mut namespace = Namespace::new(
            &[(ip(1), &root), (ip(2), &zone[0]), (ip(3), &zone[1])],
            Limits::default(),
        );
        namespace.iteration = namespace.iteration.with_parallel(Parallel::Two);

        let reply = namespace.resolve("host.com", RecordType::A).await.unwrap();

        assert_eq!(reply.answers.len(), 1, "the walk reached the answer");
        let asked = asked.lock().unwrap();
        assert!(!asked.is_empty(), "the zone was asked");
        assert!(
            asked.iter().all(|desired| !desired),
            "a member asked with RD: {asked:?}"
        );
    }

    async fn walked(namespace: &Namespace, qname: &str) -> Walked {
        let request = Request::new(Question {
            name: name(qname),
            qtype: RecordType::A,
            qclass: Class::IN,
        });
        let deadline = Instant::now() + Duration::from_secs(3);
        namespace
            .iteration
            .resolve(&request, deadline)
            .await
            .unwrap()
    }

    /// The walk judges the answer it takes. The root's referral carries the DS set of `example`,
    /// so the chase asks two chain questions, the keys of the root and of `example`, as nested
    /// walks, and the answer is Secure.
    #[tokio::test]
    async fn the_walk_judges_the_answer_it_takes() {
        let (root, zone, namespace) = signed_example(true).await;
        let walked = walked(&namespace, "www.example").await;
        let verdict = walked.verdict.expect("the walk validates");
        assert_eq!(verdict.validation, tadoru_core::Validation::Secure);
        assert_eq!(
            walked.reply.answers.len(),
            2,
            "the address and its signature"
        );
        assert_eq!(root.queries(), 2, "the referral and the root's keys");
        assert_eq!(zone.queries(), 2, "the answer and the keys of the zone");
    }

    /// A walk that answers a later half of a client question spends the share of that question:
    /// its chases count on from the questions spent before it and give the count back, and a share
    /// with no question left stops the walk at the bound of the chain.
    #[tokio::test]
    async fn a_walk_spends_the_share_of_its_question() {
        let request = Request::new(Question {
            name: name("www.example"),
            qtype: RecordType::A,
            qclass: Class::IN,
        });
        let deadline = Instant::now() + Duration::from_secs(3);
        let (_root, _zone, namespace) = signed_example(true).await;
        let start = Share {
            asked: 3,
            ..Share::default()
        };
        let (walked, back) = namespace
            .iteration
            .resolve_sharing(
                &request,
                deadline,
                start,
                &Offer::default(),
                &mut Path::off(),
            )
            .await;
        let verdict = walked.expect("a walk").verdict.expect("the walk validates");
        assert_eq!(verdict.validation, tadoru_core::Validation::Secure);
        assert!(back.asked > 3, "{}", back.asked);
        let (_root, _zone, namespace) = signed_example(true).await;
        let spent = Share {
            asked: crate::chase::MOST_QUESTIONS,
            ..Share::default()
        };
        let (walked, back) = namespace
            .iteration
            .resolve_sharing(
                &request,
                deadline,
                spent,
                &Offer::default(),
                &mut Path::off(),
            )
            .await;
        assert!(
            matches!(walked, Err(IterationError::Spent(Bound::Chain))),
            "{walked:?}"
        );
        assert_eq!(back.asked, crate::chase::MOST_QUESTIONS);
    }

    /// A denial the walk takes is judged with the proof of its own reply: an NXDOMAIN whose NSEC
    /// covers the name and the wildcard, and whose SOA is signed.
    #[tokio::test]
    async fn the_walk_judges_a_denial() {
        let root_zone = crate::chase::testing::Signed::around_now(".");
        let example = crate::chase::testing::Signed::around_now("example");
        let root_keys = root_zone.key_set();
        let ds = root_zone.sign(vec![example.ds()]);
        let root = FakeServer::serve(Box::new(move |query| {
            Some(match asked(query) {
                (qname, RecordType::DNSKEY) if qname.is_empty() => answer(query, root_keys.clone()),
                _ => {
                    let mut message = referral(query, "example", &[("ns1.example", Some(ip(2)))]);
                    message.authorities.extend(ds.clone());
                    message
                }
            })
        }))
        .await;
        let keys = example.key_set();
        let nsec = RData::Nsec(dns_proto::Nsec {
            next_domain_name: name("www.example"),
            type_bit_maps: dns_proto::TypeBitmap::from_types(&[
                RecordType::SOA,
                RecordType::NS,
                RecordType::DNSKEY,
                RecordType::NSEC,
                RecordType::RRSIG,
            ]),
        });
        let mut proof = example.sign(vec![soa("example")]);
        proof.extend(example.sign(vec![Record::new(
            name("example"),
            Class::IN,
            ttl(300),
            nsec,
        )]));
        let zone = FakeServer::serve(Box::new(move |query| {
            Some(match asked(query) {
                (qname, RecordType::DNSKEY) if qname == "example" => answer(query, keys.clone()),
                _ => {
                    let mut message = reply(query, true);
                    message.set_rcode(Rcode::NXDOMAIN);
                    message.authorities = proof.clone();
                    message
                }
            })
        }))
        .await;
        let mut namespace = Namespace::new(&[(ip(1), &root), (ip(2), &zone)], Limits::default());
        namespace.iteration = namespace
            .iteration
            .with_validator(validator(root_zone.anchor()));
        let walked = walked(&namespace, "nx.example").await;
        assert_eq!(walked.reply.rcode(), Rcode::NXDOMAIN);
        let verdict = walked.verdict.unwrap();
        assert_eq!(verdict.validation, tadoru_core::Validation::Secure);
        assert_eq!(verdict.sets.len(), 1);
    }

    /// A reply to `example. DNSKEY` whose one record has a TTL of `ttl`.
    fn keys_reply(ttl: u32) -> Message<'static> {
        let query = Message::query(
            1,
            dns_proto::Opcode::QUERY,
            Question {
                name: name("example"),
                qtype: RecordType::DNSKEY,
                qclass: Class::IN,
            },
        );
        let mut reply = Message::response_to(&query, 1232).into_owned();
        let mut record = a("example", ip(9));
        record.ttl = dns_proto::Ttl::new(ttl).unwrap();
        reply.answers = vec![record];
        reply
    }

    /// A walk that waits on a chain flight whose reply it must not use asks alone: the reply of a
    /// leader of another count of flushes, and one of TTL 0. Control: a reply of the same count
    /// within its TTL is what the walk gets. Break: drop the check of `for_chase` in
    /// `chain_flight`, and the walk takes the first two.
    #[tokio::test]
    async fn a_walk_asks_alone_past_a_chain_reply_it_must_not_use() {
        let namespace = Namespace::new(&[], Limits::default());
        let validator = validator(crate::anchors::TrustAnchors::built_in(
            std::time::SystemTime::now(),
        ));
        let flushes = tadoru_core::Flushes::default();
        let before = flushes.seen();
        drop(flushes.begin());
        let after = flushes.seen();
        let question = Question {
            name: name("example"),
            qtype: RecordType::DNSKEY,
            qclass: Class::IN,
        };
        for (seen, ttl, used) in [(before, 300, false), (after, 0, false), (after, 300, true)] {
            let crate::inflight::Joined::Leader(leader) = validator.chain.ask(&question) else {
                panic!("the test leads");
            };
            let reply = Arc::new(crate::chain::ChainReply::new(
                keys_reply(ttl),
                std::time::Instant::now(),
                Some(seen),
                validator.chain.epoch(),
            ));
            let mut walk = Walk::new(Limits::default());
            let deadline = Instant::now() + Duration::from_millis(500);
            let flight = namespace.iteration.chain_flight(
                &mut walk,
                &validator,
                &question,
                Some(after),
                deadline,
            );
            let (got, ()) = tokio::join!(flight, async {
                tokio::task::yield_now().await;
                leader.finish(Some(Arc::clone(&reply)));
            });
            let took = matches!(&got, Ok(Flight::Heard(heard)) if Arc::ptr_eq(heard, &reply));
            assert_eq!(took, used, "seen {seen:?}, TTL {ttl}");
        }
    }

    /// A walk whose store holds an open flight of a chain question reads its reply at once, with
    /// no query, as the walk of the recursive mode reads the flights that a chase of the pipeline
    /// keeps open in the store they share. Control: once the flight is
    /// let go, the walk does not get that reply.
    #[tokio::test]
    async fn a_walk_reads_an_open_flight_at_once() {
        let namespace = Namespace::new(&[], Limits::default());
        let validator = validator(crate::anchors::TrustAnchors::built_in(
            std::time::SystemTime::now(),
        ));
        let seen = tadoru_core::Flushes::default().seen();
        let question = Question {
            name: name("example"),
            qtype: RecordType::DNSKEY,
            qclass: Class::IN,
        };
        let crate::inflight::Joined::Leader(leader) = validator.chain.ask(&question) else {
            panic!("the test leads");
        };
        let reply = Arc::new(crate::chain::ChainReply::new(
            keys_reply(300),
            std::time::Instant::now(),
            Some(seen),
            validator.chain.epoch(),
        ));
        let mut open = Some(leader.answer(Some(Arc::clone(&reply))));
        for kept in [true, false] {
            if !kept {
                open = None;
            }
            let mut walk = Walk::new(Limits::default());
            let deadline = Instant::now() + Duration::from_millis(500);
            let got = namespace
                .iteration
                .chain_flight(&mut walk, &validator, &question, Some(seen), deadline)
                .await;
            let took = matches!(&got, Ok(Flight::Heard(heard)) if Arc::ptr_eq(heard, &reply));
            assert_eq!(took, kept, "the flight open: {kept}");
        }
        assert!(open.is_none());
    }

    /// An answer can meet one set twice, for two names below one DNAME, and that is the same set.
    /// Another copy under the same owner and type is refused, because the answer merges the two.
    #[test]
    fn an_answer_refuses_a_second_copy_of_a_set() {
        let mut judging = Judging {
            seen: None,
            wall: Wall::Implausible,
            system_time: std::time::SystemTime::now(),
            validator: validator(crate::anchors::TrustAnchors::built_in(
                std::time::SystemTime::now(),
            )),
            sets: Vec::new(),
            budget: CryptoBudget::default(),
            asked: None,
            held: std::collections::HashMap::new(),
        };
        let first = vec![dname("d.example.com", "example.net")];
        assert!(judging.admit(&first));
        assert!(judging.admit(&first), "the same set again");
        assert!(
            !judging.admit(&[dname("d.example.com", "example.org")]),
            "another copy"
        );
    }

    /// A DNAME that a shortened query meets goes on with the signature over it, so the chase can
    /// judge it. A signature over another set stays behind, and the CNAME it implies has none.
    #[test]
    fn a_rewrite_keeps_the_signature_over_its_dname() {
        let signature = |covered| {
            let rrsig = dns_proto::Rrsig::new(
                covered,
                dns_proto::Algorithm::ED25519,
                2,
                300,
                9,
                1,
                7,
                name("example.com"),
                vec![1; 64],
            );
            Record::new(
                name("d.example.com"),
                Class::IN,
                ttl(300),
                RData::Rrsig(rrsig),
            )
        };
        let dname = dname("d.example.com", "example.net");
        let records = vec![
            dname.clone(),
            signature(RecordType::DNAME),
            signature(RecordType::TXT),
        ];
        let Short::Rewritten { records, target } =
            rewritten(&dname, &records, &name("www.d.example.com"))
        else {
            panic!("a rewrite");
        };
        assert_eq!(target, name("www.example.net"));
        let types: Vec<RecordType> = records.iter().map(Record::record_type).collect();
        assert_eq!(
            types,
            [RecordType::DNAME, RecordType::RRSIG, RecordType::CNAME]
        );
    }

    /// A signed root, a signed `example` that denies every name, and a relaxed walk that
    /// validates and lends a cache. `proven` says whether the denial carries its signed proof.
    async fn signed_denials(
        proven: bool,
    ) -> (
        FakeServer,
        FakeServer,
        Namespace,
        Arc<Cache>,
        Arc<std::sync::Mutex<Vec<String>>>,
    ) {
        let root_zone = crate::chase::testing::Signed::around_now(".");
        let example = crate::chase::testing::Signed::around_now("example");
        let root_keys = root_zone.key_set();
        let ds = root_zone.sign(vec![example.ds()]);
        let root = FakeServer::serve(Box::new(move |query| {
            Some(match asked(query) {
                (qname, RecordType::DNSKEY) if qname.is_empty() => answer(query, root_keys.clone()),
                _ => {
                    let mut message = referral(query, "example", &[("ns1.example", Some(ip(2)))]);
                    message.authorities.extend(ds.clone());
                    message
                }
            })
        }))
        .await;
        let keys = example.key_set();
        let nsec = RData::Nsec(dns_proto::Nsec {
            next_domain_name: name("www.example"),
            type_bit_maps: dns_proto::TypeBitmap::from_types(&[
                RecordType::SOA,
                RecordType::NS,
                RecordType::DNSKEY,
                RecordType::NSEC,
                RecordType::RRSIG,
            ]),
        });
        let proof = match proven {
            true => {
                let mut proof = example.sign(vec![soa("example")]);
                proof.extend(example.sign(vec![Record::new(
                    name("example"),
                    Class::IN,
                    ttl(300),
                    nsec,
                )]));
                proof
            }
            false => vec![soa("example")],
        };
        let log: Arc<std::sync::Mutex<Vec<String>>> = Arc::default();
        let written = Arc::clone(&log);
        let zone = FakeServer::serve(Box::new(move |query| {
            let (qname, qtype) = asked(query);
            written.lock().unwrap().push(qname.clone());
            Some(match (qname, qtype) {
                (qname, RecordType::DNSKEY) if qname == "example" => answer(query, keys.clone()),
                _ => {
                    let mut message = reply(query, true);
                    message.set_rcode(Rcode::NXDOMAIN);
                    message.authorities = proof.clone();
                    message
                }
            })
        }))
        .await;
        let namespace = Namespace::new(&[(ip(1), &root), (ip(2), &zone)], Limits::default());
        let cache = Arc::new(Cache::new(
            cache::TtlLimits::default(),
            cache::StaleLimits::OFF,
            Cache::DEFAULT_BYTES,
        ));
        let iteration = namespace
            .iteration
            .with_minimiser(Minimiser::new(Mode::Relaxed))
            .caching(Arc::clone(&cache), Generation::INITIAL)
            .with_validator(validator(root_zone.anchor()));
        (root, zone, Namespace { iteration }, cache, log)
    }

    /// What a walk writes to the cache: any denial where it does not validate, as `Unchecked`, and
    /// otherwise each with its own state but Bogus. A validating walk that judged nothing writes
    /// nothing.
    #[test]
    fn what_a_validating_walk_writes() {
        use tadoru_core::{Fault, Unsigned, Validation};
        let judged = |validation| Verdict {
            validation,
            sets: Vec::new(),
        };
        let plain = Iteration::new(
            UpstreamClient::new(),
            Arc::new(Delegations::default()),
            Limits::default(),
        );
        assert_eq!(plain.writable(None), Some(Kept::UNCHECKED));
        let validating = plain.with_validator(validator(crate::anchors::TrustAnchors::built_in(
            std::time::SystemTime::now(),
        )));
        let state = |validation| {
            validating
                .writable(Some(&judged(validation)))
                .map(|kept| kept.validation())
        };
        assert_eq!(state(Validation::Secure), Some(Validation::Secure));
        let opt_out = Validation::Insecure(Unsigned::OptOut);
        assert_eq!(state(opt_out), Some(opt_out));
        assert_eq!(state(Validation::Bogus(Fault::NsecMissing)), None);
        assert_eq!(validating.writable(None), None, "a nested lookup");
    }

    /// A proven denial of a shortened name is believed in the `relaxed` mode: the whole name never
    /// goes out, and the denial is stored. An unproven one runs the fallback, and nothing of it is
    /// stored.
    #[tokio::test]
    async fn a_proven_denial_of_a_shortened_name_is_believed() {
        let key = CacheKey::new(name("b.example"), Class::IN, Generation::INITIAL);

        let (_root, _zone, namespace, cache, log) = signed_denials(true).await;
        let believed = walked(&namespace, "a.b.example").await;
        assert_eq!(believed.reply.rcode(), Rcode::NXDOMAIN);
        let verdict = believed.verdict.unwrap();
        assert_eq!(verdict.validation, tadoru_core::Validation::Secure);
        assert_eq!(verdict.sets.len(), 1, "judged once");
        assert_eq!(
            (&verdict.sets[0].owner, verdict.sets[0].rtype),
            (&name("b.example"), None)
        );
        assert!(!log.lock().unwrap().contains(&"a.b.example".to_string()));
        assert!(cache.denial(&key, std::time::Instant::now()).is_some());

        let (_root, _zone, namespace, cache, log) = signed_denials(false).await;
        let disbelieved = walked(&namespace, "a.b.example").await;
        assert_eq!(
            disbelieved.verdict.unwrap().validation,
            tadoru_core::Validation::Bogus(tadoru_core::Fault::NsecMissing)
        );
        assert!(log.lock().unwrap().contains(&"a.b.example".to_string()));
        assert!(cache.denial(&key, std::time::Instant::now()).is_none());
    }

    /// A proven denial of a shortened name fills the span store, and with `aggressive_nsec` off
    /// it fills nothing. The denial itself is stored either way.
    #[tokio::test]
    async fn a_proven_denial_fills_spans_only_where_aggressive_nsec_is_on() {
        let key = CacheKey::new(name("b.example"), Class::IN, Generation::INITIAL);
        let (_root, _zone, namespace, cache, _) = signed_denials(true).await;
        walked(&namespace, "a.b.example").await;
        assert_eq!(cache.span_zones(), 1);

        let (_root, _zone, mut namespace, cache, _) = signed_denials(true).await;
        namespace.iteration.validator = namespace.iteration.validator.take().map(|validator| {
            Arc::new(Validator {
                aggressive: false,
                ..Validator::clone(&validator)
            })
        });
        let off = walked(&namespace, "a.b.example").await;
        assert_eq!(off.reply.rcode(), Rcode::NXDOMAIN);
        assert!(cache.denial(&key, std::time::Instant::now()).is_some());
        assert_eq!(cache.span_zones(), 0);
    }

    /// An unsigned answer in a zone the chain proves signed is Bogus, and a walk with no validator
    /// gives no verdict.
    #[tokio::test]
    async fn an_unsigned_answer_in_a_signed_zone_is_bogus() {
        let (_root, _zone, namespace) = signed_example(false).await;
        let verdict = walked(&namespace, "www.example").await.verdict.unwrap();
        assert_eq!(
            verdict.validation,
            tadoru_core::Validation::Bogus(tadoru_core::Fault::RrsigsMissing)
        );

        let (_root, _zone, mut namespace) = signed_example(true).await;
        namespace.iteration.validator = None;
        assert_eq!(walked(&namespace, "www.example").await.verdict, None);
    }

    /// The root refers `com` to `ip(2)`, and `com` refers `example.com` to `ip(3)`.
    async fn root_and_com() -> (FakeServer, FakeServer) {
        let root = FakeServer::serve(Box::new(|query| {
            Some(referral(
                query,
                "com",
                &[("a.gtld-servers.net", None), ("ns.com", Some(ip(2)))],
            ))
        }))
        .await;
        let com = FakeServer::serve(Box::new(|query| {
            Some(referral(
                query,
                "example.com",
                &[("ns1.example.com", Some(ip(3)))],
            ))
        }))
        .await;
        (root, com)
    }

    /// The root's referral to `com` names a server under `net`, with its address beside it. That
    /// address is sibling glue, and the walk uses it rather than looking the server up. Without it
    /// the real `com` is reached through a circle of lookups that spends the bound. A live run
    /// found it.
    #[tokio::test]
    async fn the_walk_reaches_com_through_sibling_glue() {
        let root = FakeServer::serve(Box::new(|query| {
            Some(referral(
                query,
                "com",
                &[("a.gtld-servers.net", Some(ip(2)))],
            ))
        }))
        .await;
        let com = FakeServer::serve(Box::new(|query| {
            Some(referral(
                query,
                "example.com",
                &[("ns1.example.com", Some(ip(3)))],
            ))
        }))
        .await;
        let example = example_com().await;
        let namespace = Namespace::new(
            &[(ip(1), &root), (ip(2), &com), (ip(3), &example)],
            Limits::default(),
        );
        let reply = namespace
            .resolve("www.example.com", RecordType::A)
            .await
            .unwrap();
        assert_eq!(reply.rcode(), Rcode::NOERROR);
        assert_eq!(root.queries(), 1, "no lookup of a.gtld-servers.net");
    }

    /// A traced walk of `qname` for its A record: the walk's answer or error, and its path.
    async fn traced(namespace: &Namespace, qname: &str) -> (Result<Walked, IterationError>, Path) {
        let request = Request::new(Question {
            name: name(qname),
            qtype: RecordType::A,
            qclass: Class::IN,
        });
        let deadline = Instant::now() + Duration::from_secs(3);
        let mut path = Path::new();
        let walked = namespace
            .iteration
            .resolve_traced(&request, deadline, &mut path)
            .await;
        (walked, path)
    }

    /// The server, the zone and the outcome of each step of `path`, in order.
    fn steps_of(path: &Path) -> Vec<(SocketAddr, String, Outcome)> {
        path.steps()
            .iter()
            .map(|step| {
                let zone = step
                    .zone
                    .as_ref()
                    .map(ToString::to_string)
                    .unwrap_or_default();
                (step.socket(), zone, step.outcome)
            })
            .collect()
    }

    /// A walk records each exchange: the referral of the root, the referral of `com`, and the
    /// answer of `example.com`, each with the zone asked, the name that went out, UDP, one query,
    /// and the purpose of the question. Break: record no step in `ask`.
    #[tokio::test]
    async fn a_walk_records_each_exchange_with_the_zone_it_asked() {
        let (root, com) = root_and_com().await;
        let example = example_com().await;
        let namespace = Namespace::new(
            &[(ip(1), &root), (ip(2), &com), (ip(3), &example)],
            Limits::default(),
        );
        let (walked, path) = traced(&namespace, "www.example.com").await;
        assert_eq!(walked.unwrap().reply.rcode(), Rcode::NOERROR);
        assert_eq!(
            steps_of(&path),
            vec![
                (root.socket, ".".to_string(), Outcome::Referral),
                (com.socket, "com.".to_string(), Outcome::Referral),
                (example.socket, "example.com.".to_string(), Outcome::Answer),
            ]
        );
        for step in path.steps() {
            assert_eq!(step.name.to_string(), "www.example.com.");
            assert_eq!(step.qtype, RecordType::A);
            assert_eq!(step.protocol, UpstreamProtocol::Udp);
            assert_eq!(step.queries, 1);
            assert_eq!(step.purpose, Purpose::Answer);
        }
        assert_eq!(
            path.answered().map(|step| step.socket()),
            Some(example.socket)
        );
    }

    /// A denial is a step with its word, and a walk that fails keeps its steps: a zone whose one
    /// server is silent gives a timeout, and the error of the walk comes back with the path filled.
    /// Break: absorb the path of the walk only where it answered.
    #[tokio::test]
    async fn a_denial_and_a_failure_keep_their_steps() {
        let (root, com) = root_and_com().await;
        let example = example_com().await;
        let namespace = Namespace::new(
            &[(ip(1), &root), (ip(2), &com), (ip(3), &example)],
            Limits::default(),
        );
        let (walked, path) = traced(&namespace, "nx.example.com").await;
        assert_eq!(walked.unwrap().reply.rcode(), Rcode::NXDOMAIN);
        assert_eq!(
            steps_of(&path).last(),
            Some(&(
                example.socket,
                "example.com.".to_string(),
                Outcome::NxDomain
            ))
        );

        let dead = FakeServer::serve(Box::new(|_| None)).await;
        let namespace = Namespace::new(
            &[(ip(1), &root), (ip(2), &com), (ip(3), &dead)],
            Limits::default(),
        );
        let (walked, path) = traced(&namespace, "www.example.com").await;
        assert!(walked.is_err());
        assert_eq!(
            steps_of(&path).last(),
            Some(&(dead.socket, "example.com.".to_string(), Outcome::Timeout))
        );
        assert_eq!(path.answered().map(|step| step.socket()), Some(com.socket));
    }

    /// A server that answers SERVFAIL is a step with its code, and the next server answers. A lame
    /// server, one that refers the walk back up to `com`, is a step `unusable`. The server that
    /// fails leads by its sample, so the order is known. Breaks: record a reply the walk passed
    /// over as unusable whatever its code, or record a lame referral as a referral.
    #[tokio::test]
    async fn a_failure_code_and_a_lame_referral_are_steps_and_the_next_answers() {
        let lame = |query: &Message<'_>| Some(referral(query, "com", &[("ns.com", Some(ip(2)))]));
        let failing = |query: &Message<'_>| {
            let mut reply = reply(query, false);
            reply.set_rcode(Rcode::SERVFAIL);
            Some(reply)
        };
        let cases: [(Box<Table>, Outcome); 2] = [
            (Box::new(failing), Outcome::Code(Rcode::SERVFAIL)),
            (Box::new(lame), Outcome::Unusable),
        ];
        for (table, outcome) in cases {
            let root = FakeServer::serve(Box::new(|query| {
                Some(referral(
                    query,
                    "example.com",
                    &[
                        ("ns1.example.com", Some(ip(6))),
                        ("ns2.example.com", Some(ip(3))),
                    ],
                ))
            }))
            .await;
            let first = FakeServer::serve(table).await;
            let example = example_com().await;
            let mut namespace = Namespace::new(
                &[(ip(1), &root), (ip(6), &first), (ip(3), &example)],
                Limits::default(),
            );
            namespace.iteration = namespace.iteration.clone().with_hedge(false);
            let now = std::time::Instant::now();
            let health = &namespace.iteration.health;
            health.record(IpAddr::V4(ip(6)), Duration::from_millis(10), now);
            health.record(IpAddr::V4(ip(3)), Duration::from_millis(20), now);
            let (walked, path) = traced(&namespace, "www.example.com").await;
            assert_eq!(walked.unwrap().reply.rcode(), Rcode::NOERROR);
            assert_eq!(first.queries(), 1, "{outcome:?}");
            let zone: Vec<(SocketAddr, Outcome)> = steps_of(&path)
                .into_iter()
                .filter(|(_, zone, _)| zone == "example.com.")
                .map(|(server, _, outcome)| (server, outcome))
                .collect();
            assert_eq!(
                zone,
                vec![(first.socket, outcome), (example.socket, Outcome::Answer)]
            );
        }
    }

    /// The name, the type and the purpose of each step of `path`, in order.
    fn purposes_of(path: &Path) -> Vec<(String, RecordType, Purpose)> {
        path.steps()
            .iter()
            .map(|step| (step.name.to_string(), step.qtype, step.purpose))
            .collect()
    }

    /// The lookup of the address of a server named outside its zone is a step with the purpose
    /// `lookup`, between the referral that named it and the answer of the server it found, which
    /// are the question's. Break: leave the walk's purpose alone in `look_up`.
    #[tokio::test]
    async fn the_lookup_of_a_server_address_is_a_lookup_step() {
        let root = FakeServer::serve(Box::new(|query| {
            Some(match asked(query) {
                (qname, RecordType::A) if qname == "ns.other.net" => {
                    answer(query, vec![a("ns.other.net", ip(3))])
                }
                (qname, _) if qname == "ns.other.net" => reply(query, true),
                _ => referral(query, "example.com", &[("ns.other.net", None)]),
            })
        }))
        .await;
        let example = example_com().await;
        let namespace = Namespace::new(&[(ip(1), &root), (ip(3), &example)], Limits::default());
        let (walked, path) = traced(&namespace, "www.example.com").await;
        assert_eq!(walked.unwrap().reply.rcode(), Rcode::NOERROR);
        let steps = purposes_of(&path);
        assert_eq!(
            steps.first(),
            Some(&(
                "www.example.com.".to_string(),
                RecordType::A,
                Purpose::Answer
            ))
        );
        assert_eq!(
            steps.last(),
            Some(&(
                "www.example.com.".to_string(),
                RecordType::A,
                Purpose::Answer
            ))
        );
        let between = &steps[1..steps.len() - 1];
        assert!(!between.is_empty(), "{steps:?}");
        assert!(
            between
                .iter()
                .all(|(name, _, purpose)| name == "ns.other.net." && *purpose == Purpose::Lookup),
            "{steps:?}"
        );
        assert_eq!(
            path.answered().map(|step| step.socket()),
            Some(example.socket)
        );
    }

    /// A lookup nested in a chain question is a lookup, and the walk is asking its chain question
    /// again when the lookup ends: `look_up` sets `lookup` whatever the walk asked before, and
    /// puts that back. Breaks: put back `answer` in `look_up`, or set `lookup` only where the walk
    /// was asking its question.
    #[tokio::test]
    async fn a_lookup_inside_a_chain_question_is_a_lookup() {
        let root = FakeServer::serve(Box::new(|query| {
            Some(match asked(query) {
                (qname, RecordType::A) if qname == "ns.other.net" => {
                    answer(query, vec![a("ns.other.net", ip(3))])
                }
                _ => reply(query, true),
            })
        }))
        .await;
        let namespace = Namespace::new(&[(ip(1), &root)], Limits::default());
        let mut walk = Walk::new(Limits::default()).tracing(Path::new());
        walk.replace_purpose(Purpose::Chain);
        let found = namespace
            .iteration
            .look_up(
                &mut walk,
                None,
                &name("ns.other.net"),
                Instant::now() + Duration::from_secs(3),
            )
            .await
            .unwrap();
        assert_eq!(found, vec![IpAddr::V4(ip(3))]);
        assert_eq!(walk.purpose(), Purpose::Chain);
        let path = walk.take_path();
        assert!(!path.steps().is_empty());
        assert!(
            path.steps()
                .iter()
                .all(|step| step.purpose == Purpose::Lookup),
            "{:?}",
            path.steps()
        );
    }

    /// The chain questions of a validating walk are steps with the purpose `chain`: the keys of
    /// the root and of `example`, after the referral and the answer that are the question's.
    /// Break: leave the walk's purpose alone in `chain_reply`.
    #[tokio::test]
    async fn the_chain_questions_of_a_walk_are_chain_steps() {
        let (_root, _zone, namespace) = signed_example(true).await;
        let (walked, path) = traced(&namespace, "www.example").await;
        assert!(walked.unwrap().verdict.is_some());
        let steps = purposes_of(&path);
        let chain: Vec<_> = steps
            .iter()
            .filter(|(_, _, purpose)| *purpose == Purpose::Chain)
            .map(|(name, qtype, _)| (name.clone(), *qtype))
            .collect();
        assert_eq!(
            chain.len(),
            2,
            "the keys of the root and of the zone: {steps:?}"
        );
        assert!(
            chain.iter().all(|(_, qtype)| *qtype == RecordType::DNSKEY),
            "{steps:?}"
        );
        let answer: Vec<_> = steps
            .iter()
            .filter(|(_, _, purpose)| *purpose == Purpose::Answer)
            .map(|(name, ..)| name.as_str())
            .collect();
        assert_eq!(answer, ["www.example.", "www.example."]);
    }

    /// A walk whose caller's path is nearly full keeps the steps that fit, and counts the rest:
    /// a path of 62 steps and a walk of three keep 64 and leave one out, the last kept step being
    /// the referral of `com`. `MAX_STEPS` bounds the walk and its caller together.
    #[tokio::test]
    async fn a_walk_into_a_nearly_full_path_keeps_what_fits() {
        let (root, com) = root_and_com().await;
        let example = example_com().await;
        let namespace = Namespace::new(
            &[(ip(1), &root), (ip(2), &com), (ip(3), &example)],
            Limits::default(),
        );
        let mut path = Path::new();
        for _ in 0..62 {
            path.record(|| crate::path::Step {
                server: tadoru_core::Destination::Address(root.socket),
                protocol: UpstreamProtocol::Udp,
                zone: None,
                name: name("before.example"),
                qtype: RecordType::A,
                outcome: Outcome::Answer,
                queries: 1,
                elapsed: Duration::ZERO,
                purpose: Purpose::Answer,
            });
        }
        let request = Request::new(Question {
            name: name("www.example.com"),
            qtype: RecordType::A,
            qclass: Class::IN,
        });
        namespace
            .iteration
            .resolve_traced(&request, Instant::now() + Duration::from_secs(3), &mut path)
            .await
            .unwrap();
        assert_eq!(path.steps().len(), crate::path::MAX_STEPS);
        assert_eq!(path.left_out(), 1);
        assert_eq!(path.steps()[63].socket(), com.socket);
    }

    /// `example.com`, which holds `www` and denies everything else.
    async fn example_com() -> FakeServer {
        FakeServer::serve(Box::new(|query| {
            Some(match asked(query) {
                (qname, RecordType::A) if qname == "www.example.com" => answer(
                    query,
                    vec![a("www.example.com", Ipv4Addr::new(203, 0, 113, 1))],
                ),
                _ => nxdomain(query, "example.com"),
            })
        }))
        .await
    }

    /// A walk that started before a flush answers, and stores nothing it learned after the flush:
    /// the referral the root sent after the count moved is not kept. A walk that starts after the
    /// flush stores as usual.
    #[tokio::test]
    async fn a_walk_in_flight_stores_nothing_after_a_flush() {
        let flushes = Arc::new(tadoru_core::Flushes::default());
        let once = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let (moving, first) = (Arc::clone(&flushes), Arc::clone(&once));
        let root = FakeServer::serve(Box::new(move |query| {
            // The flush lands while the root answers the first walk.
            if !first.swap(true, Ordering::SeqCst) {
                drop(moving.begin());
            }
            Some(referral(
                query,
                "example.com",
                &[("ns1.example.com", Some(ip(3)))],
            ))
        }))
        .await;
        let example = example_com().await;
        let mut namespace = Namespace::new(&[(ip(1), &root), (ip(3), &example)], Limits::default());
        namespace.iteration = namespace.iteration.clone().with_flushes(flushes);

        let reply = namespace
            .resolve("www.example.com", RecordType::A)
            .await
            .unwrap();
        assert_eq!(reply.rcode(), Rcode::NOERROR, "the walk still answers");
        let cut = name("example.com");
        assert!(
            !namespace.iteration.delegations().is_cut(&cut),
            "a referral from after the flush was kept"
        );

        namespace
            .resolve("www.example.com", RecordType::A)
            .await
            .unwrap();
        assert!(namespace.iteration.delegations().is_cut(&cut));
    }

    /// Three cuts deep in two referrals and one answer, and a second name in the same zone in one
    /// query, because the store knows the delegations now.
    #[tokio::test]
    async fn a_name_three_cuts_deep_resolves_and_the_next_one_skips_the_top() {
        let (root, com) = root_and_com().await;
        let example = example_com().await;
        let namespace = Namespace::new(
            &[(ip(1), &root), (ip(2), &com), (ip(3), &example)],
            Limits::default(),
        );

        let reply = namespace
            .resolve("www.example.com", RecordType::A)
            .await
            .unwrap();
        assert_eq!(reply.rcode(), Rcode::NOERROR);
        assert_eq!(
            reply.answers,
            vec![a("www.example.com", Ipv4Addr::new(203, 0, 113, 1))]
        );
        assert_eq!(
            (root.queries(), com.queries(), example.queries()),
            (1, 1, 1)
        );

        let reply = namespace
            .resolve("nothing.example.com", RecordType::A)
            .await
            .unwrap();
        assert_eq!(reply.rcode(), Rcode::NXDOMAIN);
        assert_eq!(
            reply.authorities,
            vec![soa("example.com")],
            "the SOA says how long"
        );
        assert_eq!(
            (root.queries(), com.queries(), example.queries()),
            (1, 1, 2),
            "the second name asks example.com alone"
        );
    }

    /// An alias to another zone restarts the walk at the target, and the alias stays in the
    /// answer ahead of the records it led to.
    #[tokio::test]
    async fn an_alias_restarts_the_walk_and_stays_in_the_answer() {
        let root = FakeServer::serve(Box::new(|query| {
            let (qname, _) = asked(query);
            Some(match qname.ends_with("example.net") {
                true => referral(query, "example.net", &[("ns.example.net", Some(ip(4)))]),
                false => referral(query, "example.com", &[("ns.example.com", Some(ip(3)))]),
            })
        }))
        .await;
        let com = FakeServer::serve(Box::new(|query| {
            Some(answer(
                query,
                vec![cname("www.example.com", "cdn.example.net")],
            ))
        }))
        .await;
        let net = FakeServer::serve(Box::new(|query| {
            Some(answer(
                query,
                vec![a("cdn.example.net", Ipv4Addr::new(203, 0, 113, 9))],
            ))
        }))
        .await;
        let namespace = Namespace::new(
            &[(ip(1), &root), (ip(3), &com), (ip(4), &net)],
            Limits::default(),
        );

        let reply = namespace
            .resolve("www.example.com", RecordType::A)
            .await
            .unwrap();

        assert_eq!(
            reply.answers,
            vec![
                cname("www.example.com", "cdn.example.net"),
                a("cdn.example.net", Ipv4Addr::new(203, 0, 113, 9)),
            ]
        );
    }

    /// An answer joined from two replies takes the time of the earlier one. Each zone waits before
    /// it answers. A walk that took the time of the referral, of the later reply, or of its end
    /// fails.
    #[tokio::test]
    async fn a_joined_answer_takes_the_time_of_its_earliest_reply() {
        const WAIT: Duration = Duration::from_millis(50);
        let root = FakeServer::serve(Box::new(|query| {
            let (qname, _) = asked(query);
            Some(match qname.ends_with("example.net") {
                true => referral(query, "example.net", &[("ns.example.net", Some(ip(4)))]),
                false => referral(query, "example.com", &[("ns.example.com", Some(ip(3)))]),
            })
        }))
        .await;
        let com = FakeServer::serve(Box::new(|query| {
            std::thread::sleep(WAIT);
            Some(answer(
                query,
                vec![cname("www.example.com", "cdn.example.net")],
            ))
        }))
        .await;
        let net = FakeServer::serve(Box::new(|query| {
            std::thread::sleep(WAIT);
            Some(answer(
                query,
                vec![a("cdn.example.net", Ipv4Addr::new(203, 0, 113, 9))],
            ))
        }))
        .await;
        let namespace = Namespace::new(
            &[(ip(1), &root), (ip(3), &com), (ip(4), &net)],
            Limits::default(),
        );

        let before = std::time::Instant::now();
        let walked = walked(&namespace, "www.example.com").await;
        let ended = std::time::Instant::now();

        assert_eq!(walked.reply.answers.len(), 2);
        let arrived = walked.arrived.expect("two replies gave records");
        assert!(
            arrived.duration_since(before) >= WAIT,
            "the referral arrived before the alias"
        );
        assert!(
            ended.duration_since(arrived) >= WAIT,
            "the alias arrived before the second zone waited"
        );
    }

    /// The reply that gives the address of a server with no glue arrives first, and the answer
    /// does not hold it, so it does not set the time. Found by review.
    #[tokio::test]
    async fn the_address_of_a_server_does_not_set_the_time() {
        const WAIT: Duration = Duration::from_millis(50);
        let root = FakeServer::serve(Box::new(|query| {
            let (qname, _) = asked(query);
            Some(match qname.ends_with("provider.net") {
                true => referral(query, "provider.net", &[("ns.provider.net", Some(ip(5)))]),
                false => referral(query, "example.com", &[("ns.provider.net", None)]),
            })
        }))
        .await;
        let provider = FakeServer::serve(Box::new(|query| {
            Some(match asked(query) {
                (qname, RecordType::A) if qname == "ns.provider.net" => {
                    answer(query, vec![a("ns.provider.net", ip(3))])
                }
                _ => nxdomain(query, "provider.net"),
            })
        }))
        .await;
        let example = FakeServer::serve(Box::new(|query| {
            std::thread::sleep(WAIT);
            Some(answer(
                query,
                vec![a("www.example.com", Ipv4Addr::new(203, 0, 113, 1))],
            ))
        }))
        .await;
        let namespace = Namespace::new(
            &[(ip(1), &root), (ip(5), &provider), (ip(3), &example)],
            Limits::default(),
        );

        let before = std::time::Instant::now();
        let walked = walked(&namespace, "www.example.com").await;

        assert_eq!(provider.queries(), 1, "the walk looked the server up");
        let arrived = walked.arrived.expect("the zone gave the record");
        assert!(
            arrived.duration_since(before) >= WAIT,
            "the address of the server arrived before the answer"
        );
    }

    /// Two aliases that point at each other across two zones end as a loop rather than at the
    /// alias bound.
    #[tokio::test]
    async fn an_alias_loop_across_zones_ends() {
        let root = FakeServer::serve(Box::new(|query| {
            let (qname, _) = asked(query);
            Some(match qname.ends_with("example.net") {
                true => referral(query, "example.net", &[("ns.example.net", Some(ip(4)))]),
                false => referral(query, "example.com", &[("ns.example.com", Some(ip(3)))]),
            })
        }))
        .await;
        let com = FakeServer::serve(Box::new(|query| {
            Some(answer(
                query,
                vec![cname("www.example.com", "www.example.net")],
            ))
        }))
        .await;
        let net = FakeServer::serve(Box::new(|query| {
            Some(answer(
                query,
                vec![cname("www.example.net", "www.example.com")],
            ))
        }))
        .await;
        let namespace = Namespace::new(
            &[(ip(1), &root), (ip(3), &com), (ip(4), &net)],
            Limits::default(),
        );

        let error = namespace
            .resolve("www.example.com", RecordType::A)
            .await
            .unwrap_err();

        assert!(matches!(error, IterationError::AliasLoop), "{error:?}");
        assert!(
            error.is_network(),
            "a loop is the namespace's fault, and it is cached"
        );
    }

    /// A name server named outside its zone is resolved on its own, and the walk counts those
    /// queries too.
    #[tokio::test]
    async fn a_name_server_with_no_glue_is_resolved_separately() {
        let root = FakeServer::serve(Box::new(|query| {
            let (qname, _) = asked(query);
            Some(match qname.ends_with("provider.net") {
                true => referral(query, "provider.net", &[("ns.provider.net", Some(ip(5)))]),
                false => referral(query, "example.com", &[("ns.provider.net", None)]),
            })
        }))
        .await;
        let provider = FakeServer::serve(Box::new(|query| {
            Some(match asked(query) {
                (qname, RecordType::A) if qname == "ns.provider.net" => {
                    answer(query, vec![a("ns.provider.net", ip(3))])
                }
                _ => nxdomain(query, "provider.net"),
            })
        }))
        .await;
        let example = example_com().await;
        let namespace = Namespace::new(
            &[(ip(1), &root), (ip(5), &provider), (ip(3), &example)],
            Limits::default(),
        );

        let reply = namespace
            .resolve("www.example.com", RecordType::A)
            .await
            .unwrap();

        assert_eq!(
            reply.answers,
            vec![a("www.example.com", Ipv4Addr::new(203, 0, 113, 1))]
        );
        assert_eq!(
            (root.queries(), provider.queries(), example.queries()),
            (2, 1, 1),
            "one referral for the name, one for the server's zone, and the server's address"
        );

        // The address is kept with the delegation, so the next name in the zone needs no lookup.
        namespace
            .resolve("mail.example.com", RecordType::A)
            .await
            .unwrap();
        assert_eq!(
            (root.queries(), provider.queries(), example.queries()),
            (2, 1, 2),
            "the second name went to the server at once"
        );
    }

    /// A name server whose name is an alias is dropped, and the alias that nested lookup met stays
    /// out of the client's answer.
    #[tokio::test]
    async fn a_nested_lookups_aliases_stay_out_of_the_answer() {
        let root = FakeServer::serve(Box::new(|query| {
            let (qname, _) = asked(query);
            Some(match qname.ends_with("provider.net") {
                true => referral(query, "provider.net", &[("ns.provider.net", Some(ip(5)))]),
                false => referral(
                    query,
                    "example.com",
                    &[("alias.provider.net", None), ("ns2.provider.net", None)],
                ),
            })
        }))
        .await;
        let provider = FakeServer::serve(Box::new(|query| {
            Some(match asked(query) {
                (qname, _) if qname == "alias.provider.net" => answer(
                    query,
                    vec![cname("alias.provider.net", "host.provider.net")],
                ),
                (qname, RecordType::A) if qname == "ns2.provider.net" => {
                    answer(query, vec![a("ns2.provider.net", ip(3))])
                }
                _ => nxdomain(query, "provider.net"),
            })
        }))
        .await;
        let example = example_com().await;
        let namespace = Namespace::new(
            &[(ip(1), &root), (ip(5), &provider), (ip(3), &example)],
            Limits::default(),
        );

        let reply = namespace
            .resolve("www.example.com", RecordType::A)
            .await
            .unwrap();

        assert_eq!(
            reply.answers,
            vec![a("www.example.com", Ipv4Addr::new(203, 0, 113, 1))],
            "the alias of the name server is nobody's answer"
        );
        assert_eq!(provider.queries(), 2, "one lookup per server");
    }

    /// Two zones whose servers are named inside each other end, because the second lookup of a
    /// name already being resolved is skipped.
    #[tokio::test]
    async fn a_name_server_cycle_between_two_zones_ends() {
        let root = FakeServer::serve(Box::new(|query| {
            let (qname, _) = asked(query);
            Some(match qname.ends_with("example.org") {
                true => referral(query, "example.org", &[("ns.example.com", None)]),
                false => referral(query, "example.com", &[("ns.example.org", None)]),
            })
        }))
        .await;
        let namespace = Namespace::new(&[(ip(1), &root)], Limits::default());

        let error = namespace
            .resolve("www.example.com", RecordType::A)
            .await
            .unwrap_err();

        assert!(error.is_network(), "{error:?}");
        assert!(
            root.queries() <= 4,
            "the root was asked {} times",
            root.queries()
        );
    }

    /// A query the bound withheld after a reply says the server is up, and one withheld before
    /// anything left says nothing, in the loop and in the loser of a hedge alike. The hedge read
    /// every error it did not name as a useless reply, so a server never asked counted as heard.
    /// Found by review.
    #[test]
    fn a_bounded_exchange_says_a_reply_came_only_where_one_did() {
        let address = SocketAddr::from((ip(3), 53));
        let bounded = |replied, queries| Exchange {
            queries,
            replied,
            lost_large: false,
            used: crate::allowance::Used::default(),
            reply: Err(UpstreamError::Bounded {
                address: tadoru_core::Destination::Address(address),
                replied,
                ceiling: Ceiling::Address,
            }),
        };
        assert!(replied(&bounded(true, 1)), "a truncated datagram came");
        assert!(!replied(&bounded(false, 0)), "nothing left");
        assert!(matches!(
            told(
                &UpstreamError::Bounded {
                    address: tadoru_core::Destination::Address(address),
                    replied: true,
                    ceiling: Ceiling::Address,
                },
                false
            ),
            Told::UselessReply
        ));
        assert!(matches!(
            told(
                &UpstreamError::Bounded {
                    address: tadoru_core::Destination::Address(address),
                    replied: false,
                    ceiling: Ceiling::Address,
                },
                false
            ),
            Told::Nothing
        ));
    }

    /// A server that answers with one query is asked with one to four queries left of the bound.
    /// The walk to `www.example.com` sends three, so a bound of three to six leaves one to four
    /// for the answer. A reserve of five before each exchange, the first version, refused all of
    /// them. Found by review.
    #[tokio::test]
    async fn an_answer_of_one_query_needs_one_query_left() {
        for queries in 3..=6 {
            let (root, com) = root_and_com().await;
            let example = example_com().await;
            let namespace = Namespace::new(
                &[(ip(1), &root), (ip(2), &com), (ip(3), &example)],
                Limits {
                    queries,
                    ..Limits::default()
                },
            );
            let reply = namespace
                .resolve("www.example.com", RecordType::A)
                .await
                .unwrap_or_else(|error| panic!("a bound of {queries}: {error:?}"));
            assert_eq!(reply.rcode(), Rcode::NOERROR, "a bound of {queries}");
            assert_eq!(
                root.queries() + com.queries() + example.queries(),
                3,
                "a bound of {queries}"
            );
        }
    }

    /// A walk that starts with 60 of its 64 spent sends four more and no fifth, whatever the
    /// servers make each exchange want. Each server of the zone truncates every datagram and
    /// refuses the OPT record over the stream, so one exchange wants four. The first server
    /// takes the four, and the second is not asked.
    #[tokio::test]
    async fn a_walk_near_its_bound_never_passes_it() {
        use crate::scripted::{Act, Over, Scripted};
        let hostile = || {
            Scripted::serve(Box::new(|over, _, _| match over {
                Over::Udp => Act::Truncate,
                Over::Tcp => Act::Code(Rcode::FORMERR),
            }))
        };
        let (first, second) = (hostile().await, hostile().await);
        let root = FakeServer::serve(Box::new(|query| {
            Some(referral(
                query,
                "example",
                &[("ns1.example", Some(ip(2))), ("ns2.example", Some(ip(3)))],
            ))
        }))
        .await;
        let mut namespace = Namespace::new(&[(ip(1), &root)], Limits::default());
        namespace.iteration.routes.extend([
            (IpAddr::V4(ip(2)), first.address),
            (IpAddr::V4(ip(3)), second.address),
        ]);
        let mut walk = Walk::new(Limits::default());
        walk.spend(59);
        let request = Request::new(Question {
            name: name("www.example"),
            qtype: RecordType::A,
            qclass: Class::IN,
        });
        let failed = namespace
            .iteration
            .walk(
                &mut walk,
                &request,
                Instant::now() + Duration::from_secs(3),
                None,
            )
            .await;
        assert!(
            matches!(failed, Err(IterationError::Spent(Bound::Queries))),
            "{:?}",
            failed.err()
        );
        assert_eq!(walk.spent().queries, 64);
        let (one, two) = (first.counts(), second.counts());
        assert_eq!(
            one.0 + one.1 + two.0 + two.1,
            4,
            "the root's one, and four for the zone"
        );
    }

    /// A chain of referrals longer than the bound ends at the bound, with a failure that this
    /// server caused and does not cache.
    #[tokio::test]
    async fn a_walk_past_the_query_bound_ends_there() {
        // Every server refers one label deeper toward the name asked, so the walk never ends on
        // its own. The servers share one count, which is how deep the walk is.
        let depth = Arc::new(AtomicUsize::new(0));
        let mut servers = Vec::new();
        for _ in 0..10 {
            let depth = Arc::clone(&depth);
            servers.push(
                FakeServer::serve(Box::new(move |query| {
                    let (qname, _) = asked(query);
                    let labels: Vec<&str> = qname.trim_end_matches('.').split('.').collect();
                    let depth = depth.fetch_add(1, Ordering::SeqCst) + 1;
                    let apex = labels[labels.len().saturating_sub(depth)..].join(".");
                    let glue = ip(u8::try_from(depth + 1).unwrap());
                    Some(referral(
                        query,
                        &apex,
                        &[(&format!("ns.{apex}"), Some(glue))],
                    ))
                }))
                .await,
            );
        }
        let routes: Vec<(Ipv4Addr, &FakeServer)> = servers
            .iter()
            .enumerate()
            .map(|(index, server)| (ip(u8::try_from(index + 1).unwrap()), server))
            .collect();
        let namespace = Namespace::new(
            &routes,
            Limits {
                queries: 8,
                ..Limits::default()
            },
        );

        let error = namespace
            .resolve("a.b.c.d.e.f.g.h.example", RecordType::A)
            .await
            .unwrap_err();

        assert!(
            matches!(error, IterationError::Spent(Bound::Queries)),
            "{error:?}"
        );
        assert!(
            !error.is_network(),
            "a spent budget is this server's, and is not cached"
        );
        assert_eq!(
            depth.load(Ordering::SeqCst),
            8,
            "every query of the 8 goes out, and the ninth does not"
        );
    }

    /// A dead name server costs one timeout, and the next server in the set answers.
    #[tokio::test]
    async fn a_dead_name_server_costs_one_timeout() {
        let root = FakeServer::serve(Box::new(|query| {
            Some(referral(
                query,
                "example.com",
                &[
                    ("ns1.example.com", Some(ip(6))),
                    ("ns2.example.com", Some(ip(3))),
                ],
            ))
        }))
        .await;
        let dead = FakeServer::serve(Box::new(|_| None)).await;
        let example = example_com().await;
        let namespace = Namespace::new(
            &[(ip(1), &root), (ip(6), &dead), (ip(3), &example)],
            Limits::default(),
        );

        let started = std::time::Instant::now();
        let reply = namespace
            .resolve("www.example.com", RecordType::A)
            .await
            .unwrap();

        assert_eq!(reply.rcode(), Rcode::NOERROR);
        assert_eq!(dead.queries(), 1);
        assert!(
            started.elapsed() < Duration::from_secs(1),
            "{:?}",
            started.elapsed()
        );
    }

    /// A zone whose every server is dead fails inside the deadline, and the failure is the
    /// network's.
    #[tokio::test]
    async fn a_zone_with_every_server_dead_fails_inside_the_deadline() {
        let root = FakeServer::serve(Box::new(|query| {
            Some(referral(
                query,
                "example.com",
                &[
                    ("ns1.example.com", Some(ip(6))),
                    ("ns2.example.com", Some(ip(7))),
                ],
            ))
        }))
        .await;
        let dead = FakeServer::serve(Box::new(|_| None)).await;
        let also_dead = FakeServer::serve(Box::new(|_| None)).await;
        let namespace = Namespace::new(
            &[(ip(1), &root), (ip(6), &dead), (ip(7), &also_dead)],
            Limits::default(),
        );

        let error = namespace
            .resolve("www.example.com", RecordType::A)
            .await
            .unwrap_err();

        assert!(error.is_network(), "{error:?}");
    }

    /// A zone whose servers all send what the rules refuse stops being asked at the bound.
    #[tokio::test]
    async fn refused_replies_stop_at_their_bound() {
        let servers: Vec<(String, Option<Ipv4Addr>)> = (0..6)
            .map(|index| (format!("ns{index}.example.com"), Some(ip(10 + index))))
            .collect();
        let root = FakeServer::serve(Box::new(move |query| {
            let servers: Vec<(&str, Option<Ipv4Addr>)> = servers
                .iter()
                .map(|(server, glue)| (server.as_str(), *glue))
                .collect();
            Some(referral(query, "example.com", &servers))
        }))
        .await;
        let mut failing = Vec::new();
        for _ in 0..6 {
            failing.push(
                FakeServer::serve(Box::new(|query| {
                    let mut failed = reply(query, false);
                    failed.set_rcode(Rcode::SERVFAIL);
                    Some(failed)
                }))
                .await,
            );
        }
        let mut routes = vec![(ip(1), &root)];
        routes.extend(
            (0u8..)
                .zip(&failing)
                .map(|(index, server)| (ip(10 + index), server)),
        );
        let namespace = Namespace::new(
            &routes,
            Limits {
                refused: 3,
                ..Limits::default()
            },
        );

        let error = namespace
            .resolve("www.example.com", RecordType::A)
            .await
            .unwrap_err();

        assert!(
            matches!(error, IterationError::Spent(Bound::Refused)),
            "{error:?}"
        );
        let asked: usize = failing.iter().map(FakeServer::queries).sum();
        assert_eq!(asked, 3, "three servers, and the third reply ended it");
    }

    /// A referral naming more servers than the store takes is refused rather than stored. One
    /// past the count is enough, and two hundred do not fit in a datagram.
    #[tokio::test]
    async fn a_referral_naming_too_many_servers_is_refused() {
        let servers: Vec<String> = (0..=Delegations::MAX_SERVERS)
            .map(|index| format!("ns{index}.example.net"))
            .collect();
        let root = FakeServer::serve(Box::new(move |query| {
            let servers: Vec<(&str, Option<Ipv4Addr>)> = servers
                .iter()
                .map(|server| (server.as_str(), None))
                .collect();
            Some(referral(query, "example.com", &servers))
        }))
        .await;
        let namespace = Namespace::new(&[(ip(1), &root)], Limits::default());

        let error = namespace
            .resolve("www.example.com", RecordType::A)
            .await
            .unwrap_err();

        assert!(error.is_network(), "{error:?}");
        assert_eq!(namespace.iteration.delegations().len(), 1, "the root alone");
    }

    /// Expired glue sends the walk back to the parent, which refers again with fresh glue.
    #[tokio::test]
    async fn expired_glue_sends_the_walk_back_to_the_parent() {
        let root = FakeServer::serve(Box::new(|query| {
            let mut message = reply(query, false);
            message
                .authorities
                .push(ns("example.com", "ns1.example.com"));
            message.additionals.push(Record::new(
                name("ns1.example.com"),
                Class::IN,
                ttl(1),
                RData::A(ip(3)),
            ));
            Some(message)
        }))
        .await;
        let example = example_com().await;
        let namespace = Namespace::new(&[(ip(1), &root), (ip(3), &example)], Limits::default());

        namespace
            .resolve("www.example.com", RecordType::A)
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(1100)).await;
        let reply = namespace
            .resolve("www.example.com", RecordType::A)
            .await
            .unwrap();

        assert_eq!(reply.rcode(), Rcode::NOERROR);
        assert_eq!(root.queries(), 2, "the parent was asked again");
    }

    /// The zone's own NS set outranks the parent's referral, so after the walk asks the zone for
    /// its servers, the next name in the zone goes to the server the zone named.
    #[tokio::test]
    async fn the_zones_own_servers_outrank_the_parents_referral() {
        let root = FakeServer::serve(Box::new(|query| {
            Some(referral(
                query,
                "example.com",
                &[("ns1.example.com", Some(ip(3)))],
            ))
        }))
        .await;
        let zone = |query: &Message<'_>| {
            Some(match asked(query) {
                (qname, RecordType::NS) if qname == "example.com" => {
                    let mut message = answer(query, vec![ns("example.com", "ns2.example.com")]);
                    message.additionals.push(a("ns2.example.com", ip(8)));
                    message
                }
                (qname, RecordType::A) if qname == "www.example.com" => answer(
                    query,
                    vec![a("www.example.com", Ipv4Addr::new(203, 0, 113, 1))],
                ),
                _ => nxdomain(query, "example.com"),
            })
        };
        let first = FakeServer::serve(Box::new(zone)).await;
        let second = FakeServer::serve(Box::new(zone)).await;
        let namespace = Namespace::new(
            &[(ip(1), &root), (ip(3), &first), (ip(8), &second)],
            Limits::default(),
        );

        namespace
            .resolve("example.com", RecordType::NS)
            .await
            .unwrap();
        namespace
            .resolve("www.example.com", RecordType::A)
            .await
            .unwrap();

        assert_eq!(
            first.queries(),
            1,
            "the parent's server answered the NS question"
        );
        assert_eq!(
            second.queries(),
            1,
            "the zone's own server answered the next name"
        );
        let held = namespace
            .iteration
            .delegations()
            .closest(
                &name("www.example.com"),
                RecordType::A,
                std::time::Instant::now(),
            )
            .unwrap();
        assert_eq!(held.servers().source(), Source::Answer);
    }

    /// A DS question for a zone is the parent's to answer, so a referral to the zone itself is
    /// refused and the child is never asked.
    #[tokio::test]
    async fn a_ds_question_is_never_referred_to_its_own_zone() {
        let root = FakeServer::serve(Box::new(|query| {
            Some(referral(query, "com", &[("ns.com", Some(ip(2)))]))
        }))
        .await;
        let com = FakeServer::serve(Box::new(|query| {
            Some(referral(
                query,
                "example.com",
                &[("ns1.example.com", Some(ip(3)))],
            ))
        }))
        .await;
        let example = example_com().await;
        let namespace = Namespace::new(
            &[(ip(1), &root), (ip(2), &com), (ip(3), &example)],
            Limits::default(),
        );

        let error = namespace
            .resolve("example.com", RecordType::DS)
            .await
            .unwrap_err();

        assert!(error.is_network(), "{error:?}");
        assert_eq!(
            example.queries(),
            0,
            "the child holds no DS records of its own"
        );
    }

    /// A referral whose glue has a time to live of zero is used for this resolution and stored
    /// for none.
    #[tokio::test]
    async fn a_referral_that_lives_for_no_time_is_used_and_not_stored() {
        let root = FakeServer::serve(Box::new(|query| {
            let mut message = reply(query, false);
            message
                .authorities
                .push(ns("example.com", "ns1.example.com"));
            message.additionals.push(Record::new(
                name("ns1.example.com"),
                Class::IN,
                Ttl::ZERO,
                RData::A(ip(3)),
            ));
            Some(message)
        }))
        .await;
        let example = example_com().await;
        let namespace = Namespace::new(&[(ip(1), &root), (ip(3), &example)], Limits::default());

        let reply = namespace
            .resolve("www.example.com", RecordType::A)
            .await
            .unwrap();

        assert_eq!(reply.rcode(), Rcode::NOERROR);
        assert_eq!(namespace.iteration.delegations().len(), 1, "the root alone");
    }

    /// A zone that names a loopback address as its server's is never asked there.
    #[tokio::test]
    async fn a_loopback_name_server_is_never_asked() {
        let root = FakeServer::serve(Box::new(|query| {
            Some(referral(
                query,
                "example.com",
                &[("ns1.example.com", Some(Ipv4Addr::LOCALHOST))],
            ))
        }))
        .await;
        let local = example_com().await;
        let namespace = Namespace::new(
            &[(ip(1), &root), (Ipv4Addr::LOCALHOST, &local)],
            Limits::default(),
        );

        let error = namespace
            .resolve("www.example.com", RecordType::A)
            .await
            .unwrap_err();

        assert!(error.is_network(), "{error:?}");
        assert_eq!(local.queries(), 0);
    }

    /// A name server whose name does not exist has no AAAA record either, so the walk asks one
    /// question for it rather than two.
    #[tokio::test]
    async fn a_name_server_that_does_not_exist_costs_one_lookup_question() {
        let root = FakeServer::serve(Box::new(|query| {
            let (qname, _) = asked(query);
            Some(match qname.ends_with("provider.net") {
                true => referral(query, "provider.net", &[("ns.provider.net", Some(ip(5)))]),
                false => referral(
                    query,
                    "example.com",
                    &[
                        ("gone.provider.net", None),
                        ("ns1.example.com", Some(ip(3))),
                    ],
                ),
            })
        }))
        .await;
        let provider =
            FakeServer::serve(Box::new(|query| Some(nxdomain(query, "provider.net")))).await;
        let silent = FakeServer::serve(Box::new(|query| {
            let mut refused = reply(query, false);
            refused.set_rcode(Rcode::REFUSED);
            Some(refused)
        }))
        .await;
        let namespace = Namespace::new(
            &[(ip(1), &root), (ip(5), &provider), (ip(3), &silent)],
            Limits::default(),
        );

        let _ = namespace.resolve("www.example.com", RecordType::A).await;

        assert_eq!(
            provider.queries(),
            1,
            "no AAAA question for a name that does not exist"
        );
    }

    /// A bound spent inside a nested lookup ends the whole resolution. The outer walk does not
    /// read it as one server it cannot use and go on to the next. Found by review.
    #[tokio::test]
    async fn a_bound_spent_in_a_nested_lookup_ends_the_resolution() {
        let root = FakeServer::serve(Box::new(|query| {
            let (qname, _) = asked(query);
            Some(match qname.ends_with("provider.net") {
                true => referral(query, "provider.net", &[("ns.provider.net", Some(ip(5)))]),
                false => referral(
                    query,
                    "example.com",
                    &[
                        ("ns1.example.com", Some(ip(3))),
                        ("ns.provider.net", None),
                        ("ns.other.net", None),
                    ],
                ),
            })
        }))
        .await;
        let failing = |rcode: Rcode| {
            move |query: &Message<'_>| {
                let mut failed = reply(query, false);
                failed.set_rcode(rcode);
                Some(failed)
            }
        };
        let first = FakeServer::serve(Box::new(failing(Rcode::REFUSED))).await;
        let provider = FakeServer::serve(Box::new(failing(Rcode::SERVFAIL))).await;
        let namespace = Namespace::new(
            &[(ip(1), &root), (ip(3), &first), (ip(5), &provider)],
            Limits {
                refused: 2,
                ..Limits::default()
            },
        );

        let error = namespace
            .resolve("www.example.com", RecordType::A)
            .await
            .unwrap_err();

        // ns1 refuses once, and the lookup for ns.provider.net meets the second refusal. The
        // lookup for ns.other.net would ask the root again.
        assert!(
            matches!(error, IterationError::Spent(Bound::Refused)),
            "{error:?}"
        );
        assert_eq!(root.queries(), 2, "nothing was asked after the bound");
    }

    /// A zone that answers with a bare DNAME sends the walk to the rewritten name, and the client's
    /// answer holds the DNAME, the CNAME it implies, and the address at the end.
    #[tokio::test]
    async fn a_dname_rewrites_the_walk_and_stays_in_the_answer() {
        let root = FakeServer::serve(Box::new(|query| {
            let (qname, _) = asked(query);
            Some(match qname.ends_with("example.net") {
                true => referral(query, "example.net", &[("ns.example.net", Some(ip(4)))]),
                false => referral(query, "example.com", &[("ns.example.com", Some(ip(3)))]),
            })
        }))
        .await;
        let com = FakeServer::serve(Box::new(|query| {
            Some(answer(query, vec![dname("example.com", "example.net")]))
        }))
        .await;
        let net = FakeServer::serve(Box::new(|query| {
            Some(answer(
                query,
                vec![a("www.example.net", Ipv4Addr::new(203, 0, 113, 7))],
            ))
        }))
        .await;
        let namespace = Namespace::new(
            &[(ip(1), &root), (ip(3), &com), (ip(4), &net)],
            Limits::default(),
        );

        let reply = namespace
            .resolve("www.example.com", RecordType::A)
            .await
            .unwrap();

        assert_eq!(
            reply.answers,
            vec![
                dname("example.com", "example.net"),
                cname("www.example.com", "www.example.net"),
                a("www.example.net", Ipv4Addr::new(203, 0, 113, 7)),
            ]
        );
    }

    /// A DNAME that makes the name too long is YXDOMAIN, with the DNAME in the answer.
    #[tokio::test]
    async fn a_dname_past_255_octets_answers_yxdomain() {
        let label = "a".repeat(63);
        let target = format!("{label}.example.net");
        let root = FakeServer::serve(Box::new(|query| {
            Some(referral(
                query,
                "example.com",
                &[("ns.example.com", Some(ip(3)))],
            ))
        }))
        .await;
        let owned = target.clone();
        let com = FakeServer::serve(Box::new(move |query| {
            let mut message = answer(query, vec![dname("example.com", &owned)]);
            message.set_rcode(Rcode::YXDOMAIN);
            Some(message)
        }))
        .await;
        let namespace = Namespace::new(&[(ip(1), &root), (ip(3), &com)], Limits::default());

        let long = format!("{label}.{label}.{label}.example.com");
        let reply = namespace.resolve(&long, RecordType::A).await.unwrap();

        assert_eq!(reply.rcode(), Rcode::YXDOMAIN);
        assert_eq!(reply.answers, vec![dname("example.com", &target)]);
    }

    /// A zone whose every server failed is remembered, so a second name in it fails at once and
    /// sends nothing.
    #[tokio::test]
    async fn a_zone_known_to_fail_costs_no_query_for_the_next_name() {
        let root = FakeServer::serve(Box::new(|query| {
            Some(referral(
                query,
                "example.com",
                &[("ns1.example.com", Some(ip(6)))],
            ))
        }))
        .await;
        let dead = FakeServer::serve(Box::new(|_| None)).await;
        let namespace = Namespace::new(&[(ip(1), &root), (ip(6), &dead)], Limits::default());

        let first = namespace.resolve("www.example.com", RecordType::A).await;
        let started = std::time::Instant::now();
        let second = namespace.resolve("mail.example.com", RecordType::A).await;

        assert!(first.unwrap_err().is_network());
        let error = second.unwrap_err();
        assert!(
            matches!(&error, IterationError::Unresolvable { zone } if *zone == name("example.com")),
            "{error:?}"
        );
        assert_eq!(dead.queries(), 1, "the second name sent nothing");
        assert!(started.elapsed() < Duration::from_millis(100));
    }

    /// A zone whose servers replied with nothing useful for one name still serves the next. Only
    /// silence marks a zone as failing.
    #[tokio::test]
    async fn a_zone_that_fails_one_name_still_serves_the_next() {
        let root = FakeServer::serve(Box::new(|query| {
            Some(referral(
                query,
                "example.com",
                &[("ns1.example.com", Some(ip(3)))],
            ))
        }))
        .await;
        let example = FakeServer::serve(Box::new(|query| {
            Some(match asked(query) {
                (qname, _) if qname == "broken.example.com" => {
                    let mut failed = reply(query, false);
                    failed.set_rcode(Rcode::SERVFAIL);
                    failed
                }
                _ => answer(
                    query,
                    vec![a("www.example.com", Ipv4Addr::new(203, 0, 113, 1))],
                ),
            })
        }))
        .await;
        let namespace = Namespace::new(&[(ip(1), &root), (ip(3), &example)], Limits::default());

        let broken = namespace.resolve("broken.example.com", RecordType::A).await;
        let fine = namespace.resolve("www.example.com", RecordType::A).await;

        assert!(broken.unwrap_err().is_network());
        assert_eq!(fine.unwrap().rcode(), Rcode::NOERROR);
    }

    /// A walk whose own deadline cut the wait short failed for its own reason. It is not the
    /// network's failure, and the zone is not marked. Found by review.
    #[tokio::test]
    async fn a_deadline_that_cuts_the_wait_marks_nothing() {
        let root = FakeServer::serve(Box::new(|query| {
            Some(referral(
                query,
                "example.com",
                &[("ns1.example.com", Some(ip(6)))],
            ))
        }))
        .await;
        let dead = FakeServer::serve(Box::new(|_| None)).await;
        let namespace = Namespace::new(&[(ip(1), &root), (ip(6), &dead)], Limits::default());

        let error = namespace
            .resolve_within("www.example.com", RecordType::A, Duration::from_millis(150))
            .await
            .unwrap_err();

        assert!(matches!(error, IterationError::DeadlineSpent), "{error:?}");
        assert!(
            !namespace
                .iteration
                .delegations()
                .failing(&name("example.com"), std::time::Instant::now())
        );
    }

    /// A zone with one silent server and one this resolution could not ask is not known to be down.
    #[tokio::test]
    async fn a_zone_with_a_server_nobody_asked_is_not_marked() {
        let root = FakeServer::serve(Box::new(|query| {
            let (qname, _) = asked(query);
            Some(match qname.ends_with("provider.net") {
                true => nxdomain(query, "."),
                false => referral(
                    query,
                    "example.com",
                    &[
                        ("ns1.example.com", Some(ip(6))),
                        ("gone.provider.net", None),
                    ],
                ),
            })
        }))
        .await;
        let dead = FakeServer::serve(Box::new(|_| None)).await;
        let namespace = Namespace::new(&[(ip(1), &root), (ip(6), &dead)], Limits::default());

        let error = namespace
            .resolve("www.example.com", RecordType::A)
            .await
            .unwrap_err();

        assert!(error.is_network(), "{error:?}");
        assert!(
            !namespace
                .iteration
                .delegations()
                .failing(&name("example.com"), std::time::Instant::now())
        );
    }

    mod priming {
        use super::*;
        use crate::priming::PrimingError;

        /// A priming response naming `servers`, each with the address given where it has one.
        fn primed_reply(
            query: &Message<'_>,
            servers: &[(&str, Option<Ipv4Addr>)],
        ) -> Message<'static> {
            let mut message = reply(query, true);
            for (server, address) in servers {
                message.answers.push(ns(".", server));
                if let Some(address) = address {
                    message.additionals.push(a(server, *address));
                }
            }
            message
        }

        /// How many of each question a fake root was asked.
        #[derive(Default)]
        struct Asked {
            priming: AtomicUsize,
            direct: AtomicUsize,
        }

        /// A root at `ip(1)` that primes with `servers`, answers a direct question for a server's
        /// address with `direct`, and refers everything else to `example.com` at `ip(3)`.
        async fn root(
            servers: &'static [(&'static str, Option<Ipv4Addr>)],
            direct: fn(&Message<'_>, &str) -> Message<'static>,
        ) -> (FakeServer, Arc<Asked>) {
            slow_root(servers, direct, Duration::ZERO).await
        }

        /// The same, taking `delay` over each priming answer, so callers overlap.
        async fn slow_root(
            servers: &'static [(&'static str, Option<Ipv4Addr>)],
            direct: fn(&Message<'_>, &str) -> Message<'static>,
            delay: Duration,
        ) -> (FakeServer, Arc<Asked>) {
            let asked_of = Arc::new(Asked::default());
            let counts = Arc::clone(&asked_of);
            let server = FakeServer::serve(Box::new(move |query| {
                let (qname, qtype) = asked(query);
                Some(match (qname.as_str(), qtype) {
                    ("", RecordType::NS) => {
                        counts.priming.fetch_add(1, Ordering::SeqCst);
                        // Blocking this server's own task is the point: the reply is late, and
                        // every caller in the meantime joins the flight.
                        std::thread::sleep(delay);
                        primed_reply(query, servers)
                    }
                    (name, RecordType::A | RecordType::AAAA)
                        if name.ends_with("root-servers.net") =>
                    {
                        counts.direct.fetch_add(1, Ordering::SeqCst);
                        direct(query, name)
                    }
                    _ => referral(query, "example.com", &[("ns1.example.com", Some(ip(3)))]),
                })
            }))
            .await;
            (server, asked_of)
        }

        fn nothing(query: &Message<'_>, _: &str) -> Message<'static> {
            let mut message = reply(query, true);
            message.set_rcode(Rcode::NXDOMAIN);
            message
        }

        fn the_root_itself(query: &Message<'_>, name: &str) -> Message<'static> {
            match query.questions[0].qtype {
                RecordType::A => answer(query, vec![a(name, ip(1))]),
                _ => reply(query, true),
            }
        }

        const ONE: &[(&str, Option<Ipv4Addr>)] =
            &[("a.root-servers.net", Some(Ipv4Addr::new(192, 0, 2, 1)))];

        fn dead_count(servers: &[&FakeServer]) -> usize {
            servers.iter().map(|server| server.queries()).sum()
        }

        /// A root at `ip(1)` whose priming answer is signed by `signer` and whose keys are those
        /// of `root`, and a validating walk with a cold store and `root`'s key as its anchor.
        async fn signed_priming(
            root: &crate::chase::testing::Signed,
            signer: &crate::chase::testing::Signed,
        ) -> (FakeServer, Namespace, Arc<std::sync::atomic::AtomicBool>) {
            signed_priming_keys(root, signer, root.key_set()).await
        }

        /// The same, answering the question for the root's keys with `keys`.
        async fn signed_priming_keys(
            root: &crate::chase::testing::Signed,
            signer: &crate::chase::testing::Signed,
            keys: Vec<Record<'static>>,
        ) -> (FakeServer, Namespace, Arc<std::sync::atomic::AtomicBool>) {
            let servers = signer.sign(vec![ns(".", "a.root-servers.net")]);
            let with_do = Arc::new(std::sync::atomic::AtomicBool::new(false));
            let seen = Arc::clone(&with_do);
            let server = FakeServer::serve(Box::new(move |query| {
                Some(match asked(query) {
                    (qname, RecordType::NS) if qname.is_empty() => {
                        let dnssec_ok = query.edns.as_ref().is_some_and(|edns| edns.dnssec_ok);
                        seen.store(dnssec_ok, Ordering::SeqCst);
                        let mut message = answer(query, servers.clone());
                        message.additionals.push(a("a.root-servers.net", ip(1)));
                        message
                    }
                    (qname, RecordType::DNSKEY) if qname.is_empty() => answer(query, keys.clone()),
                    _ => reply(query, true),
                })
            }))
            .await;
            let mut namespace =
                Namespace::cold(&[(ip(1), &server)], &[ip(1)], Duration::from_secs(5));
            namespace.iteration = namespace.iteration.with_validator(validator(root.anchor()));
            (server, namespace, with_do)
        }

        async fn prime(namespace: &Namespace) -> Result<Delegation, PrimingError> {
            let mut walk = Walk::new(Limits::default());
            let deadline = Instant::now() + Duration::from_secs(3);
            namespace.iteration.root(&mut walk, deadline).await
        }

        /// The priming of a walk on a cold store is in its path: the question for the servers of
        /// the root, `. NS`, as a lookup of the zone `.`, then the steps of the walk. The queries
        /// over the path are every query the servers heard, which is what the walk was charged.
        /// A validating walk adds the question for the root's keys as a chain step. Break: record
        /// no step in `prime_from`, and the sum falls short.
        #[tokio::test]
        async fn the_priming_of_a_walk_is_in_its_path() {
            let (root, _) = root(ONE, the_root_itself).await;
            let example = example_com().await;
            let namespace = Namespace::cold(
                &[(ip(1), &root), (ip(3), &example)],
                &[ip(1)],
                Duration::from_secs(5),
            );
            let request = Request::new(Question {
                name: name("www.example.com"),
                qtype: RecordType::A,
                qclass: Class::IN,
            });
            let mut path = Path::new();
            let walked = namespace
                .iteration
                .resolve_traced(&request, Instant::now() + Duration::from_secs(3), &mut path)
                .await;
            assert_eq!(walked.unwrap().reply.rcode(), Rcode::NOERROR);
            let first = &path.steps()[0];
            assert_eq!(
                (
                    first.socket(),
                    first.zone.as_ref().map(ToString::to_string),
                    first.name.to_string(),
                    first.qtype,
                    first.outcome,
                    first.purpose,
                ),
                (
                    root.socket,
                    Some(".".to_string()),
                    ".".to_string(),
                    RecordType::NS,
                    Outcome::Answer,
                    Purpose::Lookup,
                )
            );
            let charged: u32 = path.steps().iter().map(|step| step.queries).sum();
            let heard = u32::try_from(root.queries() + example.queries()).unwrap();
            assert_eq!(charged, heard);

            let signer = crate::chase::testing::Signed::around_now(".");
            let (server, namespace, _) = signed_priming(&signer, &signer).await;
            let root_request = Request::new(Question {
                name: Name::root(),
                qtype: RecordType::NS,
                qclass: Class::IN,
            });
            let mut path = Path::new();
            let _ = namespace
                .iteration
                .resolve_traced(
                    &root_request,
                    Instant::now() + Duration::from_secs(3),
                    &mut path,
                )
                .await;
            assert!(
                path.steps()
                    .iter()
                    .any(|step| step.purpose == Purpose::Chain
                        && step.qtype == RecordType::DNSKEY
                        && step.socket() == server.socket),
                "{:?}",
                path.steps()
            );
            let charged: u32 = path.steps().iter().map(|step| step.queries).sum();
            assert_eq!(charged, u32::try_from(server.queries()).unwrap());
        }

        /// One forged hint does not poison the root. Its keys make its reply Bogus, the next hint
        /// primes, and the chain store keeps nothing of the forgery.
        #[tokio::test]
        async fn a_forged_hint_leaves_the_next_one_to_prime() {
            let root = crate::chase::testing::Signed::around_now(".");
            let forger = crate::chase::testing::Signed::around_now(".");
            let (forged, _, _) = signed_priming(&forger, &forger).await;
            let (honest, _, _) = signed_priming(&root, &root).await;
            let mut namespace = Namespace::cold_in_order(
                &[(ip(1), &forged), (ip(2), &honest)],
                &[ip(1), ip(2)],
                Duration::from_secs(5),
            );
            let validating = validator(root.anchor());
            namespace.iteration = namespace.iteration.with_validator(Arc::clone(&validating));
            assert!(prime(&namespace).await.is_ok());
            assert!(forged.queries() >= 1, "the forged hint was asked first");
            assert!(
                validating
                    .chain
                    .get(&Name::root(), std::time::Instant::now())
                    .is_none(),
                "priming keeps its links apart"
            );
        }

        /// A hint whose reply to the question for the root's keys holds an alias at the root
        /// beside them is a hint whose answer the rules refuse, so the next hint primes. Where it is
        /// the only hint, priming fails. The keys are the root's own and signed, so the chase would
        /// read the key set out of the reply and judge the NS set Secure. The first version handed
        /// the reply to the chase whole. Found by review.
        #[tokio::test]
        async fn a_hint_whose_keys_sit_beside_an_alias_leaves_the_next_one_to_prime() {
            let root = crate::chase::testing::Signed::around_now(".");
            let mut crowded = root.key_set();
            crowded.extend(root.sign(vec![cname(".", "elsewhere.test")]));
            let (broken, _, _) = signed_priming_keys(&root, &root, crowded.clone()).await;
            let (honest, _, _) = signed_priming(&root, &root).await;
            let mut namespace = Namespace::cold_in_order(
                &[(ip(1), &broken), (ip(2), &honest)],
                &[ip(1), ip(2)],
                Duration::from_secs(5),
            );
            namespace.iteration = namespace.iteration.with_validator(validator(root.anchor()));
            assert!(prime(&namespace).await.is_ok());
            assert!(broken.queries() >= 1, "the broken hint was asked first");
            assert!(honest.queries() >= 1, "the broken hint primed");

            let (_broken, alone, _) = signed_priming_keys(&root, &root, crowded).await;
            assert!(matches!(
                prime(&alone).await,
                Err(PrimingError::Unreachable { tried: 1 })
            ));
        }

        /// With validation on, priming asks with DO and judges the root NS set with the root
        /// anchor. A signed set primes, and one signed by a key the anchor does not name is a
        /// useless reply, so priming fails.
        #[tokio::test]
        async fn a_validating_walk_judges_the_root_ns_set() {
            let root = crate::chase::testing::Signed::around_now(".");
            let (_server, namespace, with_do) = signed_priming(&root, &root).await;
            let primed = prime(&namespace).await.expect("a signed root primes");
            assert_eq!(primed.server_names().count(), 1);
            assert!(
                with_do.load(Ordering::SeqCst),
                "the priming query carries DO"
            );

            let forger = crate::chase::testing::Signed::around_now(".");
            let (_server, namespace, _) = signed_priming(&root, &forger).await;
            assert!(matches!(
                prime(&namespace).await,
                Err(PrimingError::Unreachable { tried: 1 })
            ));
        }

        /// A cold store primes once, and every walk after it reads the root from the store.
        #[tokio::test]
        async fn a_cold_store_primes_once() {
            let (root, asked_of) = root(ONE, nothing).await;
            let example = example_com().await;
            let namespace = Namespace::cold(
                &[(ip(1), &root), (ip(3), &example)],
                &[ip(1)],
                Duration::from_secs(5),
            );

            namespace
                .resolve("www.example.com", RecordType::A)
                .await
                .unwrap();
            namespace
                .resolve("mail.example.com", RecordType::A)
                .await
                .unwrap();

            assert_eq!(asked_of.priming.load(Ordering::SeqCst), 1);
        }

        /// A waiter that read a failure only its leader can use, here the leader's spent budget,
        /// waits for the leader to leave before it joins again. While the hook holds the leader
        /// between its send and its leaving, the waiter joins once. It then primes on its own
        /// budget. Without the wait it joined the same flight and read the same failure, again
        /// and again, until the leader left. Found by review.
        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        async fn a_waiter_that_reads_the_leaders_own_failure_joins_again_after_it_leaves() {
            let (root, _) = root(ONE, nothing).await;
            let namespace = Namespace::cold(&[(ip(1), &root)], &[ip(1)], Duration::from_secs(5));
            let flight = Arc::clone(&namespace.iteration.priming.inflight);
            let (seen, heard) = tokio::sync::oneshot::channel();
            let (iteration, held) = (namespace.iteration.clone(), Arc::clone(&flight));
            flight.after_send(move || {
                let waiter = tokio::spawn(async move {
                    let mut walk = Walk::new(Limits::default());
                    iteration
                        .root(&mut walk, Instant::now() + Duration::from_secs(3))
                        .await
                });
                // Off the worker, so the waiter runs while the leader waits here.
                let joins = tokio::task::block_in_place(|| {
                    let bound = std::time::Instant::now() + Duration::from_secs(1);
                    while held.joins() < 2 && std::time::Instant::now() < bound {
                        std::thread::yield_now();
                    }
                    // Room for the waiter to join again. With the wait for the end, it does not.
                    let room = std::time::Instant::now() + Duration::from_millis(200);
                    while held.joins() == 2 && std::time::Instant::now() < room {
                        std::thread::yield_now();
                    }
                    held.joins()
                });
                let _ = seen.send((joins, waiter));
            });

            // The leader's budget is spent before it asks anybody.
            let mut spent = Walk::new(Limits {
                queries: 0,
                ..Limits::default()
            });
            let led = namespace
                .iteration
                .root(&mut spent, Instant::now() + Duration::from_secs(3))
                .await;
            assert!(matches!(led, Err(PrimingError::Spent(_))), "{led:?}");
            let (joins, waiter) = heard.await.expect("the leader sent its failure");
            assert_eq!(joins, 2, "the leader and the waiter, once each");
            assert!(
                waiter.await.unwrap().is_ok(),
                "the waiter primes once the leader left"
            );
            assert_eq!(flight.joins(), 3, "the waiter led the next flight");
        }

        /// A hundred walks at once on a cold store send one priming query between them. The
        /// root answers late, so every walk joins while the first is still priming.
        #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
        async fn a_hundred_callers_at_once_prime_once() {
            let (root, asked_of) = slow_root(ONE, nothing, Duration::from_millis(200)).await;
            let example = example_com().await;
            let namespace = Namespace::cold(
                &[(ip(1), &root), (ip(3), &example)],
                &[ip(1)],
                Duration::from_secs(5),
            );

            let mut walks = Vec::new();
            for _ in 0..100 {
                let iteration = namespace.iteration.clone();
                walks.push(tokio::spawn(async move {
                    let request = Request::new(Question {
                        name: name("www.example.com"),
                        qtype: RecordType::A,
                        qclass: Class::IN,
                    });
                    iteration
                        .resolve(&request, Instant::now() + Duration::from_secs(3))
                        .await
                }));
            }
            for walk in walks {
                assert!(walk.await.unwrap().is_ok());
            }

            assert_eq!(asked_of.priming.load(Ordering::SeqCst), 1);
        }

        /// No response moves to the next hint, whatever order the hints are asked in.
        #[tokio::test]
        async fn no_response_moves_to_the_next_hint() {
            let (root, asked_of) = root(ONE, nothing).await;
            let example = example_com().await;
            let (dead, also_dead) = (
                FakeServer::serve(Box::new(|_| None)).await,
                FakeServer::serve(Box::new(|_| None)).await,
            );
            let namespace = Namespace::cold_in_order(
                &[
                    (ip(1), &root),
                    (ip(3), &example),
                    (ip(6), &dead),
                    (ip(7), &also_dead),
                ],
                &[ip(6), ip(7), ip(1)],
                Duration::from_secs(5),
            );

            namespace
                .resolve("www.example.com", RecordType::A)
                .await
                .unwrap();

            assert_eq!(
                (dead.queries(), also_dead.queries()),
                (1, 1),
                "both dead hints first"
            );
            assert_eq!(asked_of.priming.load(Ordering::SeqCst), 1);
        }

        /// Every hint dead answers a failure, and a second walk inside the floor is refused at
        /// once. After the floor, priming asks again, so a route that came back is found.
        #[tokio::test]
        async fn a_failed_priming_holds_the_next_one_off_until_the_floor() {
            let (dead, also_dead) = (
                FakeServer::serve(Box::new(|_| None)).await,
                FakeServer::serve(Box::new(|_| None)).await,
            );
            let namespace = Namespace::cold(
                &[(ip(6), &dead), (ip(7), &also_dead)],
                &[ip(6), ip(7)],
                Duration::from_millis(700),
            );

            let error = namespace
                .resolve("www.example.com", RecordType::A)
                .await
                .unwrap_err();
            assert!(
                matches!(
                    error,
                    IterationError::Priming(PrimingError::Unreachable { tried: 2 })
                ),
                "{error:?}"
            );
            assert!(
                !error.is_network(),
                "a failed priming is this server's, and is not cached"
            );

            let started = std::time::Instant::now();
            let error = namespace
                .resolve("www.example.com", RecordType::A)
                .await
                .unwrap_err();
            assert!(
                matches!(error, IterationError::Priming(PrimingError::Cooling)),
                "{error:?}"
            );
            assert!(started.elapsed() < Duration::from_millis(100));
            assert_eq!(
                dead_count(&[&dead, &also_dead]),
                2,
                "the second walk sent nothing"
            );

            tokio::time::sleep(Duration::from_millis(750)).await;
            let _ = namespace.resolve("www.example.com", RecordType::A).await;
            assert_eq!(
                dead_count(&[&dead, &also_dead]),
                4,
                "after the floor it asked again"
            );
        }

        /// A response the rules refuse moves to the next hint, the same as no response.
        #[tokio::test]
        async fn a_refused_response_moves_to_the_next_hint() {
            let (root, asked_of) = root(ONE, nothing).await;
            let example = example_com().await;
            let unauthoritative = FakeServer::serve(Box::new(|query| {
                let mut message = primed_reply(query, ONE);
                message.flags = message.flags.with_authoritative(false);
                Some(message)
            }))
            .await;
            let namespace = Namespace::cold_in_order(
                &[(ip(1), &root), (ip(3), &example), (ip(8), &unauthoritative)],
                &[ip(8), ip(1)],
                Duration::from_secs(5),
            );

            namespace
                .resolve("www.example.com", RecordType::A)
                .await
                .unwrap();

            assert_eq!(
                unauthoritative.queries(),
                1,
                "the refused answer came first"
            );
            assert_eq!(asked_of.priming.load(Ordering::SeqCst), 1);
        }

        /// A root server named with no address gets a direct question, sent to the address that
        /// answered, and its address joins the delegation at the answer rank.
        #[tokio::test]
        async fn a_root_server_with_no_address_is_asked_for_it() {
            const NAMES: &[(&str, Option<Ipv4Addr>)] = &[
                ("a.root-servers.net", None),
                ("b.root-servers.net", Some(Ipv4Addr::new(192, 0, 2, 1))),
            ];
            let (root, asked_of) = root(NAMES, the_root_itself).await;
            let example = example_com().await;
            let namespace = Namespace::cold(
                &[(ip(1), &root), (ip(3), &example)],
                &[ip(1)],
                Duration::from_secs(5),
            );

            namespace
                .resolve("www.example.com", RecordType::A)
                .await
                .unwrap();

            assert_eq!(
                asked_of.direct.load(Ordering::SeqCst),
                2,
                "A and AAAA for one name"
            );
            let held = namespace
                .iteration
                .delegations()
                .closest(&Name::root(), RecordType::NS, std::time::Instant::now())
                .unwrap();
            let found = held
                .addresses()
                .iter()
                .find(|known| *known.value().name() == name("a.root-servers.net"))
                .expect("the direct answer joined the delegation");
            assert_eq!(found.source(), Source::Answer);
        }

        /// A response that names four servers and no address takes five direct questions to reach
        /// three servers with one: A and AAAA for the first two, and A for the third. The chase
        /// stops inside its bound of eight because each exchange is given what is left of it. A
        /// reserve of the most one exchange sends, five, stopped it after four questions, short of
        /// three servers. Found by review.
        #[tokio::test]
        async fn the_chase_reaches_three_servers_inside_its_bound() {
            const NAMES: &[(&str, Option<Ipv4Addr>)] = &[
                ("a.root-servers.net", None),
                ("b.root-servers.net", None),
                ("c.root-servers.net", None),
                ("d.root-servers.net", None),
            ];
            let (root, asked_of) = root(NAMES, the_root_itself).await;
            let example = example_com().await;
            let namespace = Namespace::cold(
                &[(ip(1), &root), (ip(3), &example)],
                &[ip(1)],
                Duration::from_secs(5),
            );

            namespace
                .resolve("www.example.com", RecordType::A)
                .await
                .unwrap();

            assert_eq!(asked_of.direct.load(Ordering::SeqCst), 5);
            let held = namespace
                .iteration
                .delegations()
                .closest(&Name::root(), RecordType::NS, std::time::Instant::now())
                .unwrap();
            let reachable = held
                .server_names()
                .filter(|server| {
                    held.addresses()
                        .iter()
                        .any(|known| known.value().name() == *server)
                })
                .count();
            assert_eq!(reachable, 3);
        }

        /// The last exchange of the chase starts at seven of its eight and would send two: its datagram
        /// comes back truncated. The allowance of what is left of the bound withholds the stream, so
        /// the chase stops at eight. Found by review.
        #[tokio::test]
        async fn the_last_question_of_the_chase_stops_inside_its_bound() {
            const NAMES: &[(&str, Option<Ipv4Addr>)] = &[
                ("a.root-servers.net", None),
                ("b.root-servers.net", None),
                ("c.root-servers.net", None),
                ("d.root-servers.net", None),
            ];
            /// No address for anybody, and the eighth question truncated.
            fn useless(query: &Message<'_>, name: &str) -> Message<'static> {
                let mut message = reply(query, true);
                if name == "d.root-servers.net" && query.questions[0].qtype == RecordType::AAAA {
                    message.flags = message.flags.with_truncated(true);
                }
                message
            }
            let (root, asked_of) = root(NAMES, useless).await;
            let namespace = Namespace::cold(&[(ip(1), &root)], &[ip(1)], Duration::from_secs(5));

            let _ = namespace.resolve("www.example.com", RecordType::A).await;

            assert_eq!(asked_of.direct.load(Ordering::SeqCst), 8);
        }

        /// A response that already names three servers with an address starts no direct question.
        #[tokio::test]
        async fn three_servers_with_an_address_are_enough() {
            const NAMES: &[(&str, Option<Ipv4Addr>)] = &[
                ("a.root-servers.net", Some(Ipv4Addr::new(192, 0, 2, 1))),
                ("b.root-servers.net", Some(Ipv4Addr::new(192, 0, 2, 1))),
                ("c.root-servers.net", Some(Ipv4Addr::new(192, 0, 2, 1))),
                ("d.root-servers.net", None),
            ];
            let (root, asked_of) = root(NAMES, the_root_itself).await;
            let example = example_com().await;
            let namespace = Namespace::cold(
                &[(ip(1), &root), (ip(3), &example)],
                &[ip(1)],
                Duration::from_secs(5),
            );

            namespace
                .resolve("www.example.com", RecordType::A)
                .await
                .unwrap();

            assert_eq!(asked_of.direct.load(Ordering::SeqCst), 0);
        }

        /// A direct reply that is an alias, or that has AA clear, is refused. The server stays
        /// unusable, and priming still succeeds on the addresses it has.
        #[tokio::test]
        async fn a_direct_reply_the_rules_refuse_leaves_the_server_unusable() {
            const NAMES: &[(&str, Option<Ipv4Addr>)] = &[
                ("a.root-servers.net", None),
                ("b.root-servers.net", None),
                ("c.root-servers.net", Some(Ipv4Addr::new(192, 0, 2, 1))),
            ];
            fn refused(query: &Message<'_>, name: &str) -> Message<'static> {
                match name {
                    "a.root-servers.net" => answer(query, vec![cname(name, "elsewhere.example")]),
                    _ => {
                        let mut message = answer(query, vec![a(name, ip(1))]);
                        message.flags = message.flags.with_authoritative(false);
                        message
                    }
                }
            }
            let (root, _) = root(NAMES, refused).await;
            let example = example_com().await;
            let namespace = Namespace::cold(
                &[(ip(1), &root), (ip(3), &example)],
                &[ip(1)],
                Duration::from_secs(5),
            );

            namespace
                .resolve("www.example.com", RecordType::A)
                .await
                .unwrap();

            let held = namespace
                .iteration
                .delegations()
                .closest(&Name::root(), RecordType::NS, std::time::Instant::now())
                .unwrap();
            assert_eq!(held.addresses_of(&name("a.root-servers.net")), 0);
            assert_eq!(held.addresses_of(&name("b.root-servers.net")), 0);
            assert_eq!(held.addresses_of(&name("c.root-servers.net")), 1);
        }

        /// A leader whose own deadline is short does not fail the callers waiting behind it. They
        /// ask again, and one of them primes. Found by review.
        #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
        async fn a_waiter_outlives_a_leader_with_a_short_deadline() {
            // The root answers one query at a time, 150 ms each. The hasty caller gives up at 100,
            // and the patient one's own priming then waits about 200 of its 300 ms timeout.
            let (root, asked_of) = slow_root(ONE, nothing, Duration::from_millis(150)).await;
            let example = example_com().await;
            let namespace = Namespace::cold(
                &[(ip(1), &root), (ip(3), &example)],
                &[ip(1)],
                Duration::from_secs(5),
            );
            let request = || {
                Request::new(Question {
                    name: name("www.example.com"),
                    qtype: RecordType::A,
                    qclass: Class::IN,
                })
            };

            let hasty = namespace.iteration.clone();
            let leader = tokio::spawn(async move {
                hasty
                    .resolve(&request(), Instant::now() + Duration::from_millis(100))
                    .await
            });
            tokio::time::sleep(Duration::from_millis(20)).await;
            let patient = namespace.iteration.clone();
            let waiter = tokio::spawn(async move {
                patient
                    .resolve(&request(), Instant::now() + Duration::from_secs(3))
                    .await
            });

            assert!(
                leader.await.unwrap().is_err(),
                "the hasty caller ran out of time"
            );
            assert!(
                waiter.await.unwrap().is_ok(),
                "the patient one primed for itself"
            );
            // Two primings where the hasty caller's deadline fired first, which is the case this test
            // is for. One where the fake root's sleep, which blocks a worker thread of this runtime,
            // held that timer back until the first priming had landed and the waiter shared it.
            // Either way the patient caller did not fail with the hasty one.
            let primed = asked_of.priming.load(Ordering::SeqCst);
            assert!((1..=2).contains(&primed), "{primed} primings");
        }

        /// A client asking for a root server's address in the walk that primed is answered. The
        /// priming's own question for it does not count as the walk's. Found by review.
        #[tokio::test]
        async fn a_question_priming_asked_is_still_the_walks_to_ask() {
            const NAMES: &[(&str, Option<Ipv4Addr>)] = &[
                ("a.root-servers.net", None),
                ("b.root-servers.net", Some(Ipv4Addr::new(192, 0, 2, 1))),
            ];
            let (root, asked_of) = root(NAMES, the_root_itself).await;
            let namespace = Namespace::cold(&[(ip(1), &root)], &[ip(1)], Duration::from_secs(5));

            let reply = namespace
                .resolve("a.root-servers.net", RecordType::A)
                .await
                .unwrap();

            assert_eq!(reply.answers, vec![a("a.root-servers.net", ip(1))]);
            assert_eq!(
                asked_of.direct.load(Ordering::SeqCst),
                3,
                "the chase's two, and the walk's"
            );
        }

        /// A store whose root NS set, of a lifetime of 100 seconds, dies in 5, which is inside its
        /// last tenth. Its one server is at `stored`.
        fn ageing(namespace: &Namespace, stored: Ipv4Addr) {
            let now = std::time::Instant::now();
            let servers = RecordSet::new(vec![Record::new(
                Name::root(),
                Class::IN,
                ttl(100),
                RData::Ns(name("a.root-servers.net")),
            )])
            .unwrap();
            let address = RecordSet::new(vec![a("a.root-servers.net", stored)]).unwrap();
            let root = Delegation::new(
                Name::root(),
                Known::new(servers, now + Duration::from_secs(5), Source::Answer),
                vec![Known::new(
                    address,
                    now + Duration::from_secs(5),
                    Source::Additional,
                )],
            )
            .unwrap();
            assert!(
                namespace
                    .iteration
                    .delegations()
                    .insert(root, &Name::root(), now)
            );
        }

        /// Wait until `done` holds, for five seconds at most. A refresh runs in a task of its
        /// own, and a fixed sleep assumes how fast the machine is. Found by review.
        async fn eventually(done: impl Fn() -> bool) -> bool {
            let until = std::time::Instant::now() + Duration::from_secs(5);
            while std::time::Instant::now() < until {
                if done() {
                    return true;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            done()
        }

        fn fresh(namespace: &Namespace) -> bool {
            namespace
                .iteration
                .delegations()
                .closest(&Name::root(), RecordType::NS, std::time::Instant::now())
                .is_some_and(|held| held.servers().value().ttl().seconds() == 3600)
        }

        /// A set inside its last tenth of life is fetched again, from the stored address rather
        /// than from a hint, and the caller does not wait for it.
        #[tokio::test]
        async fn an_ageing_root_is_fetched_again_from_the_stored_address() {
            let (stored, stored_asked) = root(ONE, nothing).await;
            let (hinted, hinted_asked) = root(ONE, nothing).await;
            let example = example_com().await;
            let namespace = Namespace::cold_in_order(
                &[(ip(1), &stored), (ip(9), &hinted), (ip(3), &example)],
                &[ip(9)],
                Duration::from_secs(5),
            );
            ageing(&namespace, ip(1));

            namespace
                .resolve("www.example.com", RecordType::A)
                .await
                .unwrap();
            assert!(
                eventually(|| fresh(&namespace)).await,
                "the fresh set replaced the ageing one"
            );

            assert_eq!(stored_asked.priming.load(Ordering::SeqCst), 1);
            assert_eq!(
                hinted_asked.priming.load(Ordering::SeqCst),
                0,
                "the hint was not needed"
            );
            let held = namespace
                .iteration
                .delegations()
                .closest(&Name::root(), RecordType::NS, std::time::Instant::now())
                .unwrap();
            assert!(
                held.servers().expires_at() > std::time::Instant::now() + Duration::from_secs(60),
                "with a lifetime of its own"
            );
        }

        /// A refresh whose stored addresses all fail falls back to the hints.
        #[tokio::test]
        async fn a_refresh_falls_back_to_the_hints() {
            let dead = FakeServer::serve(Box::new(|query| {
                let (qname, _) = asked(query);
                // Silent to the priming question, and a working root for everything else, so the
                // client's walk still reaches example.com.
                match qname.as_str() {
                    "" => None,
                    _ => Some(referral(
                        query,
                        "example.com",
                        &[("ns1.example.com", Some(ip(3)))],
                    )),
                }
            }))
            .await;
            let (hinted, hinted_asked) = root(ONE, nothing).await;
            let example = example_com().await;
            let namespace = Namespace::cold_in_order(
                &[(ip(1), &dead), (ip(9), &hinted), (ip(3), &example)],
                &[ip(9)],
                Duration::from_secs(5),
            );
            ageing(&namespace, ip(1));

            namespace
                .resolve("www.example.com", RecordType::A)
                .await
                .unwrap();
            eventually(|| hinted_asked.priming.load(Ordering::SeqCst) == 1).await;

            assert_eq!(hinted_asked.priming.load(Ordering::SeqCst), 1);
        }

        /// A refresh that fails leaves the live set alone, and the next query tries again.
        #[tokio::test]
        async fn a_failed_refresh_leaves_the_live_set_alone() {
            let dead = FakeServer::serve(Box::new(|query| {
                let (qname, _) = asked(query);
                match qname.as_str() {
                    "" => None,
                    _ => Some(referral(
                        query,
                        "example.com",
                        &[("ns1.example.com", Some(ip(3)))],
                    )),
                }
            }))
            .await;
            let example = example_com().await;
            let namespace = Namespace::cold_in_order(
                &[(ip(1), &dead), (ip(3), &example)],
                &[ip(1)],
                Duration::from_secs(5),
            );
            ageing(&namespace, ip(1));

            namespace
                .resolve("www.example.com", RecordType::A)
                .await
                .unwrap();
            let idle = || namespace.iteration.priming.inflight.is_empty();
            assert!(
                eventually(|| idle() && dead.queries() >= 2).await,
                "the first refresh ran"
            );
            let asked_before = dead.queries();
            // A name only the root can say anything about, so this walk touches the root again.
            // A name in example.com goes to that zone's servers and never reads the root.
            let _ = namespace.resolve("www.example.org", RecordType::A).await;
            eventually(|| idle() && dead.queries() > asked_before + 1).await;

            let held = namespace.iteration.delegations().closest(
                &Name::root(),
                RecordType::NS,
                std::time::Instant::now(),
            );
            assert!(held.is_some(), "the live set is still there");
            assert!(
                dead.queries() > asked_before + 1,
                "the next query refreshed again"
            );
        }

        /// A refresh follows `disabled` as a cold priming does, so a stored IPv6 address of a root
        /// server is not asked. Found by review.
        #[tokio::test]
        async fn a_refresh_leaves_ipv6_out_where_it_is_disabled() {
            let dead = FakeServer::serve(Box::new(|query| {
                let (qname, _) = asked(query);
                match qname.as_str() {
                    "" => None,
                    _ => Some(referral(
                        query,
                        "example.com",
                        &[("ns1.example.com", Some(ip(3)))],
                    )),
                }
            }))
            .await;
            let (six, six_asked) = root(ONE, nothing).await;
            let (hinted, hinted_asked) = root(ONE, nothing).await;
            let example = example_com().await;
            let mut namespace = Namespace::cold_in_order(
                &[(ip(1), &dead), (ip(9), &hinted), (ip(3), &example)],
                &[ip(9)],
                Duration::from_secs(5),
            );
            let v6: IpAddr = "2001:db8::53".parse().unwrap();
            namespace.iteration.routes.push((v6, six.socket));
            namespace.iteration = namespace.iteration.clone().with_family(Family::Disabled);
            let now = std::time::Instant::now();
            let servers = RecordSet::new(vec![Record::new(
                Name::root(),
                Class::IN,
                ttl(100),
                RData::Ns(name("a.root-servers.net")),
            )])
            .unwrap();
            let four = RecordSet::new(vec![a("a.root-servers.net", ip(1))]).unwrap();
            let sixes = RecordSet::new(vec![Record::new(
                name("a.root-servers.net"),
                Class::IN,
                ttl(100),
                RData::Aaaa("2001:db8::53".parse().unwrap()),
            )])
            .unwrap();
            let held = |set| Known::new(set, now + Duration::from_secs(5), Source::Additional);
            let root_zone = Delegation::new(
                Name::root(),
                Known::new(servers, now + Duration::from_secs(5), Source::Answer),
                vec![held(four), held(sixes)],
            )
            .unwrap();
            assert!(
                namespace
                    .iteration
                    .delegations()
                    .insert(root_zone, &Name::root(), now)
            );

            namespace
                .resolve("www.example.com", RecordType::A)
                .await
                .unwrap();
            assert!(eventually(|| hinted_asked.priming.load(Ordering::SeqCst) == 1).await);
            assert_eq!(six_asked.priming.load(Ordering::SeqCst), 0);
        }
    }

    mod minimising {
        use super::*;
        use std::sync::Mutex;

        /// The cuts of the fixture: the root refers `com`, and `com` refers `example.com`.
        const ROOT_CHILDREN: &[(&str, Ipv4Addr)] = &[("com", Ipv4Addr::new(192, 0, 2, 2))];
        const COM_CHILDREN: &[(&str, Ipv4Addr)] = &[("example.com", Ipv4Addr::new(192, 0, 2, 3))];

        /// Every question one fake server was asked, as name and type.
        type Log = Arc<Mutex<Vec<(String, RecordType)>>>;

        /// A server that holds the zone at `apex` the way a correct one does. A name at or below a
        /// child is referred there, a name it holds is answered, a name with names below it is a
        /// NODATA, and anything else is NXDOMAIN, both with the zone's SOA. `broken` names that
        /// exist only because something below them does, and that this server denies anyway,
        /// which is the fault the `relaxed` mode survives.
        async fn zone_server(
            apex: &'static str,
            children: &'static [(&'static str, Ipv4Addr)],
            holds: &'static [&'static str],
            broken: &'static [&'static str],
        ) -> (FakeServer, Log) {
            let log: Log = Arc::default();
            let written = Arc::clone(&log);
            let server = FakeServer::serve(Box::new(move |query| {
                let (qname, qtype) = asked(query);
                written.lock().unwrap().push((qname.clone(), qtype));
                let asked_name = name(&qname);
                if let Some((child, glue)) = children
                    .iter()
                    .find(|(child, _)| asked_name.is_subdomain_of(&name(child)))
                {
                    let server = format!("ns.{child}");
                    return Some(referral(query, child, &[(&server, Some(*glue))]));
                }
                if holds.contains(&qname.as_str()) {
                    return Some(answer(
                        query,
                        vec![a(&qname, Ipv4Addr::new(203, 0, 113, 5))],
                    ));
                }
                let above = holds
                    .iter()
                    .any(|held| name(held).is_subdomain_of(&asked_name));
                if above && !broken.contains(&qname.as_str()) {
                    let mut empty = reply(query, true);
                    empty.authorities.push(soa(apex));
                    return Some(empty);
                }
                Some(nxdomain(query, apex))
            }))
            .await;
            (server, log)
        }

        fn names_in(log: &Log) -> Vec<String> {
            log.lock()
                .unwrap()
                .iter()
                .map(|(name, _)| name.clone())
                .collect()
        }

        /// Root at `ip(1)`, `com` at `ip(2)`, `example.com` at `ip(3)`. The last one holds
        /// `a.b.example.com`, and `b.example.com` exists only because of it.
        async fn three_zones(
            broken: &'static [&'static str],
        ) -> ([(FakeServer, Log); 3], Namespace) {
            let root = zone_server(".", ROOT_CHILDREN, &[], &[]).await;
            let com = zone_server("com", COM_CHILDREN, &[], &[]).await;
            let example = zone_server("example.com", &[], &["a.b.example.com"], broken).await;
            let namespace = Namespace::new(
                &[(ip(1), &root.0), (ip(2), &com.0), (ip(3), &example.0)],
                Limits::default(),
            );
            ([root, com, example], namespace)
        }

        fn minimising(namespace: Namespace, mode: Mode) -> (Namespace, Arc<Cache>) {
            let cache = Arc::new(Cache::new(
                cache::TtlLimits::default(),
                cache::StaleLimits::OFF,
                Cache::DEFAULT_BYTES,
            ));
            let iteration = namespace
                .iteration
                .with_minimiser(Minimiser::new(mode))
                .caching(Arc::clone(&cache), Generation::INITIAL);
            (Namespace { iteration }, cache)
        }

        /// Each server hears one label past the zone it holds, and the real question goes only to
        /// the zone that holds the name. An empty non-terminal on the way is a NODATA, which says
        /// there is no cut there, so the walk stops shortening rather than denying the name.
        #[tokio::test]
        async fn each_server_hears_one_label_past_its_zone() {
            let ([root, com, example], namespace) = three_zones(&[]).await;
            let (namespace, _) = minimising(namespace, Mode::Strict);

            let reply = namespace
                .resolve("a.b.example.com", RecordType::MX)
                .await
                .unwrap();

            assert_eq!(
                reply.rcode(),
                Rcode::NOERROR,
                "the fixture holds A records alone, so MX is a NODATA"
            );
            assert_eq!(names_in(&root.1), ["com"]);
            assert_eq!(names_in(&com.1), ["example.com"]);
            assert_eq!(
                *example.1.lock().unwrap(),
                [
                    (String::from("b.example.com"), RecordType::A),
                    (String::from("a.b.example.com"), RecordType::MX),
                ],
                "every shortened query carries A, and the client's own type goes out once"
            );
        }

        /// A step names the name that went out, so a shortened query shows its shortened name and
        /// the type it carried, and the real question shows the whole one. Break: record the
        /// client's question rather than the one sent.
        #[tokio::test]
        async fn a_step_names_the_shortened_name_that_went_out() {
            let ([_root, _com, _example], namespace) = three_zones(&[]).await;
            let (namespace, _) = minimising(namespace, Mode::Strict);
            let request = Request::new(Question {
                name: name("a.b.example.com"),
                qtype: RecordType::MX,
                qclass: Class::IN,
            });
            let mut path = Path::new();
            namespace
                .iteration
                .resolve_traced(&request, Instant::now() + Duration::from_secs(3), &mut path)
                .await
                .unwrap();
            let sent: Vec<(String, RecordType, Outcome)> = path
                .steps()
                .iter()
                .map(|step| (step.name.to_string(), step.qtype, step.outcome))
                .collect();
            assert_eq!(
                sent,
                vec![
                    ("com.".to_string(), RecordType::A, Outcome::Referral),
                    ("example.com.".to_string(), RecordType::A, Outcome::Referral),
                    ("b.example.com.".to_string(), RecordType::A, Outcome::NoData),
                    (
                        "a.b.example.com.".to_string(),
                        RecordType::MX,
                        Outcome::NoData
                    ),
                ]
            );
        }

        /// `off` sends the whole name to every server.
        #[tokio::test]
        async fn off_sends_the_whole_name() {
            let ([root, _com, _example], namespace) = three_zones(&[]).await;
            let (namespace, _) = minimising(namespace, Mode::Off);

            namespace
                .resolve("a.b.example.com", RecordType::A)
                .await
                .unwrap();

            assert_eq!(names_in(&root.1), ["a.b.example.com"]);
        }

        /// A server that denies an empty non-terminal is survived in `relaxed` mode: the whole name
        /// goes to that zone once and resolves. The denial it disbelieved is not stored.
        #[tokio::test]
        async fn relaxed_survives_a_server_that_denies_a_name_in_a_chain() {
            let ([_root, _com, example], namespace) = three_zones(&["b.example.com"]).await;
            let (namespace, cache) = minimising(namespace, Mode::Relaxed);

            let reply = namespace
                .resolve("a.b.example.com", RecordType::A)
                .await
                .unwrap();

            assert_eq!(reply.rcode(), Rcode::NOERROR);
            assert_eq!(names_in(&example.1), ["b.example.com", "a.b.example.com"]);
            let key = CacheKey::new(name("b.example.com"), Class::IN, Generation::INITIAL);
            assert!(
                cache.denial(&key, std::time::Instant::now()).is_none(),
                "a disbelieved denial was stored"
            );
        }

        /// A shortened name the mode disbelieved is not asked again. The next name under it goes to
        /// the zone whole at once, which saves the query a packet capture showed going out for
        /// every new name.
        #[tokio::test]
        async fn relaxed_does_not_ask_a_disbelieved_name_again() {
            let ([_root, _com, example], namespace) = three_zones(&["b.example.com"]).await;
            let (namespace, _) = minimising(namespace, Mode::Relaxed);

            let first = namespace
                .resolve("a.b.example.com", RecordType::A)
                .await
                .unwrap();
            assert_eq!(first.rcode(), Rcode::NOERROR);
            // The zone holds `a.b.example.com` alone, so this one is denied, by the whole name.
            let second = namespace
                .resolve("c.b.example.com", RecordType::A)
                .await
                .unwrap();
            assert_eq!(second.rcode(), Rcode::NXDOMAIN);

            assert_eq!(
                names_in(&example.1),
                ["b.example.com", "a.b.example.com", "c.b.example.com"]
            );
        }

        /// The log of a walk in `relaxed` mode whose zone server writes every question back in
        /// another case, with `store_names` as given, at `debug`. The shortened name of the zone
        /// fails, so both the warning of the mismatch and the line of the fallback are written.
        async fn log_of_a_shortened_name_in_another_case(store_names: bool) -> String {
            use crate::scripted::{Act, Scripted, logged};
            let root = zone_server(".", ROOT_CHILDREN, &[], &[]).await;
            let com = zone_server("com", COM_CHILDREN, &[], &[]).await;
            let example = Scripted::serve(Box::new(|_, _, _| Act::Flipped([203, 0, 113, 1]))).await;
            let mut namespace =
                Namespace::new(&[(ip(1), &root.0), (ip(2), &com.0)], Limits::default());
            namespace.iteration.client = UpstreamClient::new()
                .with_timeout(Duration::from_millis(300))
                .with_case_randomisation(true);
            namespace
                .iteration
                .routes
                .push((IpAddr::V4(ip(3)), example.address));
            let (namespace, _) = minimising(namespace, Mode::Relaxed);
            let request = Request {
                store_names,
                ..Request::new(Question {
                    name: name("a.b.example.com"),
                    qtype: RecordType::A,
                    qclass: Class::IN,
                })
            };
            logged(tracing::Level::DEBUG, async {
                let _ = namespace
                    .iteration
                    .resolve(&request, Instant::now() + Duration::from_secs(3))
                    .await;
            })
            .await
        }

        /// With `store_names` on, the warning of a reply in another case and the debug line of the
        /// fallback name the shortened name, as they did before the switch reached the walk.
        /// Break: build the shortened request without the switch of the client's request.
        #[tokio::test]
        async fn a_shortened_name_in_another_case_is_named_with_store_names_on() {
            let log = log_of_a_shortened_name_in_another_case(true).await;
            assert!(log.contains("changed the case of the question"), "{log}");
            assert!(log.contains("a shortened name failed"), "{log}");
            assert!(log.contains("name=b.example.com"), "{log}");
        }

        /// With `store_names` off, both lines are written and neither names the shortened name.
        /// Break: log `child` whatever the request says.
        #[tokio::test]
        async fn a_shortened_name_in_another_case_is_not_named_with_store_names_off() {
            let log = log_of_a_shortened_name_in_another_case(false).await;
            assert!(log.contains("changed the case of the question"), "{log}");
            assert!(log.contains("a shortened name failed"), "{log}");
            assert!(!log.contains("b.example.com"), "{log}");
            assert!(!log.contains("name="), "{log}");
        }

        /// A reload keeps the disbelieved names where the store of zone cuts is the same, and a
        /// new store starts without them. Found by review.
        #[test]
        fn a_reload_keeps_the_disbelieved_names_of_the_same_store() {
            let store = Arc::new(Delegations::default());
            let walk = |delegations: &Arc<Delegations>| {
                Iteration::new(
                    UpstreamClient::new(),
                    Arc::clone(delegations),
                    Limits::default(),
                )
            };
            let before = walk(&store);
            let until = std::time::Instant::now() + Duration::from_secs(60);
            before
                .disbelieved
                .note(&name("example.com"), &name("b.example.com"), until);
            let holds = |iteration: &Iteration| {
                iteration.disbelieved.holds(
                    &name("example.com"),
                    &name("b.example.com"),
                    std::time::Instant::now(),
                )
            };
            assert!(holds(&walk(&store).keeping(&before)), "the same store");
            let other = Arc::new(Delegations::default());
            assert!(!holds(&walk(&other).keeping(&before)), "a new store");
        }

        /// The same zone fails in `strict` mode, which is the trade the mode names. The denial is
        /// believed and stored, so a later name below it sends nothing.
        #[tokio::test]
        async fn strict_believes_the_denial_and_stores_it() {
            let ([_root, _com, example], namespace) = three_zones(&["b.example.com"]).await;
            let (namespace, _) = minimising(namespace, Mode::Strict);

            let reply = namespace
                .resolve("a.b.example.com", RecordType::A)
                .await
                .unwrap();
            let asked = names_in(&example.1).len();
            let below = namespace
                .resolve("c.b.example.com", RecordType::A)
                .await
                .unwrap();

            assert_eq!(reply.rcode(), Rcode::NXDOMAIN);
            assert_eq!(below.rcode(), Rcode::NXDOMAIN);
            assert_eq!(
                names_in(&example.1).len(),
                asked,
                "the cached denial answered"
            );
            // The SOA of the cached denial, with the time that is left of the 60 seconds its
            // MINIMUM gave it, and not the 300 of its own TTL. Its fields are as they arrived.
            let soa = &below.authorities[0];
            assert_eq!(soa.name, name("example.com"));
            assert!(
                (1..=60).contains(&soa.ttl.seconds()),
                "the time left, {}",
                soa.ttl.seconds()
            );
            assert!(
                matches!(&soa.rdata, RData::Soa(fields) if fields.minimum == 60 && fields.serial == 1),
                "{soa:?}"
            );
        }

        /// The denial the cache holds for a shortened name, as the walk reads it: with an SOA,
        /// the SOA with the time left; a bare denial, no SOA. Neither carries its stored proof.
        #[test]
        fn a_cached_denial_sets_the_ttl_of_its_soa_where_it_has_one() {
            let child = name("b.example.com");
            let left = ttl(17);
            let with_soa = gone_of(&child, tadoru_core::Denial::new(soa("example.com")), left);
            assert_eq!(with_soa.name, child);
            assert_eq!(with_soa.kind, DenialKind::NoName);
            let set = with_soa.soa.as_ref().expect("its SOA");
            assert_eq!(set.name(), &name("example.com"));
            assert_eq!(set.ttl(), left);
            assert!(with_soa.evidence.is_empty());

            let bare = gone_of(&child, tadoru_core::Denial::bare(), left);
            assert_eq!(bare.name, child);
            assert_eq!(bare.kind, DenialKind::NoName);
            assert_eq!(bare.soa, None);
            assert!(bare.evidence.is_empty());
            // The walk answers it with no SOA in the authority section.
            let request = Request::new(Question {
                name: name("a.b.example.com"),
                qtype: RecordType::A,
                qclass: Class::IN,
            });
            let reply = reply_of(
                &request,
                Resolved::Denial {
                    denial: bare,
                    records: Vec::new(),
                },
            );
            assert_eq!(reply.rcode(), Rcode::NXDOMAIN);
            assert!(reply.authorities.is_empty(), "{:?}", reply.authorities);
        }

        /// One fallback per resolution, across its restarts. After a fallback the walk stops
        /// shortening that name, as it does after any NOERROR. An alias starts the schedule again
        /// for the target, and a second denial there is believed rather than turned into a second
        /// whole name on the wire.
        #[tokio::test]
        async fn a_resolution_falls_back_once_across_its_restarts() {
            let root = zone_server(".", ROOT_CHILDREN, &[], &[]).await;
            // Denies `example.com` alone, and refers the whole name.
            let com = FakeServer::serve(Box::new(|query| {
                let (qname, _) = asked(query);
                Some(match qname.as_str() {
                    "example.com" => nxdomain(query, "com"),
                    _ => referral(query, "example.com", &[("ns.example.com", Some(ip(3)))]),
                })
            }))
            .await;
            let example = FakeServer::serve(Box::new(|query| {
                Some(answer(
                    query,
                    vec![cname("www.example.com", "www.other.org")],
                ))
            }))
            .await;
            let namespace = Namespace::new(
                &[(ip(1), &root.0), (ip(2), &com), (ip(3), &example)],
                Limits::default(),
            );
            let (namespace, _) = minimising(namespace, Mode::Relaxed);

            let reply = namespace
                .resolve("www.example.com", RecordType::A)
                .await
                .unwrap();

            assert_eq!(
                com.queries(),
                2,
                "the shortened name, then the one fallback"
            );
            // The restart at www.other.org shortens again, and the root denies `org`. With the
            // fallback spent, that denial answers, and the root never hears the whole target.
            assert_eq!(names_in(&root.1), ["com", "org"]);
            assert_eq!(reply.rcode(), Rcode::NXDOMAIN);
            assert_eq!(
                reply.answers,
                vec![cname("www.example.com", "www.other.org")]
            );
        }

        /// A DNAME met by a shortened query rewrites the name the walk resolves as well, so the
        /// walk restarts at the rewritten name. The client's answer holds the DNAME and the CNAME
        /// it implies for the name the client asked about.
        #[tokio::test]
        async fn a_dname_met_by_a_shortened_query_restarts_the_walk() {
            let root = zone_server(".", ROOT_CHILDREN, &[], &[]).await;
            let com = zone_server("com", COM_CHILDREN, &[], &[]).await;
            let example = FakeServer::serve(Box::new(|query| {
                Some(answer(query, vec![dname("example.com", "example.net")]))
            }))
            .await;
            let namespace = Namespace::new(
                &[(ip(1), &root.0), (ip(2), &com.0), (ip(3), &example)],
                Limits::default(),
            );
            let (namespace, _) = minimising(namespace, Mode::Strict);

            let reply = namespace
                .resolve("a.b.example.com", RecordType::A)
                .await
                .unwrap();

            assert_eq!(
                reply.answers,
                vec![
                    dname("example.com", "example.net"),
                    cname("a.b.example.com", "a.b.example.net"),
                ]
            );
            // The restart asks the root about `net`, which this fixture's root denies.
            assert_eq!(names_in(&root.1), ["com", "net"]);
            assert_eq!(example.queries(), 1, "the shortened name alone");
        }

        /// A shortened name the cache says exists needs no query, and the walk goes on shortening
        /// from it (RFC 9156 section 3, step 5 back to step 3). Found by review.
        #[tokio::test]
        async fn a_cached_name_is_skipped_rather_than_asked() {
            let ([_root, _com, example], namespace) = three_zones(&[]).await;
            let (namespace, cache) = minimising(namespace, Mode::Strict);
            cache.insert(
                Generation::INITIAL,
                RecordSet::new(vec![a("b.example.com", Ipv4Addr::new(203, 0, 113, 9))]).unwrap(),
                tadoru_core::Kept::UNCHECKED,
                std::time::Instant::now(),
            );

            namespace
                .resolve("x.a.b.example.com", RecordType::A)
                .await
                .unwrap();

            let asked = names_in(&example.1);
            assert!(!asked.contains(&String::from("b.example.com")), "{asked:?}");
            assert_eq!(asked.first().map(String::as_str), Some("a.b.example.com"));
        }

        /// The fallback sends the whole name to the zone that denied a shortened one, and the
        /// shortening starts again below it, so the zones below still hear one label at a time.
        /// Found by review.
        #[tokio::test]
        async fn shortening_resumes_below_a_zone_that_needed_the_fallback() {
            let root = zone_server(".", ROOT_CHILDREN, &[], &[]).await;
            let com = FakeServer::serve(Box::new(|query| {
                let (qname, _) = asked(query);
                Some(match qname.as_str() {
                    "example.com" => nxdomain(query, "com"),
                    _ => referral(query, "example.com", &[("ns.example.com", Some(ip(3)))]),
                })
            }))
            .await;
            let example = zone_server("example.com", &[], &["a.b.example.com"], &[]).await;
            let namespace = Namespace::new(
                &[(ip(1), &root.0), (ip(2), &com), (ip(3), &example.0)],
                Limits::default(),
            );
            let (namespace, _) = minimising(namespace, Mode::Relaxed);

            let reply = namespace
                .resolve("a.b.example.com", RecordType::A)
                .await
                .unwrap();

            assert_eq!(reply.rcode(), Rcode::NOERROR);
            assert_eq!(names_in(&example.1), ["b.example.com", "a.b.example.com"]);
        }

        /// A DS question is shortened like any other, and the real question goes to the parent of
        /// the name, which holds the DS records.
        #[tokio::test]
        async fn a_ds_question_goes_to_the_parent() {
            let root = zone_server(".", ROOT_CHILDREN, &[], &[]).await;
            let com = zone_server("com", COM_CHILDREN, &[], &[]).await;
            let example = zone_server("example.com", &[], &["www.example.com"], &[]).await;
            let namespace = Namespace::new(
                &[(ip(1), &root.0), (ip(2), &com.0), (ip(3), &example.0)],
                Limits::default(),
            );
            let (namespace, _) = minimising(namespace, Mode::Strict);

            let _ = namespace.resolve("www.example.com", RecordType::DS).await;

            assert_eq!(names_in(&root.1), ["com"]);
            assert_eq!(names_in(&com.1), ["example.com"]);
            assert_eq!(
                *example.1.lock().unwrap(),
                [(String::from("www.example.com"), RecordType::DS)]
            );
        }
    }

    mod unwalkable {
        use super::*;

        /// The root's referral to the two servers of `example.com`, at ip(6) and ip(3).
        async fn root() -> FakeServer {
            FakeServer::serve(Box::new(|query| {
                Some(referral(
                    query,
                    "example.com",
                    &[
                        ("ns1.example.com", Some(ip(6))),
                        ("ns2.example.com", Some(ip(3))),
                    ],
                ))
            }))
            .await
        }

        /// A server whose answer for every name is an alias that owns an address as well.
        async fn crowded() -> FakeServer {
            FakeServer::serve(Box::new(|query| {
                let (qname, _) = asked(query);
                Some(answer(
                    query,
                    vec![
                        cname(&qname, "t.example.com"),
                        a(&qname, Ipv4Addr::new(198, 51, 100, 1)),
                        a("t.example.com", Ipv4Addr::new(198, 51, 100, 2)),
                    ],
                ))
            }))
            .await
        }

        /// A server of a zone whose answer is an alias that owns an address too is a server that
        /// said nothing useful, read on the reply as it arrived, before the reader keeps the alias
        /// and drops the address. The next server of the zone answers. The broken server is asked,
        /// and its answer reaches neither the client nor the store. Found by review.
        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        async fn a_crowded_answer_asks_the_next_server_of_the_zone() {
            let (root, broken, example) = (root().await, crowded().await, example_com().await);
            let recorder = metrics_exporter_prometheus::PrometheusBuilder::new().build_recorder();
            let handle = recorder.handle();
            // A fresh namespace each round, so no store answers, until the order of the servers has
            // put the broken one first.
            for round in 0..40 {
                let namespace = Namespace::new(
                    &[(ip(1), &root), (ip(6), &broken), (ip(3), &example)],
                    Limits::default(),
                );
                let resolved = metrics::with_local_recorder(&recorder, || {
                    tokio::task::block_in_place(|| {
                        tokio::runtime::Handle::current()
                            .block_on(namespace.resolve("www.example.com", RecordType::A))
                    })
                })
                .unwrap();
                assert_eq!(
                    resolved.answers,
                    vec![a("www.example.com", Ipv4Addr::new(203, 0, 113, 1))],
                    "round {round}"
                );
                if broken.queries() > 0 {
                    break;
                }
            }
            assert!(broken.queries() > 0, "the broken server was never asked");
            assert!(
                handle
                    .render()
                    .contains("dns_unwalkable_answers_total{fault=\"crowded\"} 1"),
                "{}",
                handle.render()
            );
        }

        /// Where every server of the zone sends such an answer, the walk fails as a zone that said
        /// nothing useful does, and says why. The failure is the network's, so it is cached.
        #[tokio::test]
        async fn a_zone_of_crowded_answers_ends_unwalkable() {
            let (root, one, two) = (root().await, crowded().await, crowded().await);
            let namespace = Namespace::new(
                &[(ip(1), &root), (ip(6), &one), (ip(3), &two)],
                Limits::default(),
            );
            let error = namespace
                .resolve("www.example.com", RecordType::A)
                .await
                .unwrap_err();
            assert!(
                matches!(&error, IterationError::Unwalkable { zone } if *zone == name("example.com")),
                "{error:?}"
            );
            assert!(error.is_network());
            assert_eq!(error.label(), "unwalkable");
            assert_eq!((one.queries(), two.queries()), (1, 1));
        }

        /// The records of an alias that owns an address too, for `qname`.
        fn crowded_at(qname: &str) -> Vec<Record<'static>> {
            vec![
                cname(qname, "t.example.com"),
                a(qname, Ipv4Addr::new(198, 51, 100, 1)),
                a("t.example.com", Ipv4Addr::new(198, 51, 100, 2)),
            ]
        }

        /// The clean answer for `qname`.
        fn clean_at(qname: &str) -> Vec<Record<'static>> {
            vec![a(qname, Ipv4Addr::new(203, 0, 113, 1))]
        }

        /// What a server of [`gated`] waits for and says. `asked` is told when a query arrives,
        /// `replied` once its reply is sent, and the reply waits for `release` where there is one,
        /// and for `gap` after it.
        struct Signals {
            asked: Arc<tokio::sync::Notify>,
            release: Option<Arc<tokio::sync::Notify>>,
            gap: Duration,
            replied: Arc<tokio::sync::Notify>,
        }

        /// A server that answers each query with `records` of the name asked, when its signals let
        /// it. Two such servers order their replies by what the other did, and not by a clock.
        async fn gated(records: fn(&str) -> Vec<Record<'static>>, signals: Signals) -> FakeServer {
            let socket = Arc::new(UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap());
            let address = socket.local_addr().unwrap();
            let queries = Arc::new(AtomicUsize::new(0));
            let counted = Arc::clone(&queries);
            let signals = Arc::new(signals);
            let udp = tokio::spawn(async move {
                let mut buffer = vec![0u8; 4096];
                while let Ok((len, from)) = socket.recv_from(&mut buffer).await {
                    let Ok(query) = Message::parse(&buffer[..len]) else {
                        continue;
                    };
                    counted.fetch_add(1, Ordering::SeqCst);
                    signals.asked.notify_one();
                    let (qname, _) = asked(&query);
                    let mut wire = Vec::new();
                    answer(&query, records(&qname)).write(&mut wire).unwrap();
                    let (socket, signals) = (Arc::clone(&socket), Arc::clone(&signals));
                    tokio::spawn(async move {
                        if let Some(release) = &signals.release {
                            release.notified().await;
                        }
                        tokio::time::sleep(signals.gap).await;
                        let _ = socket.send_to(&wire, from).await;
                        signals.replied.notify_one();
                    });
                }
            });
            FakeServer {
                socket: address,
                queries,
                tasks: [udp, tokio::spawn(async {})],
            }
        }

        /// A hedge reads a reply whose alias chain cannot be walked as no answer, in either order.
        /// Where the crowded reply comes from the lead, the walk waits for the second address, and
        /// where it comes from the second, the walk waits for the lead. Each server is asked once,
        /// and the clean answer is the one read. The first version called the crowded reply useful
        /// because the reader keeps the alias and drops the rest, so it won the race, the walk then
        /// refused it, the clean server was booked as asked, and the zone failed. Found by review.
        ///
        /// The order of the replies is held by signals, not by a clock. The crowded lead replies
        /// once the hedge asked the second address, and the clean second after the lead's reply.
        /// The crowded second replies at once, and the clean lead after it. The timeout is five
        /// seconds, so no reply is late. The gap of 50 milliseconds only lets the first reply be
        /// read before the second arrives, which is what the first version failed on. The test
        /// passes in any order of arrival. The first version of the test held the order with delays
        /// of 30 milliseconds. Found by review.
        #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
        async fn a_crowded_reply_wins_no_hedge_in_either_order() {
            let gap = Duration::from_millis(50);
            for crowded_leads in [true, false] {
                let root = root().await;
                let [lead_asked, lead_replied, second_asked, second_replied] =
                    std::array::from_fn(|_| Arc::new(tokio::sync::Notify::new()));
                let (lead, second) = match crowded_leads {
                    true => (
                        gated(
                            crowded_at,
                            Signals {
                                asked: lead_asked,
                                release: Some(Arc::clone(&second_asked)),
                                gap: Duration::ZERO,
                                replied: Arc::clone(&lead_replied),
                            },
                        )
                        .await,
                        gated(
                            clean_at,
                            Signals {
                                asked: second_asked,
                                release: Some(lead_replied),
                                gap,
                                replied: second_replied,
                            },
                        )
                        .await,
                    ),
                    false => (
                        gated(
                            clean_at,
                            Signals {
                                asked: lead_asked,
                                release: Some(Arc::clone(&second_replied)),
                                gap,
                                replied: lead_replied,
                            },
                        )
                        .await,
                        gated(
                            crowded_at,
                            Signals {
                                asked: second_asked,
                                release: None,
                                gap: Duration::ZERO,
                                replied: second_replied,
                            },
                        )
                        .await,
                    ),
                };
                let mut namespace = Namespace::new(
                    &[(ip(1), &root), (ip(6), &lead), (ip(3), &second)],
                    Limits::default(),
                );
                namespace.iteration.client =
                    UpstreamClient::new().with_timeout(Duration::from_secs(5));
                // The lead, ns1 at ip(6), is hedged after 30 milliseconds, three times its average.
                let now = std::time::Instant::now();
                let health = &namespace.iteration.health;
                health.record(IpAddr::V4(ip(6)), Duration::from_millis(10), now);
                health.record(IpAddr::V4(ip(3)), Duration::from_millis(20), now);

                let resolved = namespace
                    .resolve("www.example.com", RecordType::A)
                    .await
                    .unwrap_or_else(|error| panic!("crowded lead {crowded_leads}: {error:?}"));

                assert_eq!(
                    resolved.answers,
                    clean_at("www.example.com"),
                    "crowded lead {crowded_leads}"
                );
                assert_eq!(
                    (lead.queries(), second.queries()),
                    (1, 1),
                    "crowded lead {crowded_leads}"
                );
            }
        }

        /// A reply is walked as far as the reader reads it. A target outside the zone is where the
        /// walk asks again, so what the reply says about it is not read, and a crowded name there
        /// costs nothing: the server of that zone answers it. A question for every type reads the
        /// name of an ordinary CNAME alone, so a crowded name behind it costs nothing either. The
        /// first version read every name the reply held, and failed the zone over records the reader
        /// never read. Found by review.
        #[tokio::test]
        async fn a_reply_is_walked_as_far_as_the_reader_reads_it() {
            let root = FakeServer::serve(Box::new(|query| {
                let (qname, _) = asked(query);
                Some(match qname.ends_with("other.test") {
                    true => referral(query, "other.test", &[("ns.other.test", Some(ip(3)))]),
                    false => referral(query, "example.com", &[("ns1.example.com", Some(ip(6)))]),
                })
            }))
            .await;
            let example = FakeServer::serve(Box::new(|query| {
                let (qname, qtype) = asked(query);
                Some(match qtype {
                    RecordType::ANY => answer(
                        query,
                        vec![
                            cname(&qname, "t.example.com"),
                            cname("t.example.com", "u.example.com"),
                            a("t.example.com", Ipv4Addr::new(198, 51, 100, 2)),
                        ],
                    ),
                    _ => answer(
                        query,
                        vec![
                            cname(&qname, "www.other.test"),
                            cname("www.other.test", "x.test"),
                            a("www.other.test", Ipv4Addr::new(198, 51, 100, 9)),
                        ],
                    ),
                })
            }))
            .await;
            let other = FakeServer::serve(Box::new(|query| {
                Some(answer(
                    query,
                    vec![a("www.other.test", Ipv4Addr::new(203, 0, 113, 7))],
                ))
            }))
            .await;
            let namespace = Namespace::new(
                &[(ip(1), &root), (ip(6), &example), (ip(3), &other)],
                Limits::default(),
            );

            let resolved = namespace
                .resolve("www.example.com", RecordType::A)
                .await
                .unwrap();
            assert_eq!(
                resolved.answers,
                vec![
                    cname("www.example.com", "www.other.test"),
                    a("www.other.test", Ipv4Addr::new(203, 0, 113, 7)),
                ]
            );
            let any = namespace
                .resolve("www.example.com", RecordType::ANY)
                .await
                .unwrap();
            assert_eq!(any.answers, vec![cname("www.example.com", "t.example.com")]);
        }
    }

    mod selection {
        use super::*;

        /// A zone whose every server stayed silent is failing, and while the mark lasts no query
        /// about a name in it goes to the zone, its parent or the root, even after its delegation
        /// died (RFC 9520 section 3.3). A sibling under the same parent still resolves.
        #[tokio::test]
        async fn a_failed_zone_sends_nothing_to_its_ancestors() {
            let root = FakeServer::serve(Box::new(|query| {
                Some(referral(query, "com", &[("ns.com", Some(ip(2)))]))
            }))
            .await;
            let com = FakeServer::serve(Box::new(|query| {
                let (qname, _) = asked(query);
                let mut message = match qname.ends_with("other.com") {
                    true => referral(query, "other.com", &[("ns1.other.com", Some(ip(4)))]),
                    false => referral(query, "example.com", &[("ns1.example.com", Some(ip(6)))]),
                };
                for record in message
                    .authorities
                    .iter_mut()
                    .chain(message.additionals.iter_mut())
                {
                    record.ttl = ttl(1);
                }
                Some(message)
            }))
            .await;
            let dead = FakeServer::serve(Box::new(|_| None)).await;
            let other = FakeServer::serve(Box::new(|query| {
                Some(answer(
                    query,
                    vec![a("www.other.com", Ipv4Addr::new(203, 0, 113, 9))],
                ))
            }))
            .await;
            let namespace = Namespace::new(
                &[
                    (ip(1), &root),
                    (ip(2), &com),
                    (ip(6), &dead),
                    (ip(4), &other),
                ],
                Limits::default(),
            );

            let error = namespace
                .resolve("www.example.com", RecordType::A)
                .await
                .unwrap_err();
            assert!(error.is_network(), "{error:?}");
            let (to_root, to_com, to_dead) = (root.queries(), com.queries(), dead.queries());

            // The child's delegation dies, and the closest zone the store knows is `com` again.
            tokio::time::sleep(Duration::from_millis(1100)).await;
            let again = namespace
                .resolve("mail.example.com", RecordType::A)
                .await
                .unwrap_err();
            assert!(again.is_network(), "{again:?}");
            assert_eq!(root.queries(), to_root);
            assert_eq!(com.queries(), to_com, "the parent hears nothing");
            assert_eq!(dead.queries(), to_dead);

            let sibling = namespace
                .resolve("www.other.com", RecordType::A)
                .await
                .unwrap();
            assert_eq!(sibling.rcode(), Rcode::NOERROR);
            assert!(com.queries() > to_com, "the parent answers for a sibling");
        }

        /// A zone with a dead server and a live one pays the timeout once. The dead server has
        /// no sample and leads the first choice, its timeout is its sample, and every later
        /// resolution goes to the server that answered. The arrival order asked the dead one
        /// first every time.
        #[tokio::test]
        async fn a_silent_server_is_asked_once_and_then_passed_over() {
            let root = FakeServer::serve(Box::new(|query| {
                Some(referral(
                    query,
                    "example.com",
                    &[
                        ("ns1.example.com", Some(ip(6))),
                        ("ns2.example.com", Some(ip(3))),
                    ],
                ))
            }))
            .await;
            let dead = FakeServer::serve(Box::new(|_| None)).await;
            let example = example_com().await;
            let namespace = Namespace::new(
                &[(ip(1), &root), (ip(6), &dead), (ip(3), &example)],
                Limits::default(),
            );

            for _ in 0..5 {
                let reply = namespace
                    .resolve("www.example.com", RecordType::A)
                    .await
                    .unwrap();
                assert_eq!(reply.rcode(), Rcode::NOERROR);
            }

            assert_eq!(dead.queries(), 1);
            assert_eq!(example.queries(), 5);
            let health = &namespace.iteration.health;
            assert_eq!(
                health.latency(IpAddr::V4(ip(6))),
                Some(Duration::from_millis(300)),
                "the timeout is the sample"
            );
            assert!(health.latency(IpAddr::V4(ip(3))).is_some());
        }

        /// A server that answers without authority for the zone it was asked about is lame. It is
        /// marked for that zone, and the next resolutions do not ask it (RFC 4697 section 2.2.1).
        /// A hundred resolutions pass the explore turns, which would ask it again if the mark
        /// were only a slow sample.
        #[tokio::test]
        async fn a_lame_server_is_left_alone() {
            let root = FakeServer::serve(Box::new(|query| {
                Some(referral(
                    query,
                    "example.com",
                    &[
                        ("ns1.example.com", Some(ip(6))),
                        ("ns2.example.com", Some(ip(3))),
                    ],
                ))
            }))
            .await;
            let lame = FakeServer::serve(Box::new(|query| Some(reply(query, false)))).await;
            let example = example_com().await;
            let namespace = Namespace::new(
                &[(ip(1), &root), (ip(6), &lame), (ip(3), &example)],
                Limits::default(),
            );

            for _ in 0..100 {
                namespace
                    .resolve("www.example.com", RecordType::A)
                    .await
                    .unwrap();
            }

            assert_eq!(lame.queries(), 1);
            let health = &namespace.iteration.health;
            let now = std::time::Instant::now();
            let interval = Iteration::DEFAULT_LAME_INTERVAL;
            assert!(health.lame(&name("example.com"), IpAddr::V4(ip(6)), now, interval));
            assert!(!health.lame(&name("example.com"), IpAddr::V4(ip(3)), now, interval));
        }

        /// A zone whose every server is lame is asked anyway, because a server can be lame for
        /// one type and serve another (RFC 4074).
        #[tokio::test]
        async fn a_zone_of_lame_servers_is_asked_anyway() {
            let root = FakeServer::serve(Box::new(|query| {
                Some(referral(
                    query,
                    "example.com",
                    &[("ns1.example.com", Some(ip(6)))],
                ))
            }))
            .await;
            let lame = FakeServer::serve(Box::new(|query| Some(reply(query, false)))).await;
            let namespace = Namespace::new(&[(ip(1), &root), (ip(6), &lame)], Limits::default());

            for _ in 0..2 {
                let error = namespace
                    .resolve("www.example.com", RecordType::A)
                    .await
                    .unwrap_err();
                assert!(error.is_network(), "{error:?}");
            }

            assert_eq!(lame.queries(), 2);
        }

        /// A dead server rests after three silent exchanges in a row. Over a hundred resolutions
        /// it is asked on its first choice and on two explore turns, and then it is left alone
        /// for the rest of the minute. Without the rest it is asked eleven times.
        #[tokio::test]
        async fn a_dead_server_rests_after_three_silences() {
            let root = FakeServer::serve(Box::new(|query| {
                Some(referral(
                    query,
                    "example.com",
                    &[
                        ("ns1.example.com", Some(ip(6))),
                        ("ns2.example.com", Some(ip(3))),
                    ],
                ))
            }))
            .await;
            let dead = FakeServer::serve(Box::new(|_| None)).await;
            let example = example_com().await;
            let mut namespace = Namespace::new(
                &[(ip(1), &root), (ip(6), &dead), (ip(3), &example)],
                Limits::default(),
            );
            // No hedge. On a loaded machine the live server's reply comes later than three times
            // its average, a hedge then asks the dead one, and the count this test holds goes past
            // three for a reason that is not the rest.
            namespace.iteration = namespace.iteration.clone().with_hedge(false);

            for _ in 0..100 {
                namespace
                    .resolve("www.example.com", RecordType::A)
                    .await
                    .unwrap();
            }

            assert_eq!(dead.queries(), 3);
            assert!(
                namespace
                    .iteration
                    .health
                    .resting(IpAddr::V4(ip(6)), std::time::Instant::now())
            );
        }

        /// A name server named outside its zone with no address takes the explore turns, and a
        /// lookup of it that finds nothing keeps it out of them for a while. Over a hundred
        /// resolutions the broken name is looked up on one turn, not on ten.
        #[tokio::test]
        async fn a_name_whose_lookup_fails_is_looked_up_once() {
            let lookups = Arc::new(AtomicUsize::new(0));
            let counted = Arc::clone(&lookups);
            let root = FakeServer::serve(Box::new(move |query| {
                let (qname, _) = asked(query);
                Some(match qname.as_str() {
                    "ns.broken.net" => {
                        counted.fetch_add(1, Ordering::SeqCst);
                        nxdomain(query, ".")
                    }
                    _ => referral(
                        query,
                        "example.com",
                        &[("ns1.example.com", Some(ip(3))), ("ns.broken.net", None)],
                    ),
                })
            }))
            .await;
            let example = example_com().await;
            let namespace = Namespace::new(&[(ip(1), &root), (ip(3), &example)], Limits::default());

            for _ in 0..100 {
                namespace
                    .resolve("www.example.com", RecordType::A)
                    .await
                    .unwrap();
            }

            let looked = lookups.load(Ordering::SeqCst);
            assert!((1..=2).contains(&looked), "{looked} lookups");
        }

        /// A server that answers SERVFAIL at once is worth what a silent one is worth. Its quick
        /// reply was otherwise the fastest sample, and it led nine turns in ten. Found by review.
        #[tokio::test]
        async fn a_server_that_fails_at_once_is_not_the_fastest() {
            let root = FakeServer::serve(Box::new(|query| {
                Some(referral(
                    query,
                    "example.com",
                    &[
                        ("ns1.example.com", Some(ip(6))),
                        ("ns2.example.com", Some(ip(3))),
                    ],
                ))
            }))
            .await;
            let broken = FakeServer::serve(Box::new(|query| {
                let mut failed = reply(query, false);
                failed.set_rcode(Rcode::SERVFAIL);
                Some(failed)
            }))
            .await;
            let example = example_com().await;
            let mut namespace = Namespace::new(
                &[(ip(1), &root), (ip(6), &broken), (ip(3), &example)],
                Limits::default(),
            );
            // No hedge. On a loaded machine the reply of `example` comes later than three times
            // its average, a hedge then asks the broken server as the second address, and the
            // count this test holds reads 2 for a reason that is not the order.
            namespace.iteration = namespace.iteration.clone().with_hedge(false);

            for _ in 0..5 {
                namespace
                    .resolve("www.example.com", RecordType::A)
                    .await
                    .unwrap();
            }

            assert_eq!(broken.queries(), 1);
            assert_eq!(
                namespace.iteration.health.latency(IpAddr::V4(ip(6))),
                Some(Duration::from_millis(300)),
                "a useless reply is a sample at the timeout"
            );
        }
    }

    /// The family of the outbound network.
    mod family {
        use super::*;

        const V6: &str = "2001:db8::3";

        /// A root that refers `example.com` to one server with an IPv4 and an IPv6 address.
        async fn dual_root() -> FakeServer {
            FakeServer::serve(Box::new(|query| {
                let mut message =
                    referral(query, "example.com", &[("ns1.example.com", Some(ip(3)))]);
                message.additionals.push(Record::new(
                    name("ns1.example.com"),
                    Class::IN,
                    ttl(3600),
                    RData::Aaaa(V6.parse().unwrap()),
                ));
                Some(message)
            }))
            .await
        }

        async fn namespace(family: Family) -> (Namespace, [FakeServer; 3]) {
            let root = dual_root().await;
            let four = example_com().await;
            let six = example_com().await;
            let mut namespace =
                Namespace::new(&[(ip(1), &root), (ip(3), &four)], Limits::default());
            namespace
                .iteration
                .routes
                .push((V6.parse().unwrap(), six.socket));
            namespace.iteration = namespace.iteration.clone().with_family(family);
            (namespace, [root, four, six])
        }

        /// `enabled` asks both families of a server with no measurement, and both get a sample.
        #[tokio::test]
        async fn enabled_races_the_two_families_of_a_new_server() {
            let (namespace, [_root, four, six]) = namespace(Family::Enabled).await;
            let reply = namespace
                .resolve("www.example.com", RecordType::A)
                .await
                .unwrap();
            assert_eq!(reply.rcode(), Rcode::NOERROR);
            // The loser's query is on the wire when the answer comes back, and its fake server
            // counts it in a task of its own. On a loaded machine that task runs after this line,
            // so the count is awaited rather than read once.
            let until = std::time::Instant::now() + Duration::from_secs(2);
            while (four.queries(), six.queries()) != (1, 1) && std::time::Instant::now() < until {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            assert_eq!((four.queries(), six.queries()), (1, 1));
            // The sample itself rather than the next query's count. A loaded machine makes the
            // lead of the next query slow enough to hedge, and the count then says four.
            let health = &namespace.iteration.health;
            assert!(
                health.latency(IpAddr::V4(ip(3))).is_some(),
                "the IPv4 address has a sample"
            );
            assert!(
                health.latency(V6.parse().unwrap()).is_some(),
                "the IPv6 address has a sample"
            );
            // And the samples decide the next query: it is no longer a race of two families, but
            // an ordinary hedge that waits on the lead. Asked of the plan rather than of the
            // servers, because on a loaded machine that hedge fires too. Found by review.
            let now = std::time::Instant::now();
            let zone = namespace
                .iteration
                .delegations()
                .closest(&name("www.example.com"), RecordType::A, now)
                .unwrap();
            let iteration = &namespace.iteration;
            let servers = health.order_in(&zone, 0, now, iteration.lame_interval, Family::Enabled);
            let asking = Request::new(Question {
                name: name("www.example.com"),
                qtype: RecordType::A,
                qclass: Class::IN,
            });
            let walk = Walk::new(Limits::default());
            let plan = iteration
                .hedge_for(&servers, &walk, &asking, Query::Whole)
                .expect("a measured lead is hedged");
            // A second address with no datagram left of the question is not the hedge. Here it is
            // the only other address, so nothing hedges.
            let mut spent = Walk::new(Limits::default());
            spent.spend_on(
                iteration.socket(plan.second),
                &asking.question,
                crate::allowance::Used::of(&[(crate::UpstreamProtocol::Udp, 3)]),
            );
            assert!(
                iteration
                    .hedge_for(&servers, &spent, &asking, Query::Whole)
                    .is_none(),
                "a hedge to an address with no datagram left"
            );
            assert!(plan.after > Duration::ZERO, "{plan:?} is still a race");
        }

        /// A race whose IPv6 half never answers is charged the one query that half sent. The first
        /// version charged four for it, and a cold `www.msn.com` on a network without IPv6 reached
        /// the bound of 64 that way. The budget of the walk counts each send as it leaves, so the
        /// silent half costs the one it sent, inside a bound of eleven.
        #[tokio::test]
        async fn a_silent_family_is_charged_what_it_sent() {
            let root = FakeServer::serve(Box::new(|query| {
                let (qname, _) = asked(query);
                if qname.ends_with("example.org") {
                    return Some(referral(
                        query,
                        "example.org",
                        &[("ns1.example.org", Some(ip(4)))],
                    ));
                }
                let mut message =
                    referral(query, "example.com", &[("ns1.example.com", Some(ip(3)))]);
                message.additionals.push(Record::new(
                    name("ns1.example.com"),
                    Class::IN,
                    ttl(3600),
                    RData::Aaaa(V6.parse().unwrap()),
                ));
                Some(message)
            }))
            .await;
            let com = FakeServer::serve(Box::new(|query| {
                Some(answer(
                    query,
                    vec![cname("www.example.com", "www.example.org")],
                ))
            }))
            .await;
            let silent = FakeServer::serve(Box::new(|_| None)).await;
            let org = FakeServer::serve(Box::new(|query| {
                Some(answer(
                    query,
                    vec![a("www.example.org", Ipv4Addr::new(192, 0, 2, 80))],
                ))
            }))
            .await;
            let mut namespace = Namespace::new(
                &[(ip(1), &root), (ip(3), &com), (ip(4), &org)],
                Limits {
                    queries: 11,
                    ..Limits::default()
                },
            );
            namespace
                .iteration
                .routes
                .push((V6.parse().unwrap(), silent.socket));

            let reply = namespace
                .resolve("www.example.com", RecordType::A)
                .await
                .unwrap();

            assert_eq!(reply.rcode(), Rcode::NOERROR);
            assert_eq!(reply.answers.len(), 2, "the alias and the address");
            assert_eq!(silent.queries(), 1, "the silent half was asked once");
        }

        /// `disabled` never sends to an IPv6 address, although the server has one.
        #[tokio::test]
        async fn disabled_never_sends_to_ipv6() {
            let (namespace, [_root, four, six]) = namespace(Family::Disabled).await;
            for _ in 0..3 {
                namespace
                    .resolve("www.example.com", RecordType::A)
                    .await
                    .unwrap();
            }
            assert_eq!(six.queries(), 0);
            assert_eq!(four.queries(), 3);
        }

        /// `preferred` sends the first query of a new server over IPv6.
        #[tokio::test]
        async fn preferred_asks_ipv6_first() {
            let (namespace, [_root, four, six]) = namespace(Family::Preferred).await;
            namespace
                .resolve("www.example.com", RecordType::A)
                .await
                .unwrap();
            assert_eq!((four.queries(), six.queries()), (0, 1));
        }

        /// `preferred` falls back to IPv4 where the IPv6 address of a server is silent.
        #[tokio::test]
        async fn preferred_falls_back_to_ipv4() {
            let root = dual_root().await;
            let four = example_com().await;
            let six = FakeServer::serve(Box::new(|_| None)).await;
            let mut namespace =
                Namespace::new(&[(ip(1), &root), (ip(3), &four)], Limits::default());
            namespace
                .iteration
                .routes
                .push((V6.parse().unwrap(), six.socket));
            namespace.iteration = namespace.iteration.clone().with_family(Family::Preferred);
            let reply = namespace
                .resolve("www.example.com", RecordType::A)
                .await
                .unwrap();
            assert_eq!(reply.rcode(), Rcode::NOERROR);
            assert!(six.queries() >= 1, "IPv6 was asked first");
            assert_eq!(four.queries(), 1);
        }

        /// `preferred` looks up both families of a name server with no glue, so a silent IPv6
        /// address still leaves an IPv4 one to fall back to. Found by review.
        #[tokio::test]
        async fn preferred_looks_up_both_families() {
            let root = FakeServer::serve(Box::new(|query| {
                let (qname, _) = asked(query);
                Some(match qname.ends_with("provider.net") {
                    true => referral(query, "provider.net", &[("ns.provider.net", Some(ip(5)))]),
                    false => referral(query, "example.com", &[("ns.provider.net", None)]),
                })
            }))
            .await;
            let provider = FakeServer::serve(Box::new(|query| {
                Some(match asked(query) {
                    (qname, RecordType::A) if qname == "ns.provider.net" => {
                        answer(query, vec![a("ns.provider.net", ip(3))])
                    }
                    (qname, RecordType::AAAA) if qname == "ns.provider.net" => answer(
                        query,
                        vec![Record::new(
                            name("ns.provider.net"),
                            Class::IN,
                            ttl(3600),
                            RData::Aaaa(V6.parse().unwrap()),
                        )],
                    ),
                    _ => nxdomain(query, "provider.net"),
                })
            }))
            .await;
            let four = example_com().await;
            let six = FakeServer::serve(Box::new(|_| None)).await;
            let mut namespace = Namespace::new(
                &[(ip(1), &root), (ip(5), &provider), (ip(3), &four)],
                Limits::default(),
            );
            namespace
                .iteration
                .routes
                .push((V6.parse().unwrap(), six.socket));
            namespace.iteration = namespace.iteration.clone().with_family(Family::Preferred);
            let reply = namespace
                .resolve("www.example.com", RecordType::A)
                .await
                .unwrap();
            assert_eq!(reply.rcode(), Rcode::NOERROR);
            assert!(six.queries() >= 1, "IPv6 was asked first");
            assert_eq!(four.queries(), 1);
        }

        /// `preferred` takes back the AAAA set of a name server where the A question then answers
        /// NXDOMAIN or an alias. The server is not asked, and the store keeps no address of it.
        /// Review found the set kept.
        #[tokio::test]
        async fn preferred_takes_back_an_address_that_the_other_family_denies() {
            for alias in [false, true] {
                let root = FakeServer::serve(Box::new(|query| {
                    let (qname, _) = asked(query);
                    Some(match qname.ends_with("provider.net") {
                        true => {
                            referral(query, "provider.net", &[("ns.provider.net", Some(ip(5)))])
                        }
                        false => referral(query, "example.com", &[("ns.provider.net", None)]),
                    })
                }))
                .await;
                let provider = FakeServer::serve(Box::new(move |query| {
                    Some(match asked(query) {
                        (qname, RecordType::AAAA) if qname == "ns.provider.net" => answer(
                            query,
                            vec![Record::new(
                                name("ns.provider.net"),
                                Class::IN,
                                ttl(3600),
                                RData::Aaaa(V6.parse().unwrap()),
                            )],
                        ),
                        (qname, _) if alias => {
                            answer(query, vec![cname(&qname, "host.provider.net")])
                        }
                        _ => nxdomain(query, "provider.net"),
                    })
                }))
                .await;
                let six = example_com().await;
                let mut namespace =
                    Namespace::new(&[(ip(1), &root), (ip(5), &provider)], Limits::default());
                namespace
                    .iteration
                    .routes
                    .push((V6.parse().unwrap(), six.socket));
                namespace.iteration = namespace.iteration.clone().with_family(Family::Preferred);
                let failed = namespace.resolve("www.example.com", RecordType::A).await;
                assert!(failed.is_err(), "{alias}: {failed:?}");
                assert_eq!(six.queries(), 0, "{alias}");
                let now = std::time::Instant::now();
                let held = namespace
                    .iteration
                    .delegations()
                    .closest(&name("www.example.com"), RecordType::A, now)
                    .expect("the cut");
                assert_eq!(held.apex(), &name("example.com"));
                assert!(
                    held.addresses().is_empty(),
                    "{alias}: {:?}",
                    held.addresses()
                );
            }
        }

        /// A namespace whose `example.com` is delegated to `ns.provider.net` with no glue, where the
        /// provider answers AAAA with [`V6`] and a TTL of `aaaa_ttl`, and A by `a`. The client waits
        /// two seconds for a reply.
        async fn provider_namespace(
            aaaa_ttl: u32,
            a: impl Fn(&Message<'_>) -> Option<Message<'static>> + Send + Sync + 'static,
        ) -> (Namespace, [FakeServer; 3]) {
            let root = FakeServer::serve(Box::new(|query| {
                let (qname, _) = asked(query);
                Some(match qname.ends_with("provider.net") {
                    true => referral(query, "provider.net", &[("ns.provider.net", Some(ip(5)))]),
                    false => referral(query, "example.com", &[("ns.provider.net", None)]),
                })
            }))
            .await;
            let provider = FakeServer::serve(Box::new(move |query| match asked(query) {
                (qname, RecordType::AAAA) if qname == "ns.provider.net" => Some(answer(
                    query,
                    vec![Record::new(
                        name("ns.provider.net"),
                        Class::IN,
                        ttl(aaaa_ttl),
                        RData::Aaaa(V6.parse().unwrap()),
                    )],
                )),
                (qname, RecordType::A) if qname == "ns.provider.net" => a(query),
                _ => Some(nxdomain(query, "provider.net")),
            }))
            .await;
            let six = example_com().await;
            let mut namespace =
                Namespace::new(&[(ip(1), &root), (ip(5), &provider)], Limits::default());
            namespace
                .iteration
                .routes
                .push((V6.parse().unwrap(), six.socket));
            namespace.iteration.client = UpstreamClient::new().with_timeout(Duration::from_secs(2));
            namespace.iteration = namespace.iteration.clone().with_family(Family::Preferred);
            (namespace, [root, provider, six])
        }

        /// The AAAA set of the server of `example.com` in the store, where one is there.
        fn held_aaaa(namespace: &Namespace) -> Option<Known<RecordSet>> {
            let now = std::time::Instant::now();
            let held = namespace.iteration.delegations().closest(
                &name("www.example.com"),
                RecordType::A,
                now,
            )?;
            held.addresses()
                .iter()
                .find(|known| known.value().rtype() == RecordType::AAAA)
                .cloned()
        }

        /// `preferred` keeps the AAAA set of a name server where the A question then fails, because a
        /// failure denies nothing. Review found the set dropped, which left a server with IPv6
        /// alone out of reach.
        #[tokio::test]
        async fn preferred_keeps_an_address_where_the_other_family_fails() {
            let (namespace, _servers) = provider_namespace(3600, |_| None).await;
            let _ = namespace.resolve("www.example.com", RecordType::A).await;
            assert!(held_aaaa(&namespace).is_some(), "the AAAA set went");
        }

        /// Each set a lookup keeps lives from the time its reply arrived. Here the A reply comes a
        /// second and a half after the A question reached the provider, and the AAAA reply came
        /// before that question, so the AAAA set dies by the start of the A question plus its
        /// TTL of three seconds. Review found every set given the time of the last reply.
        #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
        async fn a_kept_set_lives_from_its_own_arrival() {
            let asked: Arc<std::sync::Mutex<Option<std::time::Instant>>> = Arc::default();
            let started = Arc::clone(&asked);
            let (namespace, _servers) = provider_namespace(3, move |query| {
                started
                    .lock()
                    .unwrap()
                    .get_or_insert_with(std::time::Instant::now);
                std::thread::sleep(Duration::from_millis(1500));
                Some(answer(query, vec![a("ns.provider.net", ip(3))]))
            })
            .await;
            let _ = namespace.resolve("www.example.com", RecordType::A).await;
            let held = held_aaaa(&namespace).expect("the AAAA set");
            let a_asked = asked.lock().unwrap().expect("the A question");
            assert!(
                held.expires_at() <= a_asked + Duration::from_secs(3),
                "the set lives {:?} past the A question",
                held.expires_at() - a_asked
            );
        }

        /// An A question that meets an alias at the name of the server takes back the AAAA set that
        /// came first, however the question then ends: a server named by an alias is not used.
        /// Here the alias loops on itself, or leads to a name whose lookup fails. The lookup stops
        /// at the alias rather than following it. Review found the set kept.
        #[tokio::test]
        async fn an_alias_at_a_server_takes_back_its_addresses_however_it_ends() {
            for target in ["ns.provider.net", "host.dead.test"] {
                let (namespace, [_root, provider, six]) = provider_namespace(3600, move |query| {
                    Some(answer(query, vec![cname("ns.provider.net", target)]))
                })
                .await;
                let failed = namespace.resolve("www.example.com", RecordType::A).await;
                assert!(failed.is_err(), "{target}: {failed:?}");
                assert!(
                    held_aaaa(&namespace).is_none(),
                    "{target}: the AAAA set stayed"
                );
                assert_eq!(six.queries(), 0, "{target}");
                assert_eq!(provider.queries(), 2, "{target}: the alias was followed");
            }
        }

        /// A race is two sends, so a walk with room for one send left in its budget races
        /// nothing. The root costs one query of two, and a race needs two more.
        #[tokio::test]
        async fn both_sends_of_a_race_are_charged() {
            let root = dual_root().await;
            let four = example_com().await;
            let six = example_com().await;
            let mut namespace = Namespace::new(
                &[(ip(1), &root), (ip(3), &four)],
                Limits {
                    queries: 2,
                    ..Limits::default()
                },
            );
            namespace
                .iteration
                .routes
                .push((V6.parse().unwrap(), six.socket));
            let reply = namespace
                .resolve("www.example.com", RecordType::A)
                .await
                .unwrap();
            assert_eq!(reply.rcode(), Rcode::NOERROR);
            assert_eq!(four.queries() + six.queries(), 1, "one send, not a race");
        }
    }

    /// The outbound direction of EDNS Client Subnet.
    mod subnet {
        use super::*;
        use dns_proto::{ClientSubnet, Edns};
        use std::sync::Mutex;

        type Seen = Arc<Mutex<Vec<Option<ClientSubnet>>>>;

        fn option_of(query: &Message<'_>) -> Option<ClientSubnet> {
            query
                .edns
                .as_ref()
                .and_then(Edns::client_subnet)
                .and_then(Result::ok)
        }

        /// A server that records the option each query carried and answers with `table`.
        async fn recording(
            table: impl Fn(&Message<'_>) -> Option<Message<'static>> + Send + Sync + 'static,
        ) -> (FakeServer, Seen) {
            let seen: Seen = Arc::default();
            let noted = Arc::clone(&seen);
            let server = FakeServer::serve(Box::new(move |query| {
                noted.lock().unwrap().push(option_of(query));
                table(query)
            }))
            .await;
            (server, seen)
        }

        /// The answer of `example.co.uk`, echoing the option with SCOPE `scope` where the query
        /// carried one.
        fn tailored(query: &Message<'_>, scope: u8) -> Message<'static> {
            let mut message = answer(
                query,
                vec![a("www.example.co.uk", Ipv4Addr::new(203, 0, 113, 1))],
            );
            message.edns = option_of(query)
                .map(|option| Edns::new(1232).with_client_subnet(Some(&option.with_scope(scope))));
            message
        }

        const CLIENT: &str = "93.184.216.34";

        async fn walked(namespace: &Namespace) -> Result<Message<'static>, IterationError> {
            let request = Request {
                client_subnet: Some(ClientSubnet::new(CLIENT.parse().unwrap(), 24)),
                ..Request::new(Question {
                    name: name("www.example.co.uk"),
                    qtype: RecordType::A,
                    qclass: Class::IN,
                })
            };
            namespace
                .iteration
                .resolve(&request, Instant::now() + Duration::from_secs(3))
                .await
                .map(|walked| walked.reply)
        }

        /// The root refers `co.uk`, `co.uk` refers `example.co.uk`, and `example` answers.
        async fn namespace(
            example: impl Fn(&Message<'_>) -> Option<Message<'static>> + Send + Sync + 'static,
        ) -> (Namespace, [Seen; 3], [FakeServer; 3]) {
            let (root, at_root) =
                recording(|query| Some(referral(query, "co.uk", &[("ns.co.uk", Some(ip(2)))])))
                    .await;
            let (suffix, at_suffix) = recording(|query| {
                Some(referral(
                    query,
                    "example.co.uk",
                    &[("ns1.example.co.uk", Some(ip(3)))],
                ))
            })
            .await;
            let (zone, at_zone) = recording(example).await;
            let namespace = Namespace::new(
                &[(ip(1), &root), (ip(2), &suffix), (ip(3), &zone)],
                Limits::default(),
            );
            (
                namespace,
                [at_root, at_suffix, at_zone],
                [root, suffix, zone],
            )
        }

        /// The root and the public suffix never hear the address, although the suffix's apex has
        /// two labels. The zone that holds the name hears the /24, and its SCOPE comes back on the
        /// answer.
        #[tokio::test]
        async fn only_the_zone_that_holds_the_name_hears_the_subnet() {
            let (namespace, [at_root, at_suffix, at_zone], _servers) =
                namespace(|query| Some(tailored(query, 20))).await;

            let reply = walked(&namespace).await.unwrap();

            assert!(at_root.lock().unwrap().iter().all(Option::is_none));
            assert!(at_suffix.lock().unwrap().iter().all(Option::is_none));
            let sent = at_zone.lock().unwrap().clone();
            assert_eq!(
                sent,
                vec![Some(ClientSubnet::new(CLIENT.parse().unwrap(), 24))]
            );
            let echoed = option_of(&reply).expect("the scope comes back");
            assert_eq!(echoed.scope(), 20);
        }

        /// A server that answers without the option is probed once, and then left out of it for
        /// a day.
        #[tokio::test]
        async fn a_server_without_the_option_is_probed_once() {
            let (namespace, [_, _, at_zone], _servers) = namespace(|query| {
                let mut message = tailored(query, 0);
                message.edns = None;
                Some(message)
            })
            .await;

            walked(&namespace).await.unwrap();
            walked(&namespace).await.unwrap();

            let sent = at_zone.lock().unwrap().clone();
            assert_eq!(sent.len(), 2);
            assert!(sent[0].is_some(), "the probe");
            assert!(sent[1].is_none(), "marked as not supporting it");
        }

        /// A reply that does not echo the address that went out is dropped whole, so the zone of
        /// one server fails rather than answering from it.
        #[tokio::test]
        async fn a_reply_that_does_not_echo_the_subnet_is_dropped() {
            let (namespace, _, _servers) = namespace(|query| {
                let mut message = tailored(query, 24);
                let other = ClientSubnet::new("198.18.0.1".parse().unwrap(), 24);
                message.edns = Some(Edns::new(1232).with_client_subnet(Some(&other)));
                Some(message)
            })
            .await;

            let error = walked(&namespace).await.unwrap_err();
            assert!(error.is_network(), "{error:?}");
        }

        /// A REFUSED to a query with the option costs one query without it, which answers.
        #[tokio::test]
        async fn a_refused_option_costs_one_retry_without_it() {
            let (namespace, [_, _, at_zone], _servers) = namespace(|query| {
                Some(match option_of(query) {
                    Some(_) => {
                        let mut refused = reply(query, false);
                        refused.set_rcode(Rcode::REFUSED);
                        refused
                    }
                    None => tailored(query, 0),
                })
            })
            .await;

            let reply = walked(&namespace).await.unwrap();

            assert_eq!(reply.rcode(), Rcode::NOERROR);
            let sent = at_zone.lock().unwrap().clone();
            assert_eq!(sent.len(), 2);
            assert!(sent[0].is_some() && sent[1].is_none());
        }

        /// The zone server of `namespace` refuses the OPT record, and the question without the
        /// option answers where `plain_answers`. Only then is the server marked as not taking the
        /// option, so the next walk asks it without one. Where the question without the option is
        /// refused too, the next walk still carries the option. Break: mark the server before the
        /// retry, as the first version did, and the second case drops the option.
        #[tokio::test]
        async fn a_refused_record_marks_no_server_until_the_plain_question_answers() {
            for plain_answers in [true, false] {
                let (namespace, [_, _, at_zone], _servers) = namespace(move |query| {
                    Some(match query.edns.is_none() && plain_answers {
                        true => tailored(query, 0),
                        false => {
                            let mut refused = reply(query, false);
                            refused.set_rcode(Rcode::FORMERR);
                            refused.edns = None;
                            refused
                        }
                    })
                })
                .await;
                let first = walked(&namespace).await;
                assert_eq!(first.is_ok(), plain_answers, "{first:?}");
                let marked = namespace
                    .iteration
                    .health
                    .subnet_unsupported(IpAddr::V4(ip(3)), std::time::Instant::now());
                assert_eq!(marked, plain_answers, "plain answers {plain_answers}");
                at_zone.lock().unwrap().clear();
                let _ = walked(&namespace).await;
                assert!(
                    !at_zone.lock().unwrap().is_empty(),
                    "the zone was asked again"
                );
                let carried = at_zone.lock().unwrap().first().copied().flatten().is_some();
                assert_eq!(carried, !plain_answers, "plain answers {plain_answers}");
            }
        }

        /// A refusal of the record whose retry without the option the allowance withholds marks
        /// nothing: the server said nothing about the option. Break: mark the server before the
        /// retry, and it is marked.
        #[tokio::test]
        async fn a_withheld_retry_marks_no_server() {
            let (namespace, _, _servers) = namespace(|query| Some(tailored(query, 0))).await;
            let iteration = &namespace.iteration;
            let mut walk = Walk::new(Limits::default());
            let question = Question {
                name: name("www.example.co.uk"),
                qtype: RecordType::A,
                qclass: Class::IN,
            };
            let plain = Request::new(question.clone());
            let sent = Request {
                client_subnet: Some(ClientSubnet::new(CLIENT.parse().unwrap(), 24)),
                ..plain.clone()
            };
            let mut refusal = reply(
                &sent.to_query(
                    1,
                    crate::request::Sending {
                        payload_size: 1232,
                        edns: true,
                        dnssec: false,
                        recursion: Recursion::Clear,
                    },
                ),
                false,
            );
            refusal.set_rcode(Rcode::FORMERR);
            refusal.edns = None;
            // Three datagrams spent, so none is left for the retry.
            let exchange = Exchange {
                queries: 3,
                used: crate::allowance::Used::of(&[(crate::UpstreamProtocol::Udp, 3)]),
                reply: Ok(refusal),
                replied: true,
                lost_large: false,
            };
            let kept = iteration
                .checked_subnet(
                    &mut walk,
                    &sent,
                    &plain,
                    IpAddr::V4(ip(3)),
                    exchange,
                    Instant::now() + Duration::from_secs(1),
                    OnMismatch::MoveOn,
                    Allowance::FULL,
                )
                .await
                .unwrap();
            assert_eq!(
                kept.reply.unwrap().rcode(),
                Rcode::FORMERR,
                "the refusal stands"
            );
            assert!(
                !iteration
                    .health
                    .subnet_unsupported(IpAddr::V4(ip(3)), std::time::Instant::now()),
                "no proof about the option"
            );
        }

        /// The question again without the option spends from what the first exchange left of the
        /// address. Here the server truncates every datagram, refuses the OPT record over the
        /// first two streams and rewrites the case of the third. The first exchange carries the
        /// option, so it keeps its OPT record: one datagram and one stream, and the refusal stands
        /// (`UpstreamClient::edns_required`). The retry without the option spends a datagram and a
        /// stream, drops the record, and spends the last datagram and the last stream, which comes
        /// back in another case. The stream in the caller's case is withheld. So the address
        /// receives three of each, the bound of RFC 9520 section 3.1. With an allowance of its own
        /// the retry sent a fourth stream. Rewritten on 2026-10-30, when the option began to keep
        /// its record.
        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        async fn the_retry_without_the_option_spends_what_the_first_exchange_left() {
            use crate::scripted::{Act, Over, Scripted};
            let (root, _) =
                recording(|query| Some(referral(query, "co.uk", &[("ns.co.uk", Some(ip(2)))])))
                    .await;
            let (suffix, _) = recording(|query| {
                Some(referral(
                    query,
                    "example.co.uk",
                    &[("ns1.example.co.uk", Some(ip(3)))],
                ))
            })
            .await;
            // In the order the queries arrive: U1 with the option, truncated. T1, FORMERR, which
            // stands. Then the retry without the option: U2, truncated. T2, FORMERR. U3 without the
            // OPT record, truncated. T3, in another case. T4 in the caller's case is withheld.
            let zone = Scripted::serve(Box::new(|over, at, _| match (over, at) {
                (Over::Udp, _) => Act::Truncate,
                (Over::Tcp, 1 | 2) => Act::Code(Rcode::FORMERR),
                (Over::Tcp, 3) => Act::Flipped([203, 0, 113, 1]),
                (Over::Tcp, _) => Act::Answer([203, 0, 113, 1]),
            }))
            .await;
            let mut namespace =
                Namespace::new(&[(ip(1), &root), (ip(2), &suffix)], Limits::default());
            namespace.iteration.client = UpstreamClient::new()
                .with_timeout(Duration::from_millis(300))
                .with_case_randomisation(true);
            namespace
                .iteration
                .routes
                .push((IpAddr::V4(ip(3)), zone.address));

            let failed = walked(&namespace).await;

            assert!(
                matches!(failed, Err(IterationError::Unresolvable { .. })),
                "{failed:?}"
            );
            assert_eq!(zone.counts(), (3, 3), "datagrams and streams");
        }

        /// An exchange with the option that a server refused, whose retry without it the bound of
        /// the walk withholds, is still a step, with its code: the walk ends with its bound spent,
        /// and the path says what the server said. Break: let the error of the retry return
        /// before the step of the first exchange.
        #[tokio::test]
        async fn a_refusal_whose_retry_the_bound_withholds_is_a_step() {
            let (root, _) =
                recording(|query| Some(referral(query, "co.uk", &[("ns.co.uk", Some(ip(2)))])))
                    .await;
            let (suffix, _) = recording(|query| {
                Some(referral(
                    query,
                    "example.co.uk",
                    &[("ns1.example.co.uk", Some(ip(3)))],
                ))
            })
            .await;
            let (zone, _) = recording(|query| {
                let mut refused = reply(query, true);
                refused.set_rcode(Rcode::REFUSED);
                Some(refused)
            })
            .await;
            let namespace = Namespace::new(
                &[(ip(1), &root), (ip(2), &suffix), (ip(3), &zone)],
                Limits {
                    queries: 3,
                    ..Limits::default()
                },
            );
            let request = Request {
                client_subnet: Some(ClientSubnet::new(CLIENT.parse().unwrap(), 24)),
                ..Request::new(Question {
                    name: name("www.example.co.uk"),
                    qtype: RecordType::A,
                    qclass: Class::IN,
                })
            };
            let mut path = Path::new();
            let failed = namespace
                .iteration
                .resolve_traced(&request, Instant::now() + Duration::from_secs(3), &mut path)
                .await;
            assert!(
                matches!(failed, Err(IterationError::Spent(Bound::Queries))),
                "{failed:?}"
            );
            let last = path
                .steps()
                .last()
                .map(|step| (step.socket(), step.outcome));
            assert_eq!(last, Some((zone.socket, Outcome::Code(Rcode::REFUSED))));
        }

        /// Both exchanges of a question with the option spend from the bound of the walk. Here the
        /// bound is seven: the root and the suffix take two, the question with the option one, and
        /// the retry without it four of the five it wants. The sixth query to the zone is
        /// withheld, and the walk ends with its bound spent. The retry was reserved before the
        /// first exchange was charged, and the walk finished past its bound. Found by review.
        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        async fn the_retry_without_the_option_spends_the_bound_of_the_walk() {
            use crate::scripted::{Act, Over, Scripted};
            let (root, _) =
                recording(|query| Some(referral(query, "co.uk", &[("ns.co.uk", Some(ip(2)))])))
                    .await;
            let (suffix, _) = recording(|query| {
                Some(referral(
                    query,
                    "example.co.uk",
                    &[("ns1.example.co.uk", Some(ip(3)))],
                ))
            })
            .await;
            // U1 with the option, REFUSED. Then the retry: U2 truncated, T1 FORMERR, U3 truncated,
            // T2 in another case. T3 in the caller's case is the eighth query of the walk.
            let zone = Scripted::serve(Box::new(|over, at, _| match (over, at) {
                (Over::Udp, 1) => Act::Code(Rcode::REFUSED),
                (Over::Udp, _) => Act::Truncate,
                (Over::Tcp, 1) => Act::Code(Rcode::FORMERR),
                (Over::Tcp, 2) => Act::Flipped([203, 0, 113, 1]),
                (Over::Tcp, _) => Act::Answer([203, 0, 113, 1]),
            }))
            .await;
            let mut namespace = Namespace::new(
                &[(ip(1), &root), (ip(2), &suffix)],
                Limits {
                    queries: 7,
                    ..Limits::default()
                },
            );
            namespace.iteration.client = UpstreamClient::new()
                .with_timeout(Duration::from_millis(300))
                .with_case_randomisation(true);
            namespace
                .iteration
                .routes
                .push((IpAddr::V4(ip(3)), zone.address));

            let failed = walked(&namespace).await;

            assert!(
                matches!(failed, Err(IterationError::Spent(Bound::Queries))),
                "{failed:?}"
            );
            assert_eq!(zone.counts(), (3, 2), "five to the zone, and no sixth");
        }

        /// A request that carries no subnet sends none anywhere.
        #[tokio::test]
        async fn no_subnet_sends_none() {
            let (namespace, seen, _servers) = namespace(|query| Some(tailored(query, 0))).await;
            namespace
                .resolve("www.example.co.uk", RecordType::A)
                .await
                .unwrap();
            for at in seen {
                assert!(at.lock().unwrap().iter().all(Option::is_none));
            }
        }
    }

    mod hedge {
        use super::*;
        use std::sync::atomic::AtomicU64;
        use tokio::sync::Semaphore;

        const SLOW: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 66);
        const FAST: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 1);

        /// A root that refers `example.com` to `ns1` at `ip(6)` and `ns2` at `ip(3)`.
        async fn root() -> FakeServer {
            FakeServer::serve(Box::new(|query| {
                Some(referral(
                    query,
                    "example.com",
                    &[
                        ("ns1.example.com", Some(ip(6))),
                        ("ns2.example.com", Some(ip(3))),
                    ],
                ))
            }))
            .await
        }

        /// A server that answers `www.example.com` with `SLOW` after `delay` milliseconds, over
        /// UDP. Each reply waits in a task of its own, so the wait blocks nothing else. A table that
        /// slept blocked a thread of the runtime, and the walk's own timer fired late.
        async fn slow(delay: Arc<AtomicU64>) -> FakeServer {
            let socket = Arc::new(UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap());
            let address = socket.local_addr().unwrap();
            let queries = Arc::new(AtomicUsize::new(0));
            let counted = Arc::clone(&queries);
            let udp = tokio::spawn(async move {
                let mut buffer = vec![0u8; 4096];
                while let Ok((len, from)) = socket.recv_from(&mut buffer).await {
                    let Ok(query) = Message::parse(&buffer[..len]) else {
                        continue;
                    };
                    counted.fetch_add(1, Ordering::SeqCst);
                    let reply = answer(&query, vec![a("www.example.com", SLOW)]);
                    let mut wire = Vec::new();
                    reply.write(&mut wire).unwrap();
                    let wait = Duration::from_millis(delay.load(Ordering::SeqCst));
                    let socket = Arc::clone(&socket);
                    tokio::spawn(async move {
                        tokio::time::sleep(wait).await;
                        let _ = socket.send_to(&wire, from).await;
                    });
                }
            });
            FakeServer {
                socket: address,
                queries,
                tasks: [udp, tokio::spawn(async {})],
            }
        }

        async fn fast() -> FakeServer {
            FakeServer::serve(Box::new(|query| {
                Some(answer(query, vec![a("www.example.com", FAST)]))
            }))
            .await
        }

        /// How a server answers a query, where it answers at all.
        type Replying = fn(&Message<'_>) -> Option<Message<'static>>;

        /// A name server on loopback, over UDP alone, whose replies wait for the test. Each query
        /// that came gives one permit of `got`, and each permit that the test adds to `gate`
        /// sends one reply from its table. So the order of the replies is the order in which the
        /// test opens the gates, and no reply waits for a time of the clock. A server dropped
        /// closes its gate, and a reply still held then never leaves. It mirrors `Gated` of
        /// `iterate/tests/members.rs`, over UDP alone.
        struct Held {
            socket: SocketAddr,
            queries: Arc<AtomicUsize>,
            got: Arc<Semaphore>,
            gate: Arc<Semaphore>,
            task: tokio::task::JoinHandle<()>,
        }

        impl Held {
            async fn serve(table: Replying) -> Self {
                let socket = Arc::new(UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap());
                let address = socket.local_addr().unwrap();
                let queries = Arc::new(AtomicUsize::new(0));
                let (got, gate) = (Arc::new(Semaphore::new(0)), Arc::new(Semaphore::new(0)));
                let (counted, came, held) =
                    (Arc::clone(&queries), Arc::clone(&got), Arc::clone(&gate));
                let task = tokio::spawn(async move {
                    let mut buffer = vec![0u8; 4096];
                    while let Ok((len, from)) = socket.recv_from(&mut buffer).await {
                        let Ok(query) = Message::parse(&buffer[..len]) else {
                            continue;
                        };
                        // A reply that reaches this port, sent late to a client port of another
                        // test that the system then gave to this server, is no query.
                        if query.flags.kind() == dns_proto::MessageKind::Response {
                            continue;
                        }
                        counted.fetch_add(1, Ordering::SeqCst);
                        came.add_permits(1);
                        let Some(reply) = table(&query) else {
                            continue;
                        };
                        let mut wire = Vec::new();
                        reply.write(&mut wire).unwrap();
                        let (socket, held) = (Arc::clone(&socket), Arc::clone(&held));
                        tokio::spawn(async move {
                            // A gate that the test never opens holds its reply until the server
                            // drops and closes it, so this wait needs no deadline of its own.
                            if let Ok(permit) = held.acquire().await {
                                permit.forget();
                                let _ = socket.send_to(&wire, from).await;
                            }
                        });
                    }
                });
                Self {
                    socket: address,
                    queries,
                    got,
                    gate,
                    task,
                }
            }

            /// Let one reply go.
            fn open(&self) {
                self.gate.add_permits(1);
            }

            fn queries(&self) -> usize {
                self.queries.load(Ordering::SeqCst)
            }
        }

        impl Drop for Held {
            fn drop(&mut self) {
                self.task.abort();
                self.gate.close();
            }
        }

        /// How long a test waits for one event of a gated test, a query that came or an end that
        /// the walk saw, before it fails.
        const EVENT: Duration = Duration::from_secs(10);

        /// The wait of the client in the tests whose replies wait for gates. Only a test that has
        /// failed waits this long, because each reply leaves when the test opens its gate. It is
        /// well past [`EVENT`], so an event that never comes fails the test before a timeout of
        /// the client can end a member and stand in for that event.
        const LONG: Duration = Duration::from_secs(15);

        /// The deadline of a walk in those tests: past [`LONG`], so no deadline cuts a wait.
        const WALK: Duration = Duration::from_secs(25);

        /// One permit of `events`: a query that came, or an end that the walk saw. It waits
        /// [`EVENT`] at most and panics past that, so a test whose event never comes fails rather
        /// than hangs.
        async fn one(events: &Semaphore) {
            tokio::time::timeout(EVENT, events.acquire())
                .await
                .expect("an event that must come within 10 s")
                .unwrap()
                .forget();
        }

        /// `future`, which must end within 40 s, past [`WALK`], or the test fails rather than
        /// hangs.
        async fn within<F: std::future::Future>(future: F) -> F::Output {
            tokio::time::timeout(Duration::from_secs(40), future)
                .await
                .expect("the walk ends within 40 s")
        }

        /// A walk from `top` to `ns1` at `lead` and `ns2` at `second`, measured so that `ns1`
        /// leads and the hedge asks `ns2` after 30 ms, with a client that waits [`LONG`]. It
        /// answers a semaphore with one permit for each member of a hedge whose exchange ended,
        /// as the walk saw it.
        fn gated(
            top: &FakeServer,
            lead: SocketAddr,
            second: SocketAddr,
        ) -> (Namespace, Arc<Semaphore>) {
            let mut namespace = Namespace::new(&[(ip(1), top)], Limits::default());
            namespace
                .iteration
                .routes
                .extend([(IpAddr::V4(ip(6)), lead), (IpAddr::V4(ip(3)), second)]);
            namespace.iteration.client = UpstreamClient::new().with_timeout(LONG);
            let ends = Arc::new(Semaphore::new(0));
            namespace.iteration.member_ends = Some(Arc::clone(&ends));
            measured(&namespace);
            (namespace, ends)
        }

        /// `ns1` is the fastest by 10 milliseconds against 20, so it leads turn zero.
        fn measured(namespace: &Namespace) {
            let now = std::time::Instant::now();
            let health = &namespace.iteration.health;
            health.record(IpAddr::V4(ip(6)), Duration::from_millis(10), now);
            health.record(IpAddr::V4(ip(3)), Duration::from_millis(20), now);
        }

        fn address_in(reply: &Message<'_>) -> Option<Ipv4Addr> {
            reply.answers.iter().find_map(|record| match record.rdata {
                RData::A(address) => Some(address),
                _ => None,
            })
        }

        /// The lead takes far past three times its average, the second address answers, and the
        /// resolution ends with the second's answer and two queries spent. The slow one's records
        /// never reach the client, and it gets a sample for the time it made the walk wait.
        #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
        async fn a_slow_first_address_costs_a_second_query() {
            let root = root().await;
            // The second answers once it was asked, and the slow one only once the walk saw a
            // member of the hedge end after that. A hedge whose second half never starts fails at
            // the deadline of the second's query, before the lead's timeout could end a member.
            let slow =
                Held::serve(|query| Some(answer(query, vec![a("www.example.com", SLOW)]))).await;
            let fast = Held::serve(answering).await;
            let (namespace, ends) = gated(&root, slow.socket, fast.socket);

            let (reply, ()) = within(async {
                tokio::join!(
                    namespace.resolve_within("www.example.com", RecordType::A, WALK),
                    async {
                        one(&fast.got).await;
                        fast.open();
                        one(&ends).await;
                        slow.open();
                    }
                )
            })
            .await;

            assert_eq!(address_in(&reply.unwrap()), Some(FAST));
            assert_eq!((slow.queries(), fast.queries()), (1, 1));
            let sampled = namespace.iteration.health.latency(IpAddr::V4(ip(6)));
            assert!(
                sampled > Some(Duration::from_millis(10)),
                "the loser is measured: {sampled:?}"
            );
        }

        /// The steps of a traced walk of `www.example.com` to the zone `example.com`, as server,
        /// outcome and queries, in order, from a walk with `deadline` to run.
        async fn hedged_steps(
            namespace: &Namespace,
            deadline: Duration,
        ) -> Vec<(SocketAddr, Outcome, u32)> {
            let request = Request::new(Question {
                name: name("www.example.com"),
                qtype: RecordType::A,
                qclass: Class::IN,
            });
            let mut path = Path::new();
            let _ = namespace
                .iteration
                .resolve_traced(&request, Instant::now() + deadline, &mut path)
                .await;
            path.steps()
                .iter()
                .filter(|step| {
                    step.zone
                        .as_ref()
                        .is_some_and(|zone| zone.to_string() == "example.com.")
                })
                .map(|step| (step.socket(), step.outcome, step.queries))
                .collect()
        }

        /// Both halves of a hedge are steps, in the order they started. A slow lead that the
        /// second half beat is `lost`, with the query it sent, and the second is the answer. A
        /// lead that answers before a silent second is the answer, and the second, dropped while
        /// it waited, is `lost`. Breaks: record no step of the half that lost, or record it after
        /// the half that won whatever started first.
        #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
        async fn both_halves_of_a_hedge_are_steps_in_the_order_they_started() {
            // The lead's gate stays shut, so the second half is the one that answers.
            let top = root().await;
            let late = Held::serve(answering).await;
            let quick = fast().await;
            let (namespace, _) = gated(&top, late.socket, quick.socket);
            assert_eq!(
                within(hedged_steps(&namespace, WALK)).await,
                vec![
                    (late.socket, Outcome::Lost, 1),
                    (quick.socket, Outcome::Answer, 1)
                ]
            );

            // The lead answers once the silent second half has sent its query.
            let top = root().await;
            let lead = Held::serve(answering).await;
            let silent = Held::serve(|_| None).await;
            let (namespace, _) = gated(&top, lead.socket, silent.socket);
            let (steps, ()) = within(async {
                tokio::join!(hedged_steps(&namespace, WALK), async {
                    one(&silent.got).await;
                    lead.open();
                })
            })
            .await;
            assert_eq!(
                steps,
                vec![
                    (lead.socket, Outcome::Answer, 1),
                    (silent.socket, Outcome::Lost, 1)
                ]
            );
        }

        fn servfail(query: &Message<'_>) -> Option<Message<'static>> {
            let mut message = reply(query, false);
            message.set_rcode(Rcode::SERVFAIL);
            Some(message)
        }

        /// The answer of `example.com` with the first letter of the question's name turned to the
        /// other case. A query in a random case reads it as a reply in another case whatever case
        /// it went out in. A reply in lower case matched a query that went out in lower case, one
        /// in 8192, and that query read it as the answer (landing b47).
        fn flipped(query: &Message<'_>) -> Option<Message<'static>> {
            let mut message = answer(query, vec![a("www.example.com", FAST)]);
            message.questions[0].name = turned(&message.questions[0].name);
            Some(message)
        }

        /// `name` with its first letter turned to the other case, which is never the case of
        /// `name`, whatever case that is. `mod case` writes its server that rewrites the case
        /// with it too. It mirrors `Act::Flipped` of `scripted.rs`, which turns the first letter
        /// of the question in the bytes of a reply.
        pub(super) fn turned(name: &Name<'_>) -> Name<'static> {
            let mut text = name.to_string().into_bytes();
            if let Some(letter) = text.iter_mut().find(|byte| byte.is_ascii_alphabetic()) {
                *letter ^= 0x20;
            }
            super::name(&String::from_utf8(text).unwrap())
        }

        fn answering(query: &Message<'_>) -> Option<Message<'static>> {
            Some(answer(query, vec![a("www.example.com", FAST)]))
        }

        /// The reply of `flipped` is the name of its query in another case, a query in lower case
        /// included, which a reply in lower case matched (landing b47). Break: lower the name.
        #[test]
        fn a_flipped_reply_is_in_another_case_than_its_query() {
            for text in ["www.example.com", "wWw.ExAmPlE.cOm", "WWW.EXAMPLE.COM"] {
                let query = Message::query(
                    7,
                    Opcode::QUERY,
                    Question {
                        name: name(text),
                        qtype: RecordType::A,
                        qclass: Class::IN,
                    },
                );
                let turned = flipped(&query).unwrap().questions[0].name.clone();
                assert_eq!(turned, query.questions[0].name, "{text}");
                assert!(!turned.eq_exact(&query.questions[0].name), "{text}");
            }
        }

        /// A half dropped while it waited counts the queries that left, and not one it took and
        /// had not sent: a datagram that left, and a stream after it whose connection was still
        /// opening, give one query over UDP, both in its step and in the charge of its address.
        /// Break: count what its sends took, and the step reads TCP with two queries.
        #[test]
        fn a_dropped_half_counts_only_the_queries_that_left() {
            let namespace = Namespace::new(&[], Limits::default());
            let mut walk = Walk::new(Limits::default()).tracing(Path::new());
            let request = Request::new(Question {
                name: name("www.example.com"),
                qtype: RecordType::A,
                qclass: Class::IN,
            });
            let zone = name("example.com");
            let sent = Outgoing {
                asking: &request,
                asked: Asked {
                    name: &request.question.name,
                    qtype: RecordType::A,
                    zone: &zone,
                    query: Query::Whole,
                },
                query: Query::Whole,
                on_mismatch: OnMismatch::MoveOn,
                deadline: Instant::now() + Duration::from_secs(1),
            };
            let sends = Sends::within(Allowance::FULL);
            let mut datagram = sends
                .take(UpstreamProtocol::Udp, BoundStep::Initial)
                .unwrap();
            datagram.mark_sent();
            datagram.done();
            let stream = sends
                .take(UpstreamProtocol::Tcp, BoundStep::Initial)
                .unwrap();
            let socket = SocketAddr::from((Ipv4Addr::LOCALHOST, 53));
            let loser = Loser {
                address: IpAddr::V4(ip(3)),
                socket,
                sends: &sends,
                elapsed: Duration::from_millis(5),
                cut: false,
            };
            let lost = namespace
                .iteration
                .lose(&mut walk, &sent, loser, None, None);
            drop(stream);
            let (step, outcome) = lost.step.expect("a datagram left");
            assert_eq!(
                (step.protocol, step.queries, outcome),
                (UpstreamProtocol::Udp, 1, Outcome::Lost)
            );
            let left = walk.allowance(socket, &request.question);
            assert_eq!(
                left.left(UpstreamProtocol::Tcp),
                Allowance::FULL.left(UpstreamProtocol::Tcp)
            );
        }

        /// A lead that finished with a reply the walk did not read, a SERVFAIL before the second
        /// half answered, is `lost`. A lead that finished with a reply in another case is that
        /// error's word, `unusable`. Each lead replies once the second half has sent its query,
        /// and the second answers once the walk saw the lead end. Breaks: record a finished half
        /// by its reply's code, or every finished half as `lost`.
        #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
        async fn a_lead_that_finished_unread_is_lost_and_one_that_failed_is_its_error() {
            let cases: [(Replying, Outcome); 2] =
                [(servfail, Outcome::Lost), (flipped, Outcome::Unusable)];
            for (lead_reply, outcome) in cases {
                let top = root().await;
                let lead = Held::serve(lead_reply).await;
                let second = Held::serve(answering).await;
                let (mut namespace, ends) = gated(&top, lead.socket, second.socket);
                namespace.iteration.client = UpstreamClient::new()
                    .with_timeout(LONG)
                    .with_case_randomisation(true);
                let (steps, ()) = within(async {
                    tokio::join!(hedged_steps(&namespace, WALK), async {
                        one(&second.got).await;
                        lead.open();
                        one(&ends).await;
                        second.open();
                    })
                })
                .await;
                assert_eq!(
                    steps,
                    vec![
                        (lead.socket, outcome, 1),
                        (second.socket, Outcome::Answer, 1)
                    ],
                    "{outcome:?}"
                );
            }
        }

        /// A lead that said nothing useful, where the second half found no socket, ends the walk
        /// with this server's limit, and the lead is still a step with its code. The lead replies
        /// once the walk saw the second half end. Break: return the limit from the race before
        /// the lead is recorded.
        #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
        async fn a_lead_beside_a_half_with_no_socket_is_a_step() {
            let top = root().await;
            let lead = Held::serve(servfail).await;
            let second = fast().await;
            let (mut namespace, ends) = gated(&top, lead.socket, second.socket);
            namespace.iteration.client = UpstreamClient::new()
                .with_timeout(LONG)
                .with_budget(crate::SocketBudget::new(1));
            let request = Request::new(Question {
                name: name("www.example.com"),
                qtype: RecordType::A,
                qclass: Class::IN,
            });
            let mut path = Path::new();
            let (failed, ()) = within(async {
                tokio::join!(
                    namespace
                        .iteration
                        .resolve_traced(&request, Instant::now() + WALK, &mut path),
                    async {
                        one(&ends).await;
                        lead.open();
                    }
                )
            })
            .await;
            assert!(
                matches!(failed, Err(IterationError::NoSocketsLeft { .. })),
                "{failed:?}"
            );
            assert_eq!(second.queries(), 0, "the second half had no socket");
            let zone: Vec<_> = path
                .steps()
                .iter()
                .filter(|step| {
                    step.zone
                        .as_ref()
                        .is_some_and(|zone| zone.to_string() == "example.com.")
                })
                .map(|step| (step.socket(), step.outcome, step.queries))
                .collect();
            assert_eq!(zone, vec![(lead.socket, Outcome::Code(Rcode::SERVFAIL), 1)]);
        }

        /// Where both halves stay silent, the half the walk reads and the half that finished
        /// beside it are each a timeout, the lead first. A half that finished with an error is
        /// that error, not `lost`. Break: record a finished half as `lost` whatever it ended in.
        #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
        async fn a_half_that_finished_with_an_error_is_that_error() {
            let root = root().await;
            let first = FakeServer::serve(Box::new(|_| None)).await;
            let second = FakeServer::serve(Box::new(|_| None)).await;
            let namespace = Namespace::new(
                &[(ip(1), &root), (ip(6), &first), (ip(3), &second)],
                Limits::default(),
            );
            measured(&namespace);
            assert_eq!(
                hedged_steps(&namespace, Duration::from_secs(3)).await,
                vec![
                    (first.socket, Outcome::Timeout, 1),
                    (second.socket, Outcome::Timeout, 1)
                ]
            );
        }

        /// A lead inside its average costs one query, which is the ordinary path.
        #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
        async fn a_first_address_inside_its_average_costs_one_query() {
            let root = root().await;
            let slow = slow(Arc::new(AtomicU64::new(0))).await;
            let fast = fast().await;
            let namespace = Namespace::new(
                &[(ip(1), &root), (ip(6), &slow), (ip(3), &fast)],
                Limits::default(),
            );
            namespace.iteration.health.record(
                IpAddr::V4(ip(6)),
                Duration::from_millis(100),
                std::time::Instant::now(),
            );
            namespace.iteration.health.record(
                IpAddr::V4(ip(3)),
                Duration::from_millis(200),
                std::time::Instant::now(),
            );

            let reply = namespace
                .resolve("www.example.com", RecordType::A)
                .await
                .unwrap();

            assert_eq!(address_in(&reply), Some(SLOW));
            assert_eq!(fast.queries(), 0);
        }

        /// An address with no sample never hedges, because there is no average to be three times.
        #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
        async fn an_address_with_no_sample_never_hedges() {
            let root = root().await;
            let slow = slow(Arc::new(AtomicU64::new(150))).await;
            let fast = fast().await;
            let namespace = Namespace::new(
                &[(ip(1), &root), (ip(6), &slow), (ip(3), &fast)],
                Limits::default(),
            );

            let reply = namespace
                .resolve("www.example.com", RecordType::A)
                .await
                .unwrap();

            assert_eq!(address_in(&reply), Some(SLOW));
            assert_eq!(fast.queries(), 0);
        }

        /// `hedge = false` sends one query at a time.
        #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
        async fn a_walk_without_the_hedge_sends_one() {
            let root = root().await;
            let slow = slow(Arc::new(AtomicU64::new(150))).await;
            let fast = fast().await;
            let mut namespace = Namespace::new(
                &[(ip(1), &root), (ip(6), &slow), (ip(3), &fast)],
                Limits::default(),
            );
            namespace.iteration = namespace.iteration.clone().with_hedge(false);
            measured(&namespace);

            let reply = namespace
                .resolve("www.example.com", RecordType::A)
                .await
                .unwrap();

            assert_eq!(address_in(&reply), Some(SLOW));
            assert_eq!(fast.queries(), 0);
        }

        /// The hedge asks the budget before the first send. With room for one query and not two,
        /// the lead goes out alone.
        #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
        async fn the_hedge_asks_the_budget() {
            let root = root().await;
            let slow = slow(Arc::new(AtomicU64::new(150))).await;
            let fast = fast().await;
            // The root costs one query of two, and a hedge needs two more.
            let limits = Limits {
                queries: 2,
                ..Limits::default()
            };
            let namespace =
                Namespace::new(&[(ip(1), &root), (ip(6), &slow), (ip(3), &fast)], limits);
            measured(&namespace);

            let reply = namespace
                .resolve("www.example.com", RecordType::A)
                .await
                .unwrap();

            assert_eq!(address_in(&reply), Some(SLOW));
            assert_eq!(fast.queries(), 0);
        }

        /// Where both halves of a hedge stay silent, the zone is silent, and it is remembered as
        /// failing. The first version booked the loser as never asked, so the zone was not.
        /// Found by review.
        #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
        async fn a_hedge_where_both_stay_silent_fails_the_zone() {
            let root = root().await;
            let first = FakeServer::serve(Box::new(|_| None)).await;
            let second = FakeServer::serve(Box::new(|_| None)).await;
            let namespace = Namespace::new(
                &[(ip(1), &root), (ip(6), &first), (ip(3), &second)],
                Limits::default(),
            );
            measured(&namespace);

            let error = namespace
                .resolve("www.example.com", RecordType::A)
                .await
                .unwrap_err();

            assert!(error.is_network(), "{error:?}");
            assert_eq!((first.queries(), second.queries()), (1, 1));
            assert!(
                namespace
                    .iteration
                    .delegations
                    .failing(&name("example.com"), std::time::Instant::now())
            );
        }

        /// Two NS names that share one address never make a hedge to that address. Found by
        /// review.
        #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
        async fn a_shared_address_is_not_its_own_hedge() {
            let root = FakeServer::serve(Box::new(|query| {
                Some(referral(
                    query,
                    "example.com",
                    &[
                        ("ns1.example.com", Some(ip(6))),
                        ("ns2.example.com", Some(ip(6))),
                    ],
                ))
            }))
            .await;
            let slow = slow(Arc::new(AtomicU64::new(150))).await;
            let namespace = Namespace::new(&[(ip(1), &root), (ip(6), &slow)], Limits::default());
            measured(&namespace);

            let reply = namespace
                .resolve("www.example.com", RecordType::A)
                .await
                .unwrap();

            assert_eq!(address_in(&reply), Some(SLOW));
            assert_eq!(slow.queries(), 1);
        }

        /// A SERVFAIL from the faster address does not win. The walk waits for the slow one, and
        /// its answer is what the client gets. The slow one answers once the walk saw the SERVFAIL.
        #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
        async fn a_servfail_from_the_faster_address_does_not_win() {
            let root = root().await;
            let slow =
                Held::serve(|query| Some(answer(query, vec![a("www.example.com", SLOW)]))).await;
            let failing = FakeServer::serve(Box::new(servfail)).await;
            let (namespace, ends) = gated(&root, slow.socket, failing.socket);

            let (reply, ()) = within(async {
                tokio::join!(
                    namespace.resolve_within("www.example.com", RecordType::A, WALK),
                    async {
                        one(&ends).await;
                        slow.open();
                    }
                )
            })
            .await;

            assert_eq!(address_in(&reply.unwrap()), Some(SLOW));
            assert_eq!((slow.queries(), failing.queries()), (1, 1));
        }
    }

    mod case {
        use super::*;

        /// A walk whose client writes every name in a random case.
        fn randomising(namespace: Namespace) -> Namespace {
            let mut iteration = namespace.iteration;
            iteration.client = UpstreamClient::new()
                .with_timeout(Duration::from_millis(300))
                .with_case_randomisation(true);
            Namespace { iteration }
        }

        /// A server that does not copy the case: it answers with the first letter of the
        /// question's name turned to the other case. So a query in a random case always reads its
        /// reply as one in another case, and a query in the caller's case, which is not checked,
        /// takes it. A server that lowered the name stood here before, and a query drawn all in
        /// lower case, one in 8192, took its reply as the answer.
        fn turning(query: &Message<'_>) -> Option<Message<'static>> {
            let mut message = answer(
                query,
                vec![a("www.example.com", Ipv4Addr::new(203, 0, 113, 1))],
            );
            message.questions[0].name = super::hedge::turned(&message.questions[0].name);
            Some(message)
        }

        /// Every query carries a random case, the reply copies it, and the answer comes back in
        /// the case the caller asked in.
        #[tokio::test]
        async fn a_randomised_query_resolves_in_the_callers_case() {
            let (root, com) = root_and_com().await;
            let example = example_com().await;
            let namespace = randomising(Namespace::new(
                &[(ip(1), &root), (ip(2), &com), (ip(3), &example)],
                Limits::default(),
            ));

            let reply = namespace
                .resolve("www.example.com", RecordType::A)
                .await
                .unwrap();

            assert_eq!(reply.rcode(), Rcode::NOERROR);
            assert!(reply.answers[0].name.eq_exact(&name("www.example.com")));
        }

        /// A server that rewrites the case of the question is not believed, and the next server
        /// answers.
        #[tokio::test]
        async fn a_server_that_rewrites_the_case_is_passed_over() {
            let root = FakeServer::serve(Box::new(|query| {
                Some(referral(
                    query,
                    "example.com",
                    &[
                        ("ns1.example.com", Some(ip(6))),
                        ("ns2.example.com", Some(ip(3))),
                    ],
                ))
            }))
            .await;
            let rewriting = FakeServer::serve(Box::new(turning)).await;
            let example = example_com().await;
            let namespace = randomising(Namespace::new(
                &[(ip(1), &root), (ip(6), &rewriting), (ip(3), &example)],
                Limits::default(),
            ));

            let reply = namespace
                .resolve("www.example.com", RecordType::A)
                .await
                .unwrap();

            assert_eq!(reply.rcode(), Rcode::NOERROR);
            assert_eq!(
                rewriting.queries(),
                1,
                "one datagram, and the next server was asked"
            );
        }

        /// A zone with one server that rewrites the case costs three queries: randomised over UDP,
        /// randomised over TCP, and then in the caller's case. The TCP mismatch marks the server,
        /// so the next walk asks it in the caller's case at once.
        #[tokio::test]
        async fn a_lone_server_that_rewrites_the_case_costs_three_queries_once() {
            let root = FakeServer::serve(Box::new(|query| {
                Some(referral(
                    query,
                    "example.com",
                    &[("ns1.example.com", Some(ip(6)))],
                ))
            }))
            .await;
            let rewriting = FakeServer::serve(Box::new(turning)).await;
            let namespace = randomising(Namespace::new(
                &[(ip(1), &root), (ip(6), &rewriting)],
                Limits::default(),
            ));

            let reply = namespace
                .resolve("www.example.com", RecordType::A)
                .await
                .unwrap();
            assert_eq!(reply.rcode(), Rcode::NOERROR);
            assert_eq!(rewriting.queries(), 3);

            let again = namespace
                .resolve("www.example.com", RecordType::A)
                .await
                .unwrap();
            assert_eq!(again.rcode(), Rcode::NOERROR);
            assert_eq!(
                rewriting.queries(),
                4,
                "marked, so one query in the caller's case"
            );
        }

        /// A server that rewrites the case is measured as a silent one. It otherwise stayed
        /// without a sample, and a server without one leads every choice, so every resolution
        /// paid for its reply. Found by review.
        ///
        /// The hedge is off, so every query the rewriting server hears is one where it led. With
        /// the hedge on, a reply from the measured server that took three times its loopback
        /// average, a few milliseconds, sent the same question to the next server in the order,
        /// which is the rewriting one. That is the hedge doing its job, and it failed this test
        /// about one run in ten.
        #[tokio::test]
        async fn a_server_that_rewrites_the_case_stops_leading() {
            let root = FakeServer::serve(Box::new(|query| {
                Some(referral(
                    query,
                    "example.com",
                    &[
                        ("ns1.example.com", Some(ip(6))),
                        ("ns2.example.com", Some(ip(3))),
                    ],
                ))
            }))
            .await;
            let rewriting = FakeServer::serve(Box::new(turning)).await;
            let example = example_com().await;
            let mut namespace = randomising(Namespace::new(
                &[(ip(1), &root), (ip(6), &rewriting), (ip(3), &example)],
                Limits::default(),
            ));
            namespace.iteration = namespace.iteration.clone().with_hedge(false);

            for _ in 0..5 {
                namespace
                    .resolve("www.example.com", RecordType::A)
                    .await
                    .unwrap();
            }

            assert_eq!(
                rewriting.queries(),
                1,
                "asked on the first turn, and never led again"
            );
            assert!(
                namespace.iteration.health.latency(IpAddr::V4(ip(6)))
                    > namespace.iteration.health.latency(IpAddr::V4(ip(3))),
                "the rewriting server is measured behind the one that answers"
            );
        }

        /// A zone whose only reachable server rewrites the case still resolves. The walk moves on
        /// from it, the other server stays silent, and then the rewriting server gets the whole
        /// sequence. Found by review: the first version escalated only on the last server listed,
        /// so a silent last server left the zone unresolvable.
        #[tokio::test]
        async fn a_rewriting_server_is_escalated_when_no_other_answers() {
            let root = FakeServer::serve(Box::new(|query| {
                Some(referral(
                    query,
                    "example.com",
                    &[
                        ("ns1.example.com", Some(ip(6))),
                        ("ns2.example.com", Some(ip(7))),
                    ],
                ))
            }))
            .await;
            let rewriting = FakeServer::serve(Box::new(turning)).await;
            let dead = FakeServer::serve(Box::new(|_| None)).await;
            let namespace = randomising(Namespace::new(
                &[(ip(1), &root), (ip(6), &rewriting), (ip(7), &dead)],
                Limits::default(),
            ));

            let reply = namespace
                .resolve("www.example.com", RecordType::A)
                .await
                .unwrap();

            assert_eq!(reply.rcode(), Rcode::NOERROR);
            assert_eq!(dead.queries(), 1);
            assert_eq!(
                rewriting.queries(),
                3,
                "one datagram in the loop, then a stream, and then the caller's case"
            );
        }

        /// The case escalation is one step over TCP with its two queries, after the datagram that
        /// came back in another case and the server that stayed silent. Break: record no step of
        /// the escalation.
        #[tokio::test]
        async fn the_case_escalation_is_one_step_over_tcp() {
            let root = FakeServer::serve(Box::new(|query| {
                Some(referral(
                    query,
                    "example.com",
                    &[
                        ("ns1.example.com", Some(ip(6))),
                        ("ns2.example.com", Some(ip(7))),
                    ],
                ))
            }))
            .await;
            let rewriting = FakeServer::serve(Box::new(turning)).await;
            let dead = FakeServer::serve(Box::new(|_| None)).await;
            let namespace = randomising(Namespace::new(
                &[(ip(1), &root), (ip(6), &rewriting), (ip(7), &dead)],
                Limits::default(),
            ));
            let request = Request::new(Question {
                name: name("www.example.com"),
                qtype: RecordType::A,
                qclass: Class::IN,
            });
            let mut path = Path::new();
            let walked = namespace
                .iteration
                .resolve_traced(&request, Instant::now() + Duration::from_secs(3), &mut path)
                .await;
            assert_eq!(walked.unwrap().reply.rcode(), Rcode::NOERROR);
            let zone: Vec<_> = path
                .steps()
                .iter()
                .filter(|step| {
                    step.zone
                        .as_ref()
                        .is_some_and(|zone| zone.to_string() == "example.com.")
                })
                .map(|step| (step.socket(), step.protocol, step.outcome, step.queries))
                .collect();
            assert_eq!(zone.len(), 3, "{zone:?}");
            assert_eq!(
                zone.last(),
                Some(&(rewriting.socket, UpstreamProtocol::Tcp, Outcome::Answer, 2))
            );
            assert!(zone.contains(&(
                rewriting.socket,
                UpstreamProtocol::Udp,
                Outcome::Unusable,
                1
            )));
            assert!(zone.contains(&(dead.socket, UpstreamProtocol::Udp, Outcome::Timeout, 1)));
        }

        /// A lone server that refuses the OPT record and rewrites the case still resolves. The
        /// retry without the OPT record mismatches, and the sequence runs without it: four
        /// queries. Found by review: the first version never took such a server to TCP, so it was
        /// never marked and failed every time.
        #[tokio::test]
        async fn a_server_without_edns_that_rewrites_the_case_resolves() {
            let root = FakeServer::serve(Box::new(|query| {
                Some(referral(
                    query,
                    "example.com",
                    &[("ns1.example.com", Some(ip(6)))],
                ))
            }))
            .await;
            let old = FakeServer::serve(Box::new(|query| match query.edns.is_some() {
                true => {
                    let mut reply = Message::response_to(query, 512).into_owned();
                    reply.edns = None;
                    reply.set_rcode(Rcode::FORMERR);
                    Some(reply)
                }
                false => turning(query),
            }))
            .await;
            let namespace = randomising(Namespace::new(
                &[(ip(1), &root), (ip(6), &old)],
                Limits::default(),
            ));

            let reply = namespace
                .resolve("www.example.com", RecordType::A)
                .await
                .unwrap();

            assert_eq!(reply.rcode(), Rcode::NOERROR);
            assert_eq!(old.queries(), 4);
        }

        /// Every reply in another case counts against the refused-reply bound, so a zone of
        /// servers that all rewrite the case cannot spend the whole query budget. Found by review.
        #[tokio::test]
        async fn a_mismatch_counts_as_a_refused_reply() {
            let root = FakeServer::serve(Box::new(|query| {
                Some(referral(
                    query,
                    "example.com",
                    &[
                        ("ns1.example.com", Some(ip(6))),
                        ("ns2.example.com", Some(ip(7))),
                    ],
                ))
            }))
            .await;
            let first = FakeServer::serve(Box::new(turning)).await;
            let second = FakeServer::serve(Box::new(turning)).await;
            let limits = Limits {
                refused: 1,
                ..Limits::default()
            };
            let namespace = randomising(Namespace::new(
                &[(ip(1), &root), (ip(6), &first), (ip(7), &second)],
                limits,
            ));

            let error = namespace
                .resolve("www.example.com", RecordType::A)
                .await
                .unwrap_err();

            assert!(
                matches!(error, IterationError::Spent(Bound::Refused)),
                "{error:?}"
            );
        }

        /// A server that answers nothing keeps its randomisation. A timeout is not a mismatch.
        #[tokio::test]
        async fn a_timeout_never_costs_the_case() {
            let root = FakeServer::serve(Box::new(|query| {
                Some(referral(
                    query,
                    "example.com",
                    &[("ns1.example.com", Some(ip(6)))],
                ))
            }))
            .await;
            let dead = FakeServer::serve(Box::new(|_| None)).await;
            let namespace = randomising(Namespace::new(
                &[(ip(1), &root), (ip(6), &dead)],
                Limits::default(),
            ));

            let error = namespace
                .resolve("www.example.com", RecordType::A)
                .await
                .unwrap_err();

            assert!(error.is_network(), "{error:?}");
            assert_eq!(
                dead.queries(),
                1,
                "one datagram, and no stream or retry for the case"
            );
        }
    }

    /// The walk of a stub zone (`crate::stub`).
    mod stub_walk {
        use super::*;
        use crate::stub::{StartError, StubStart, StubWalk};

        /// `dc1.corp.example` at `ip(53)`, the server of the stub of these tests.
        fn dc1_start() -> StubStart {
            StubStart::new(
                name("corp.example"),
                vec![(name("dc1.corp.example"), vec![IpAddr::V4(ip(53))])],
            )
            .expect("a start")
        }

        /// The walk of the stub `corp.example` from `dc1_start`, over the routes of `routes`.
        fn stub_walk(routes: &[(Ipv4Addr, &FakeServer)]) -> (StubWalk, Namespace) {
            let namespace = Namespace::new(routes, Limits::default());
            (
                StubWalk::new(&namespace.iteration, dc1_start(), None).expect("a walk"),
                namespace,
            )
        }

        fn request(qname: &str) -> Request<'static> {
            Request::new(Question {
                name: name(qname),
                qtype: RecordType::A,
                qclass: Class::IN,
            })
        }

        fn deadline() -> Instant {
            Instant::now() + Duration::from_secs(5)
        }

        fn cname(owner: &str, target: &str) -> Record<'static> {
            Record::new(name(owner), Class::IN, ttl(300), RData::Cname(name(target)))
        }

        /// A name below the stub is asked of its server, and its answer comes back. The public store
        /// learns nothing of the stub, and the root is never asked.
        #[tokio::test]
        async fn a_walk_starts_at_the_servers_of_the_stub() {
            let root = FakeServer::serve(Box::new(|_| None)).await;
            let dc1 = FakeServer::serve(Box::new(|query| {
                Some(answer(query, vec![a("www.corp.example", ip(80))]))
            }))
            .await;
            let (walk, namespace) = stub_walk(&[(ip(1), &root), (ip(53), &dc1)]);
            let walked = walk
                .resolve(&request("www.corp.example"), deadline())
                .await
                .unwrap();
            assert_eq!(walked.reply.answers, vec![a("www.corp.example", ip(80))]);
            assert_eq!((dc1.queries(), root.queries()), (1, 0));
            let now = std::time::Instant::now();
            let public = namespace.iteration.delegations();
            let held = public.closest(&name("www.corp.example"), RecordType::A, now);
            assert!(
                held.is_some_and(|zone| zone.apex().is_root()),
                "the public store"
            );
        }

        /// A cut below the stub is followed, and kept in the store of the route alone.
        #[tokio::test]
        async fn a_cut_below_the_stub_stays_in_its_store() {
            let dc1 = FakeServer::serve(Box::new(|query| {
                Some(referral(
                    query,
                    "lab.corp.example",
                    &[("ns.lab.corp.example", Some(ip(54)))],
                ))
            }))
            .await;
            let lab = FakeServer::serve(Box::new(|query| {
                Some(answer(query, vec![a("host.lab.corp.example", ip(81))]))
            }))
            .await;
            let (walk, namespace) = stub_walk(&[(ip(53), &dc1), (ip(54), &lab)]);
            let walked = walk
                .resolve(&request("host.lab.corp.example"), deadline())
                .await
                .unwrap();
            assert_eq!(
                walked.reply.answers,
                vec![a("host.lab.corp.example", ip(81))]
            );
            let now = std::time::Instant::now();
            let apex_of = |store: &Delegations| {
                store
                    .closest(&name("host.lab.corp.example"), RecordType::A, now)
                    .map(|zone| zone.apex().clone())
            };
            assert_eq!(apex_of(walk.delegations()), Some(name("lab.corp.example")));
            assert_eq!(
                apex_of(namespace.iteration.delegations()),
                Some(Name::root())
            );
        }

        /// A name outside the stub ends at once with `OutsideStub` for the stub's apex, and no server
        /// is asked.
        #[tokio::test]
        async fn a_name_outside_the_stub_is_not_walked() {
            let root = FakeServer::serve(Box::new(|_| None)).await;
            let dc1 = FakeServer::serve(Box::new(|query| {
                Some(answer(query, vec![a("www.corp.example", ip(80))]))
            }))
            .await;
            let (walk, _) = stub_walk(&[(ip(1), &root), (ip(53), &dc1)]);
            let refused = walk.resolve(&request("www.example.org"), deadline()).await;
            assert!(
                matches!(&refused, Err(IterationError::OutsideStub { apex }) if apex.eq_exact(&name("corp.example"))),
                "{refused:?}"
            );
            assert_eq!((dc1.queries(), root.queries()), (0, 0));
            assert!(
                !IterationError::OutsideStub {
                    apex: name("corp.example")
                }
                .is_network()
            );
        }

        /// Past the expire of its learned servers, the walk of a stub asks none of them, and a
        /// probe gets no reply. A walk that was under way when the expire passed ends in the
        /// refusal too, so what it brought back answers nobody.
        #[tokio::test]
        async fn a_walk_past_the_expire_of_its_servers_asks_nobody() {
            let dc1 = FakeServer::serve(Box::new(|query| {
                let (qname, _) = asked(query);
                if qname == "slow.corp.example" {
                    std::thread::sleep(Duration::from_millis(200));
                }
                Some(answer(query, vec![a(&qname, ip(80))]))
            }))
            .await;
            let (walk, _) = stub_walk(&[(ip(53), &dc1)]);
            let now = std::time::SystemTime::now();
            let gone = walk
                .clone()
                .with_expires(Some(now - Duration::from_secs(1)));
            let refused = gone.resolve(&request("www.corp.example"), deadline()).await;
            let apex = name("corp.example");
            assert!(
                matches!(&refused, Err(IterationError::StubExpired { apex: at }) if *at == apex),
                "{refused:?}"
            );
            assert!(!refused.unwrap_err().is_network());
            let probed = gone.probe(&name("www.corp.example"), deadline()).await;
            assert!(
                matches!(&probed, Err(IterationError::StubExpired { apex: at }) if *at == apex),
                "{probed:?}"
            );
            assert_eq!(dc1.queries(), 0);
            let soon = walk
                .clone()
                .with_expires(Some(now + Duration::from_millis(100)));
            let late = soon
                .resolve(&request("slow.corp.example"), deadline())
                .await;
            assert!(
                matches!(&late, Err(IterationError::StubExpired { .. })),
                "{late:?}"
            );
            assert_eq!(dc1.queries(), 1, "the walk was under way");
            let fresh = walk.with_expires(Some(now + Duration::from_secs(3600)));
            assert!(
                fresh
                    .resolve(&request("www.corp.example"), deadline())
                    .await
                    .is_ok()
            );
        }

        /// The start is pinned: the NS set that a server of the stub gives at the apex, in an answer
        /// to the question of the NS set, or beside an answer, never replaces it. The next names
        /// still go to `dc1`. Review found the start an ordinary delegation that such a set replaced.
        #[tokio::test]
        async fn the_start_is_pinned() {
            let dc9 = FakeServer::serve(Box::new(|query| Some(answer(query, Vec::new())))).await;
            let dc1 = FakeServer::serve(Box::new(|query| {
                let (qname, qtype) = asked(query);
                let mut message = match qtype {
                    RecordType::NS => answer(query, vec![ns("corp.example", "dc9.corp.example")]),
                    _ => {
                        let mut message = answer(query, vec![a(&qname, ip(80))]);
                        message
                            .authorities
                            .push(ns("corp.example", "dc9.corp.example"));
                        message
                    }
                };
                message.additionals.push(a("dc9.corp.example", ip(59)));
                Some(message)
            }))
            .await;
            let (walk, _) = stub_walk(&[(ip(53), &dc1), (ip(59), &dc9)]);
            let mut servers = request("corp.example");
            servers.question.qtype = RecordType::NS;
            walk.resolve(&servers, deadline()).await.unwrap();
            for qname in ["www.corp.example", "www2.corp.example", "www3.corp.example"] {
                let walked = walk.resolve(&request(qname), deadline()).await.unwrap();
                assert_eq!(walked.reply.answers, vec![a(qname, ip(80))]);
            }
            assert_eq!((dc1.queries(), dc9.queries()), (4, 0));
            let now = std::time::Instant::now();
            let held = walk
                .delegations()
                .closest(&name("corp.example"), RecordType::A, now)
                .expect("the start");
            let names: Vec<&Name<'static>> = held.server_names().collect();
            assert_eq!(names, vec![&name("dc1.corp.example")]);
        }

        /// A store that loses the start in the middle of a walk does not end it. Here the server of
        /// a cut inside the stub flushes the store and answers with an alias to another name of the
        /// stub, above the cut. The restart reads the start itself, and its server answers. Review
        /// found the restart ending outside the stub.
        #[tokio::test]
        async fn a_lost_start_is_read_from_the_start_itself() {
            let dc1 = FakeServer::serve(Box::new(|query| {
                let (qname, _) = asked(query);
                Some(match qname.as_str() {
                    "y.corp.example" => answer(query, vec![a("y.corp.example", ip(82))]),
                    _ => referral(
                        query,
                        "lab.corp.example",
                        &[("ns.lab.corp.example", Some(ip(54)))],
                    ),
                })
            }))
            .await;
            let store: Arc<std::sync::OnceLock<Arc<Delegations>>> = Arc::default();
            let flushed = Arc::clone(&store);
            let lab = FakeServer::serve(Box::new(move |query| {
                if let Some(store) = flushed.get() {
                    store.flush(&tadoru_core::cached::Flush::All);
                }
                Some(answer(
                    query,
                    vec![cname("host.lab.corp.example", "y.corp.example")],
                ))
            }))
            .await;
            let (walk, _) = stub_walk(&[(ip(53), &dc1), (ip(54), &lab)]);
            store.set(Arc::clone(walk.delegations())).unwrap();
            let walked = walk
                .resolve(&request("host.lab.corp.example"), deadline())
                .await
                .unwrap();
            assert_eq!(
                walked.reply.answers,
                vec![
                    cname("host.lab.corp.example", "y.corp.example"),
                    a("y.corp.example", ip(82))
                ]
            );
        }

        /// The walk of a stub sends no DO bit and may drop the OPT record for a server that does
        /// not know EDNS, even where the walk it was made from validates. Review found the DO bit of
        /// the base walk kept.
        #[tokio::test]
        async fn the_walk_of_a_stub_asks_without_dnssec() {
            let dc1 = FakeServer::serve(Box::new(|query| {
                if query.edns.is_some() {
                    // A server that knows no EDNS answers FORMERR with no OPT record of its own.
                    let mut refused = reply(query, true);
                    refused.edns = None;
                    refused.set_rcode(Rcode::FORMERR);
                    return Some(refused);
                }
                Some(answer(query, vec![a("www.corp.example", ip(80))]))
            }))
            .await;
            let mut namespace = Namespace::new(&[(ip(53), &dc1)], Limits::default());
            namespace.iteration.client = namespace.iteration.client.clone().with_dnssec(true);
            let walk = StubWalk::new(&namespace.iteration, dc1_start(), None).expect("a walk");
            let walked = walk
                .resolve(&request("www.corp.example"), deadline())
                .await
                .unwrap();
            assert_eq!(walked.reply.answers, vec![a("www.corp.example", ip(80))]);
        }

        /// A walk that asks for no DNSSEC sends the DO and CD bits of the client as they are, as a
        /// forward that validates nothing does, so a client that sets DO gets the signatures.
        /// Review found them cleared.
        #[tokio::test]
        async fn the_walk_of_a_stub_sends_the_dnssec_bits_of_the_client() {
            for (dnssec_ok, checking_disabled) in
                [(false, false), (true, false), (false, true), (true, true)]
            {
                let seen: Arc<std::sync::Mutex<Vec<(bool, bool)>>> = Arc::default();
                let heard = Arc::clone(&seen);
                let dc1 = FakeServer::serve(Box::new(move |query| {
                    let dnssec_ok = query.edns.as_ref().is_some_and(|edns| edns.dnssec_ok);
                    heard
                        .lock()
                        .unwrap()
                        .push((dnssec_ok, query.flags.checking_disabled()));
                    Some(answer(query, vec![a("www.corp.example", ip(80))]))
                }))
                .await;
                let namespace = Namespace::new(&[(ip(53), &dc1)], Limits::default());
                let walk = StubWalk::new(&namespace.iteration, dc1_start(), None).expect("a walk");
                let mut asked = request("www.corp.example");
                asked.dnssec_ok = dnssec_ok;
                asked.checking_disabled = checking_disabled;
                let walked = walk.resolve(&asked, deadline()).await.unwrap();
                assert_eq!(walked.reply.answers, vec![a("www.corp.example", ip(80))]);
                let seen = seen.lock().unwrap();
                assert!(!seen.is_empty());
                assert!(
                    seen.iter()
                        .all(|&seen| seen == (dnssec_ok, checking_disabled)),
                    "{dnssec_ok} {checking_disabled}: {seen:?}"
                );
            }
        }

        /// A client without DO still gets the retry without OPT against a server that does not
        /// know EDNS.
        #[tokio::test]
        async fn the_walk_of_a_stub_retries_without_opt_for_a_client_without_dnssec() {
            let dc1 = FakeServer::serve(Box::new(move |query| {
                if query.edns.is_some() {
                    let mut refused = reply(query, true);
                    refused.edns = None;
                    refused.set_rcode(Rcode::FORMERR);
                    return Some(refused);
                }
                Some(answer(query, vec![a("www.corp.example", ip(80))]))
            }))
            .await;
            let namespace = Namespace::new(&[(ip(53), &dc1)], Limits::default());
            let walk = StubWalk::new(&namespace.iteration, dc1_start(), None).expect("a walk");
            let walked = walk
                .resolve(&request("www.corp.example"), deadline())
                .await
                .unwrap();
            assert_eq!(walked.reply.answers, vec![a("www.corp.example", ip(80))]);
        }

        /// The probe of a stub asks each server of the zone of the name, with DO and CD set, and
        /// gives back the reply of each one unjudged, and `None` for a server that is silent. The
        /// first reply is the walk's. A name outside the stub asks nobody.
        #[tokio::test]
        async fn the_probe_of_a_stub_asks_each_server() {
            let seen: Arc<std::sync::Mutex<Vec<(bool, bool)>>> = Arc::default();
            let heard = Arc::clone(&seen);
            let dc1 = FakeServer::serve(Box::new(move |query| {
                let dnssec_ok = query.edns.as_ref().is_some_and(|edns| edns.dnssec_ok);
                heard
                    .lock()
                    .unwrap()
                    .push((dnssec_ok, query.flags.checking_disabled()));
                Some(answer(query, vec![soa("corp.example")]))
            }))
            .await;
            let silent = FakeServer::serve(Box::new(|_| None)).await;
            let start = StubStart::new(
                name("corp.example"),
                vec![
                    (name("dc1.corp.example"), vec![IpAddr::V4(ip(53))]),
                    (name("dc2.corp.example"), vec![IpAddr::V4(ip(54))]),
                ],
            )
            .expect("a start");
            let namespace = Namespace::new(&[(ip(53), &dc1), (ip(54), &silent)], Limits::default());
            let walk = StubWalk::new(&namespace.iteration, start, None)
                .expect("a walk")
                .with_dnssec(true);
            let deadline = Instant::now() + Duration::from_secs(2);
            let replies = walk.probe(&name("corp.example"), deadline).await.unwrap();
            assert_eq!(replies.len(), 3, "{replies:?}");
            let read = |reply: &ProbeReply| match reply {
                ProbeReply::Read(reply) => Some(reply.answers.clone()),
                ProbeReply::Alias | ProbeReply::Silent => None,
            };
            assert_eq!(
                read(&replies[0]),
                Some(vec![soa("corp.example")]),
                "the walk"
            );
            let answered: Vec<_> = replies[1..].iter().filter_map(read).collect();
            assert_eq!(answered, vec![vec![soa("corp.example")]]);
            assert!(replies[1..].contains(&ProbeReply::Silent));
            assert!(silent.queries() >= 1, "the silent server was not asked");
            assert!(
                seen.lock()
                    .unwrap()
                    .iter()
                    .all(|&seen| seen == (true, true))
            );
            assert!(
                walk.probe(&name("example"), deadline)
                    .await
                    .unwrap()
                    .is_empty()
            );
        }

        /// The probe of a stub reads the reply of a server that is an alias as an alias, the
        /// reply of the walk and that of the server alike, so its caller does not count it as a
        /// silent server.
        #[tokio::test]
        async fn the_probe_of_a_stub_marks_an_alias() {
            let dc1 = FakeServer::serve(Box::new(|query| {
                Some(answer(
                    query,
                    vec![cname("www.corp.example", "www.elsewhere.example")],
                ))
            }))
            .await;
            let namespace = Namespace::new(&[(ip(53), &dc1)], Limits::default());
            let walk = StubWalk::new(&namespace.iteration, dc1_start(), None)
                .expect("a walk")
                .with_dnssec(true);
            let replies = walk
                .probe(&name("www.corp.example"), deadline())
                .await
                .unwrap();
            assert_eq!(replies, vec![ProbeReply::Alias, ProbeReply::Alias]);
        }

        /// A server that answers the probe with an alias that leads nowhere, an alias of another
        /// name and no SOA, gives what it gave before the walk refused such a reply: a NODATA of
        /// the name, from the walk of the probe and from the server alike, which the probe reads
        /// and judges. Checked against the base commit. Break: probe with `Stray::Refuse` (both
        /// read as silent).
        #[tokio::test]
        async fn the_probe_of_a_stub_reads_an_alias_that_leads_nowhere_as_before() {
            let dc1 = FakeServer::serve(Box::new(|query| {
                Some(answer(
                    query,
                    vec![cname("old.corp.example", "www.corp.example")],
                ))
            }))
            .await;
            let namespace = Namespace::new(&[(ip(53), &dc1)], Limits::default());
            let walk = StubWalk::new(&namespace.iteration, dc1_start(), None)
                .expect("a walk")
                .with_dnssec(true);
            let replies = walk
                .probe(&name("www.corp.example"), deadline())
                .await
                .unwrap();
            // The base commit gives a NODATA of the name, from the walk and from the server.
            assert_eq!(replies.len(), 2, "{replies:?}");
            for reply in &replies {
                let ProbeReply::Read(reply) = reply else {
                    panic!("{replies:?}");
                };
                assert_eq!(reply.rcode(), Rcode::NOERROR);
                assert!(reply.answers.is_empty(), "{reply:?}");
            }
        }

        /// A walk of a stub that asks for DNSSEC sends DO and CD on every query, for a route that
        /// judges its answers by the chain of trust, whatever the request holds.
        #[tokio::test]
        async fn a_walk_of_a_stub_that_asks_for_dnssec_sends_the_bits() {
            let seen: Arc<std::sync::Mutex<Vec<(bool, bool)>>> = Arc::default();
            let heard = Arc::clone(&seen);
            let dc1 = FakeServer::serve(Box::new(move |query| {
                let dnssec_ok = query.edns.as_ref().is_some_and(|edns| edns.dnssec_ok);
                heard
                    .lock()
                    .unwrap()
                    .push((dnssec_ok, query.flags.checking_disabled()));
                Some(answer(query, vec![a("www.corp.example", ip(80))]))
            }))
            .await;
            let namespace = Namespace::new(&[(ip(53), &dc1)], Limits::default());
            let walk = StubWalk::new(&namespace.iteration, dc1_start(), None)
                .expect("a walk")
                .with_dnssec(true);
            // A request with neither bit: the walk sets them itself.
            let walked = walk
                .resolve(&request("www.corp.example"), deadline())
                .await
                .unwrap();
            assert_eq!(walked.reply.answers, vec![a("www.corp.example", ip(80))]);
            let seen = seen.lock().unwrap();
            assert!(!seen.is_empty());
            assert!(
                seen.iter().all(|&(dnssec_ok, cd)| dnssec_ok && cd),
                "{seen:?}"
            );
        }

        /// The store of a route accounts for its bound and no more, however many cuts the servers
        /// of the stub give.
        #[tokio::test]
        async fn the_store_of_a_stub_holds_its_bound() {
            let dc1 = FakeServer::serve(Box::new(|query| {
                let (qname, _) = asked(query);
                let cut = qname
                    .split_once('.')
                    .map_or(qname.as_str(), |(_, rest)| rest)
                    .to_owned();
                let server = format!("ns.{cut}");
                Some(referral(query, &cut, &[(&server, Some(ip(54)))]))
            }))
            .await;
            let lab = FakeServer::serve(Box::new(|query| {
                let (qname, _) = asked(query);
                Some(answer(query, vec![a(&qname, ip(81))]))
            }))
            .await;
            let (walk, _) = stub_walk(&[(ip(53), &dc1), (ip(54), &lab)]);
            assert_eq!(walk.delegations().budget(), StubWalk::STORE_BYTES);
            for at in 0..300 {
                let qname = format!("host.cut{at}.corp.example");
                walk.resolve(&request(&qname), deadline()).await.unwrap();
            }
            assert!(
                walk.delegations().accounted_bytes() <= StubWalk::STORE_BYTES,
                "{} bytes",
                walk.delegations().accounted_bytes()
            );
        }

        /// Two starts with the same servers and addresses in another order are one start, and
        /// another address makes another start.
        #[test]
        fn a_start_is_equal_in_any_order() {
            let server = |n: u8, addresses: Vec<u8>| {
                (
                    name(&format!("ns{n}.corp.example")),
                    addresses
                        .into_iter()
                        .map(|last| IpAddr::V4(ip(last)))
                        .collect(),
                )
            };
            let start = |servers| StubStart::new(name("corp.example"), servers).expect("a start");
            let one = start(vec![server(1, vec![53, 54]), server(2, vec![55])]);
            assert_eq!(
                one,
                start(vec![server(2, vec![55]), server(1, vec![54, 53])])
            );
            assert_ne!(
                one,
                start(vec![server(1, vec![53, 54]), server(2, vec![56])])
            );
            assert_ne!(one, start(vec![server(1, vec![53, 54])]));
            // The text is the same for two equal starts, and another for another start, because
            // the identity of a snapshot reads it.
            let text = one.to_string();
            assert_eq!(
                text,
                start(vec![server(2, vec![55]), server(1, vec![54, 53, 54])]).to_string()
            );
            assert_eq!(
                text,
                format!(
                    "corp.example. ns1.corp.example. {},{} ns2.corp.example. {}",
                    ip(53),
                    ip(54),
                    ip(55)
                )
            );
            assert_ne!(
                text,
                start(vec![server(1, vec![53, 54]), server(2, vec![56])]).to_string()
            );
        }

        /// A start of no server, of more servers than a delegation holds, of more addresses of one
        /// server, of one server twice, of an address of a server outside the stub, or with no
        /// server to send to, is refused with what it holds.
        #[test]
        fn a_start_is_one_that_the_walk_can_use() {
            let apex = || name("corp.example");
            let server = |at: usize| {
                (
                    name(&format!("ns{at}.corp.example")),
                    vec![IpAddr::V4(ip(53))],
                )
            };
            assert_eq!(
                StubStart::new(apex(), Vec::new()),
                Err(StartError::NoServers)
            );
            let many: Vec<_> = (0..=Delegations::MAX_SERVERS).map(server).collect();
            assert_eq!(
                StubStart::new(apex(), many),
                Err(StartError::TooManyServers {
                    servers: Delegations::MAX_SERVERS + 1,
                    limit: Delegations::MAX_SERVERS
                })
            );
            let wide = vec![(
                name("dc1.corp.example"),
                (0..=Delegations::MAX_ADDRESSES)
                    .map(|at| IpAddr::V4(Ipv4Addr::new(10, 0, 0, u8::try_from(at).unwrap())))
                    .collect(),
            )];
            assert_eq!(
                StubStart::new(apex(), wide),
                Err(StartError::TooManyAddresses {
                    server: name("dc1.corp.example"),
                    limit: Delegations::MAX_ADDRESSES
                })
            );
            let twice = vec![server(0), (name("NS0.corp.example"), Vec::new())];
            assert_eq!(
                StubStart::new(apex(), twice),
                Err(StartError::Twice {
                    server: name("NS0.corp.example")
                })
            );
            let outside = vec![
                server(0),
                (name("ns.elsewhere.example"), vec![IpAddr::V4(ip(60))]),
            ];
            assert_eq!(
                StubStart::new(apex(), outside),
                Err(StartError::AddressOutside {
                    server: name("ns.elsewhere.example")
                })
            );
            let unsendable = vec![(
                name("dc1.corp.example"),
                vec![IpAddr::V4(Ipv4Addr::new(0, 0, 0, 0))],
            )];
            assert_eq!(
                StubStart::new(apex(), unsendable),
                Err(StartError::NobodyToAsk)
            );
            assert!(StubStart::new(apex(), vec![server(0)]).is_ok());
            // A server outside the stub is one to ask, through the ordinary route. A walk with no
            // such route refuses a start of such servers alone (`stub_walk_outside`).
            assert!(
                StubStart::new(apex(), vec![(name("ns.elsewhere.example"), Vec::new())]).is_ok()
            );
            assert!(
                StubStart::new(
                    apex(),
                    vec![server(0), (name("ns.elsewhere.example"), Vec::new())]
                )
                .is_ok()
            );
        }

        /// A walk made again for a reload keeps the store of the walk before it where both start at
        /// the same servers, and takes a new one where the servers moved.
        #[test]
        fn a_walk_with_the_same_start_keeps_the_store() {
            let namespace = Namespace::new(&[], Limits::default());
            let first = StubWalk::new(&namespace.iteration, dc1_start(), None).expect("a walk");
            let again = StubWalk::new(&namespace.iteration, dc1_start(), None)
                .expect("a walk")
                .keeping(&first);
            assert!(Arc::ptr_eq(first.delegations(), again.delegations()));
            let moved = StubStart::new(
                name("corp.example"),
                vec![(name("dc2.corp.example"), vec![IpAddr::V4(ip(54))])],
            )
            .expect("a start");
            let other = StubWalk::new(&namespace.iteration, moved, None)
                .expect("a walk")
                .keeping(&first);
            assert!(!Arc::ptr_eq(first.delegations(), other.delegations()));
        }

        /// The start goes back into the store of the route where it is gone, so a flush of the store
        /// does not leave the stub with no servers.
        #[tokio::test]
        async fn the_start_comes_back_after_a_flush() {
            let dc1 = FakeServer::serve(Box::new(|query| {
                Some(answer(query, vec![a("www.corp.example", ip(80))]))
            }))
            .await;
            let (walk, _) = stub_walk(&[(ip(53), &dc1)]);
            let flushed = walk.delegations().flush(&tadoru_core::cached::Flush::All);
            assert!(flushed > 0, "the start was in the store");
            let walked = walk
                .resolve(&request("www.corp.example"), deadline())
                .await
                .unwrap();
            assert_eq!(walked.reply.answers.len(), 1);
        }
    }

    /// The names of a stub that lead outside it (`crate::stub`).
    mod stub_walk_outside {
        use super::*;
        use crate::budget::SocketBudget;
        use crate::health::UpstreamHealth;
        use crate::resolution::{Resolution, RetryPolicy};
        use crate::stub::{Forwarders, Ordinary, Outside, StartError, StubStart, StubWalk};
        use crate::upstream::Upstream;

        fn request(qname: &str) -> Request<'static> {
            Request::new(Question {
                name: name(qname),
                qtype: RecordType::A,
                qclass: Class::IN,
            })
        }

        fn deadline() -> Instant {
            Instant::now() + Duration::from_secs(5)
        }

        /// A walk that primes from the server at `ip(1)`, bound to `start`.
        fn walk_from(
            routes: &[(Ipv4Addr, &FakeServer)],
            start: StubStart,
        ) -> (StubWalk, Namespace) {
            let namespace = Namespace::new(routes, Limits::default());
            let base = namespace
                .iteration
                .clone()
                .with_hints(vec![IpAddr::V4(ip(1))]);
            (
                StubWalk::new(&base, start, None).expect("a walk"),
                namespace,
            )
        }

        /// A walk bound to `start`, with `limits`, and the ordinary route that `ordinary` makes of
        /// the public walk of the namespace, whose root is at `ip(1)`.
        fn walk_outside(
            routes: &[(Ipv4Addr, &FakeServer)],
            start: StubStart,
            limits: Limits,
            ordinary: impl FnOnce(&Iteration) -> Ordinary,
        ) -> (StubWalk, Namespace) {
            walk_private(routes, start, limits, &[], ordinary)
        }

        /// The same, with the private names `private` of this server.
        fn walk_private(
            routes: &[(Ipv4Addr, &FakeServer)],
            start: StubStart,
            limits: Limits,
            private: &[&str],
            ordinary: impl FnOnce(&Iteration) -> Ordinary,
        ) -> (StubWalk, Namespace) {
            let namespace = Namespace::new(routes, limits);
            let outside = Outside::new(
                ordinary(&namespace.iteration),
                private.iter().map(|text| name(text)).collect(),
            );
            let walk = StubWalk::new(&namespace.iteration, start, Some(outside)).expect("a walk");
            (walk, namespace)
        }

        /// The forwarders of forward mode: each server of `forwarders`, with `budget` sockets.
        fn forwarding_with(forwarders: &[&FakeServer], budget: SocketBudget) -> Ordinary {
            let upstreams: Vec<Upstream> = forwarders
                .iter()
                .map(|forwarder| Upstream::udp([forwarder.socket]))
                .collect();
            let health = Arc::new(UpstreamHealth::new(&upstreams));
            let client = UpstreamClient::new()
                .with_timeout(Duration::from_millis(300))
                .with_budget(budget);
            Ordinary::Forward(Forwarders::new(
                Resolution::new(client, RetryPolicy::default()),
                upstreams,
                health,
            ))
        }

        /// The forwarders of forward mode: each server of `forwarders`, with `policy`, and the
        /// health they share, for a test to read.
        fn forwarding_watched(
            forwarders: &[&FakeServer],
            policy: RetryPolicy,
        ) -> (Ordinary, Arc<UpstreamHealth>) {
            let upstreams: Vec<Upstream> = forwarders
                .iter()
                .map(|forwarder| Upstream::udp([forwarder.socket]))
                .collect();
            let health = Arc::new(UpstreamHealth::new(&upstreams));
            let client = UpstreamClient::new().with_timeout(Duration::from_millis(300));
            let ordinary = Ordinary::Forward(Forwarders::new(
                Resolution::new(client, policy),
                upstreams,
                Arc::clone(&health),
            ));
            (ordinary, health)
        }

        /// The forwarders of forward mode: the one server `forwarder`.
        fn forwarding(forwarder: &FakeServer) -> Ordinary {
            forwarding_with(&[forwarder], SocketBudget::new(64))
        }

        /// A server that answers with `answer`, and keeps the name of each question it hears.
        async fn hearing(
            answer: impl Fn(&Message<'_>) -> Option<Message<'static>> + Send + Sync + 'static,
        ) -> (FakeServer, Arc<std::sync::Mutex<Vec<String>>>) {
            let heard: Arc<std::sync::Mutex<Vec<String>>> = Arc::default();
            let log = Arc::clone(&heard);
            let server = FakeServer::serve(Box::new(move |query| {
                let (qname, _) = asked(query);
                log.lock().unwrap().push(qname);
                answer(query)
            }))
            .await;
            (server, heard)
        }

        /// A stub whose one server is named outside it.
        fn elsewhere() -> StubStart {
            start(vec![("ns.elsewhere.example", Vec::new())])
        }

        /// The server of the stub at `ip(55)`, which answers every name with `ip(80)`.
        async fn stub_server() -> FakeServer {
            FakeServer::serve(Box::new(|query| {
                let (qname, _) = asked(query);
                Some(answer(query, vec![a(&qname, ip(80))]))
            }))
            .await
        }

        /// In forward mode, the lookup of a server of the stub named outside it is a step of the
        /// walk's path at the forwarder, with the purpose `lookup`, before the answer of the
        /// server it found. A forwarder silent past the deadline of the walk gives a `timeout`
        /// lookup step, kept though the deadline ended the lookup, and the walk ends with its
        /// deadline. The forwarder gets a sample at the timeout and no rest. Breaks: give the
        /// resolution a path that is off, or cut it from outside at the deadline.
        #[tokio::test]
        async fn the_lookup_through_the_forwarders_is_a_lookup_step() {
            use crate::path::{Outcome, Purpose};
            let forwarder = FakeServer::serve(Box::new(|query| {
                let (qname, qtype) = asked(query);
                Some(match (qname.as_str(), qtype) {
                    ("ns.elsewhere.example", RecordType::A) => {
                        answer(query, vec![a("ns.elsewhere.example", ip(55))])
                    }
                    _ => reply(query, true),
                })
            }))
            .await;
            let server = stub_server().await;
            let (walk, _namespace) =
                walk_outside(&[(ip(55), &server)], elsewhere(), Limits::default(), |_| {
                    forwarding(&forwarder)
                });
            let mut path = Path::new();
            walk.resolve_traced(&request("www.corp.example"), deadline(), &mut path)
                .await
                .unwrap();
            let steps: Vec<_> = path
                .steps()
                .iter()
                .map(|step| (step.socket(), step.name.to_string(), step.purpose))
                .collect();
            assert!(
                steps.contains(&(
                    forwarder.socket,
                    "ns.elsewhere.example.".to_string(),
                    Purpose::Lookup
                )),
                "{steps:?}"
            );
            assert_eq!(
                steps.last(),
                Some(&(
                    server.socket,
                    "www.corp.example.".to_string(),
                    Purpose::Answer
                ))
            );

            let silent = FakeServer::serve(Box::new(|_| None)).await;
            let (ordinary, health) = forwarding_watched(&[&silent], RetryPolicy::default());
            let (walk, _namespace) =
                walk_outside(&[(ip(55), &server)], elsewhere(), Limits::default(), |_| {
                    ordinary
                });
            let mut path = Path::new();
            let failed = walk
                .resolve_traced(
                    &request("www.corp.example"),
                    Instant::now() + Duration::from_millis(150),
                    &mut path,
                )
                .await;
            assert!(
                matches!(failed, Err(IterationError::DeadlineSpent)),
                "{failed:?}"
            );
            assert_eq!(health.smoothed(0), Some(Duration::from_millis(300)));
            assert!(
                !health.suspect(0),
                "a cut attempt says nothing of the forwarder"
            );
            assert!(!health.resting(0, Instant::now()));
            let looked: Vec<_> = path
                .steps()
                .iter()
                .map(|step| (step.socket(), step.outcome, step.purpose))
                .collect();
            assert_eq!(
                looked.first(),
                Some(&(silent.socket, Outcome::Timeout, Purpose::Lookup)),
                "{looked:?}"
            );
        }

        /// A forwarder that answers SERVFAIL, and one silent until the deadline of the walk: the
        /// deadline ended the lookup, so the walk ends with it, and the server of the stub is not
        /// marked as one with no address. The control, with the failure code before the
        /// deadline, finds no address and marks the server as before. Break: read the stored
        /// failure code past the deadline as an answer, and the server is marked.
        #[tokio::test]
        async fn a_failure_code_cut_by_the_deadline_is_the_deadline() {
            let failing = FakeServer::serve(Box::new(|query| {
                let mut failed = reply(query, true);
                failed.set_rcode(Rcode::SERVFAIL);
                Some(failed)
            }))
            .await;
            let silent = FakeServer::serve(Box::new(|_| None)).await;
            let server = stub_server().await;
            // Enough attempts that both forwarders are asked before the deadline, in either order.
            let policy = RetryPolicy {
                deadline: Duration::from_secs(3),
                max_retries: 5,
                backoff: Duration::from_millis(1),
            };
            let (ordinary, _) = forwarding_watched(&[&failing, &silent], policy);
            let (walk, namespace) =
                walk_outside(&[(ip(55), &server)], elsewhere(), Limits::default(), |_| {
                    ordinary
                });
            let failed = walk
                .resolve(
                    &request("www.corp.example"),
                    Instant::now() + Duration::from_millis(450),
                )
                .await;
            assert!(
                matches!(failed, Err(IterationError::DeadlineSpent)),
                "{failed:?}"
            );
            let unfound = namespace
                .iteration
                .health
                .unfound(&name("ns.elsewhere.example"), std::time::Instant::now());
            assert!(!unfound, "marked unfound");

            let (ordinary, _) = forwarding_watched(&[&failing], RetryPolicy::default());
            let (walk, namespace) =
                walk_outside(&[(ip(55), &server)], elsewhere(), Limits::default(), |_| {
                    ordinary
                });
            let failed = walk.resolve(&request("www.corp.example"), deadline()).await;
            assert!(
                !matches!(failed, Ok(_) | Err(IterationError::DeadlineSpent)),
                "{failed:?}"
            );
            let unfound = namespace
                .iteration
                .health
                .unfound(&name("ns.elsewhere.example"), std::time::Instant::now());
            assert!(unfound, "a failure code is no address");
        }

        /// In recursive mode, the public walk finds the address of a server of the stub named
        /// outside it, and the walk of the stub asks that server. Nothing of the lookup enters the
        /// store of the stub, and no delegation of the public store keeps the address, so each walk
        /// looks it up again.
        #[tokio::test]
        async fn the_public_walk_finds_a_server_outside_the_stub() {
            let root = FakeServer::serve(Box::new(|query| {
                let (qname, _) = asked(query);
                (qname == "ns.elsewhere.example")
                    .then(|| answer(query, vec![a("ns.elsewhere.example", ip(55))]))
            }))
            .await;
            let server = stub_server().await;
            let (walk, namespace) = walk_outside(
                &[(ip(1), &root), (ip(55), &server)],
                elsewhere(),
                Limits::default(),
                |public| Ordinary::Walk(public.clone()),
            );
            for round in 1..=2 {
                let qname = format!("www{round}.corp.example");
                let walked = walk.resolve(&request(&qname), deadline()).await.unwrap();
                assert_eq!(walked.reply.answers, vec![a(&qname, ip(80))]);
            }
            // No store kept the address, so the second walk looked it up again. Review found the
            // first version of this test reading a name that no store could hold.
            assert_eq!(root.queries(), 2);
            assert_eq!(server.queries(), 2);
            let now = std::time::Instant::now();
            let outside = name("ns.elsewhere.example");
            let holds = |zone: &Delegation| {
                zone.addresses()
                    .iter()
                    .any(|known| known.value().name() == &outside)
            };
            let start = walk
                .delegations()
                .closest(&name("corp.example"), RecordType::NS, now)
                .expect("the start");
            assert!(!holds(&start), "the store of the stub");
            let public = namespace.iteration.delegations();
            let root_zone = public
                .closest(&name("corp.example"), RecordType::NS, now)
                .expect("the root");
            assert!(root_zone.apex().is_root());
            assert!(!holds(&root_zone), "the public store");
        }

        /// In forward mode, the forwarders find the address. The root is never asked.
        #[tokio::test]
        async fn the_forwarders_find_a_server_outside_the_stub() {
            let root = FakeServer::serve(Box::new(|_| None)).await;
            let forwarder = FakeServer::serve(Box::new(|query| {
                Some(answer(query, vec![a("ns.elsewhere.example", ip(55))]))
            }))
            .await;
            let server = stub_server().await;
            let (walk, _) = walk_outside(
                &[(ip(1), &root), (ip(55), &server)],
                elsewhere(),
                Limits::default(),
                |_| forwarding(&forwarder),
            );
            let walked = walk
                .resolve(&request("www.corp.example"), deadline())
                .await
                .unwrap();
            assert_eq!(walked.reply.answers, vec![a("www.corp.example", ip(80))]);
            assert_eq!(forwarder.queries(), 1);
            assert_eq!(root.queries(), 0);
        }

        /// A server named by an alias is not used (RFC 2181 section 10.3), so the address behind the
        /// alias is not asked, and neither is the other family.
        #[tokio::test]
        async fn a_server_outside_named_by_an_alias_gets_no_address() {
            let root = FakeServer::serve(Box::new(|_| None)).await;
            let forwarder = FakeServer::serve(Box::new(|query| {
                Some(answer(
                    query,
                    vec![
                        cname("ns.elsewhere.example", "host.example.net"),
                        a("host.example.net", ip(55)),
                    ],
                ))
            }))
            .await;
            let server = stub_server().await;
            let (walk, _) = walk_outside(
                &[(ip(1), &root), (ip(55), &server)],
                elsewhere(),
                Limits::default(),
                |_| forwarding(&forwarder),
            );
            let failed = walk.resolve(&request("www.corp.example"), deadline()).await;
            assert!(
                matches!(&failed, Err(IterationError::Unresolvable { zone }) if *zone == name("corp.example")),
                "{failed:?}"
            );
            assert_eq!(server.queries(), 0);
            // The alias ends the lookup, so the second family is not asked either.
            assert_eq!(forwarder.queries(), 1);
        }

        /// The lookup on the ordinary route spends the bound of the walk of the stub, query by query.
        /// A bound of two holds the forwarder's query and the server's, and a bound of one stops
        /// after the forwarder. A reserve of the most every attempt could cost, the first version,
        /// left the walk nothing for the server after the forwarders. Found by review.
        #[tokio::test]
        async fn a_lookup_outside_spends_the_bound_of_the_walk() {
            let root = FakeServer::serve(Box::new(|_| None)).await;
            let forwarder = FakeServer::serve(Box::new(|query| {
                Some(answer(query, vec![a("ns.elsewhere.example", ip(55))]))
            }))
            .await;
            let server = stub_server().await;
            let walk = |queries| {
                walk_outside(
                    &[(ip(1), &root), (ip(55), &server)],
                    elsewhere(),
                    Limits {
                        queries,
                        ..Limits::default()
                    },
                    |_| forwarding(&forwarder),
                )
                .0
            };
            let walked = walk(2)
                .resolve(&request("www.corp.example"), deadline())
                .await;
            assert!(walked.is_ok(), "{walked:?}");
            assert_eq!((forwarder.queries(), server.queries()), (1, 1));
            let spent = walk(1)
                .resolve(&request("www.corp.example"), deadline())
                .await;
            assert!(
                matches!(&spent, Err(IterationError::Spent(Bound::Queries))),
                "{spent:?}"
            );
            assert_eq!(
                (forwarder.queries(), server.queries()),
                (2, 1),
                "the forwarder, and no server"
            );
        }

        /// The forwarders spend the bound query by query, whichever of them asks. With three failing
        /// forwarders and a bound of two, the third is not asked. With a forwarder that answers with
        /// no address, each family asks once inside a bound of two.
        #[tokio::test]
        async fn a_lookup_outside_stops_at_the_bound_between_forwarders() {
            let root = FakeServer::serve(Box::new(|_| None)).await;
            let server = stub_server().await;
            let failing = || {
                FakeServer::serve(Box::new(|query| {
                    let mut failed = reply(query, true);
                    failed.set_rcode(Rcode::SERVFAIL);
                    Some(failed)
                }))
            };
            let forwarders = [failing().await, failing().await, failing().await];
            let all: Vec<&FakeServer> = forwarders.iter().collect();
            let limits = Limits {
                queries: 2,
                ..Limits::default()
            };
            let (walk, _) = walk_outside(
                &[(ip(1), &root), (ip(55), &server)],
                elsewhere(),
                limits,
                |_| forwarding_with(&all, SocketBudget::new(64)),
            );
            let spent = walk.resolve(&request("www.corp.example"), deadline()).await;
            assert!(
                matches!(&spent, Err(IterationError::Spent(Bound::Queries))),
                "{spent:?}"
            );
            let asked: usize = forwarders.iter().map(FakeServer::queries).sum();
            assert_eq!(asked, 2);
            let empty = FakeServer::serve(Box::new(|query| Some(answer(query, Vec::new())))).await;
            let (walk, _) = walk_outside(
                &[(ip(1), &root), (ip(55), &server)],
                elsewhere(),
                limits,
                |_| forwarding(&empty),
            );
            let failed = walk.resolve(&request("www.corp.example"), deadline()).await;
            assert!(
                matches!(&failed, Err(IterationError::Unresolvable { .. })),
                "{failed:?}"
            );
            assert_eq!(empty.queries(), 2, "each family asked once");
        }

        /// A lookup the deadline cuts short leaves counted every query it sent. A silent forwarder
        /// is asked again until the deadline, and the walk counts at least what it heard. Charging
        /// what the lookup cost after it ended charged nothing here. Found by review.
        #[tokio::test]
        async fn a_lookup_cut_short_leaves_its_queries_counted() {
            let silent = FakeServer::serve(Box::new(|_| None)).await;
            let Ordinary::Forward(forwarders) = forwarding(&silent) else {
                panic!("a forwarding route");
            };
            let namespace = Namespace::new(&[], Limits::default());
            let mut walk = Walk::new(Limits::default());
            let until = Instant::now() + Duration::from_millis(450);
            let failed = namespace
                .iteration
                .ask_forwarders(&forwarders, &mut walk, &name("ns.elsewhere.example"), until)
                .await;
            assert!(
                matches!(failed, Err(IterationError::DeadlineSpent)),
                "{failed:?}"
            );
            assert!(silent.queries() >= 2, "{} queries", silent.queries());
            assert!(
                walk.spent().queries as usize >= silent.queries(),
                "{} counted for {} sent",
                walk.spent().queries,
                silent.queries()
            );
        }

        /// A resend after a lost connection that the bound of the walk has no room for ends the
        /// walk at its bound. The forwarder answered before, so its connection lost is worth a
        /// resend, and the resend is the query past the bound. The lost connection once stood in
        /// for the refusal, and a walk with no other forwarder ended with no address of its server,
        /// rather than spent. Found by review.
        #[tokio::test]
        async fn a_resend_past_the_bound_ends_the_walk_spent() {
            use crate::resolution::tests::{Act, scripted};
            let (peer, upstream, read) = scripted(vec![Act::Answer, Act::Close]).await;
            let client = UpstreamClient::new()
                .with_timeout(Duration::from_millis(300))
                .with_encrypted(crate::Encrypted::new(
                    &crate::TlsClients::new(peer.roots.clone()).unwrap(),
                ));
            // One answered query opens the connection, outside the walk.
            client
                .resolve(&request("ns.elsewhere.example"), &upstream)
                .await
                .unwrap();
            let upstreams = vec![upstream];
            let health = Arc::new(UpstreamHealth::new(&upstreams));
            let policy = RetryPolicy {
                deadline: Duration::from_secs(5),
                max_retries: 0,
                backoff: Duration::from_millis(1),
            };
            let forwarders = Forwarders::new(Resolution::new(client, policy), upstreams, health);
            let namespace = Namespace::new(&[], Limits::default());
            let mut walk = Walk::new(Limits {
                queries: 1,
                ..Limits::default()
            });
            let failed = namespace
                .iteration
                .ask_forwarders(
                    &forwarders,
                    &mut walk,
                    &name("ns.elsewhere.example"),
                    deadline(),
                )
                .await;
            assert!(
                matches!(failed, Err(IterationError::Spent(Bound::Queries))),
                "{failed:?}"
            );
            assert_eq!(
                read.load(std::sync::atomic::Ordering::SeqCst),
                2,
                "no resend left"
            );
            assert_eq!(walk.spent().queries, 1);
        }

        /// A server named under a private name of this server, an apex of another stub, a suffix of a
        /// `[[forward]]` or an apex of a zone of the operator, is passed over in both modes. The
        /// public root and the forwarders never hear it, and its health is left alone. Review found
        /// the private name asked on the public route.
        #[tokio::test]
        async fn a_server_under_a_private_name_is_passed_over() {
            let private = ["lab.example", "router.example", "home.example"];
            for server_name in ["ns.lab.example", "ns.router.example", "ns.home.example"] {
                for forward in [false, true] {
                    let (root, heard) = hearing(|query| {
                        let (qname, _) = asked(query);
                        Some(answer(query, vec![a(&qname, ip(55))]))
                    })
                    .await;
                    let forwarder = FakeServer::serve(Box::new(|query| {
                        let (qname, _) = asked(query);
                        Some(answer(query, vec![a(&qname, ip(55))]))
                    }))
                    .await;
                    let server = stub_server().await;
                    let (walk, namespace) = walk_private(
                        &[(ip(1), &root), (ip(55), &server)],
                        start(vec![(server_name, Vec::new())]),
                        Limits::default(),
                        &private,
                        |public| match forward {
                            true => forwarding(&forwarder),
                            false => Ordinary::Walk(public.clone()),
                        },
                    );
                    let failed = walk.resolve(&request("www.corp.example"), deadline()).await;
                    assert!(
                        matches!(&failed, Err(IterationError::Unresolvable { .. })),
                        "{server_name} {forward}: {failed:?}"
                    );
                    assert!(heard.lock().unwrap().is_empty(), "{server_name} {forward}");
                    assert_eq!(forwarder.queries(), 0, "{server_name} {forward}");
                    assert_eq!(server.queries(), 0, "{server_name} {forward}");
                    let health = &namespace.iteration.health;
                    assert!(!health.unfound(&name(server_name), std::time::Instant::now()));
                }
            }
        }

        /// A server of a stub named under another stub whose learned servers are past their expire
        /// gets no address through it: the walk of the other stub asks none of them, and the stub
        /// asks nobody.
        #[tokio::test]
        async fn a_server_under_an_expired_stub_gets_no_address() {
            use crate::stub::PrivateRoute;
            let root = FakeServer::serve(Box::new(|_| None)).await;
            let home = FakeServer::serve(Box::new(|query| {
                let (qname, _) = asked(query);
                Some(answer(query, vec![a(&qname, ip(55))]))
            }))
            .await;
            let server = stub_server().await;
            let (walk, namespace) = walk_private(
                &[(ip(1), &root), (ip(55), &server), (ip(56), &home)],
                start(vec![("ns.home.example", Vec::new())]),
                Limits::default(),
                &["home.example"],
                |public| Ordinary::Walk(public.clone()),
            );
            let other = StubStart::new(
                name("home.example"),
                vec![(name("dc.home.example"), vec![IpAddr::V4(ip(56))])],
            )
            .expect("a start");
            let gone = std::time::SystemTime::now() - Duration::from_secs(1);
            let other = StubWalk::new(&namespace.iteration, other, None)
                .expect("a walk")
                .with_expires(Some(gone));
            let walk = walk.with_routes(vec![(
                name("ns.home.example"),
                PrivateRoute::Stub(Box::new(other)),
            )]);
            let failed = walk.resolve(&request("www.corp.example"), deadline()).await;
            assert!(failed.is_err(), "{failed:?}");
            assert_eq!((home.queries(), server.queries()), (0, 0));
        }

        /// A server named under a private name of this server takes the route of that name where
        /// the caller gives one: the addresses of a zone of this server, the forwarders of a
        /// `[[forward]]`, or the walk of another stub. The public root and the ordinary forwarders
        /// hear nothing of it, in both modes.
        #[tokio::test]
        async fn a_server_under_a_private_name_takes_the_route_of_that_name() {
            use crate::stub::PrivateRoute;
            let private = ["lab.example", "router.example", "home.example"];
            for server_name in ["ns.lab.example", "ns.router.example", "ns.home.example"] {
                for forward in [false, true] {
                    let case = format!("{server_name} {forward}");
                    let (root, heard) = hearing(|query| {
                        let (qname, _) = asked(query);
                        Some(answer(query, vec![a(&qname, ip(99))]))
                    })
                    .await;
                    let forwarder = FakeServer::serve(Box::new(|query| {
                        let (qname, _) = asked(query);
                        Some(answer(query, vec![a(&qname, ip(99))]))
                    }))
                    .await;
                    // The servers of the private routes, which know where the server is.
                    let router = FakeServer::serve(Box::new(|query| {
                        let (qname, _) = asked(query);
                        Some(answer(query, vec![a(&qname, ip(55))]))
                    }))
                    .await;
                    let home = FakeServer::serve(Box::new(|query| {
                        let (qname, _) = asked(query);
                        Some(answer(query, vec![a(&qname, ip(55))]))
                    }))
                    .await;
                    let server = stub_server().await;
                    let (walk, namespace) = walk_private(
                        &[(ip(1), &root), (ip(55), &server), (ip(56), &home)],
                        start(vec![(server_name, Vec::new())]),
                        Limits::default(),
                        &private,
                        |public| match forward {
                            true => forwarding(&forwarder),
                            false => Ordinary::Walk(public.clone()),
                        },
                    );
                    let route = match server_name {
                        "ns.lab.example" => PrivateRoute::Zone(vec![IpAddr::V4(ip(55))]),
                        "ns.router.example" => match forwarding(&router) {
                            Ordinary::Forward(forwarders) => {
                                PrivateRoute::Forward(Box::new(forwarders))
                            }
                            Ordinary::Walk(_) => unreachable!("forwarders"),
                        },
                        _ => {
                            let other = StubStart::new(
                                name("home.example"),
                                vec![(name("dc.home.example"), vec![IpAddr::V4(ip(56))])],
                            )
                            .expect("a start");
                            let other =
                                StubWalk::new(&namespace.iteration, other, None).expect("a walk");
                            PrivateRoute::Stub(Box::new(other))
                        }
                    };
                    let walk = walk.with_routes(vec![(name(server_name), route)]);
                    let walked = walk
                        .resolve(&request("www.corp.example"), deadline())
                        .await
                        .unwrap_or_else(|error| panic!("{case}: {error}"));
                    assert_eq!(
                        walked.reply.answers,
                        vec![a("www.corp.example", ip(80))],
                        "{case}"
                    );
                    assert_eq!(server.queries(), 1, "{case}");
                    assert!(heard.lock().unwrap().is_empty(), "{case}");
                    assert_eq!(forwarder.queries(), 0, "{case}");
                }
            }
        }

        /// The addresses that a zone of this server holds for a server of the stub are asked in the
        /// order of the family mode: IPv6 first where it is preferred, IPv4 first where both are
        /// on, and IPv4 alone where IPv6 is off. Where both are on and IPv4 has an address, IPv6 is
        /// not asked, even where every IPv4 address is silent, as a lookup asks for IPv6 only where
        /// IPv4 has none.
        #[tokio::test]
        async fn the_addresses_of_a_zone_follow_the_family_mode() {
            use crate::stub::PrivateRoute;
            let six: IpAddr = "2001:db8::55".parse().expect("an address");
            for (family, first) in [
                (Family::Preferred, six),
                (Family::Enabled, IpAddr::V4(ip(55))),
                (Family::Disabled, IpAddr::V4(ip(55))),
            ] {
                let four_server = stub_server().await;
                let six_server = stub_server().await;
                let mut namespace = Namespace::new(&[(ip(55), &four_server)], Limits::default());
                namespace.iteration.routes.push((six, six_server.socket));
                namespace.iteration.family = family;
                let outside = Outside::new(
                    Ordinary::Walk(namespace.iteration.clone()),
                    vec![name("lab.example")],
                );
                let walk = StubWalk::new(
                    &namespace.iteration,
                    start(vec![("ns.lab.example", Vec::new())]),
                    Some(outside),
                )
                .expect("a walk")
                .with_routes(vec![(
                    name("ns.lab.example"),
                    PrivateRoute::Zone(vec![IpAddr::V4(ip(55)), six]),
                )]);
                walk.resolve(&request("www.corp.example"), deadline())
                    .await
                    .unwrap_or_else(|error| panic!("{family:?}: {error}"));
                let asked = match first {
                    IpAddr::V4(_) => (four_server.queries(), six_server.queries()),
                    IpAddr::V6(_) => (six_server.queries(), four_server.queries()),
                };
                assert_eq!(asked, (1, 0), "{family:?}");
            }
            let silent = FakeServer::serve(Box::new(|_| None)).await;
            let six_server = stub_server().await;
            let mut namespace = Namespace::new(&[(ip(55), &silent)], Limits::default());
            namespace.iteration.routes.push((six, six_server.socket));
            let outside = Outside::new(
                Ordinary::Walk(namespace.iteration.clone()),
                vec![name("lab.example")],
            );
            let walk = StubWalk::new(
                &namespace.iteration,
                start(vec![("ns.lab.example", Vec::new())]),
                Some(outside),
            )
            .expect("a walk")
            .with_routes(vec![(
                name("ns.lab.example"),
                PrivateRoute::Zone(vec![IpAddr::V4(ip(55)), six]),
            )]);
            let failed = walk.resolve(&request("www.corp.example"), deadline()).await;
            assert!(failed.is_err(), "{failed:?}");
            assert!(silent.queries() >= 1, "the IPv4 address");
            assert_eq!(six_server.queries(), 0, "IPv6 under Enabled");
        }

        /// The public walk follows no alias for the address of a server: an alias into the stub, or
        /// to a public name, ends the lookup with no address. Here `public.example` is delegated to
        /// a server at `ip(2)`, which answers with the alias. Review found the public walk asking
        /// the public root for `dc1.corp.example`.
        #[tokio::test]
        async fn the_public_walk_follows_no_alias_for_a_server() {
            for target in ["dc1.corp.example", "host.public.net"] {
                let (root, heard) = hearing(|query| {
                    let (qname, _) = asked(query);
                    Some(match qname.as_str() {
                        "ns.public.example" => referral(
                            query,
                            "public.example",
                            &[("ns.public-dns.net", Some(ip(2)))],
                        ),
                        _ => answer(query, vec![a(&qname, ip(55))]),
                    })
                })
                .await;
                let zone = FakeServer::serve(Box::new(move |query| {
                    Some(answer(query, vec![cname("ns.public.example", target)]))
                }))
                .await;
                let server = stub_server().await;
                let (walk, _) = walk_outside(
                    &[(ip(1), &root), (ip(2), &zone), (ip(55), &server)],
                    start(vec![("ns.public.example", Vec::new())]),
                    Limits::default(),
                    |public| Ordinary::Walk(public.clone()),
                );
                let failed = walk.resolve(&request("www.corp.example"), deadline()).await;
                assert!(
                    matches!(&failed, Err(IterationError::Unresolvable { .. })),
                    "{target}: {failed:?}"
                );
                assert_eq!(zone.queries(), 1, "{target}");
                assert_eq!(
                    *heard.lock().unwrap(),
                    vec![String::from("ns.public.example")],
                    "{target}"
                );
                assert_eq!(server.queries(), 0);
            }
        }

        /// A server on the way to the server of the stub, named under a private name, is not looked
        /// up on the public route either. Here the zone of the server is delegated to
        /// `ns.corp.example`, a name of the stub.
        #[tokio::test]
        async fn the_public_walk_asks_no_private_name_on_its_way() {
            let (root, heard) = hearing(|query| {
                Some(referral(
                    query,
                    "public.example",
                    &[("ns.corp.example", None)],
                ))
            })
            .await;
            let server = stub_server().await;
            let (walk, _) = walk_outside(
                &[(ip(1), &root), (ip(55), &server)],
                start(vec![("ns.public.example", Vec::new())]),
                Limits::default(),
                |public| Ordinary::Walk(public.clone()),
            );
            let failed = walk.resolve(&request("www.corp.example"), deadline()).await;
            assert!(
                matches!(&failed, Err(IterationError::Unresolvable { .. })),
                "{failed:?}"
            );
            let heard = heard.lock().unwrap();
            assert!(!heard.is_empty());
            assert!(
                heard.iter().all(|qname| !qname.ends_with("corp.example")),
                "{heard:?}"
            );
        }

        /// A reply with a failure code is what the last forwarder said when none answered, and its
        /// address records do not count. Review found them read.
        #[tokio::test]
        async fn a_failure_reply_of_the_forwarders_gives_no_address() {
            let root = FakeServer::serve(Box::new(|_| None)).await;
            let forwarder = FakeServer::serve(Box::new(|query| {
                let mut failed = answer(query, vec![a("ns.elsewhere.example", ip(55))]);
                failed.set_rcode(Rcode::SERVFAIL);
                Some(failed)
            }))
            .await;
            let server = stub_server().await;
            let (walk, _) = walk_outside(
                &[(ip(1), &root), (ip(55), &server)],
                elsewhere(),
                Limits::default(),
                |_| forwarding(&forwarder),
            );
            let failed = walk.resolve(&request("www.corp.example"), deadline()).await;
            assert!(
                matches!(&failed, Err(IterationError::Unresolvable { .. })),
                "{failed:?}"
            );
            assert_eq!(server.queries(), 0);
        }

        /// A full socket budget is this server at capacity: the walk ends with that error, and the
        /// server is not marked as one whose lookup found nothing. Review found it read as no
        /// address.
        #[tokio::test]
        async fn a_full_socket_budget_ends_the_walk() {
            let root = FakeServer::serve(Box::new(|_| None)).await;
            let forwarder = FakeServer::serve(Box::new(|query| {
                Some(answer(query, vec![a("ns.elsewhere.example", ip(55))]))
            }))
            .await;
            let server = stub_server().await;
            let (walk, namespace) = walk_outside(
                &[(ip(1), &root), (ip(55), &server)],
                elsewhere(),
                Limits::default(),
                |_| forwarding_with(&[&forwarder], SocketBudget::new(0)),
            );
            let failed = walk.resolve(&request("www.corp.example"), deadline()).await;
            assert!(
                matches!(&failed, Err(IterationError::NoSocketsLeft { limit: 0 })),
                "{failed:?}"
            );
            let health = &namespace.iteration.health;
            assert!(!health.unfound(&name("ns.elsewhere.example"), std::time::Instant::now()));
        }

        /// Where IPv6 comes first, an AAAA set that the A question then denies, by NXDOMAIN or by an
        /// alias, is not used. Review found it kept.
        #[tokio::test]
        async fn a_later_family_that_denies_the_server_takes_its_addresses_away() {
            let v6: IpAddr = "2001:db8::55".parse().unwrap();
            for alias in [false, true] {
                let root = FakeServer::serve(Box::new(|_| None)).await;
                let forwarder = FakeServer::serve(Box::new(move |query| {
                    let (qname, qtype) = asked(query);
                    Some(match (qtype, alias) {
                        (RecordType::AAAA, _) => answer(
                            query,
                            vec![Record::new(
                                name(&qname),
                                Class::IN,
                                ttl(300),
                                RData::Aaaa("2001:db8::55".parse().unwrap()),
                            )],
                        ),
                        (_, true) => answer(query, vec![cname(&qname, "host.example.net")]),
                        (_, false) => nxdomain(query, "example"),
                    })
                }))
                .await;
                let server = stub_server().await;
                let mut namespace = Namespace::new(&[(ip(1), &root)], Limits::default());
                namespace.iteration.routes.push((v6, server.socket));
                let base = namespace.iteration.clone().with_family(Family::Preferred);
                let outside = Outside::new(forwarding(&forwarder), Vec::new());
                let walk = StubWalk::new(&base, elsewhere(), Some(outside)).expect("a walk");
                let failed = walk.resolve(&request("www.corp.example"), deadline()).await;
                assert!(
                    matches!(&failed, Err(IterationError::Unresolvable { .. })),
                    "{alias}: {failed:?}"
                );
                assert_eq!(forwarder.queries(), 2, "{alias}");
                assert_eq!(server.queries(), 0, "{alias}");
            }
        }

        /// Forwarders with no upstream are no route, so a start of servers outside the stub alone
        /// is refused. Review found it taken.
        #[tokio::test]
        async fn forwarders_with_no_upstream_are_no_route() {
            let namespace = Namespace::new(&[], Limits::default());
            let nobody = Ordinary::Forward(Forwarders::new(
                Resolution::new(UpstreamClient::new(), RetryPolicy::default()),
                Vec::new(),
                Arc::new(UpstreamHealth::new(&[])),
            ));
            assert!(matches!(
                StubWalk::new(
                    &namespace.iteration,
                    elsewhere(),
                    Some(Outside::new(nobody, Vec::new()))
                ),
                Err(StartError::NobodyToAsk)
            ));
        }

        /// A server named inside the stub, with no address, is looked up through the stub itself and
        /// never on the ordinary route, whatever that route is. Here a cut inside the stub names
        /// `ns2.corp.example` with no glue, and `dc1` gives its address.
        #[tokio::test]
        async fn a_server_inside_the_stub_is_looked_up_through_the_stub() {
            let root = FakeServer::serve(Box::new(|_| None)).await;
            let forwarder = FakeServer::serve(Box::new(|query| {
                let (qname, _) = asked(query);
                Some(answer(query, vec![a(&qname, ip(56))]))
            }))
            .await;
            let (dc1, heard) = hearing(|query| {
                let (qname, _) = asked(query);
                Some(match qname.as_str() {
                    "ns2.corp.example" => answer(query, vec![a("ns2.corp.example", ip(54))]),
                    _ => referral(query, "lab.corp.example", &[("ns2.corp.example", None)]),
                })
            })
            .await;
            let lab = stub_server().await;
            let (walk, _) = walk_outside(
                &[(ip(1), &root), (ip(53), &dc1), (ip(54), &lab)],
                start(vec![("dc1.corp.example", vec![IpAddr::V4(ip(53))])]),
                Limits::default(),
                |_| forwarding(&forwarder),
            );
            let walked = walk
                .resolve(&request("host.lab.corp.example"), deadline())
                .await
                .unwrap();
            assert_eq!(
                walked.reply.answers,
                vec![a("host.lab.corp.example", ip(80))]
            );
            assert_eq!(forwarder.queries(), 0);
            assert!(
                heard
                    .lock()
                    .unwrap()
                    .iter()
                    .any(|qname| qname == "ns2.corp.example"),
                "ns2 not looked up through the stub"
            );
        }

        /// A walk with no ordinary route refuses a start of servers outside the stub alone, which it
        /// could never ask, and takes one with a server inside.
        #[tokio::test]
        async fn a_walk_without_an_ordinary_route_needs_a_server_inside() {
            let namespace = Namespace::new(&[], Limits::default());
            assert!(matches!(
                StubWalk::new(&namespace.iteration, elsewhere(), None),
                Err(StartError::NobodyToAsk)
            ));
            let both = start(vec![
                ("ns.elsewhere.example", Vec::new()),
                ("dc1.corp.example", vec![IpAddr::V4(ip(53))]),
            ]);
            assert!(StubWalk::new(&namespace.iteration, both, None).is_ok());
        }

        fn start(servers: Vec<(&str, Vec<IpAddr>)>) -> StubStart {
            StubStart::new(
                name("corp.example"),
                servers
                    .into_iter()
                    .map(|(server, addresses)| (name(server), addresses))
                    .collect(),
            )
            .expect("a start")
        }

        /// A cut below the stub whose one server is named outside it, with no glue, cannot be
        /// followed: the walk of a stub finds no address outside the stub, and never primes the root
        /// to look. The cut is a zone nobody answers for.
        #[tokio::test]
        async fn the_walk_of_a_stub_never_primes_the_root() {
            let root = FakeServer::serve(Box::new(|query| {
                Some(answer(query, vec![a("ns.elsewhere.example", ip(55))]))
            }))
            .await;
            let dc1 = FakeServer::serve(Box::new(|query| {
                Some(referral(
                    query,
                    "lab.corp.example",
                    &[("ns.elsewhere.example", None)],
                ))
            }))
            .await;
            let (walk, _) = walk_from(
                &[(ip(1), &root), (ip(53), &dc1)],
                start(vec![("dc1.corp.example", vec![IpAddr::V4(ip(53))])]),
            );
            let failed = walk
                .resolve(&request("host.lab.corp.example"), deadline())
                .await;
            assert!(
                matches!(&failed, Err(IterationError::Unresolvable { zone }) if *zone == name("lab.corp.example")),
                "{failed:?}"
            );
            assert_eq!(root.queries(), 0, "the root was asked");
        }

        /// A server of the stub named outside it with no address is not asked, and each name of the
        /// stub is answered by the server that has one, query after query. The server outside is
        /// not marked in the health that the public walk shares. Review found the walk ending at the
        /// first explore turn that chose the server outside.
        #[tokio::test]
        async fn a_server_outside_without_an_address_is_passed_over() {
            let root = FakeServer::serve(Box::new(|_| None)).await;
            let dc1 = FakeServer::serve(Box::new(|query| {
                let (qname, _) = asked(query);
                Some(answer(query, vec![a(&qname, ip(80))]))
            }))
            .await;
            let (walk, namespace) = walk_from(
                &[(ip(1), &root), (ip(53), &dc1)],
                start(vec![
                    ("ns.elsewhere.example", Vec::new()),
                    ("dc1.corp.example", vec![IpAddr::V4(ip(53))]),
                ]),
            );
            for at in 0..120 {
                let qname = format!("host{at}.corp.example");
                let walked = walk.resolve(&request(&qname), deadline()).await.unwrap();
                assert_eq!(walked.reply.answers, vec![a(&qname, ip(80))], "{qname}");
            }
            assert_eq!(root.queries(), 0);
            // The health is shared with the public walk, which can find the address. Review found
            // the server marked as one whose lookup found nothing.
            assert!(
                !namespace
                    .iteration
                    .health
                    .unfound(&name("ns.elsewhere.example"), std::time::Instant::now()),
                "marked unfound"
            );
        }

        /// An alias from inside the stub to a name outside it ends the walk with the chain so far and
        /// no set of the type asked for, for the caller to chase on the route of that name. Neither
        /// the root nor the public store is touched. Review found the chain thrown away.
        #[tokio::test]
        async fn an_alias_out_of_the_stub_ends_with_the_chain() {
            let root = FakeServer::serve(Box::new(|_| None)).await;
            let dc1 = FakeServer::serve(Box::new(|query| {
                let (qname, _) = asked(query);
                Some(match qname.as_str() {
                    "www.corp.example" => answer(
                        query,
                        vec![Record::new(
                            name("www.corp.example"),
                            Class::IN,
                            ttl(300),
                            RData::Cname(name("www.example.net")),
                        )],
                    ),
                    _ => answer(
                        query,
                        vec![
                            dname("old.corp.example", "example.net"),
                            Record::new(
                                name("x.old.corp.example"),
                                Class::IN,
                                ttl(300),
                                RData::Cname(name("x.example.net")),
                            ),
                        ],
                    ),
                })
            }))
            .await;
            let (walk, namespace) = walk_from(
                &[(ip(1), &root), (ip(53), &dc1)],
                start(vec![("dc1.corp.example", vec![IpAddr::V4(ip(53))])]),
            );
            let walked = walk
                .resolve(&request("www.corp.example"), deadline())
                .await
                .unwrap();
            assert_eq!(walked.reply.rcode(), Rcode::NOERROR);
            assert_eq!(
                walked.reply.answers,
                vec![Record::new(
                    name("www.corp.example"),
                    Class::IN,
                    ttl(300),
                    RData::Cname(name("www.example.net")),
                )]
            );
            let walked = walk
                .resolve(&request("x.old.corp.example"), deadline())
                .await
                .unwrap();
            let types: Vec<RecordType> = walked
                .reply
                .answers
                .iter()
                .map(Record::record_type)
                .collect();
            assert_eq!(types, vec![RecordType::DNAME, RecordType::CNAME]);
            assert_eq!(root.queries(), 0);
            let now = std::time::Instant::now();
            let public = namespace.iteration.delegations();
            let held = public.closest(&name("www.example.net"), RecordType::A, now);
            assert!(
                held.is_some_and(|zone| zone.apex().is_root()),
                "the public store"
            );
        }
    }
}
