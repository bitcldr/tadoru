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
use std::time::{Duration, Instant as StdInstant};

use cache::Cache;
use dns_proto::{Class, Message, Name, Question, RData, Rcode, Record, RecordType, Rewrite, Ttl};
use metrics::counter;
use tadoru_core::hops::HopProofs;
use tadoru_core::{CacheKey, Generation, Kept, NegativeAnswer, RecordSet, Validation, Value};
use tokio::time::Instant;

use crate::allowance::{Allowance, BoundStep, Ceiling, Reserved};
use crate::chase::{Chase, Chased, Judged, Share, Trust, Validator, Verdict};
use crate::client::{Ask, Exchange, OnMismatch, Sends, UpstreamClient};
use crate::delegation::{Delegation, Known, Source, address_of, sendable};
use crate::delegations::Delegations;
use crate::error::UpstreamError;
use crate::local_root::Installed;
use crate::minimise::{Disbelieved, Minimiser, Mode};
use crate::offer::Offer;
use crate::path::{Outcome, Path, Purpose};
use crate::priming::{Priming, PrimingError, ROOT_HINTS};
use crate::recent::Attempt;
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

mod ask;
mod chases;
mod copy;
mod forwarded;
mod group;
mod held;
mod last_hour;
mod resolved;
mod withdraw;

pub(crate) use held::HeldReplies;
pub use withdraw::{Withdraw, WithdrawFlush};

use ask::{Entry, Fetched, Next, Round, Start, Then};
use chases::{
    chase_of_denial, chase_of_sets, chase_of_step, lacks_records, least_ttl, reply_of_step,
    step_records,
};
use forwarded::{step_target, verdict_of};
use group::{Dropped, Fate, Group, Member};
use resolved::{Resolved, reply_of};

/// The port a name server listens on (RFC 1035 section 4.2).
pub(crate) const DNS_PORT: u16 = 53;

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
    /// How the exchanges of the last hour ended, for every server together. Shared by every clone
    /// and carried across a reload. The walk of a stub counts nothing.
    last_hour: last_hour::LastHour,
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
    /// The local copy of the root, where the revision of this walk holds one that is on and not
    /// idle. The walk reads it in place of the root servers while it is in force (`copy`).
    local_root: Option<Arc<crate::local_root::LocalRoot>>,
    /// What flushes the chain stores of the routes beside this walk where it withdraws the copy.
    withdraw_flush: Option<Arc<dyn withdraw::WithdrawFlush>>,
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
    /// The suffixes of the `[[forward]]` entries of this server. The walk asks the public tree
    /// about no name at or below one, and it stops at an alias into one (`forwarded`). Empty for
    /// a walk bound to a stub.
    forwarded: Arc<[Name<'static>]>,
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
    /// A name at or below `private`, a private name of this server: one that the ordinary route of
    /// a stub does not ask about (`crate::stub::Outside`), or the suffix of a `[[forward]]`.
    #[error("the walk does not ask the public tree about {private}, a private name")]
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
pub(crate) fn unwalkable(
    reply: &Message<'_>,
    asked: Asked<'_>,
    forwarded: &[Name<'static>],
) -> Option<crate::Unreadable> {
    match reply.flags.authoritative() {
        true => chain_fault(reply, asked, forwarded),
        false => None,
    }
}

/// The same, whether or not AA is set, for a reply whose records a chase reads whole: the reply to
/// a chain question of a priming. Nothing in a reply with a failure code, or with no alias, is read.
/// Nothing at or past the name of a forward in `forwarded` is read either.
pub(crate) fn chain_fault(
    reply: &Message<'_>,
    asked: Asked<'_>,
    forwarded: &[Name<'static>],
) -> Option<crate::Unreadable> {
    if crate::is_failure_code(reply.rcode())
        || !reply
            .answers
            .iter()
            .any(|record| matches!(record.record_type(), RecordType::CNAME | RecordType::DNAME))
    {
        return None;
    }
    match crate::AliasWalk::in_zone_with_forwarded(&reply.answers, asked, forwarded).fault() {
        Some(fault @ (crate::Unreadable::Ambiguous | crate::Unreadable::Crowded)) => Some(fault),
        Some(crate::Unreadable::TooLong) | None => None,
    }
}

/// [`unwalkable`], counted and logged, for a reply the walk reads.
fn unwalkable_reply(
    reply: &Message<'_>,
    asked: Asked<'_>,
    forwarded: &[Name<'static>],
    socket: SocketAddr,
) -> bool {
    let Some(fault) = unwalkable(reply, asked, forwarded) else {
        return false;
    };
    counter!(UNWALKABLE_ANSWERS, "fault" => fault.label()).increment(1);
    tracing::debug!(%socket, name = %asked.name, fault = fault.label(), "name server sent an alias chain that cannot be walked");
    true
}

/// The sets that the walk has judged, or none where it does not validate.
fn judged<'j>(judging: &'j Option<&mut Judging>) -> &'j [Judged] {
    judging.as_deref().map_or(&[], |judging| &judging.sets)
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

/// What a walk answers: the reply, and its verdict where the walk validates.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Walked {
    pub reply: Message<'static>,
    /// The state of each set of the answer, judged where each reply was read. `None` where the
    /// walk does not validate.
    pub verdict: Option<Verdict>,
    /// When the earliest reply arrived whose records the answer holds, taken before its chase. A
    /// time to live counts from then (RFC 1035 section 3.2.1). `None` where no reply gave records.
    pub arrived: Option<StdInstant>,
    /// Whether the reply is a denial that its server sent bare: no SOA of any kind, nothing in its
    /// answer section, and no referral (`step::Denial::bare`). `reply` drops an SOA that the reader
    /// refused, so it cannot say this itself.
    bare: bool,
    /// The name of a `[[forward]]` where the walk stopped at an alias ([`Walked::handed_to`]).
    handed: Option<Name<'static>>,
    /// The proofs of the aliases that a wildcard made. The reply holds their records too.
    pub hops: Option<Box<HopProofs>>,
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
    /// The monotonic instant before that reading.
    read_at: StdInstant,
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
    /// The epoch of the chain store before the walk asked anybody, for a link that the answer proves.
    epoch: crate::chain::Epoch,
    /// Each set the answer holds so far, by owner, class and type.
    held: std::collections::HashMap<(Name<'static>, Class, RecordType), RecordSet>,
    /// The sets of each Bogus verdict of this resolution in which a set that the root signs
    /// failed from the local copy of the root. Where the answer holds one, its question is asked
    /// again once from the start.
    copy_failed: Vec<Judged>,
}

impl Judging {
    /// The judging of one answer to `name`, with the wall clock read once for it.
    fn new(validator: &Arc<Validator>, name: &Name<'_>, seen: Option<tadoru_core::Seen>) -> Self {
        let read_at = StdInstant::now();
        let system_time = std::time::SystemTime::now();
        Self {
            seen,
            wall: validator.wall(name, system_time, read_at),
            system_time,
            read_at,
            epoch: validator.chain.epoch(),
            validator: Arc::clone(validator),
            sets: Vec::new(),
            budget: CryptoBudget::default(),
            asked: None,
            held: std::collections::HashMap::new(),
            copy_failed: Vec::new(),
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

    /// The client that sends the queries of the walk, with the sources and the socket budget of the
    /// revision. A secondary forwards an update through it too.
    pub fn client(&self) -> &UpstreamClient {
        &self.client
    }

    pub fn new(client: UpstreamClient, delegations: Arc<Delegations>, limits: Limits) -> Self {
        Self {
            stray: Stray::Refuse,
            client,
            delegations,
            limits,
            failure: Self::DEFAULT_FAILURE,
            priming: Arc::new(Priming::new(ROOT_HINTS.to_vec())),
            health: Arc::default(),
            last_hour: last_hour::LastHour::new(),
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
            local_root: None,
            withdraw_flush: None,
            bound: None,
            outside: None,
            fence: None,
            forwarded: Arc::default(),
            #[cfg(any(test, all(debug_assertions, feature = "test-routes")))]
            routes: crate::walk_routes::of_tests(),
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
            local_root: None,
            last_hour: last_hour::LastHour::off(),
            bound: Some(start),
            outside,
            forwarded: Arc::default(),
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

    /// The families that the walk sends to.
    pub fn family(&self) -> Family {
        self.family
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
    /// setting changes it. The counts of the last hour are carried with it.
    ///
    /// The shortened names the `relaxed` mode disbelieved are carried where the store of zone cuts
    /// is the same one, because they are what the servers of those zones said. A new store is a
    /// new root, and what its zones say is another question. Review found a reload forgetting them.
    ///
    /// The local copy of the root stays the one this walk was given, or none.
    #[must_use]
    pub fn keeping(mut self, previous: &Self) -> Self {
        self.health = Arc::clone(&previous.health);
        self.last_hour = previous.last_hour.clone();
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
            .walk_judged(&mut walk, request, deadline, judging.as_mut())
            .await;
        path.absorb(walk.take_path(), Purpose::Answer);
        let resolved = resolved?;
        let (bare, handed) = (resolved.is_bare(), resolved.handed());
        let mut reply = reply_of(request, resolved);
        let hops = walk.take_hops();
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
            verdict: judging.map(|judging| verdict_of(request, handed.is_some(), judging.sets)),
            arrived: walk.arrived(),
            bare,
            handed,
            hops,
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
            .walk_judged(&mut walk, request, deadline, Some(&mut judging))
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
        let (bare, handed) = (resolved.is_bare(), resolved.handed());
        let mut reply = reply_of(request, resolved);
        let hops = walk.take_hops();
        if let (Some(option), Some(scope)) = (request.client_subnet, walk.subnet_scope()) {
            let edns = dns_proto::Edns::new(dns_proto::Edns::DEFAULT_PAYLOAD_SIZE)
                .with_client_subnet(Some(&option.with_scope(scope)));
            reply.edns = Some(edns);
        }
        let walked = Walked {
            reply,
            verdict: Some(verdict_of(request, handed.is_some(), judging.sets)),
            arrived: walk.arrived(),
            bare,
            handed,
            hops,
        };
        (Ok(walked), back)
    }

    /// Walk to the reply for one chain question of another driver, and judge nothing of it: the
    /// chase that asked checks the sets itself. The forwarding driver asks the walk this way for a
    /// chain question its route sends to the walk.
    ///
    /// Each exchange of the walk is recorded in `path`, on an error too. Its datagrams offer what
    /// `offer`, the state of the client question of the chase, says.
    ///
    /// With the reply comes the local copy of the root that gave records of its answer, where one
    /// did, which the chain reply of the chase carries.
    pub async fn resolve_unjudged(
        &self,
        request: &Request<'_>,
        deadline: Instant,
        offer: &Offer,
        path: &mut Path,
    ) -> Result<(Message<'static>, Option<Arc<Installed>>), IterationError> {
        let seen = self.flushes.as_ref().map(|flushes| flushes.seen());
        let mut walk = Walk::new(self.limits)
            .offering(offer)
            .seeing(seen)
            .tracing(path.nested())
            .fetching_chain();
        // A chain question of another driver, so its steps and its count are those of a chain.
        walk.replace_purpose(Purpose::Chain);
        let resolved = self.walk(&mut walk, request, deadline, None).await;
        path.absorb(walk.take_path(), Purpose::Answer);
        Ok((reply_of(request, resolved?), walk.replace_copy(None)))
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
    /// otherwise lifts on one reply. Where the closest zone of `name` is the root, or the store
    /// holds no zone for it, and the local copy of the root is in force, the second and last state
    /// comes from the reply of the copy, which stands in for every root server.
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
        // The public tree does not answer for a name of a forward, so nobody is asked, and a walk
        // that stopped at an alias into one gives no state: the anchor never lifts on either.
        if self.forward_owning(name).is_some() {
            return vec![None];
        }
        let probing = Self {
            cache: None,
            validator: Some(Arc::new(validator.ignoring_negative_anchors())),
            stray: Stray::Deny,
            ..self.uncounted()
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
        if walked
            .as_ref()
            .is_some_and(|walked| walked.handed.is_some())
        {
            return vec![None];
        }
        let mut states = vec![
            walked
                .and_then(|walked| walked.verdict)
                .map(|verdict| verdict.validation),
        ];
        if let Some(state) = probing.probe_copy(name, &request, deadline).await {
            states.push(state);
            return states;
        }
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
            ..self.uncounted()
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
        let now = StdInstant::now();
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
        let chase = self.probe_chase(&step, &request.question, zone.apex())?;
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
        // The exchange is a step of the walk, whose path is off, so its queries count as those of
        // every step do.
        if let Some(step) = Exchanged::of(&exchange, socket, UpstreamProtocol::Udp, now.elapsed()) {
            step.record(&mut walk, zone.apex(), request, outcome_of(&exchange.reply));
        }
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
        if unwalkable_reply(&reply, asked, &self.forwarded, socket) {
            return None;
        }
        let (step, _) = self
            .judge(
                &mut walk,
                &reply,
                asked,
                zone,
                request,
                Query::Whole,
                address,
                socket,
                StdInstant::now(),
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
            if let Some(refused) = self.refuses(walk, &request.question) {
                return Err(refused);
            }
            let qtype = request.question.qtype;
            let mut collected = Collected::default();
            let mut effective: Name<'static> = request.question.name.clone().into_owned();
            loop {
                let now = StdInstant::now();
                // A walk of a stub stops at a name outside the stub. Where an alias led there, the
                // chain so far is the answer, and the caller chases the rest on the route of that
                // name. The store of the stub has nothing to say about it.
                if let Some(start) = &self.bound
                    && !effective.is_subdomain_of(start.apex())
                {
                    let records = collected.into_records(walk);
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
                        // asks the root's servers. Found by review. The copy asks nobody.
                        let copied = self.copy_root(now);
                        let apex = Name::root();
                        let marked = self.failing_beside(&effective, &apex, now, copied.is_some());
                        if let Some(failed) = marked {
                            return Err(IterationError::Unresolvable { zone: failed });
                        }
                        match copied {
                            Some(root) => root,
                            None => self
                                .root(walk, deadline)
                                .await
                                .map_err(IterationError::Priming)?,
                        }
                    }
                };
                // A zone whose every server failed a moment ago fails again at once, rather than
                // costing a timeout for every name in it (RFC 9520 section 3.2). So does a name
                // in a failed zone below the closest one, whose delegation died: asking its
                // parent about it is the flood section 3.3 forbids. Review found the first
                // version reading the closest zone alone.
                let copied = zone.apex().is_root() && self.copy_in_force().is_some();
                if let Some(failed) = self.failing_beside(&effective, zone.apex(), now, copied) {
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
                                    records: collected.into_records(walk),
                                });
                            }
                            Short::Rewritten { records, target } => {
                                walk.follow(1).map_err(IterationError::Spent)?;
                                if let Some(judging) = judging.as_deref_mut()
                                    && !self.judges_no_cut(qtype, Some(&target))
                                {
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
                                return Ok(Resolved::TooLong(collected.into_records(walk)));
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
                        mut copy,
                        ..
                    } = self
                        .ask(walk, &zone, &asking, Query::Whole, None, deadline)
                        .await?;
                    // The reply is judged where it is read, with its own evidence, and the zone
                    // asked as its speaker.
                    if let Some(judging) = judging.as_deref_mut()
                        && !self.judges_no_cut(qtype, step_target(&step))
                        && let Some(chase) =
                            judging.chase_of(&step, &asking.question, zone.apex(), arrived, &copy)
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
                                Some((again, judged, of_copy)) => {
                                    (step, verdict, copy) = (again, judged, of_copy);
                                }
                                None => judging.held = first,
                            }
                        }
                        if let Some(verdict) = verdict {
                            judging.sets.extend(verdict.sets);
                        }
                    }
                    // Where `ask_again` replaced the step, its reply arrived later. The time of the
                    // first reply still holds, so the records lose a little more than they spent,
                    // and never less. The tag of the copy is that of the reply that holds them.
                    if !matches!(step, Step::Referred(_)) {
                        walk.note_arrived(arrived);
                        walk.note_copy(copy.as_ref());
                    }
                    match step {
                        Step::Answered { records, evidence } => {
                            collected.extend_proved(records, &evidence, judged(&judging));
                            return Ok(Resolved::Answer {
                                records: collected.into_records(walk),
                                zone: zone.apex().clone(),
                                evidence,
                            });
                        }
                        Step::Denied { denial, records } => {
                            collected.extend_proved(records, &denial.evidence, judged(&judging));
                            return Ok(Resolved::Denial {
                                denial,
                                records: collected.into_records(walk),
                            });
                        }
                        Step::TooLong { records, evidence } => {
                            collected.extend_proved(records, &evidence, judged(&judging));
                            return Ok(Resolved::TooLong(collected.into_records(walk)));
                        }
                        Step::Restart {
                            effective,
                            records,
                            evidence,
                        } => {
                            collected.extend_proved(records, &evidence, judged(&judging));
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
                        records: collected.into_records(walk),
                        zone: zone.apex().clone(),
                        evidence: tadoru_core::Evidence::default(),
                    });
                }
                // The walk asks the public tree about no name of a forward, so it stops at an alias
                // into one, and the pipeline asks that forward for the target.
                if self.forward_owning(&target).is_some() {
                    let records = collected.into_records(walk);
                    return Ok(Resolved::Handed { records, target });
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
                walk.note_arrived(StdInstant::now());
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
                .holds(zone.apex(), child, StdInstant::now())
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
        let (step, from, arrived, mut copy) = match self
            .ask(walk, zone, &asking, Query::Shortened, None, deadline)
            .await
        {
            Ok(Heard {
                step,
                from,
                arrived,
                copy,
                ..
            }) => (step, from, arrived, copy),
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
                        let chase = chase.with_copy(copy.clone());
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
                            walk.note_copy(copy.as_ref());
                            short
                        }
                    },
                    None => Short::Stop,
                }
            }
            Step::TooLong { records, .. } => {
                walk.note_arrived(arrived);
                walk.note_copy(copy.as_ref());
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
                    let chase = chase.with_copy(copy.clone());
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
                            Some((Step::Denied { denial: again, .. }, Some(judged), of_copy)) => {
                                (denial, verdict, copy) = (again, Some(judged), of_copy);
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
                        let until = StdInstant::now() + Duration::from_secs(seconds);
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
                walk.note_copy(copy.as_ref());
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
        let now = StdInstant::now();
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
        arrived: StdInstant,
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
        let now = StdInstant::now();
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
    /// Answers with the second reply, its verdict, which is `None` where the reply is not judged,
    /// such as a referral, and the tag of the copy of the root that gave it, which takes the place
    /// of the tag of the first. Answers `None` to keep the first reply: no other server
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
    ) -> Result<Option<(Step, Option<Verdict>, Option<Arc<Installed>>)>, IterationError> {
        tracing::debug!(
            zone = %zone.apex(),
            server = %from,
            "a reply lacked the records its proof needs, so one more server is asked"
        );
        // An error that ends the walk goes on, so a deadline spent here is not the first reply
        // kept. Any other error keeps the first reply. Found by review.
        // The tag of the reply that replaces the first goes with it. The copy is passed over here,
        // so it is `None`.
        let Heard {
            step,
            arrived,
            copy,
            ..
        } = match self
            .ask(walk, zone, asking, query, Some(from), deadline)
            .await
        {
            Ok(heard) => heard,
            Err(error) if ends_the_walk(&error) => return Err(error),
            Err(_) => return Ok(None),
        };
        let Some(chase) = judging.chase_of(&step, &asking.question, zone.apex(), arrived, &copy)
        else {
            return Ok(Some((step, None, copy)));
        };
        HeldReplies::doubt_before(walk, Some(arrived));
        let judged = self
            .validate(walk, judging, chase, step_records(&step), deadline)
            .await;
        HeldReplies::doubt_before(walk, None);
        match judged {
            Ok(verdict) => Ok(Some((step, Some(verdict), copy))),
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
    /// of that server is passed over, because a reply is what the server holds. Where it is set,
    /// the local copy of the root is passed over too, and the root servers get the question. A
    /// root that the walk took from the copy goes to the root servers of the store or of priming.
    async fn ask_servers(
        &self,
        walk: &mut Walk,
        zone: &Delegation,
        asking: &Request<'_>,
        query: Query,
        passing: Option<IpAddr>,
        deadline: Instant,
    ) -> Result<Heard, IterationError> {
        if passing.is_none()
            && zone.apex().is_root()
            && let Some(copy) = self.copy_asked()
            && let Some(heard) = self.ask_copy(walk, zone, asking, query, &copy, deadline)?
        {
            return Ok(heard);
        }
        let primed = self
            .root_servers_of(walk, zone, &asking.question.name, deadline)
            .await?;
        let zone = primed.as_ref().unwrap_or(zone);
        let mut round = Round::open(self, walk, zone, asking, query, passing)?;
        while let Some(Next {
            server,
            again_alone,
            first,
        }) = round.next_server()
        {
            let addresses = match server.addresses.is_empty() {
                true => {
                    let until = round.lookup_until(self, first, deadline);
                    let found = self
                        .address_of(walk, zone.apex(), server.name, deadline, until)
                        .await?;
                    round.reachable(self, found)
                }
                false => server.addresses,
            };
            // A server named outside the zone shows its addresses only after the lookup.
            if ask::passed(passing, &addresses) {
                continue;
            }
            let mut tried = false;
            for address in addresses {
                let (socket, allowance) = match round.entry(self, walk, address, again_alone) {
                    Entry::Pass => continue,
                    Entry::Asked => {
                        tried = true;
                        continue;
                    }
                    Entry::Left => {
                        tried = true;
                        break;
                    }
                    Entry::Ask { socket, allowance } => (socket, allowance),
                };
                let timing = ask::timed(self, walk, deadline)?;
                // The first exchange of the zone can hedge. Whichever reply wins is the one the
                // rest of this loop reads, so the address and the socket of `Fetched` name the
                // server that sent it, not `address` and `socket`. The budget is asked again
                // here, because a lookup before this can have spent the room for two. Found by
                // review.
                let raced = match round.start(self, walk, address) {
                    Start::Hedge(hedge) => {
                        let sent = Outgoing {
                            asking,
                            asked: round.asked,
                            query,
                            on_mismatch: round.on_mismatch,
                            deadline,
                        };
                        Some(
                            self.race(
                                walk,
                                &sent,
                                (address, socket),
                                hedge,
                                (timing.until, timing.full),
                            )
                            .await?,
                        )
                    }
                    Start::Group(members, mut reserved) => {
                        let sent = Outgoing {
                            asking: &round.plain,
                            asked: round.asked,
                            query,
                            on_mismatch: round.on_mismatch,
                            deadline,
                        };
                        let raced = self
                            .group(
                                walk,
                                &sent,
                                &members,
                                (timing.until, timing.full),
                                &mut reserved,
                            )
                            .await?;
                        round.stopped_by(&raced, &members);
                        Some(raced)
                    }
                    Start::Alone => None,
                };
                let (fetched, exchange, step) = match raced {
                    Some(raced) => round.fetched_of(raced),
                    None => {
                        let carries = round.carries(self, address);
                        let exchange = self
                            .client
                            .exchange_counted(
                                Ask {
                                    request: round.sent(carries),
                                    protocol: UpstreamProtocol::Udp,
                                    address: &UpstreamAddress::plain(socket),
                                    deadline: timing.until,
                                    recursion: Recursion::Clear,
                                    on_mismatch: round.on_mismatch,
                                },
                                // A wait that no deadline of the walk cut is the one whose loss
                                // marks its server.
                                &Sends::within(allowance)
                                    .spending(walk.budget())
                                    .uncut(timing.until == timing.full),
                            )
                            .await;
                        let mut took = timing.now.elapsed();
                        let exchange = match carries {
                            true => {
                                // The first exchange is a step where the retry without the
                                // option cannot follow it, because the bound of the walk is
                                // spent.
                                let first =
                                    Exchanged::of(&exchange, socket, UpstreamProtocol::Udp, took);
                                let said = outcome_of(&exchange.reply);
                                match self
                                    .checked_subnet(
                                        walk,
                                        asking,
                                        &round.plain,
                                        address,
                                        exchange,
                                        timing.until,
                                        round.on_mismatch,
                                        allowance,
                                    )
                                    .await
                                {
                                    Ok((exchange, again)) => {
                                        if let Some(ended) = again {
                                            took = ended.duration_since(timing.now);
                                        }
                                        exchange
                                    }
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
                        Fetched::alone(address, socket, exchange, took)
                    }
                };
                let booked = round.booked(
                    self,
                    walk,
                    &fetched,
                    &exchange,
                    step,
                    again_alone,
                    server.name,
                    &timing,
                )?;
                tried = true;
                match round.heard(self, walk, fetched, exchange, booked, &timing, server.name)? {
                    Then::Answered(heard) => return Ok(heard),
                    Then::NextAddress => continue,
                    Then::NextServer => break,
                }
            }
            round.tally(tried);
        }
        // No server answered, and one of them replied in another case. That server gets the rest
        // of the sequence now: over TCP with a fresh case, and then in the caller's case. Silent
        // servers after it can spend the deadline first, and then the zone fails as a silent zone
        // does.
        if let Some((address, socket, allowance)) = round.escalation(walk) {
            walk.permit().map_err(IterationError::Spent)?;
            let now = Instant::now();
            if now < deadline {
                // The same rule for the client subnet as the first exchange, and the same checks on
                // its reply. The first version sent `asking` whatever the zone was, and read the
                // reply unchecked. Found by review.
                let carries = round.carries(self, address);
                let full = now + self.client.timeout();
                let until = deadline.min(full);
                let exchange = self
                    .client
                    .exchange_after_mismatch(
                        round.sent(carries),
                        &UpstreamAddress::plain(socket),
                        until,
                        Recursion::Clear,
                        &Sends::within(allowance).spending(walk.budget()),
                    )
                    .await;
                // The one time of the step and the count, taken as the exchange returns. Where the
                // question goes again without the option, it is the time that retry returned.
                let mut took = now.elapsed();
                let exchange = match carries {
                    true => {
                        let first = Exchanged::of(&exchange, socket, UpstreamProtocol::Tcp, took);
                        let said = outcome_of(&exchange.reply);
                        match self
                            .checked_subnet(
                                walk,
                                asking,
                                &round.plain,
                                address,
                                exchange,
                                until,
                                OnMismatch::Escalate,
                                allowance,
                            )
                            .await
                        {
                            Ok((exchange, again)) => {
                                if let Some(ended) = again {
                                    took = ended.duration_since(now);
                                }
                                exchange
                            }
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
                let to = (address, socket);
                let ended = (took, until < full);
                if let Some(heard) = round.escalated(self, walk, exchange, to, ended)? {
                    return Ok(heard);
                }
            }
        }
        Err(round.unanswered(self, walk, deadline))
    }

    /// Leave `address` alone for `zone`, because it answered for the zone as though it did not
    /// hold it. The first answer per server and zone in each interval gets a line, because the
    /// owner of the zone is the one who can fix it.
    fn note_lame(&self, zone: &Name<'static>, address: IpAddr, now: StdInstant) {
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
    ///
    /// The time is the end of the query without the option, or `None` where none went, so the work
    /// on a reply is in no time of its server.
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
    ) -> Result<(Exchange, Option<Instant>), IterationError> {
        counter!(ECS_SENT).increment(1);
        let Some(option) = sent.client_subnet else {
            return Ok((exchange, None));
        };
        let Ok(reply) = &exchange.reply else {
            return Ok((exchange, None));
        };
        let now = StdInstant::now();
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
                return Ok((exchange, None));
            }
            if let Err(bound) = walk.permit() {
                // The refusal is the end of the exchange, and nobody reads it after this.
                self.last_hour.count(Attempt::Failed);
                return Err(IterationError::Spent(bound));
            }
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
            let ended = Instant::now();
            if refused_edns
                && retry
                    .reply
                    .as_ref()
                    .is_ok_and(|reply| !crate::is_failure_code(reply.rcode()))
            {
                unsupported(walk);
            }
            let both = Exchange {
                queries: exchange.queries + retry.queries,
                used: exchange.used.and(retry.used),
                reply: retry.reply,
                replied: exchange.replied || retry.replied,
                lost_large: exchange.lost_large || retry.lost_large,
            };
            return Ok((both, Some(ended)));
        }
        match reply.edns.as_ref().and_then(dns_proto::Edns::client_subnet) {
            None => {
                unsupported(walk);
                Ok((exchange, None))
            }
            Some(Ok(echoed))
                if echoed.address() == option.address() && echoed.source() == option.source() =>
            {
                self.health.mark_subnet(address, true, now);
                walk.note_subnet_scope(echoed.scope());
                Ok((exchange, None))
            }
            Some(_) => {
                counter!(ECS_MISMATCHES).increment(1);
                let refused = Exchange {
                    queries: exchange.queries,
                    used: exchange.used,
                    reply: Err(UpstreamError::SubnetMismatch {
                        address: tadoru_core::Destination::Address(self.socket(address)),
                    }),
                    replied: exchange.replied,
                    lost_large: exchange.lost_large,
                };
                Ok((refused, None))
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
            .read(|exchange: &Exchange| useful(&exchange.reply, sent, self))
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
        let read_useful = useful(&group.ended.exchange.reply, sent, self);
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
            if used.total() > 0 {
                self.dropped(address, waited);
            }
            return lost;
        };
        let replied = replied(&exchange);
        let ran = last_hour::Ran::of(&exchange, cut);
        match exchange.reply {
            Ok(_) => {
                lost.heard = true;
                match useful(&exchange.reply, sent, self) {
                    true => self.sample(address, took),
                    // A useless reply is worth what silence is worth.
                    false => {
                        lost.rejected = true;
                        self.useless(address);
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
                self.failed(address, &error, ran);
            }
        }
        lost
    }

    /// Read one reply of `zone`'s server at `socket`, and answer with the step the walk takes, or
    /// `None` where the server said nothing useful and the next one gets the question. With the step
    /// comes the count of aliases that the walk was charged for it.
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
        arrived: StdInstant,
    ) -> Result<Option<(Step, usize)>, IterationError> {
        let Reading { step, followed } =
            Step::read_with(reply, asked, arrived, self.stray, &self.forwarded);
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
                return Ok(Some((Step::Referred(child), 0)));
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
                return Ok(Some((Step::StopShortening(said), 0)));
            }
            Step::StopShortening(_) => {}
            // The aliases this reply led through spend from the same bound as a restart.
            step => {
                walk.follow(followed).map_err(IterationError::Spent)?;
                return Ok(Some((step, followed)));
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
            let now = StdInstant::now();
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
        if let (Ok(verdict), Some(failure)) = (&verdict, chase.copy_failure())
            && self.withdraw_copy(failure, verdict.validation).asks_again()
        {
            judging.copy_failed.extend(verdict.sets.iter().cloned());
        }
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
            let read_at = judging.read_at;
            chase.next_blocking(deadline, move |chase| {
                let chains = |_: &Name<'_>| &*validator.chain;
                let trust = Trust {
                    anchors: &anchors,
                    chains: &chains,
                    cuts: Some(&delegations),
                    wall,
                    negative: &negative,
                    system_time,
                    read_at,
                    support: validator.support,
                    failure_ttl: validator.failure_ttl,
                    // A link this resolution proves is dropped where a flush ran since it started,
                    // as every other write of it is.
                    seen: seen.zip(flushes.as_deref()),
                };
                chase.next(&trust, StdInstant::now())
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
        for _ in 0..3 {
            match validator.chain.ask(question) {
                crate::inflight::Joined::Leader(leader) => {
                    // The reply keeps the copy of the root that gave it, and every waiter of the
                    // flight hears it with that tag.
                    let reply = self
                        .chain_reply(walk, validator, question, seen, deadline)
                        .await?;
                    return Ok(Flight::Led(leader, reply));
                }
                crate::inflight::Joined::Waiter(mut waiting) => {
                    match tokio::time::timeout_at(deadline, waiting.recv()).await {
                        Ok(Some(Some(reply)))
                            if reply.for_chase(seen, StdInstant::now()).is_none() =>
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
        let reply = self
            .chain_reply(walk, validator, question, seen, deadline)
            .await?;
        Ok(Flight::Heard(reply))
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
        let mut sets: Vec<(Name<'static>, RecordSet, StdInstant)> = Vec::new();
        for rtype in families.iter().copied() {
            let request = Request::new(Question {
                name: server.clone(),
                qtype: rtype,
                qclass: Class::IN,
            });
            // The address of a server is not part of the answer, so its reply leaves the time alone.
            // The time its own reply arrived is read on the way, and its set lives from then. Review
            // found the time the walk returned used, which can come later.
            let held = (walk.arrived(), walk.replace_copy(None));
            walk.restore_arrived(None);
            // Its exchanges are lookups of the path, inside a chain question too.
            let asking = walk.replace_purpose(Purpose::Lookup);
            let resolved = self.walk(walk, &request, deadline, None).await;
            walk.replace_purpose(asking);
            let arrived = StdInstant::now();
            walk.restore_arrived(held.0);
            walk.replace_copy(held.1);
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
                Resolved::Handed { records, .. } => (records, None, false),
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
        sets: Vec<(Name<'static>, RecordSet, StdInstant)>,
    ) {
        let Some(apex) = keep else {
            return;
        };
        if !self.unflushed(walk) || self.pins(apex) {
            return;
        }
        let now = StdInstant::now();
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
            return match outside.route_of(server, || walk.wall()) {
                // The addresses of the families of the mode, in its order, as a lookup asks for
                // them: IPv6 first where it is preferred, and where the mode asks for one family
                // alone, the first that has an address. Review found the order of the zone kept,
                // and then IPv6 asked under `Enabled` after IPv4 failed.
                Some(crate::stub::Resolved::Zone(addresses)) => {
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
                Some(crate::stub::Resolved::Forward(forwarders)) => {
                    self.ask_forwarders(forwarders, walk, server, until).await
                }
                Some(crate::stub::Resolved::Stub(other)) => {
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
        if let Some(route) = crate::walk_routes::of(&self.routes, address) {
            return route;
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

/// The step one server's reply gave, the address that server answered at, when the reply
/// arrived, and the local copy of the root that gave it, where one did.
#[derive(Debug, Clone)]
struct Heard {
    step: Step,
    from: IpAddr,
    arrived: StdInstant,
    copy: Option<Arc<Installed>>,
    /// The aliases that the walk was charged for the step.
    followed: usize,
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
    /// of `zone`, with the purpose the walk has now. Each step counts its queries where `zone` is
    /// below the root, whether the path records or not.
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
        ask::sent_below_root(zone, purpose, self.queries);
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
            Step::read(reply, asked, StdInstant::now()).step,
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
    arrived: StdInstant,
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
    it: &Iteration,
) -> bool {
    let Ok(reply) = reply else {
        return false;
    };
    // A reply the walk refuses for its alias chain is no answer, so it wins no race: the other half
    // is read where it is useful. Read as the data it holds, a crowded reply beat a clean one, and
    // the zone failed with the clean answer dropped. Found by review.
    if unwalkable(reply, sent.asked, &it.forwarded).is_some() {
        return false;
    }
    match Step::read_with(
        reply,
        sent.asked,
        StdInstant::now(),
        it.stray,
        &it.forwarded,
    )
    .step
    {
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

#[cfg(test)]
mod tests;
