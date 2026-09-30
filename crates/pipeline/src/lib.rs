//! The transport-neutral request pipeline: query bytes in, response bytes out.
//!
//! Every transport calls [`DnsService::handle`]. The transport reads bytes from
//! a socket and writes bytes back. It decides nothing about DNS. Everything that
//! decides what a query means lives here.
//!
//! The stages run as plain sequential code inside `handle`: decode, policy,
//! route, answer, finalize. They are not a chain of handler objects.
//!
//! A later phase adds work to a stage rather than a layer to a stack. Phase 02
//! puts the cache and the forwarder in `route`. Phase 04 puts blocking in
//! `policy`.
//!
//! See `docs/01-wire-format-and-transports/07-request-pipeline.md`.

mod identity;
pub mod rate;
pub mod scoped;
pub mod telemetry;

use std::net::SocketAddr;
use std::sync::{Arc, Mutex, PoisonError, Weak};

use arc_swap::ArcSwap;
use std::time::{Duration, Instant};

use ariadne_core::cached;
use ariadne_core::{ClientName, Generation, NegativeAnswer, Observed, RecordSet, Via};
use cache::{Cache, TtlLimits};
use metrics::{counter, histogram};
use resolver::{Admitted, InFlight, Request, Resolution, UpstreamHealth, assemble, cacheable};
use state::telemetry::Source;

// `with_upstreams` takes this type, so a caller that cannot name it cannot call
// the function. Re-exported rather than duplicated, so there stays one
// definition of an upstream in the workspace.
pub use resolver::Upstream;

use dns_proto::{
    Class, ClientSubnet, Edns, ExtendedError, InfoCode, MAX_MESSAGE_LEN, Message, MessageKind,
    Name, Opcode, Question, RData, Rcode, Record, RecordType, Ttl, TxtData,
};

// `QueryContext` carries this type, so a transport that cannot name it cannot
// call `handle`. It moved to `core` because `Observed` holds one, and a crate
// below this one cannot name a type inside it. Re-exported rather than
// duplicated, so there stays one definition of a transport in the workspace
// (`05-client-identity.md`).
pub use ariadne_core::Transport;

/// What a transport knows about a query before anything parses it.
#[derive(Debug, Clone, Copy)]
pub struct QueryContext {
    pub client: SocketAddr,
    /// The local address the query was sent to, which names the listener.
    ///
    /// Every transport knows it: a UDP worker reads it from its own socket, and
    /// a TCP transport reads it from the accepted connection.
    pub arrived_on: SocketAddr,
    pub transport: Transport,
    /// The largest UDP response this server will send, before the peer's own
    /// limit is taken into account. Ignored on a stream transport.
    pub max_udp_payload: u16,
    pub received_at: Instant,
}

impl QueryContext {
    /// What this server saw, as the observed part of an identity.
    ///
    /// The whole context is not that part: the payload limit and the arrival
    /// moment are about answering the query rather than about who asked
    /// (`05-client-identity.md`).
    pub const fn observed(&self) -> Observed {
        Observed {
            client: self.client,
            arrived_on: self.arrived_on,
            transport: self.transport,
        }
    }
}

/// What the transport must do with the buffer after `handle` returns.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Response {
    /// Bytes were written. Send them.
    Answered,
    /// Nothing was written. Send nothing.
    ///
    /// Silence is the only safe answer to a packet we cannot read, because a
    /// reply to a forged source address makes this server an amplifier.
    Drop,
    /// Bytes were written. Send them, then close the connection they came on.
    ///
    /// For a client over a rate limit on a stream. Silence there protects nothing, because the
    /// connection already cost this server its state, and a client that gets silence waits for
    /// its own timeout (`05-recursive-resolver/07-rate-limiting.md`). A datagram transport never
    /// gets this, because a limited datagram is dropped.
    AnsweredThenClose,
}

/// The pipeline.
///
/// Cheap to clone, so every transport worker holds its own copy. It holds only
/// settings today. When it gains real state, such as a cache handle or a
/// configuration snapshot, that state goes behind an `Arc` and this stays cheap.
#[derive(Debug, Clone)]
pub struct DnsService {
    /// Answers already known, so the same question is not asked upstream twice.
    ///
    /// Shared by every clone, because a cache per transport worker would divide
    /// the hit ratio by the number of workers.
    cache: Arc<Cache>,
    /// What the running generation says, and what was built from it.
    ///
    /// One pointer, read once per query and swapped whole when a generation
    /// activates (`07-hot-reload.md`). Whole is the point: a query that read the
    /// deadline from one generation and the upstream list from another would be
    /// answered under a configuration that never existed.
    policy: Arc<ArcSwap<Policy>>,
    /// Where a row per answered query goes, when there is a query log.
    ///
    /// `None` means the log is off or its database could not be opened, and the
    /// server answers either way: losing the log is not worth losing DNS
    /// (`08-state-stores.md`).
    queries: Option<state::QueryLog>,
    /// The compiled blocklists, which the refresh task owns and swaps.
    ///
    /// Its own pointer rather than part of the policy, because the two change for different
    /// reasons: the policy changes when a revision does, and this changes when a source is
    /// fetched. A request reads both once (`02-atomic-list-compilation.md`).
    sources: Arc<ArcSwap<blocklist::Sources>>,
    /// Whether blocking is on, read once per query beside the policy.
    ///
    /// Its own pointer rather than part of the policy: it is runtime state that a restart
    /// forgets, not a generation, and `api` writes it directly without depending on this crate
    /// (`04-blocking-responses.md`).
    switch: Arc<ArcSwap<ariadne_core::Switch>>,
    /// How much each client has asked this minute (`05-recursive-resolver/07-rate-limiting.md`).
    ///
    /// Shared by every clone and kept across a reload. A generation changes the limits, and a
    /// client that was over them stays counted.
    rates: Arc<rate::RateTable>,
    /// The costly failures each client prefix met a moment ago, which hold it off the same name
    /// for a second (`05-recursive-resolver/07-rate-limiting.md`).
    suppressed: Arc<rate::Suppressed>,
    /// Answers that are true for part of the internet only, which a client subnet option earned
    /// (`05-recursive-resolver/08-ecs.md`). Shared by every clone, beside the plain cache.
    scoped: Arc<scoped::Scoped>,
    /// How many resolutions run at once, kept across a reload (`09-outbound-network.md`).
    capacity: Arc<rate::Capacity>,
    /// What a cache snapshot needs to know about `store_names`
    /// (`06-advanced-cache/03-persistent-cache.md`). `reload` holds the lock across its swap, and
    /// `cache_snapshot` holds it across its read of the policy.
    names: Arc<Mutex<NamesKept>>,
    /// How many flushes ran, outside the policy so a reload keeps it. Each resolution reads it at
    /// its start, and the walk of the recursive mode reads the same one
    /// (`06-advanced-cache/04-cache-api.md`).
    flushes: Arc<ariadne_core::Flushes>,
}

/// Which answers a cache snapshot may hold, as `store_names` goes off and on.
#[derive(Debug, Default)]
struct NamesKept {
    /// Each replaced policy that ran with `store_names` off, while something still holds it. A
    /// fetch task holds the policy it started under until it ends, and it can store its answer
    /// long after the query that started it gave up. So while one of these lives, an answer to a
    /// name asked with the switch off can still arrive.
    off: Vec<Weak<Policy>>,
    /// The first moment a snapshot may hold an answer from. Set by the first snapshot that finds
    /// `off` empty, which is after the last of those answers arrived.
    since: Option<Instant>,
    /// How many times a reload turned `store_names` off. The snapshot task compares it, because a
    /// revision signal can merge an off and an on that come close together.
    turned_off: u64,
}

/// What a snapshot taken now may hold.
#[derive(Debug, PartialEq, Eq)]
enum Kept {
    /// A policy that ran with `store_names` off is still held, so an answer it fetched can still
    /// arrive, even during the walk of a snapshot. No snapshot is written.
    Waiting,
    /// Every answer that arrived from this moment, or every answer where it is `None`.
    From(Option<Instant>),
}

impl NamesKept {
    /// Drop each policy nobody holds any more, and move `since` to now where that empties `off`.
    /// Then say what a snapshot taken now may hold.
    fn settle(&mut self, now: Instant) -> Kept {
        let waiting = !self.off.is_empty();
        self.off.retain(|off| off.strong_count() > 0);
        if !self.off.is_empty() {
            return Kept::Waiting;
        }
        if waiting {
            self.since = Some(now);
        }
        Kept::From(self.since)
    }
}

/// The settings a generation gives the query path.
///
/// Plain data, so it can be compared and carried. What is **built** from it, the
/// forwarder and its latency history, lives in [`Policy`] beside it.
#[derive(Debug, Clone)]
pub struct Settings {
    /// How long one query gets before the server gives up and answers SERVFAIL.
    pub deadline: Duration,
    /// The walk from the root, where the server recurses rather than forwards.
    ///
    /// `Some` means every name no zone and no `[[forward]]` covers is walked to, and
    /// `forwarding.upstreams` is then empty: the configuration reader refuses a file that asks for
    /// both (`05-recursive-resolver/01-iterative-resolution.md`). The rest of `forwarding` still
    /// applies, because its deadline bounds a walk as it bounds a forward, and the `[[forward]]`
    /// entries use its timeout and retries.
    pub recurse: Option<resolver::Iteration>,
    /// How long a resolution failure is remembered, so an upstream outage does
    /// not become a flood this server aims at itself.
    pub failure_ttl: Ttl,
    /// How long a query with stale data behind it waits for a refresh before the stale answer goes
    /// out (RFC 8767, `06-advanced-cache/01-serve-stale.md`). The window itself lives on the cache,
    /// which the sweep reads it from.
    pub stale_wait: Duration,
    /// How long a failed refresh with stale data behind it is remembered. While it lives, the
    /// stale answer goes out at once with no refresh, which is the failure recheck timer of RFC
    /// 8767 section 5 (ADR-038).
    pub stale_reset_ttl: Ttl,
    /// When a hit refreshes a cached answer before it expires, or `None` where prefetch is off
    /// (`06-advanced-cache/02-prefetch.md`). Off in the default here, so a test that counts
    /// upstream queries counts the ones it caused. The server builds it from `server.toml`, where
    /// it is on by default.
    pub prefetch: Option<ariadne_core::Prefetch>,
    pub forwarding: Forwarding,
    /// Whether a query log row may carry the name that was asked for.
    ///
    /// Applied here, where the row is made, because what is not written cannot
    /// leak (`12-privacy-levels.md`).
    pub store_names: bool,
    /// Whether a row may carry who asked: the address, and the client name with it.
    pub store_clients: bool,
    /// What this revision blocks.
    pub blocking: Blocking,
    /// Which clients this server does work for
    /// (`04-blocking-and-first-deploy/11-first-deploy-safety.md`).
    ///
    /// Read once per query, before anything is awaited. A query that needs the cache or an
    /// upstream is answered REFUSED for a client outside it, and a name a local zone holds is
    /// answered anyway: this server holds that data, so answering it does no work for anybody.
    ///
    /// Not behind an `Arc`, unlike the three tables below. It is a handful of ranges, so a
    /// revision copies less than a pointer's worth of indirection saves.
    pub recursion: ariadne_core::Recursion,
    /// How much one client inside that list can ask, and who is exempt
    /// (`05-recursive-resolver/07-rate-limiting.md`).
    pub rates: ariadne_core::RateLimits,
    /// What this server does with the EDNS Client Subnet option, in both directions
    /// (`05-recursive-resolver/08-ecs.md`). Off by default.
    pub subnets: ariadne_core::SubnetPolicy,
    /// How many resolutions run at once across every client, forwarded or walked. A query past it
    /// is answered SERVFAIL (`05-recursive-resolver/09-outbound-network.md`).
    pub max_resolutions: usize,
    /// The suffixes that go to a resolver the operator chose, rather than to the ordinary upstream
    /// list (`04-blocking-and-first-deploy/12-reverse-forwarding.md`).
    ///
    /// A name inside one of these beats a zone this build serves itself, and loses to a zone an
    /// operator wrote. Empty in a revision that names none, which is the default.
    pub forwards: ariadne_core::Forwards,
    /// Whether an answer from outside may point at a private address, and which names may
    /// (`04-blocking-and-first-deploy/11-first-deploy-safety.md`).
    ///
    /// Read once per answer that arrived from an upstream, before the answer reaches the cache.
    /// Not once per query: a query the cache answers is reading an answer this already passed.
    ///
    /// Not behind an `Arc`, for the reason `recursion` is not: a handful of names an operator
    /// wrote by hand copies less than the indirection saves.
    pub rebinding: ariadne_core::Rebinding,
    /// Who each query is, by the address it came from and the address it arrived on.
    ///
    /// One lookup per row the query log takes, and the name that comes back is what
    /// the row holds (`05-client-identity.md`). Not one per query: a query nothing logs
    /// asks nobody who it was.
    ///
    /// Behind an `Arc` so a query reads the table and never copies it. The copy happens
    /// once, where the binary builds these settings for a revision.
    pub clients: Arc<ariadne_core::Clients>,
    /// What each group blocks, numbered the way the client table's group ids count
    /// (`06-client-groups.md`).
    ///
    /// Behind an `Arc` for the reason the table is: a query reads it and copies nothing.
    pub groups: Arc<Groups>,
    /// The names this server answers for itself
    /// (`04-blocking-and-first-deploy/10-local-zone-lite.md`).
    ///
    /// Compiled where the revision was validated, so a lookup here is a map read and has no
    /// error case. Behind an `Arc` for the reason the two above are: every clone of the service
    /// and every query under this revision read one copy of the table.
    pub zones: Arc<zone::Zones>,
    /// What answers are validated with, where DNSSEC validation is on
    /// (`07-dnssec-validation/01-chain-of-trust.md`). `None` leaves it off, and the server works as
    /// phase 06 did. Its chain store is the ordinary route's. Each `[[forward]]` gets a store of
    /// its own, because a link one route proved says nothing true about another route's zone.
    pub dnssec: Option<Arc<resolver::Validator>>,
    /// Every `[[negative_trust_anchor]]` of the file, active or not. The validator reads the active
    /// entries from its own list, which the NTA task publishes. The snapshot load reads this one,
    /// and drops every name at or below a suffix of it (`07-dnssec-validation/04-trust-anchors.md`).
    pub negative_anchors: ariadne_core::NegativeAnchors,
}

impl Settings {
    /// The policy this query runs under.
    ///
    /// Two array reads after the address lookup: the client's group, and the group itself
    /// (`06-client-groups.md`).
    ///
    /// The `default` group where the table and the group list disagree about how many
    /// groups there are. Both come from one file, checked together, so a snapshot cannot
    /// disagree with itself. A caller that builds `Settings` by hand can, and the group
    /// every unnamed client is in is the answer that surprises an operator least.
    pub fn group_of(&self, client: ariadne_core::ClientId) -> &Group {
        let id = self.clients.group_of(client).unwrap_or_default();
        self.groups.at(id)
    }
}

/// Every group of one revision, as a request reads them.
///
/// The default group is its own field rather than the first element of the vector. Every
/// revision has that group, and a `Groups` with an empty vector would make
/// [`GroupId::DEFAULT`](ariadne_core::GroupId::DEFAULT) name nothing. So the type carries
/// the invariant instead of a comment asking a builder to keep it.
///
/// `06-client-groups.md` sketched one vector and a `default: GroupId` beside it. That field
/// is always zero, so it says nothing the constant does not.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Groups {
    default: Group,
    /// Every group the file declares past the default one, in the order the ids number
    /// them. Index zero here is group id one.
    rest: Vec<Group>,
}

impl Groups {
    /// The groups of one revision, the default one first.
    #[must_use]
    pub fn new(default: Group, rest: Vec<Group>) -> Self {
        Self { default, rest }
    }

    /// One group, or the default group for an id past the end of this list.
    ///
    /// No `Option`, because a query has to be answered. The id comes from the client table
    /// of the same revision, so the fallback is unreachable inside a published snapshot.
    #[must_use]
    pub fn at(&self, id: ariadne_core::GroupId) -> &Group {
        match id.index().checked_sub(1) {
            None => &self.default,
            Some(index) => self.rest.get(index).unwrap_or(&self.default),
        }
    }

    /// How many groups there are, the default one included.
    #[must_use]
    pub fn len(&self) -> usize {
        self.rest.len() + 1
    }

    /// Never true. It is here because a type with a `len` and no `is_empty` is a lint.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        false
    }
}

impl Default for Groups {
    /// The default group alone, blocking every baseline entry and no list.
    fn default() -> Self {
        Self::new(Group::default(), Vec::new())
    }
}

/// What one group blocks, as a request reads it.
///
/// The `config` half of this is `config::clients::GroupConfig`, which holds the sources as
/// the file named them. Here they are keys into the refresh task's map, resolved where the
/// snapshot becomes settings: `sources = "all"` is every source of the revision, and a
/// source added tomorrow is a new revision that builds this again
/// (`06-client-groups.md`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Group {
    /// What the group is called, which is what a log row carries.
    pub name: ariadne_core::GroupName,
    /// The keys that find this group's compiled content, in the order the group named the
    /// sources. Two groups naming one list hold two keys that resolve to one set.
    pub sources: Vec<blocklist::SourceKey>,
    /// Whether anything is tested for this group at all.
    pub blocking: bool,
    /// The names this group blocks and allows of its own, above the baseline entries.
    pub entries: Arc<blocklist::Rules>,
    /// The pattern rules of this group, compiled: the allow half and the block half.
    ///
    /// Compiled while the revision was validated, because a compile can fail and a query cannot
    /// refuse a revision that is already current (`07-regex-rules.md`). Two groups whose rules
    /// are the same list hold the same two lists, and every group of the revision holds the one
    /// program (ADR-034).
    pub patterns: blocklist::GroupPatterns,
    /// What a blocked answer is for this group.
    ///
    /// Resolved, unlike the `Option` in `config`: the group's own three keys where it wrote
    /// them, and the `blocking.toml` answer where it did not. One file cannot read the
    /// other, and the binary reads both.
    pub blocked: ariadne_core::Blocked,
    /// Whether the names inside an answer are tested as well as the name asked for.
    ///
    /// Resolved the same way as `blocked`: the group's own key where it wrote one, and the
    /// `blocking.toml` answer where it did not. Per group rather than per server, because the
    /// setting changes what this server protects and what it refuses: a group that keeps its
    /// lists can still tolerate one vendor's alias behavior, and turning the group's blocking
    /// off instead would take every rule away from it (`08-cname-cloaking.md`). Review found
    /// the first version, which was one switch for everybody.
    pub cname_blocking: bool,
    /// Whether `use-application-dns.net` is answered NXDOMAIN for this group.
    ///
    /// Resolved the same way as `blocked`. On by default, because a resolver that filters names
    /// and lets Firefox switch to another resolver filters nothing after the next update
    /// (`09-bypass-prevention.md`).
    pub canary: bool,
    /// Whether the two Private Relay start-up names are answered NXDOMAIN for this group.
    ///
    /// Off by default, and resolved the same way. Private Relay is a feature people pay for, so
    /// the operator asks for this rather than finding it (`09-bypass-prevention.md`).
    pub private_relay_blocked: bool,
}

impl Default for Group {
    /// The `default` group as a file that declares nothing gives it.
    ///
    /// No sources, so a caller that builds `Settings` by hand blocks the entries it wrote
    /// and no list. The binary fills the real key list in from the revision.
    fn default() -> Self {
        Self {
            name: ariadne_core::GroupName::default_group(),
            sources: Vec::new(),
            blocking: true,
            entries: Arc::default(),
            patterns: blocklist::GroupPatterns::default(),
            blocked: ariadne_core::Blocked::default(),
            cname_blocking: true,
            canary: true,
            private_relay_blocked: false,
        }
    }
}

/// What a revision says about blocking, for every group.
///
/// The operator's own entries travel here, compiled, because they are configuration
/// (`01-blocklist-engine.md`). Which sources a query tests is not here: a group names those,
/// and [`Group`] carries the keys (`06-client-groups.md`). The first version held one source
/// list beside the entries, which was the list of the one group there was.
///
/// What a blocked answer is is not here either, for the same reason. It was, and then a
/// group could write its own, so [`Group::blocked`] holds the resolved value and nothing
/// read the copy here. Found by review: one fact in two fields is one fact that can
/// disagree with itself. Whether the names inside an answer are tested went the same way, to
/// [`Group::cname_blocking`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Blocking {
    /// How long a blocked answer lives.
    pub ttl: Ttl,
    /// Whether a TXT question about a blocked name answers with the list and the rule.
    pub report: bool,
    /// A client address or subnet no rule ever blocks.
    pub bypass: Vec<ariadne_core::IpNet>,
    /// The operator's own block and allow entries, which beat every list.
    ///
    /// The baseline tier: it applies to every group that tests anything, and a group's own
    /// entries are read before it (`06-client-groups.md`). The word baseline rather than
    /// global, because a group allow entry cancels one of these.
    pub entries: Arc<blocklist::Rules>,
}

impl Default for Blocking {
    /// No entries and nobody bypassed, which is what a file that names nothing gives.
    ///
    /// Hand-written because a `Ttl` has no default: zero seconds is a lifetime somebody means, and
    /// deriving it would have made "nothing said" and "cache this for no time" the same value.
    fn default() -> Self {
        Self {
            ttl: BLOCKED_TTL,
            report: true,
            bypass: Vec::new(),
            entries: Arc::default(),
        }
    }
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            deadline: DnsService::DEFAULT_DEADLINE,
            recurse: None,
            failure_ttl: DnsService::DEFAULT_FAILURE_TTL,
            stale_wait: DnsService::DEFAULT_STALE_WAIT,
            stale_reset_ttl: DnsService::DEFAULT_STALE_RESET_TTL,
            prefetch: None,
            forwarding: Forwarding::to(Vec::new()),
            store_names: true,
            store_clients: true,
            blocking: Blocking::default(),
            recursion: ariadne_core::Recursion::default(),
            rates: ariadne_core::RateLimits::default(),
            subnets: ariadne_core::SubnetPolicy::default(),
            max_resolutions: DnsService::DEFAULT_MAX_RESOLUTIONS,
            forwards: ariadne_core::Forwards::default(),
            rebinding: ariadne_core::Rebinding::default(),
            clients: Arc::default(),
            groups: Arc::default(),
            zones: Arc::default(),
            dnssec: None,
            negative_anchors: ariadne_core::NegativeAnchors::default(),
        }
    }
}

/// One generation's settings, and what was built from them.
#[derive(Debug)]
struct Policy {
    /// Which generation this came from, so a reload can tell what changed. Zero
    /// before anything has been published.
    revision: u64,
    settings: Settings,
    /// Where to send a question this server cannot answer itself.
    ///
    /// `None` means no recursion is offered, which is what the transports get
    /// until an upstream list is configured. Behind an `Arc` so every transport
    /// worker's clone shares one socket budget.
    forwarder: Option<Arc<Forwarder>>,
    /// Each `[[forward]]` with the client that spends its destinations, in the order the file wrote
    /// them.
    ///
    /// One client per suffix rather than one shared, because a `Forwarder` holds the health and the
    /// latency of its own destinations. A router that is slow must not make a public upstream look
    /// slow, and a shared value averages the two
    /// (`04-blocking-and-first-deploy/12-reverse-forwarding.md`).
    ///
    /// The entry and its client are one value rather than two lists read by the same index. Review
    /// found the pair drifting apart without a sound: a missing client answered `None`, and the
    /// query then fell through to a route the operator did not ask for.
    by_suffix: Vec<(ariadne_core::Forward, Arc<Forwarder>)>,
    /// What the cache keys entries under, from the settings that decide what an
    /// answer **is** rather than how it was fetched.
    ///
    /// The upstream list is one of those: two upstreams can answer one name
    /// differently, which is what split horizon means. An answer fetched from
    /// the old list is not an answer under the new one, so the key changes and
    /// the old entries stop being found. Everything else here is about timing
    /// and retries, and changing those does not make a stored answer wrong, so
    /// the key does not move and the cache survives (`07-hot-reload.md`).
    cache_generation: Generation,
    /// The questions being asked upstream right now, for this generation.
    ///
    /// Per generation rather than per server, so a waiter never receives an
    /// answer that a different upstream list produced. Review found that: with
    /// one map, a query under the new list could join a query in flight under
    /// the old one and be answered from the upstream the operator had just
    /// replaced.
    asking: Arc<InFlight<Arc<Answer<'static>>>>,
}

impl Policy {
    /// The generation a fresh policy starts at.
    ///
    /// One rather than [`Generation::INITIAL`], which means "before any
    /// configuration was read".
    const FIRST_CACHE_GENERATION: Generation = Generation::new(1);

    /// The cache generation to use, given what is running.
    ///
    /// A counter, moved when the upstream list changes and left alone otherwise.
    /// Not a hash of the list: a hash is 64 bits of identity, and two lists that
    /// collided would share their cached answers, which is the one thing this
    /// exists to prevent. A counter cannot collide. Found by review, which also
    /// pointed out that the standard hasher promises nothing across releases.
    ///
    /// Turning the rebinding check on moves it too. An entry the cache took while the check was off
    /// is an answer the check now refuses, and a lookup reads the cache without reading the rule, so
    /// those entries have to be left behind. A change to `rebind_inside` moves it for the same
    /// reason: an address the setting now calls this network's own is an address the cache can be
    /// holding from before, under a name that reached it. Review found that one. `rebind_nat64` is in
    /// the same comparison, because it moves answers in both directions: a translated private
    /// address starts being refused, and a translated public one stops being refused where the
    /// prefix sits inside a range `rebind_inside` holds.
    ///
    /// `rebind_allow` does not move it, and the difference is which way the edit runs. While the
    /// check is on, no answer that points inside is stored at all, not even an allowed one. So a
    /// name that arrives in `rebind_allow` has nothing in the cache to hide, and an edit that only
    /// reorders the list flushes nothing. Review found the earlier rule threw the cache away for a
    /// reordered list. `rebind_inside` runs the other way, because it makes the check refuse more
    /// than it did. A prefix that leaves the setting widens what is served and needs no flush, and
    /// this reads the whole list rather than the direction, because one flush on a rare edit costs
    /// less than a rule that has to be right about which way it went
    /// (`04-blocking-and-first-deploy/11-first-deploy-safety.md`).
    /// The whole map from suffix to destination is part of that identity, not only the ordinary
    /// list. Two destinations can answer one name differently, which is what a router answering for
    /// `home.lan` means, so an answer fetched under the old map is not an answer under the new one.
    /// A change to one entry therefore moves the generation and the answers cached under the old
    /// map stop being found, which is the property ADR-004 buys
    /// (`04-blocking-and-first-deploy/12-reverse-forwarding.md`).
    fn cache_generation_after(running: &Self, settings: &Settings) -> Generation {
        // The settings an answer depends on are one value, `AnswerIdentity`, which a snapshot
        // carries as well, so the live rule and the snapshot read one list (ADR-040). Two rules
        // stay here, because the identity cannot hold them. A new store of zone cuts has forgotten
        // the cuts that stop a denial's reach, and it is known by its pointer alone. And turning
        // the rebinding check off moves nothing, because it stores nothing a server with it on
        // would refuse, while turning it on does.
        //
        // What the identity reads, and why each one, is the history of this function: the mode as
        // well as the upstreams, because a forwarded NXDOMAIN carries no proof and the recursive
        // mode lets a denial answer the names below it; the hints, another root; the minimisation
        // mode, because `strict` stores a denial `relaxed` would have tested first; the map of
        // `[[forward]]` entries and each one's `rebind_protection`; the bits of a client's address
        // that go out; and the lists that decide what the rebinding check refuses. Each was found
        // by review.
        let before = identity::AnswerIdentity::of(&running.settings);
        let after = identity::AnswerIdentity::of(settings);
        let store = |settings: &Settings| {
            settings
                .recurse
                .as_ref()
                .map(|walk| Arc::as_ptr(walk.delegations()))
        };
        if after.answers_as(&before)
            && store(&running.settings) == store(settings)
            && !after.protection_arrived_after(&before)
        {
            return running.cache_generation;
        }
        Generation::new(running.cache_generation.value().wrapping_add(1))
    }

    /// Whether this record's own name is allowed to point at a private address.
    ///
    /// One question: is the forward that covers this name the one that answered? `answering` is the
    /// suffix of the destination the answer came from, and it is `Some` only where that forward turned
    /// its protection off. So a match means the answer came from the destination this very name would
    /// have been asked of, and that destination is one an operator declared answers private addresses.
    ///
    /// Everything else follows. A name outside the suffix cannot match, so an answer from anywhere
    /// else carries no exemption. And `Forwards::for_name` takes the longest match, so a nested
    /// forward keeps its own names: an unprotected parent for `home.lan` above a child for
    /// `secure.home.lan` does not cover a name under the child, whatever the child's own setting is.
    ///
    /// Two versions of this were wrong, and review found both. Reading the suffix alone exempted a
    /// name a protected child covered, and the cache kept a private address the child refuses. Adding
    /// "and the covering forward is unprotected" fixed that one and left another: an unprotected
    /// parent could still inject a cached address for an unprotected child's names, which is a second
    /// destination's business (`12-reverse-forwarding.md`).
    fn exempts(&self, answering: Option<&Name<'_>>, name: &Name<'_>) -> bool {
        let Some(suffix) = answering else {
            return false;
        };
        self.forward_for(name)
            .is_some_and(|(forward, _)| forward.suffix() == suffix)
    }

    /// Whether this server leads `name` into this network with no rebinding check on the way.
    ///
    /// The question an alias from outside has to be read against. A zone answer never reaches
    /// [`DnsService::rebound`], which runs on the upstream path alone, and neither does an answer
    /// from a `[[forward]]` whose `rebind_protection` is off. So an alias into either of those hands
    /// a client a private address that no rule here ever sees
    /// (`04-blocking-and-first-deploy/11-first-deploy-safety.md`).
    ///
    /// It asks the three classes in the order [`Policy::route`] asks them: an operator's zone, then a
    /// forward, then a zone this build serves. That order is the point rather than a detail. A first
    /// version asked the zones first, and then an unprotected forward for `home.arpa` or for `test`
    /// was invisible behind the empty built-in zone at the same name, which is a bypass review found.
    ///
    /// A local alias is followed rather than assumed to lead in. A zone holding
    /// `away IN CNAME outside.example.com.` leads out, and refusing an alias at `away` would refuse a
    /// legitimate answer. The walk is bounded by [`zone::MAX_CHAIN`], and a chain longer than that
    /// counts as leading in, because this cannot say that it does not.
    ///
    /// `qtype` is the question's own type, so a name with a public address of the type asked for and a
    /// private one of the other type is not refused. The caller only asks about an address question at
    /// all.
    fn leads_into_this_network(&self, name: &Name<'_>, qtype: RecordType) -> bool {
        let mut at = name.clone().into_owned();
        for _ in 0..zone::MAX_CHAIN {
            match self.local_answer(&at, qtype) {
                LeadsTo::Inside => return true,
                LeadsTo::Outside => return false,
                LeadsTo::Alias(target) => at = target,
            }
        }
        true
    }

    /// What this server's own data says about one name, for the rule above.
    fn local_answer(&self, name: &Name<'_>, qtype: RecordType) -> LeadsTo {
        if let Some(zone) = self
            .settings
            .zones
            .covering_in(name, zone::Origin::Operator)
        {
            return LeadsTo::of(zone.look_up(name, qtype), &self.settings.rebinding);
        }
        // A forward beats a zone this build serves, which is what `route` does. An operator who sends
        // `home.arpa` to their router has a router answering it, and the empty zone behind that
        // forward answers nobody.
        if let Some((forward, _)) = self.forward_for(name) {
            return match forward.rebind_protection() {
                // The answer from there is read like any other, so a client asking for this name gets
                // a private address refused at that point. Nothing to do here.
                true => LeadsTo::Outside,
                false => LeadsTo::Inside,
            };
        }
        if let Some(zone) = self.settings.zones.covering_in(name, zone::Origin::BuiltIn) {
            return LeadsTo::of(zone.look_up(name, qtype), &self.settings.rebinding);
        }
        LeadsTo::Outside
    }

    /// The forward for this name, and the client that spends its destinations.
    ///
    /// `None` for a name no suffix covers, which is every name in a revision that writes no
    /// `[[forward]]`. The two come from one place in the file, so a set and its clients cannot
    /// drift apart without this answering `None` and the name going to the ordinary list.
    fn forward_for(&self, name: &Name<'_>) -> Option<(&ariadne_core::Forward, &Arc<Forwarder>)> {
        // The rule lives in `Forwards::for_name`, which is where it is written and tested. This
        // pairs its answer with the client built for that entry.
        //
        // The pair is always there: `build_suffix_forwarders` maps over these same entries, one
        // client each. If it were not, this answers `None`, the name goes to the ordinary upstream
        // list, and the recursion gate stays right, because both readers ask this one function.
        let (_, forward) = self.settings.forwards.for_name(name)?;
        self.by_suffix
            .iter()
            .find(|(same, _)| same.suffix() == forward.suffix())
            .map(|(same, forwarder)| (same, forwarder))
    }

    /// Whether this server resolves anything for a client, which is what the RA bit says.
    ///
    /// The ordinary upstream list, the walk from the root, or one `[[forward]]`. A server with a
    /// forward and no `forwarders` does recursion for the names of that suffix, so it offers
    /// recursion and the RA bit has to say so. Review found both answer paths reading the ordinary
    /// list alone (`12-reverse-forwarding.md`). Named for what it answers rather than for
    /// forwarding, which stopped being the only way once the walk existed
    /// (`05-recursive-resolver/01-iterative-resolution.md`).
    fn offers_recursion(&self) -> bool {
        self.forwarder.is_some() || !self.by_suffix.is_empty()
    }

    /// What answers this name: the four classes of `12-reverse-forwarding.md`, in their order.
    ///
    /// One walk and one rule, because two readers need the answer. The routing step needs to know
    /// where to go, and the policy step needs to know whether going there is work done for the
    /// client. A second copy of the order in one of the two is a server that refuses a client for a
    /// name it would have answered locally, or the reverse.
    fn route(&self, question: &Question<'_>, dnssec_ok: bool) -> Route<'_> {
        // One name leaves the machine whatever the zones hold. RFC 8375 section 4 item B says a DS
        // query for `home.arpa` with the DNSSEC OK bit set must return the real answer, with the
        // records that prove no DS record exists. That proof lives in the `arpa` zone, so this
        // server cannot write it. The rule sits here rather than in the routing step, so the
        // recursion list sees it too: the query leaves the machine, which is work done for whoever
        // asked.
        if question.qtype == RecordType::DS && dnssec_ok && zone::ds_goes_upstream(&question.name) {
            return Route::Upstream;
        }
        let name = &question.name;
        if let Some(zone) = self
            .settings
            .zones
            .covering_in(name, zone::Origin::Operator)
        {
            return Route::Zone(zone);
        }
        if let Some((_, forwarder)) = self.forward_for(name) {
            return Route::Forwarded(forwarder);
        }
        match self.settings.zones.covering_in(name, zone::Origin::BuiltIn) {
            Some(zone) => Route::Zone(zone),
            None => Route::Upstream,
        }
    }

    /// Every chain store this policy holds: the ordinary route's, and one per `[[forward]]` that
    /// validates (`07-dnssec-validation/01-chain-of-trust.md`).
    fn chain_stores(&self) -> impl Iterator<Item = &resolver::Chain> {
        let ordinary = self
            .settings
            .dnssec
            .as_ref()
            .map(|validator| &*validator.chain);
        let forwards = self
            .by_suffix
            .iter()
            .filter_map(|(_, forwarder)| forwarder.validator.as_ref())
            .map(|validator| &*validator.chain);
        ordinary.into_iter().chain(forwards)
    }

    /// The route of one chain question: [`Policy::route`] read for its owner, or for a DS question
    /// for the name one label above it, because DS is data of the parent (RFC 4035 section
    /// 3.1.4.1). The two differ only where the owner is the suffix of a `[[forward]]`. So a DS
    /// question for that apex goes to the ordinary route, and a DNSKEY question for it goes to the
    /// forward's destination. That is the one split that proves a private zone under a signed
    /// public name. `None` where a zone this server holds answers the name.
    fn chain_route(&self, question: &Question<'_>) -> Option<&Arc<Forwarder>> {
        let name = match question.qtype == RecordType::DS {
            true => question
                .name
                .parent()
                .map_or_else(Name::root, Name::into_owned),
            false => question.name.clone().into_owned(),
        };
        let routed = Question {
            name,
            qtype: question.qtype,
            qclass: question.qclass,
        };
        match self.route(&routed, true) {
            Route::Forwarded(forwarder) => Some(forwarder),
            Route::Upstream => self.forwarder.as_ref(),
            Route::Zone(_) => None,
        }
    }

    /// The chain store of the route that holds the zone at `apex`, which is the route of its
    /// DNSKEY question. `fallback` where that route does not validate.
    fn chain_store<'p>(
        &'p self,
        apex: &Name<'_>,
        fallback: &'p resolver::Chain,
    ) -> &'p resolver::Chain {
        let question = Question {
            name: apex.clone().into_owned(),
            qtype: RecordType::DNSKEY,
            qclass: Class::IN,
        };
        self.chain_route(&question)
            .and_then(|forwarder| forwarder.validator.as_deref())
            .map_or(fallback, |validator| &*validator.chain)
    }
}

/// What answers one name.
///
/// A zone covers the two zone classes, because the difference between them is which one wins and
/// the answer is built the same way from either.
#[derive(Debug)]
enum Route<'p> {
    /// A zone this server holds, whoever put it there.
    Zone(&'p zone::Zone),
    /// A suffix an operator sends somewhere, with the client that spends its destinations.
    ///
    /// The entry itself is not here. `Policy::forward_for` answers with it, which is what phase 07
    /// reads `dnssec` and `note` through, and the suffix travels on the [`Forwarder`] because that
    /// is what names it in a log line.
    Forwarded(&'p Arc<Forwarder>),
    /// The ordinary upstream list, which is every name nothing above covers.
    Upstream,
}

impl Route<'_> {
    /// Whether answering this way means asking somebody else.
    ///
    /// A zone is data on this machine, so answering from one costs nothing and hides nothing. The
    /// other two are work done for whoever asked, which is what the recursion list decides about.
    /// Asking a router on a client's behalf is still work done for them
    /// (`11-first-deploy-safety.md`).
    fn asks_elsewhere(&self) -> bool {
        matches!(self, Self::Forwarded(_) | Self::Upstream)
    }
}

/// Build one forwarder per `[[forward]]`, keeping the latency history where it still holds.
///
/// `running` is the policy in force, and a suffix keeps its history when the same suffix is still
/// there with the same destinations. The history is measured against the destinations, the alpha
/// and the timeout, which is what [`DnsService::reload`] compares for the ordinary list.
///
/// Matched by suffix rather than by place in the file. An entry added above another one moves every
/// place below it, and the history belongs to the destinations rather than to a line number.
fn build_suffix_forwarders(
    settings: &Settings,
    running: Option<&Policy>,
) -> Vec<(ariadne_core::Forward, Arc<Forwarder>)> {
    settings
        .forwards
        .iter()
        .map(|forward| {
            // One `Upstream` per address rather than one holding them all. The resolver budgets its
            // attempts by upstream count and measures health per upstream, so a single one would
            // leave every address past the retry budget untried and would average them into one
            // number. Review found that: `to = [a, b, c]` never reached `c`.
            let upstreams: Vec<Upstream> = forward
                .to()
                .into_iter()
                .map(|socket| Upstream {
                    protocol: resolver::UpstreamProtocol::Udp,
                    addresses: vec![resolver::UpstreamAddress::plain(socket)],
                })
                .collect();
            let forwarding = Forwarding {
                upstreams,
                resolution: settings.forwarding.resolution.clone(),
                latency_alpha: settings.forwarding.latency_alpha,
            };
            let keep = running.and_then(|running| {
                // The entry with this exact suffix, rather than the one a lookup would answer with.
                // A shorter suffix covering this one is a different entry with its own destinations.
                let (same, held) = running
                    .by_suffix
                    .iter()
                    .find(|(same, _)| same.suffix() == forward.suffix())?;
                if same.to() != forward.to() {
                    return None;
                }
                if running.settings.forwarding.latency_alpha != settings.forwarding.latency_alpha
                    || running.settings.forwarding.resolution.upstream_timeout()
                        != settings.forwarding.resolution.upstream_timeout()
                {
                    return None;
                }
                Some(held.as_ref())
            });
            // A forward the operator wrote `dnssec = "insecure"` for validates nothing, and
            // neither does one inside such a forward: its chain runs through a name the operator
            // took out of validation (`07-dnssec-validation/01-chain-of-trust.md`).
            let validates = *forward.dnssec() == ariadne_core::Dnssec::Validate
                && !inside_insecure(settings, forward.suffix());
            // A store of its own, because a link this route proves says nothing about another
            // route's zone. Kept where the forwarder itself is kept, so a reload that keeps the
            // answers keeps the links that judged them. Not kept where `dnssec_sha1` changed: a
            // SHA-1 zone proved Secure under `validate` is Insecure under `insecure`, and a kept
            // link would judge it by keys the new rule cannot use. Found by review.
            let held = keep.and_then(|held| held.validator.as_ref());
            let validator = settings
                .dnssec
                .as_ref()
                .filter(|_| validates)
                .map(|validator| {
                    let chain = held
                        .filter(|held| held.support == validator.support)
                        .map(|held| Arc::clone(&held.chain))
                        .unwrap_or_else(|| {
                            Arc::new(resolver::Chain::new(resolver::Chain::FORWARD_BYTES))
                        });
                    Arc::new(resolver::Validator {
                        chain,
                        ..resolver::Validator::clone(validator)
                    })
                });
            // A validating route sets DO and CD on every query it sends.
            let base = forwarder_of(&forwarding, keep);
            let resolution = base.resolution.clone().with_dnssec(validator.is_some());
            let client = Arc::new(Forwarder {
                suffix: Some(forward.suffix().clone()),
                exempt: match forward.rebind_protection() {
                    true => None,
                    false => Some(forward.suffix().clone()),
                },
                validator,
                resolution,
                ..base
            });
            (forward.clone(), client)
        })
        .collect()
}

/// Whether a `[[forward]]` at `suffix` sits inside another one the operator took out of validation.
///
/// Every other entry that covers the suffix counts, at any depth. A chain that runs through a name
/// outside validation cannot be built (`07-dnssec-validation/01-chain-of-trust.md`). Review found
/// the longest covering entry alone deciding: with `a.lan` insecure and `b.a.lan` validating, a
/// forward for `c.b.a.lan` validated, although its chain runs through `a.lan`.
fn inside_insecure(settings: &Settings, suffix: &Name<'_>) -> bool {
    settings.forwards.iter().any(|other| {
        other.suffix() != suffix
            && suffix.is_subdomain_of(other.suffix())
            && *other.dnssec() != ariadne_core::Dnssec::Validate
    })
}

/// Everything the forwarding path is configured with.
///
/// One value rather than a builder method per setting. The upstream list, the
/// retry policy and the latency alpha are read together when the forwarder is
/// made, so setting them one at a time would mean whichever call came last
/// silently rebuilt what the others had decided.
#[derive(Debug, Clone)]
pub struct Forwarding {
    pub upstreams: Vec<Upstream>,
    /// The client and the retry policy, which carry the upstream timeout, the
    /// resolution deadline and the retry count.
    pub resolution: Resolution,
    /// How far one measurement moves an upstream's average, in hundredths.
    pub latency_alpha: u32,
}

impl Forwarding {
    /// Forward to these upstreams, with the defaults for everything else.
    pub fn to(upstreams: Vec<Upstream>) -> Self {
        Self {
            upstreams,
            resolution: Resolution::default(),
            latency_alpha: u32::try_from(resolver::DEFAULT_ALPHA_PERCENT).unwrap_or(20),
        }
    }
}

/// What answers a name nothing else covers: the walk from the root, the upstream list, or nothing.
///
/// The walk travels as a [`Forwarder`] because everything after the answer arrives is the same for
/// both: the rebinding test, the scrub of what nobody asked about, the cache and the failure cache.
/// So a walked answer passes every rule a forwarded one does, and one code path holds them.
///
/// The walk borrows the answer cache and this policy's generation. It reads a denial of a
/// shortened name there before asking about it, and it writes the denials shortened queries meet,
/// which carry no address and no alias (`05-recursive-resolver/03-qname-minimization.md`).
fn build_ordinary(
    settings: &Settings,
    keep: Option<&Forwarder>,
    (cache, generation): (&Arc<Cache>, Generation),
    flushes: &Arc<ariadne_core::Flushes>,
) -> Option<Arc<Forwarder>> {
    match &settings.recurse {
        Some(walk) => {
            let walk = walk
                .clone()
                .caching(Arc::clone(cache), generation)
                .with_flushes(Arc::clone(flushes));
            let walk = match &settings.dnssec {
                Some(validator) => walk.with_validator(Arc::clone(validator)),
                None => walk,
            };
            Some(Arc::new(Forwarder {
                walk: Some(walk),
                validator: settings.dnssec.clone(),
                ..forwarder_of(&settings.forwarding, None)
            }))
        }
        None => build_forwarder(&settings.forwarding, keep).map(|forwarder| {
            match (&settings.dnssec, Arc::try_unwrap(forwarder)) {
                (Some(validator), Ok(forwarder)) => Arc::new(Forwarder {
                    validator: Some(Arc::clone(validator)),
                    resolution: forwarder.resolution.clone().with_dnssec(true),
                    ..forwarder
                }),
                (_, Ok(forwarder)) => Arc::new(forwarder),
                (_, Err(shared)) => shared,
            }
        }),
    }
}

/// Build the forwarder a forwarding configuration asks for.
///
/// `keep` is the forwarder in force when its latency history is still about the
/// same upstreams under the same rules, and `None` when it is not.
fn build_forwarder(forwarding: &Forwarding, keep: Option<&Forwarder>) -> Option<Arc<Forwarder>> {
    if forwarding.upstreams.is_empty() {
        // Nowhere to forward to, so no recursion is offered. Not the same as an
        // unchanged list: dropping the forwarder is the change.
        return None;
    }
    Some(Arc::new(forwarder_of(forwarding, keep)))
}

/// The forwarder itself, for a caller that already knows there is something to forward to.
///
/// Split out of [`build_forwarder`] so the per-suffix path needs no `Option`. A `[[forward]]`
/// always names a destination, because `config` refuses one without, so there is no empty case to
/// answer for and a fallback there would be dead code beside a second copy of this.
fn forwarder_of(forwarding: &Forwarding, keep: Option<&Forwarder>) -> Forwarder {
    let health = match keep {
        Some(old) => Arc::clone(&old.health),
        None => Arc::new(
            UpstreamHealth::new(&forwarding.upstreams).with_alpha(forwarding.latency_alpha),
        ),
    };
    Forwarder {
        suffix: None,
        exempt: None,
        walk: None,
        validator: None,
        resolution: forwarding.resolution.clone(),
        upstreams: forwarding.upstreams.clone(),
        health,
    }
}

/// The upstream list and the policy for spending it.
#[derive(Debug)]
struct Forwarder {
    /// The `[[forward]]` suffix this client belongs to, or `None` for the ordinary upstream list.
    ///
    /// A log line names it, because a router that stops answering makes every name under its suffix
    /// SERVFAIL, and a line without it sends an operator to the wrong upstream
    /// (`04-blocking-and-first-deploy/12-reverse-forwarding.md`).
    suffix: Option<Name<'static>>,
    /// The suffix this destination is allowed to answer private addresses for.
    ///
    /// `Some` only where the entry set `rebind_protection = false`, so a forward is as guarded as the
    /// ordinary list until an operator says otherwise. It is the suffix rather than a flag, because
    /// the exemption reaches the names this destination answers for and no further. Review found a
    /// flag exempting the whole answer, which let one reply put a private address in the cache under
    /// any name at all.
    ///
    /// Not the whole rule, and not the whole subtree either. [`Policy::exempts`] asks whether the
    /// forward covering a record's own name is this one, so a nested forward keeps its own names
    /// whatever its setting is.
    exempt: Option<Name<'static>>,
    /// The walk from the root, where this server recurses. `Some` only for the ordinary route, and
    /// then `upstreams` is empty and `resolution` gives the walk its deadline.
    walk: Option<resolver::Iteration>,
    /// What this route validates with, with its own chain store, where validation is on. The
    /// walk carries the same one inside `walk`.
    validator: Option<Arc<resolver::Validator>>,
    resolution: Resolution,
    upstreams: Vec<Upstream>,
    /// How fast each of them has been answering. Read on every query and
    /// written on every answer, so it holds one atomic per upstream rather
    /// than anything a lock would guard.
    ///
    /// Behind an `Arc` so a reload that changed nothing it was measured against
    /// can keep it. Latency is measured rather than configured, and a new one
    /// starts with no samples at all, which sends the next queries to whichever
    /// upstream comes first rather than to the one answering fastest. What it is
    /// measured against is the upstream list, the alpha and the timeout, and
    /// [`DnsService::reload`] compares all three.
    health: Arc<UpstreamHealth>,
}

/// What one probe of a negative trust anchor found (`07-dnssec-validation/04-trust-anchors.md`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Probed {
    /// Every reply is Secure or Insecure. The chain works again, so the entry can end.
    Fixed,
    /// A reply is Bogus, so the names are still broken.
    Broken,
    /// No reply came, or this server could not decide the state of a reply.
    Failed,
    /// Nothing was asked. No route validates the name, a zone this server holds answers it, or
    /// the server has no place left for background work.
    Skipped,
}

impl Probed {
    /// The word of this outcome, which is the `outcome` label of [`telemetry::NTA_PROBES`].
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Fixed => "fixed",
            Self::Broken => "broken",
            Self::Failed => "failed",
            Self::Skipped => "skipped",
        }
    }

    /// The outcome of these states, one per server asked, and `None` where a server gave no
    /// reply. One Bogus reply keeps the entry, whatever the others say. A server that gives no
    /// reply is not evidence either way, so it does not keep the entry. Otherwise one address
    /// with no route, such as an IPv6 address on a host with no IPv6, keeps it for ever. A lift
    /// still needs at least one reply. No state at all means that nothing was asked.
    fn of(states: &[Option<ariadne_core::Validation>]) -> Self {
        use ariadne_core::Validation;
        if states.is_empty() {
            return Self::Skipped;
        }
        let replies: Vec<&Validation> = states.iter().flatten().collect();
        if replies
            .iter()
            .any(|state| matches!(state, Validation::Bogus(_)))
        {
            return Self::Broken;
        }
        let fixed = !replies.is_empty()
            && replies
                .iter()
                .all(|state| matches!(state, Validation::Secure | Validation::Insecure(_)));
        match fixed {
            true => Self::Fixed,
            false => Self::Failed,
        }
    }
}

/// What one fetch of the root's DNSKEY set for the anchor task found
/// (`07-dnssec-validation/04-trust-anchors.md`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RootKeys {
    /// The set, with the signatures over it, as the route of the root gave it. Nobody judged it:
    /// the tracker validates it itself.
    Fetched(RecordSet),
    /// No reply came, or the reply held no DNSKEY set at the root.
    Failed,
    /// Nothing was asked. Validation is off, a zone this server holds answers the root, the root
    /// has no route, or the server has no place left for background work.
    Skipped,
}

impl Default for DnsService {
    fn default() -> Self {
        Self::new()
    }
}

impl DnsService {
    /// How long one query gets before the server gives up and answers SERVFAIL.
    ///
    /// A client that waits longer than this has usually given up already, so
    /// work past the deadline helps nobody and holds resources.
    pub const DEFAULT_DEADLINE: Duration = Duration::from_secs(4);

    /// How many resolutions run at once where nobody says otherwise. One client holds at most 1024
    /// sockets for the forwarding path and the walk together, and a resolution holds two while it
    /// hedges, so 256 reach 512 at their worst and leave half for everything else.
    pub const DEFAULT_MAX_RESOLUTIONS: usize = 256;

    pub fn new() -> Self {
        let settings = Settings::default();
        Self {
            cache: Arc::new(Cache::new(
                TtlLimits::default(),
                cache::StaleLimits::OFF,
                Cache::DEFAULT_BYTES,
            )),
            policy: Arc::new(ArcSwap::from_pointee(Policy {
                revision: 0,
                cache_generation: Policy::FIRST_CACHE_GENERATION,
                settings,
                forwarder: None,
                by_suffix: Vec::new(),
                asking: Arc::new(InFlight::new(InFlight::<()>::DEFAULT_LIMIT)),
            })),
            queries: None,
            sources: Arc::new(ArcSwap::from_pointee(blocklist::Sources::empty())),
            switch: Arc::new(ArcSwap::from_pointee(ariadne_core::Switch::On)),
            rates: Arc::default(),
            suppressed: Arc::default(),
            scoped: Arc::default(),
            capacity: Arc::default(),
            names: Arc::default(),
            flushes: Arc::default(),
        }
    }

    /// The answer for a query a rate limit refuses, or `None` where it may go on.
    ///
    /// Over UDP the query is dropped: REFUSED is an answer, and an answer is what an attacker
    /// using this server as a reflector wants. Over a stream it is a bare REFUSED and the
    /// connection closes. The first refusal of a key's window logs a line, and every refusal
    /// moves a counter, so a flood makes one line a minute rather than one per query.
    fn limited(
        &self,
        query: &[u8],
        ctx: &QueryContext,
        policy: &Policy,
        out: &mut Vec<u8>,
    ) -> Option<Response> {
        let client = ctx.client.ip();
        if !policy.settings.recursion.allows(client) {
            return None;
        }
        let over = self
            .rates
            .charge_query(client, &policy.settings.rates, Instant::now())
            .err()?;
        note_limited(over);
        Some(limited_response(query, ctx, out))
    }

    /// Admit one TCP connection from `client`, or refuse it, before anything on it is read
    /// (`05-recursive-resolver/07-rate-limiting.md`).
    ///
    /// A client can spend this server's TCP slots rather than its queries: connections that send
    /// nothing pass every query limit. So each address and each prefix has a cap on connections
    /// open at once and on connections accepted in a minute. The transport holds the permit for
    /// the life of the connection, and closes a connection this refuses. Every client is counted,
    /// the ones outside the access list as well, because a connection holds a slot whatever its
    /// queries are answered.
    pub fn admit_connection(&self, client: std::net::IpAddr) -> Option<rate::Permit> {
        let policy = self.policy.load();
        match self
            .rates
            .open_connection(client, &policy.settings.rates, Instant::now())
        {
            Ok(permit) => Some(permit),
            Err(over) => {
                note_limited(over);
                None
            }
        }
    }

    /// Read the compiled blocklists from this pointer.
    ///
    /// The refresh task owns the other end of it. A server with no task, which is every test
    /// that does not ask for one, reads an empty map and blocks nothing.
    #[must_use]
    pub fn with_sources(mut self, sources: Arc<ArcSwap<blocklist::Sources>>) -> Self {
        self.sources = sources;
        self
    }

    /// Read and write the disable switch through this pointer.
    ///
    /// `api` owns the other end of it. A server with no route wired to it, which is every test
    /// that does not ask for one, reads `On` and never turns itself off.
    #[must_use]
    pub fn with_switch(mut self, switch: Arc<ArcSwap<ariadne_core::Switch>>) -> Self {
        self.switch = switch;
        self
    }

    /// How long a resolution failure is remembered when nothing says otherwise.
    ///
    /// RFC 9520 section 3.2 allows one second to five minutes. Sixty seconds is
    /// long enough to turn a retry storm into one query a minute per name, and
    /// short enough that an upstream coming back is noticed quickly.
    /// `server.toml` says otherwise through [`DnsService::with_failure_ttl`].
    pub const DEFAULT_FAILURE_TTL: Ttl = match Ttl::new(60) {
        Some(ttl) => ttl,
        None => Ttl::ZERO,
    };

    /// The cache this service answers from, for whoever reports its numbers.
    pub fn cache(&self) -> &Arc<Cache> {
        &self.cache
    }

    /// How many flushes ran. The snapshot task reads it before its load, so a flush while the load
    /// waits stops the load, and the file cannot bring back what the flush removed.
    pub fn flushes(&self) -> &ariadne_core::Flushes {
        &self.flushes
    }

    /// What this service keys cache entries under right now.
    ///
    /// It moves when a setting that decides what an answer **is** changes, which
    /// today is the upstream list (`07-hot-reload.md`). Whoever reads the cache
    /// from outside the query path needs it, or they look under a key nothing is
    /// stored at.
    pub fn cache_generation(&self) -> Generation {
        self.policy.load().cache_generation
    }

    /// Ask each validating route whether its answers carry the DNSSEC signatures, and record what
    /// came back (`07-dnssec-validation/01-chain-of-trust.md`).
    ///
    /// One question per route, `. DNSKEY` with DO and CD set, at a start and at each reload. A reply
    /// that holds the keys and no RRSIG over them is a route that strips them, which breaks every
    /// signed name under it. The server says so and changes nothing else: a switch an answer can
    /// flip is a downgrade an attacker can make. Where no route validates, the report says so and
    /// holds no list.
    ///
    /// Three outcomes per route, because two would lie. A route that brought no key back is named
    /// apart from one that stripped the signatures: no reply, a failure code and a reply with no
    /// DNSKEY record all mean nothing is known about that route, and a router that drops the probe
    /// would otherwise read as a pass. The recursive route is not asked at all: it talks to the
    /// authoritative servers themselves, so there is no middle box to strip anything, and it still
    /// counts as a route that validates.
    pub async fn probe_signatures(&self, found: &ariadne_core::Signatures) {
        let policy = self.policy.load_full();
        let question = Question {
            name: Name::root(),
            qtype: RecordType::DNSKEY,
            qclass: Class::IN,
        };
        let mut report = ariadne_core::Report::default();
        let mut validating = false;
        let routes = policy
            .forwarder
            .iter()
            .map(|forwarder| (String::from("upstreams"), forwarder))
            .chain(
                policy
                    .by_suffix
                    .iter()
                    .map(|(forward, forwarder)| (forward.suffix().to_string(), forwarder)),
            );
        for (name, forwarder) in routes {
            if forwarder.validator.is_none() {
                continue;
            }
            validating = true;
            if forwarder.walk.is_some() {
                continue;
            }
            // What this route said about the signatures: `Some(true)` signed them, `Some(false)`
            // stripped them, and `None` said nothing, because no key came back to carry a signature.
            //
            // The owner and the class are tested with the type. The keys of the root are what was
            // asked for, and a record about another name says nothing about them.
            let word = match forwarder.ask_with_dnssec(&question).await {
                Some(reply) if reply.rcode() == Rcode::NOERROR => {
                    let root = |record: &Record<'_>| {
                        record.name == Name::root() && record.class == Class::IN
                    };
                    let keys = reply
                        .answers
                        .iter()
                        .any(|record| root(record) && record.record_type() == RecordType::DNSKEY);
                    let signed = reply.answers.iter().any(|record| {
                        root(record)
                            && matches!(&record.rdata, RData::Rrsig(rrsig) if rrsig.type_covered() == RecordType::DNSKEY)
                    });
                    keys.then_some(signed)
                }
                _ => None,
            };
            match word {
                Some(true) => {}
                Some(false) => {
                    tracing::warn!(
                        route = %name,
                        "this route answers the root's keys with no signature, so every signed name under it fails validation"
                    );
                    report.stripping.push(name);
                }
                None => {
                    tracing::warn!(
                        route = %name,
                        "this route brought back none of the root's keys, so nothing is known about whether it keeps their signatures"
                    );
                    report.no_answer.push(name);
                }
            }
        }
        found.record(policy.revision, validating.then_some(report));
    }

    /// Probe the names under the negative trust anchor at `suffix`. The probe resolves the SOA
    /// record at the suffix and validates each reply, with every negative trust anchor ignored. The
    /// NTA task asks this before it lifts an entry (`07-dnssec-validation/04-trust-anchors.md`).
    ///
    /// The probe takes the route a query for the suffix takes. A forward with `dnssec = "insecure"`
    /// validates with the validator of the ordinary route. Otherwise the probe of an entry below it
    /// lifts on a policy rather than on a proof. In the recursive mode each server of the zone is
    /// asked. In the forwarding mode the upstream is the only path, so one reply decides.
    ///
    /// The probe is background work under ADR-039. It takes a place under half the cap, and where
    /// it finds none it is skipped until the next one. One place covers up to nine questions at
    /// once in the recursive mode: the walk, and one per server. The NTA task probes one entry at
    /// a time, so a round stays inside that bound. It reads and writes no answer cache. First it
    /// drops the links of every chain store at and below the suffix, so a Bogus link that an earlier
    /// probe stored does not decide this one. While the entry acts, no answer reads those links.
    /// Each probe that ends moves [`telemetry::NTA_PROBES`] under its outcome. A probe that a
    /// revision drops before its end counts nothing.
    pub async fn probe(&self, suffix: &Name<'static>) -> Probed {
        let outcome = self.probe_uncounted(suffix).await;
        counter!(telemetry::NTA_PROBES, "outcome" => outcome.as_str()).increment(1);
        outcome
    }

    /// The probe of [`DnsService::probe`], with no count.
    async fn probe_uncounted(&self, suffix: &Name<'static>) -> Probed {
        let policy = self.policy.load_full();
        let Some(_running) = self.capacity.start(policy.settings.max_resolutions / 2) else {
            return Probed::Skipped;
        };
        let question = Question {
            name: suffix.clone(),
            qtype: RecordType::SOA,
            qclass: Class::IN,
        };
        let forwarder = match policy.route(&question, true) {
            // An entry over a zone this server holds changes no answer.
            Route::Zone(_) => return Probed::Skipped,
            Route::Forwarded(forwarder) => forwarder,
            Route::Upstream => match &policy.forwarder {
                Some(forwarder) => forwarder,
                None => return Probed::Skipped,
            },
        };
        let Some(validator) = forwarder
            .validator
            .as_ref()
            .or(policy.settings.dnssec.as_ref())
        else {
            return Probed::Skipped;
        };
        let below = cached::Flush::Below(suffix.clone());
        for chain in policy.chain_stores() {
            chain.flush(&below);
        }
        Probed::of(&forwarder.probe(validator, &question, &policy).await)
    }

    /// Ask the route of the root for its DNSKEY set, with DO and CD set, for the anchor task.
    ///
    /// The fetch reads no cache and writes none, because the tracker judges the set against its
    /// own keys, and a set from the cache is one the tracker saw before. It is background work, so
    /// it takes a place only where fewer than half are in use (ADR-039).
    pub async fn root_keys(&self) -> RootKeys {
        let policy = self.policy.load_full();
        let Some(_running) = self.capacity.start(policy.settings.max_resolutions / 2) else {
            return RootKeys::Skipped;
        };
        if policy.settings.dnssec.is_none() {
            return RootKeys::Skipped;
        }
        let question = Question {
            name: Name::root(),
            qtype: RecordType::DNSKEY,
            qclass: Class::IN,
        };
        // The same route as the chain of trust takes. A root zone this server holds answers the
        // root, and its keys are the operator's.
        let Some(forwarder) = policy.chain_route(&question) else {
            return RootKeys::Skipped;
        };
        let Some(reply) = forwarder.ask_with_dnssec(&question).await else {
            return RootKeys::Failed;
        };
        let (keys, signatures): (Vec<_>, Vec<_>) = reply
            .answers
            .iter()
            .filter(|record| record.name.is_root() && record.class == Class::IN)
            .filter(|record| match &record.rdata {
                RData::Rrsig(rrsig) => rrsig.type_covered() == RecordType::DNSKEY,
                _ => record.record_type() == RecordType::DNSKEY,
            })
            .map(|record| record.clone().into_owned())
            .partition(|record| record.record_type() == RecordType::DNSKEY);
        match RecordSet::new(keys).and_then(|set| set.with_signatures(signatures)) {
            Some(set) => RootKeys::Fetched(set),
            None => RootKeys::Failed,
        }
    }

    /// Whether these settings would move the cache generation, which is what makes every answer
    /// stored under the running one unreachable.
    ///
    /// The caller is the binary, which holds state of its own that lives as long as the answers of
    /// one generation: the links the chain of trust proved
    /// (`07-dnssec-validation/01-chain-of-trust.md`). Asked before [`DnsService::reload`], because
    /// it answers about the settings that are about to be put in force.
    pub fn moves_cache_generation(&self, settings: &Settings) -> bool {
        let running = self.policy.load_full();
        Policy::cache_generation_after(&running, settings) != running.cache_generation
    }

    /// The bytes of a snapshot of the answer cache, under the configuration identity of the policy
    /// running now (`06-advanced-cache/03-persistent-cache.md`).
    ///
    /// One load of the policy gives the generation and the identity, so the two cannot disagree.
    ///
    /// `None` while `store_names` is off, because the file holds the names the house asked. `None`
    /// also while a policy that ran with it off is still held, because a fetch that policy started
    /// can still store an answer. After that, the snapshot leaves out every answer that arrived
    /// before the first snapshot that found them all gone.
    ///
    /// `None` also where a flush or a change of the trust anchors ran during the copy, or where a
    /// change of the anchors runs as it starts. Such a copy can hold what the flush removed, or
    /// answers the old anchors proved under the new anchors. The next snapshot runs at its usual
    /// time (`07-dnssec-validation/04-trust-anchors.md`).
    pub fn cache_snapshot(&self) -> Option<Vec<u8>> {
        let mut names = self.names.lock().unwrap_or_else(PoisonError::into_inner);
        let policy = self.policy.load();
        if !policy.settings.store_names {
            return None;
        }
        let Kept::From(since) = names.settle(Instant::now()) else {
            return None;
        };
        let identity = identity::AnswerIdentity::of(&policy.settings).to_bytes();
        let seen = self.flushes.seen();
        let copy = |anchors: Vec<u8>| {
            self.cache
                .write_snapshot(policy.cache_generation, identity, anchors, since)
        };
        let bytes = match policy.settings.dnssec.as_deref() {
            Some(validator) => validator
                .anchors
                .unchanged(|anchors| copy(anchors.to_bytes()))?,
            None => copy(Vec::new()),
        };
        if self.flushes.since(seen) {
            return None;
        }
        Some(bytes)
    }

    /// How many times a reload turned `store_names` off in this run. A snapshot task that sees it
    /// move deletes the file, even where the switch is on again by the time it looks.
    pub fn names_turned_off(&self) -> u64 {
        self.names
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .turned_off
    }

    /// Remove what `flush` asks for from the three stores: the answer cache, the tailored answers,
    /// and the zone cuts of the walk in force (`06-advanced-cache/04-cache-api.md`).
    ///
    /// One load of the policy, because only the policy knows which delegation store is current: the
    /// binary replaces it where its budget or its hints change. The forwarding mode has no walk, so
    /// it flushes no cut. Each store counts what it removed, and the counters take the counts.
    pub fn flush(&self, flush: &cached::Flush) -> cached::Flushed {
        // Before anything goes, so a write the resolutions in flight still make lands before the
        // removal and goes with it. And once more after, below.
        self.flushes.moved();
        let policy = self.policy.load();
        let flushed = cached::Flushed {
            answers: self.cache.flush(flush),
            tailored: self.scoped.flush(flush),
            delegations: policy
                .settings
                .recurse
                .as_ref()
                .map_or(0, |walk| walk.delegations().flush(flush)),
            // Every store: the ordinary route's, and the one each `[[forward]]` proves its own
            // links in (`07-dnssec-validation/01-chain-of-trust.md`).
            links: policy.chain_stores().map(|chain| chain.flush(flush)).sum(),
        };
        let reach = match flush {
            cached::Flush::Name(_) => cache::telemetry::REACH_NAME,
            cached::Flush::Below(_) => cache::telemetry::REACH_BELOW,
            cached::Flush::All => cache::telemetry::REACH_ALL,
        };
        counter!(cache::telemetry::FLUSHES, "reach" => reach).increment(1);
        for (store, count) in [
            (cache::telemetry::STORE_ANSWERS, flushed.answers),
            (cache::telemetry::STORE_TAILORED, flushed.tailored),
            (cache::telemetry::STORE_DELEGATIONS, flushed.delegations),
            (cache::telemetry::STORE_LINKS, flushed.links),
        ] {
            counter!(cache::telemetry::FLUSHED, "store" => store).increment(count as u64);
        }
        // A resolution that started while the removal ran read the count of the first move, and it
        // can have read a cut the removal had not reached yet. The second move drops its writes as
        // well. A resolution that starts after this reads only what the flush left.
        self.flushes.moved();
        flushed
    }

    /// What the three stores hold at `name`, and one page of the labels below it
    /// (`06-advanced-cache/04-cache-api.md`).
    ///
    /// One load of the policy gives the generation, the walk and both privacy switches, the same
    /// reading a query row takes. With `store_names` off no label below is listed, because a browse
    /// never names a name the caller did not send. With `store_clients` off no tailored answer
    /// names its network, because that network comes from a client's address.
    pub fn survey(&self, name: &Name<'_>, page: &cached::Page, now: Instant) -> cached::Survey {
        let policy = self.policy.load();
        let settings = &policy.settings;
        let mut counted = cached::BelowNames::new();
        let mut below = settings.store_names.then_some(&mut counted);
        let answers = self
            .cache
            .survey(name, policy.cache_generation, now, below.as_deref_mut());
        let (mut tailored, tailored_totals) =
            self.scoped
                .survey(name, policy.cache_generation, now, below.as_deref_mut());
        if !settings.store_clients {
            for answer in &mut tailored {
                answer.network = None;
            }
        }
        let (delegation, delegation_totals) = match &settings.recurse {
            Some(walk) => walk.delegations().survey(name, now, below),
            None => (None, cached::CutTotals::default()),
        };
        // A denial above answers this name only where the walk answers the name, which is not in
        // the forwarding mode and not under a `[[forward]]`. The walk reads the reach up to the
        // first cut it knows (RFC 8020), and so does this.
        let walked = settings
            .recurse
            .as_ref()
            .filter(|_| policy.forward_for(name).is_none());
        let denied_by = walked.and_then(|walk| {
            let denier = answers.denied_by?;
            let delegations = walk.delegations();
            let mut at = Some(name.clone().into_owned());
            while let Some(here) = at {
                if delegations.is_cut(&here) {
                    return None;
                }
                if here == denier {
                    return Some(denier);
                }
                at = here.parent().map(Name::into_owned);
            }
            None
        });
        let (below, more) = counted.page(page);
        cached::Survey {
            name: name.clone().into_owned(),
            entries: answers.entries,
            does_not_exist: answers.does_not_exist,
            denied_by,
            tailored,
            delegation,
            below,
            more,
            names_hidden: !settings.store_names,
            totals: cached::Totals {
                answers: answers.totals,
                tailored: tailored_totals,
                delegations: delegation_totals,
            },
        }
    }

    /// File a snapshot's names into the answer cache, where it was written under the configuration
    /// running now (`06-advanced-cache/03-persistent-cache.md`).
    ///
    /// One load of the policy gives the identity and the generation. The file's identity is compared
    /// byte for byte, and not as a hash, because two configurations that collide would share their
    /// answers (ADR-040). In the recursive mode every denial of a whole name is dropped, because the
    /// store of zone cuts starts empty, and a restored NXDOMAIN would then reach below a cut the
    /// walk no longer knows.
    ///
    /// The file's trust anchors are compared with the running ones in the same way. A file written
    /// before a revocation holds answers the revoked key proved, and the running anchors no longer
    /// trust that key (`07-dnssec-validation/04-trust-anchors.md`). A change of the anchors that
    /// runs refuses the file as well, because the anchors it ends with are not known yet. A change
    /// that begins after the comparison flushes what the restore filed, and the flush stops the
    /// restore. With validation off, both sides are empty, and the identity already refuses a file
    /// of the other setting.
    ///
    /// The restore stops before the next name where `going` answers false, or where a flush ran
    /// since it began. A name a flush removed then never comes back from the file
    /// (`06-advanced-cache/04-cache-api.md`).
    ///
    /// The bytes of the file go once they are decoded, before the restore fills the cache.
    pub fn restore_cache(
        &self,
        bytes: Vec<u8>,
        mut going: impl FnMut() -> bool,
    ) -> Result<CacheRestore, RestoreProblem> {
        let seen = self.flushes.seen();
        let policy = self.policy.load();
        let read = cache::snapshot::decode(&bytes);
        drop(bytes);
        let mut read = read.map_err(RestoreProblem::Unreadable)?;
        if read.identity != identity::AnswerIdentity::of(&policy.settings).to_bytes() {
            return Err(RestoreProblem::OtherConfiguration);
        }
        let anchors = match policy.settings.dnssec.as_deref() {
            Some(validator) => validator
                .anchors
                .unchanged(resolver::TrustAnchors::to_bytes),
            None => Some(Vec::new()),
        };
        if anchors.as_ref() != Some(&read.anchors) {
            return Err(RestoreProblem::OtherAnchors);
        }
        let mut dropped = 0;
        if policy.settings.recurse.is_some() {
            for block in &mut read.blocks {
                let before = block.values.len();
                block
                    .values
                    .retain(|saved| !matches!(saved.held, cache::snapshot::Held::NoName { .. }));
                dropped += before - block.values.len();
            }
            read.blocks.retain(|block| !block.values.is_empty());
        }
        // Every entry of the file, active or not. A snapshot written while an NTA acted holds
        // answers nothing proved, and a load after the NTA ended serves them with no code 33.
        let before = read.blocks.len();
        let negative = &policy.settings.negative_anchors;
        read.blocks.retain(|block| {
            !negative
                .iter()
                .any(|entry| block.name.is_subdomain_of(entry.suffix()))
        });
        let negative_dropped = before - read.blocks.len();
        let restored = self
            .cache
            .restore(read, policy.cache_generation, || {
                going() && !self.flushes.since(seen)
            })
            .map_err(|_| RestoreProblem::ClockBehind)?;
        Ok(CacheRestore {
            restored,
            denials_dropped: dropped,
            negative_dropped,
        })
    }

    /// Forward what this server cannot answer, as `forwarding` describes.
    ///
    /// An empty upstream list is the same as none: there is nowhere to forward
    /// to, so the server does not claim recursion it cannot provide.
    #[must_use]
    pub fn with_forwarding(self, forwarding: Forwarding) -> Self {
        let mut settings = self.settings();
        settings.forwarding = forwarding;
        self.built_with(settings)
    }

    /// Answer these zones from this server, and forward the rest.
    ///
    /// The zones arrive compiled, because the config manager reads the two files of a zone while
    /// it checks a generation (`04-blocking-and-first-deploy/10-local-zone-lite.md`). A caller
    /// with no zone leaves this alone: an empty set covers no name, so a name that reaches the
    /// lookup goes down the path for a name this server does not hold. With no forwarder that is
    /// NXDOMAIN. With one it is a forwarded query, or REFUSED for a client that cleared RD. The
    /// blocking test and the two built-in answers run first, so they answer whatever the zones
    /// hold and whatever they do not.
    #[must_use]
    pub fn with_zones(self, zones: Arc<zone::Zones>) -> Self {
        let mut settings = self.settings();
        settings.zones = zones;
        self.built_with(settings)
    }

    /// This value with new settings, and a pointer of its own.
    ///
    /// A builder must not change what a clone of this service answers with.
    /// `reload` is the opposite: every clone shares one pointer, which is what
    /// makes a configuration change reach every transport worker. So a builder
    /// replaces the pointer and `reload` replaces what it points at. Found by
    /// review, which caught `with_deadline` changing the service it was cloned
    /// from.
    #[must_use]
    fn built_with(mut self, settings: Settings) -> Self {
        let running = self.policy.load();
        let cache_generation = Policy::cache_generation_after(&running, &settings);
        self.policy = Arc::new(ArcSwap::from_pointee(Policy {
            revision: running.revision,
            cache_generation,
            forwarder: build_ordinary(
                &settings,
                None,
                (&self.cache, cache_generation),
                &self.flushes,
            ),
            by_suffix: build_suffix_forwarders(&settings, None),
            asking: Arc::new(InFlight::new(InFlight::<()>::DEFAULT_LIMIT)),
            settings,
        }));
        self
    }

    /// The settings in force, as a value a caller can change one field of.
    fn settings(&self) -> Settings {
        self.policy.load().settings.clone()
    }

    /// Which generation the settings in force came from.
    pub fn revision(&self) -> u64 {
        self.policy.load().revision
    }

    /// Put a generation's settings in force, without a restart.
    ///
    /// One pointer swap, so a query in flight finishes under the settings it
    /// started with and the next one uses these (`07-hot-reload.md`).
    ///
    /// The latency history is carried over when the upstream list and the alpha
    /// are unchanged. Those two are what the history is measured against: a
    /// changed timeout does not invalidate what has been measured, and throwing
    /// the measurements away would send the next queries to whichever upstream
    /// comes first in the list rather than to the one answering fastest.
    pub fn reload(&self, revision: u64, settings: Settings) {
        let mut names = self.names.lock().unwrap_or_else(PoisonError::into_inner);
        let running = self.policy.load_full();
        names.settle(Instant::now());
        if !running.settings.store_names {
            names.off.push(Arc::downgrade(&running));
        } else if !settings.store_names {
            names.turned_off += 1;
        }

        // Kept when nothing it was measured against changed. The upstream list
        // and the alpha are two of those. So is the timeout: a sample of an
        // upstream that did not answer is the timeout itself, so raising the
        // timeout leaves averages that were taken against a smaller one, and a
        // silent upstream then looks faster than a healthy one. Found by review.
        let unchanged = running.forwarder.as_ref().filter(|old| {
            old.upstreams == settings.forwarding.upstreams
                && running.settings.forwarding.latency_alpha == settings.forwarding.latency_alpha
                && running.settings.forwarding.resolution.upstream_timeout()
                    == settings.forwarding.resolution.upstream_timeout()
        });
        let cache_generation = Policy::cache_generation_after(&running, &settings);
        let forwarder = build_ordinary(
            &settings,
            unchanged.map(Arc::as_ref),
            (&self.cache, cache_generation),
            &self.flushes,
        );
        // The same rule per suffix, matched by suffix rather than by place in the file
        // (`04-blocking-and-first-deploy/12-reverse-forwarding.md`).
        let by_suffix = build_suffix_forwarders(&settings, Some(&running));

        self.policy.store(Arc::new(Policy {
            revision,
            settings,
            forwarder,
            by_suffix,
            cache_generation,
            // One map per policy. Carrying it while the upstream list was
            // unchanged looked like a saving and let a query under new timeouts
            // wait on a leader running the old ones, so the answer it got was
            // fetched under a policy it never saw. Found by review. The cost is
            // that a reload stops the questions in flight being shared with the
            // ones that arrive next, which lasts as long as those questions do.
            asking: Arc::new(InFlight::new(InFlight::<()>::DEFAULT_LIMIT)),
        }));
        // Spans answer names they are not stored under, so no lookup under the new generation
        // reaches the old zones, and the store drops them now rather than at eviction. A proof in
        // flight under the old generation can still write one zone after this. It is never read,
        // and the bound of the store removes it.
        if cache_generation != running.cache_generation {
            self.cache.retire_spans(cache_generation);
        }
    }

    /// Forward to these upstreams, with the defaults for everything else.
    #[must_use]
    pub fn with_upstreams(self, upstreams: Vec<Upstream>) -> Self {
        self.with_forwarding(Forwarding::to(upstreams))
    }

    /// Answer from this cache, which the caller sized and gave its TTL limits.
    ///
    /// The cache arrives built rather than as its settings, because the caller
    /// already holds it: the binary reports its size on a timer, and building a
    /// second one here would report the wrong one.
    #[must_use]
    pub fn with_cache(mut self, cache: Arc<Cache>) -> Self {
        self.cache = cache;
        self
    }

    /// How long a query with stale data behind it waits for a refresh, 1.8 seconds as RFC 8767
    /// section 5 suggests.
    pub const DEFAULT_STALE_WAIT: Duration = Duration::from_millis(1_800);

    /// How long a failed refresh with stale data behind it is remembered.
    pub const DEFAULT_STALE_RESET_TTL: Ttl = match Ttl::new(30) {
        Some(ttl) => ttl,
        None => Ttl::ZERO,
    };

    /// How long a resolution failure is remembered.
    #[must_use]
    pub fn with_failure_ttl(self, ttl: Ttl) -> Self {
        let mut settings = self.settings();
        settings.failure_ttl = ttl;
        self.built_with(settings)
    }

    #[must_use]
    pub fn with_deadline(self, deadline: Duration) -> Self {
        let mut settings = self.settings();
        settings.deadline = deadline;
        self.built_with(settings)
    }

    /// Write a row for every answered query into this log.
    ///
    /// A sender and nothing else: `record` never waits and never touches the
    /// database on this thread, so the query path pays a channel send
    /// (`11-query-log.md`). Without one, the server answers and records nothing,
    /// which is what a broken telemetry database leaves it doing.
    #[must_use]
    pub fn with_query_log(mut self, log: state::QueryLog) -> Self {
        self.queries = Some(log);
        self
    }

    /// Answer one query.
    ///
    /// Writes the response into `out` and returns [`Response::Answered`], or
    /// writes nothing and returns [`Response::Drop`].
    pub async fn handle(&self, query: &[u8], ctx: QueryContext, out: &mut Vec<u8>) -> Response {
        let transport = ctx.transport.label();

        // The rate limit, before the bytes are parsed, so a flood of malformed packets costs a
        // client its budget exactly as a flood of queries does. The address comes from the
        // socket, so nothing has to be read first. A client outside the access list is not
        // counted: it gets REFUSED, which is a decision about each name rather than about the
        // client (`05-recursive-resolver/07-rate-limiting.md`).
        //
        // The policy is read here, once, for the whole of this query. A second read could land on
        // the other side of a generation change, and the answer would then be built from two
        // configurations (`07-hot-reload.md`). The rate check reading one and the rest another was
        // that bug. Found by review.
        let policy = self.policy.load_full();
        if let Some(response) = self.limited(query, &ctx, &policy, out) {
            return response;
        }

        // Decode. A packet we cannot read gets no reply at all.
        let Ok(request) = Message::parse(query) else {
            counter!(telemetry::MALFORMED, "transport" => transport).increment(1);
            return Response::Drop;
        };

        // A response is not a question. Answering one starts a loop between two
        // servers, so drop it.
        if request.flags.kind() == MessageKind::Response {
            counter!(telemetry::MALFORMED, "transport" => transport).increment(1);
            return Response::Drop;
        }

        counter!(
            telemetry::QUERIES,
            "transport" => transport,
            "opcode" => request.flags.opcode().to_string(),
        )
        .increment(1);

        let budget = self.budget(&request, &ctx);

        // The compiled lists, read once for the whole of this query, for the same reason as the
        // policy above. Both blocking tests read them, and a read each would let a refresh land
        // between the two: the old content blocks only the target, the new content blocks only
        // the question, and the query in the middle is answered by neither. An `Arc` rather than
        // a guard, because the second test runs after an await (`08-cname-cloaking.md`). Found by
        // review.
        let held = self.sources.load_full();

        // Fixed before `decide` runs, so the time `decide` spends leaves the resolution below
        // less of the budget rather than adding to it. A relative timeout here started counting
        // after the decision and gave a slow query the whole budget on top. This does not bound
        // `decide` itself, which awaits nothing and answers from memory. Found by review.
        let deadline = tokio::time::Instant::now() + policy.settings.deadline;

        // Whether this server does work on this client's behalf, read once for the whole query
        // from the same snapshot as everything else (`11-first-deploy-safety.md`). It decides two
        // things: whether a query that needs the cache or an upstream is answered at all, and
        // whether the answer says recursion is available.
        let recursion = policy.settings.recursion.allows(ctx.client.ip());

        // Who asked, once for the whole query. Both the policy below and the row further down
        // need it, and it used to be resolved inside the row: a group decides what a query is
        // answered, so the lookup belongs ahead of the decision rather than inside the log
        // (`06-client-groups.md`). The id never leaves this query, because a later revision
        // numbers the table again.
        //
        // A client subnet option from a trusted sender names the client behind that sender, so it
        // picks the client here, before the group (`05-recursive-resolver/08-ecs.md`).
        let subnet = inbound_subnet(&request, ctx.client.ip(), &policy.settings.subnets);
        let observed = ariadne_core::Identity::from_observed(ctx.observed());
        // The option cleared every bit past its source when it was read, so its network is
        // always one `IpNet` takes.
        let identity = match subnet {
            Subnet::Honoured(option) => {
                match ariadne_core::IpNet::new(option.address(), option.source()) {
                    Some(net) => observed.with_delegated(ariadne_core::Delegated::claiming(net)),
                    None => observed,
                }
            }
            _ => observed,
        };
        let client = policy.settings.clients.of_identity(&identity);
        // And the policy that client runs under, read from the same snapshot.
        let asker = Asker {
            client,
            group: policy.settings.group_of(client),
        };

        // Whether the blocking policy applied to this query, decided before anything is
        // awaited, so the timeout below can only cancel resolving the answer and never the
        // decision that was already made. Found by review, which is why `decide` is
        // synchronous and separate from the timed call.
        let deciding = Deciding {
            asker,
            client: ctx.client.ip(),
            subnet,
            held: &held,
        };
        let (answer, applied) = match self.decide(&request, &ctx, &policy, asker, &held, recursion)
        {
            (Some(answer), applied) => (answer, applied),
            (None, applied) => {
                let answer = match tokio::time::timeout_at(
                    deadline,
                    self.resolve_or_answer_locally(&request, &policy, deciding, recursion),
                )
                .await
                {
                    Ok(answer) => answer,
                    // The query's own deadline cut the resolution short, before it could hold its
                    // failure. A walk that outlasted the query is costly, so it is held here.
                    // Found by review.
                    Err(_) => {
                        if !policy.settings.rates.bypasses(ctx.client.ip()) {
                            self.suppressed.hold(
                                ctx.client.ip(),
                                &request.questions[0],
                                Instant::now(),
                            );
                        }
                        Answer::code(Rcode::SERVFAIL)
                    }
                };
                // The second blocking test, on the names inside the answer rather than the name
                // in the question. It runs here, in the arm that resolved an answer, so it only
                // ever reads an answer the first test let through, and only where the policy ran
                // at all: a bypassed client and a group that tests nothing are past both tests
                // (`08-cname-cloaking.md`).
                // `recursion` is the other half of the condition. A client this server does
                // not resolve for is answered from a local zone without the question going
                // through the lists, and the row still reads `applied` because no rule was
                // skipped for them. Reading the value alone ran this test for such a client,
                // and with the switch off as well. Found by review.
                // The answer the cache holds for a client with CD set, in place of the SERVFAIL
                // everybody else reads. Before the test below, so the names inside it are tested
                // as the names of any other answer are
                // (`07-dnssec-validation/01-chain-of-trust.md`).
                let answer = with_held(answer, Asked::of(&request));
                let answer = match applied {
                    state::telemetry::Policy::Applied if recursion => {
                        let option = request.edns.is_some();
                        let question = &request.questions[0];
                        self.cloaked(question, answer, asker.group, &policy, &held, option)
                    }
                    _ => answer,
                };
                (answer, applied)
            }
        };

        // A resolution a rate limit refused. The client is past its limit, so it gets what a
        // query past the query limit gets, and no row: there is no answer to account for.
        if answer.limited {
            return limited_response(query, &ctx, out);
        }

        // What the row needs from the answer, taken before the answer's records are
        // moved into the response.
        let (source, upstream) = (answer.source, answer.upstream.clone());
        let blocked = answer.blocked.clone();

        // One line and one count per answer judged, before the writer takes what this client may
        // not read (`07-dnssec-validation/01-chain-of-trust.md`).
        // The state of an answer somebody else gave. `Unchecked` where no route validated it,
        // which is a server with the switch off. An answer this server wrote itself was judged by
        // nobody, so it has no state at all.
        let validation = match answer.source {
            Source::Local | Source::Blocked => None,
            _ => Some(
                answer
                    .verdict
                    .as_ref()
                    .map_or(ariadne_core::Validation::Unchecked, |verdict| {
                        verdict.validation
                    }),
            ),
        };
        if let Some(state) = validation {
            counter!(telemetry::DNSSEC_VALIDATIONS, "state" => state.word()).increment(1);
            if let ariadne_core::Validation::Bogus(fault) = state {
                counter!(telemetry::DNSSEC_BOGUS, "fault" => fault.word()).increment(1);
                match policy.settings.store_names {
                    true => tracing::debug!(
                        question = %request.questions[0].name,
                        fault = fault.word(),
                        "an answer failed DNSSEC validation"
                    ),
                    false => {
                        tracing::debug!(fault = fault.word(), "an answer failed DNSSEC validation")
                    }
                }
            }
        }
        // What the answer's state lets this client read, by its own DO, CD and AD bits: the table of
        // `07-dnssec-validation/01-chain-of-trust.md`.
        let (answer, authentic) = written(
            answer,
            request.questions.first(),
            Asked::of(&request),
            &policy,
        );

        let mut response = Message::response_to(&request, ctx.max_udp_payload);
        // The option mirrors the query: none in, none out, and one in, one out, with FAMILY,
        // SOURCE and ADDRESS copied and SCOPE set to what this server used, which is nothing,
        // so the answer covers every client (RFC 7871 section 7.2.2).
        if let Some(option) = subnet.option() {
            // An honoured option is answered with the SCOPE this server used. An ignored one is
            // answered with 0, because this server used no part of it.
            let scope = match subnet {
                Subnet::Honoured(_) => answer.scope,
                _ => 0,
            };
            response.edns = response
                .edns
                .take()
                .map(|edns| edns.with_client_subnet(Some(&option.with_scope(scope))));
        }
        // The Extended DNS Errors go after the client subnet option. A query with no OPT record
        // gets none, because the option lives in the OPT record (RFC 8914 section 2). An empty
        // list leaves the record as it is, so an answer with no code rebuilds nothing.
        if !answer.extended.is_empty() {
            response.edns = response
                .edns
                .take()
                .map(|edns| edns.with_extended_errors(&answer.extended));
        }
        response.set_rcode(answer.rcode);
        response.answers = answer.records;
        response.authorities = answer.authorities;
        response.flags = response
            .flags
            .with_authoritative(answer.authoritative)
            .with_authentic_data(authentic)
            // We offer recursion when a forwarder is configured and this client is one we
            // resolve for. Saying so is what tells a client it can ask us for names we do not
            // own, so a client outside the list reads a clear bit rather than an offer this
            // server refuses a moment later (`11-first-deploy-safety.md`).
            .with_recursion_available(policy.offers_recursion() && recursion);

        // Finalize. A message we cannot serialize is a bug on our side, so the
        // client gets SERVFAIL rather than silence.
        let mut replaced = false;
        // The codes the client received, for the counter and for the row. The failure path
        // below leaves it empty, because the failure carries no code.
        let mut sent = Vec::new();
        let outcome = match response.write_within(out, budget) {
            Ok(written) => {
                if written.truncated {
                    counter!(telemetry::TRUNCATED).increment(1);
                }
                sent = codes_received(
                    &answer.extended,
                    response.edns.is_some(),
                    written.extended_errors,
                );
                for code in &sent {
                    counter!(telemetry::EXTENDED_ERRORS, "code" => code.to_string()).increment(1);
                }
                // From the answer rather than from what the client received, so a query with no OPT
                // record counts too.
                if answer
                    .extended
                    .iter()
                    .any(|error| error.code() == InfoCode::NEGATIVE_TRUST_ANCHOR)
                {
                    counter!(telemetry::NTA_ANSWERS).increment(1);
                }
                Response::Answered
            }
            Err(error) => {
                tracing::warn!(%error, "could not serialize a response");
                // The records are what failed to write, so the failure reply
                // replaces the whole message rather than only its code. It is
                // assigned back to `response` so the counter below records the
                // code the client received.
                response = self.failure(&request, &ctx, &policy);
                replaced = true;
                out.clear();
                match response.write_within(out, budget) {
                    Ok(_) => Response::Answered,
                    Err(_) => {
                        out.clear();
                        Response::Drop
                    }
                }
            }
        };

        if outcome == Response::Answered {
            counter!(
                telemetry::RESPONSES,
                "transport" => transport,
                "rcode" => response.rcode().to_string(),
            )
            .increment(1);
        }

        // Measured from the moment the transport received the datagram, so the
        // number covers everything the client waited for, not only our own work.
        let waited = ctx.received_at.elapsed();
        histogram!(telemetry::QUERY_DURATION, "transport" => transport)
            .record(waited.as_secs_f64());

        // The row, after the answer is written and before this returns. Every
        // answered query becomes one, and a query this server would not answer at
        // all does not: there is no client waiting to account for.
        if outcome == Response::Answered
            && let Some(log) = &self.queries
        {
            // A failure this server built in place of the real answer is a local
            // answer, whatever the answer it replaced came from. Recording the
            // original source there said a cache hit produced a SERVFAIL. Found by
            // review.
            let outcome = match replaced {
                // `source` and `blocked` describe the answer, and the answer was replaced. But
                // `policy` describes the client, from before there was an answer to replace, so
                // it survives the swap unlike the other two. Found by review.
                true => Outcome {
                    source: Source::Local,
                    upstream: None,
                    blocked: None,
                    policy: applied,
                    // The answer was replaced by a failure this server wrote, which nobody judged.
                    validation: None,
                    // The failure carries no code.
                    extended_errors: Vec::new(),
                },
                false => Outcome {
                    source,
                    upstream,
                    blocked,
                    policy: applied,
                    validation,
                    extended_errors: sent,
                },
            };
            log.record(row_for(
                &request,
                &response,
                &ctx,
                &policy.settings,
                asker,
                outcome,
                waited,
            ));
        }

        outcome
    }

    /// The largest response this query can receive.
    ///
    /// On UDP the peer's advertised EDNS size and our own limit both apply. A
    /// peer that did not ask for EDNS is held to the original 512 bytes. On a
    /// stream transport the only limit is what the wire can express.
    fn budget(&self, request: &Message<'_>, ctx: &QueryContext) -> usize {
        if ctx.transport.is_datagram() {
            usize::from(request.effective_payload_size(ctx.max_udp_payload))
        } else {
            MAX_MESSAGE_LEN
        }
    }

    /// Decide what the answer is, without awaiting anything.
    ///
    /// Kept synchronous and ahead of `handle`'s timeout on purpose: whether the blocking
    /// policy applied to this query is decided here, in memory, and a slow resolution
    /// afterward must never be able to lose that decision to a timeout that cancels the
    /// future it was carried in. Found by review.
    ///
    /// The order is the recursion access list, then the blocking test, then this server's own
    /// zones, then the cache and the forwarder. A blocked name is blocked whoever holds it, and a
    /// name a zone holds is answered from that zone rather than asked for outside
    /// (`04-blocking-and-first-deploy/10-local-zone-lite.md`). A client outside the access list
    /// reaches the zone lookup alone, with no blocking test between.
    fn decide<'a>(
        &self,
        request: &Message<'a>,
        ctx: &QueryContext,
        policy: &Arc<Policy>,
        asker: Asker<'_>,
        held: &blocklist::Sources,
        recursion: bool,
    ) -> (Option<Answer<'a>>, state::telemetry::Policy) {
        // An EDNS version we do not implement is answered with BADVERS and
        // nothing else (RFC 6891 section 6.1.3). The response advertises
        // version 0, which is the only one ever defined. Forwarding such a
        // query would ask an upstream a question whose answer this server has
        // no agreed way to return.
        if request
            .edns
            .as_ref()
            .is_some_and(|edns| edns.version > Edns::SUPPORTED_VERSION)
        {
            return (
                Some(Answer::code(Rcode::BADVERS)),
                state::telemetry::Policy::Applied,
            );
        }

        // A client subnet option this server cannot read is FORMERR, and so is one whose SCOPE is
        // not zero, which is the one value a query may carry (RFC 7871 section 6).
        let subnet = request.edns.as_ref().and_then(|edns| edns.client_subnet());
        if matches!(subnet, Some(Err(_)))
            || matches!(subnet, Some(Ok(option)) if option.scope() != 0)
        {
            return (
                Some(Answer::code(Rcode::FORMERR)),
                state::telemetry::Policy::Applied,
            );
        }

        // Exactly one question. Every major server refuses anything else,
        // because the response format cannot express two answers cleanly.
        if request.questions.len() != 1 {
            return (
                Some(Answer::code(Rcode::FORMERR)),
                state::telemetry::Policy::Applied,
            );
        }
        if request.flags.opcode() != Opcode::QUERY {
            return (
                Some(Answer::code(Rcode::NOTIMP)),
                state::telemetry::Policy::Applied,
            );
        }

        let question = &request.questions[0];

        // The one place query detail is logged, and it sits at trace level. At a
        // hundred thousand queries a second, a line per query is a denial of
        // service this server performs on itself. The span opened by the
        // transport carries the client and the transport onto this event.
        tracing::trace!(name = %question.name, qtype = %question.qtype, "routing");

        if question.qclass != Class::IN {
            return (
                Some(Answer::code(Rcode::NOTIMP)),
                state::telemetry::Policy::Applied,
            );
        }

        // A transfer is refused, whatever the name is. This build serves none, so it declines the
        // operation as policy, which is what REFUSED means (RFC 1035 section 4.1.1).
        //
        // [RFC 5936](https://datatracker.ietf.org/doc/html/rfc5936) section 2.2 recommends
        // NotAuth(9) instead for a zone the server does not hold. One code for every name is the
        // choice here, for two reasons. This server holds no transfer of any zone, so "ask the
        // server that has it" is not the reason it says no. And two codes tell an unauthenticated
        // client which zones exist, which one code does not. Phase 10 builds transfers, and that
        // is where the two codes earn their difference.
        //
        // It sits with the other protocol refusals above rather than with the zone lookup below,
        // because review walked the three places it was tried.
        // Inside the zone lookup, a zone answered NOERROR with its SOA, which reads as "the zone
        // is here and empty". Above that lookup, a name outside every zone was forwarded, which
        // sends a transfer request to a forwarder that did not ask for one. Above the zones but
        // below the blocking test, the canary name and a blocked name answered a transfer request
        // with an address. A transfer is not a question about a name, so nothing about the name
        // decides it.
        if matches!(question.qtype, RecordType::AXFR | RecordType::IXFR) {
            return (
                Some(Answer::code(Rcode::REFUSED)),
                state::telemetry::Policy::Applied,
            );
        }

        // The recursion access list, ahead of everything that answers a name
        // (`11-first-deploy-safety.md`). A client this server does not resolve for gets one
        // answer, REFUSED, for every name no local zone covers. A local zone is the exception,
        // because this server holds that data and refusing it protects nothing.
        //
        // Here rather than in `ask_elsewhere`, which is where the first draft put it. That is
        // the one path to the cache and to an upstream, so it looked like the one gate needed.
        // It is not: the blocking test below answers a blocked name, the DoH canary and a
        // Private Relay name from local data, ahead of any lookup. A stranger got those answers,
        // uncounted, and a `block_report` TXT answer is larger than the query that asked for it.
        // Review found it.
        //
        // Above the switch as well, because a switch that is off returns with no answer and
        // leaves the query to the cache and the forwarder.
        //
        // A client outside the list reads the zone and nothing else. The second review found the
        // hole the first fix left: a name a zone covers passed this gate and then met the
        // blocking test, so an operator whose zone covers a blocked name, the canary name or a
        // Private Relay name handed a stranger a synthesized answer, and the `block_report` TXT
        // one is larger than the query. Filtering is what this server does for its own clients,
        // and a stranger is not one, so the exception is the zone's own data alone.
        //
        // The zone lookup runs for a client outside the list only, so an ordinary query pays
        // nothing for this. `Policy::Applied` is the row for both, the same as the protocol
        // refusals above: no rule of the blocking policy was skipped for this client, and
        // `manual/query-log.md` says what `applied` covers.
        //
        // A suffix forward is on the asking side of this gate, not the zone side. A forward for a
        // reverse name beats the zone this build serves, so the query leaves the machine, and
        // asking a router on a stranger's behalf is work done for them
        // (`12-reverse-forwarding.md`). `Policy::route` is the one place that order is written.
        if !recursion {
            if policy.route(question, dnssec_ok(request)).asks_elsewhere() {
                counter!(
                    telemetry::REFUSED,
                    "reason" => telemetry::REFUSED_RECURSION,
                )
                .increment(1);
                // Code 18 names the reason: this server recurses, and not for this client. The fix
                // is `allow_recursion`, on the operator's side
                // (`07-dnssec-validation/06-extended-dns-errors.md`).
                //
                // Over UDP the refusal goes without it. A stranger is not rate limited, and the
                // source of a datagram can be forged, so a refusal larger than its query makes this
                // server an amplifier (RFC 5358). A connection proved the address, so the code costs
                // nothing there. Found by review.
                let refused = Answer::code(Rcode::REFUSED);
                let refused = match ctx.transport.is_datagram() {
                    true => refused,
                    false => refused.with_extended(InfoCode::PROHIBITED),
                };
                return (Some(refused), state::telemetry::Policy::Applied);
            }
            // `Applied` because no rule of the blocking policy was skipped for this client:
            // the policy does not apply to them at all, which `manual/query-log.md` says this
            // value covers. What must not happen is the answer-side test running for them, and
            // the caller holds that rather than this value: it runs the test only where this
            // server resolves for the client, which is where the lists read the question.
            // Found by review, twice over: the first fix returned `Disabled` here, which
            // contradicted the manual and still ran the test while blocking was on.
            return (None, state::telemetry::Policy::Applied);
        }

        // The switch, ahead of bypass and the lists: an operator who turned blocking off for a
        // while means off for everybody, not off for everybody the file does not already name.
        if self.switch_is_off() {
            return (None, state::telemetry::Policy::Disabled);
        }

        // The blocking test, after the checks above and before the cache below. Two things
        // follow from that place (`01-blocklist-engine.md`). A blocked name never reaches an
        // upstream, which is the privacy half of blocking: with the test after the cache, the
        // first query for every blocked name still tells a stranger's resolver what somebody's
        // television asks for. And the cache stays policy-neutral (ADR-004), because a
        // blocking decision is neither stored nor part of a key.
        //
        // A dynamic update or a two-question message never reaches here, because the checks
        // above answer those. A blocked answer to one of them is a protocol error dressed as
        // policy.
        self.blocked(
            question,
            ctx.client.ip(),
            asker.group,
            policy,
            held,
            request.edns.is_some(),
        )
    }

    /// Everything the blocking test let through: the local zone this server holds, or the
    /// cache and forwarder.
    ///
    /// The question is `request.questions[0]` rather than a second parameter: the two cannot
    /// disagree if there is only one of them, and a caller that already checked there is
    /// exactly one question would otherwise have to pass it again and could pass the wrong one.
    ///
    /// `recursion` is whether this client is one this server resolves for. It reaches the zone
    /// path below, for the chase that leaves a zone. The other path does not need it: `decide`
    /// already refused a client outside the list for every name no zone covers, which is every
    /// name that goes there (`11-first-deploy-safety.md`).
    async fn resolve_or_answer_locally<'a>(
        &self,
        request: &Message<'a>,
        policy: &Arc<Policy>,
        deciding: Deciding<'_>,
        recursion: bool,
    ) -> Answer<'a> {
        let question = &request.questions[0];
        // A transfer never arrives here: the policy step above refuses it with the other protocol
        // refusals.
        match policy.route(question, dnssec_ok(request)) {
            Route::Zone(zone) => {
                self.answer_in_zone(request, zone, policy, deciding, recursion)
                    .await
            }
            Route::Forwarded(forwarder) => {
                let forwarder = Arc::clone(forwarder);
                self.ask_elsewhere(request, policy, Some(forwarder), &deciding)
                    .await
            }
            Route::Upstream => self.ask_elsewhere(request, policy, None, &deciding).await,
        }
    }

    /// The answer a local zone gives, with a chain of aliases followed.
    ///
    /// Every answer here sets AA, the negative ones included. This server holds the zone, so
    /// the claim is true. It stays set where an alias was chased outside the zone, because AA
    /// is a claim about the question's name and that name is inside the zone
    /// (RFC 1035 section 4.1.1).
    ///
    /// A negative answer carries a SOA in the authority section, which is what lets a client
    /// remember it (RFC 2308 section 5). The SOA belongs to the zone that said no, which is not
    /// always the zone the walk started in: an alias can cross into a second local zone, and
    /// the second zone is the one that holds the name with nothing on it.
    ///
    /// A chain that ends at a name no zone holds answers NXDOMAIN with the aliases still in the
    /// answer section. The code is about the last name of the chain, and the aliases are true
    /// whatever the code is.
    async fn answer_in_zone<'a, 'z>(
        &self,
        request: &Message<'a>,
        zone: &'z zone::Zone,
        policy: &'z Arc<Policy>,
        deciding: Deciding<'_>,
        recursion: bool,
    ) -> Answer<'a> {
        let question = &request.questions[0];
        // The answer being built: each alias of the chain, and then the records the last name
        // holds. Empty for the answers with no alias in them, which are most of them.
        let mut answer: Vec<Record<'a>> = Vec::new();
        let mut name = question.name.clone();
        // The zone that holds the name being looked up, which moves when an alias crosses into
        // another local zone.
        let mut holder = zone;
        // One turn per link of the longest chain a revision can hold, plus the turn that finds
        // the data at the end of it. `config` refuses a longer chain and a loop while it checks
        // the revision, so the loop below cannot run out inside a published snapshot. It is
        // bounded anyway, because a query path with an unbounded walk in it is one bad
        // validation away from a hang.
        for _ in 0..=zone::MAX_CHAIN {
            match holder.look_up(&name, question.qtype) {
                zone::Found::Data(records) => {
                    answer.extend(records.iter().cloned());
                    return Answer::authoritative(answer);
                }
                // Records the zone made for the name that was asked for rather than records a
                // file holds, which is how `db.localhost` answers loopback
                // (`11-first-deploy-safety.md`). The same answer either way: the zone owns the
                // name and this server holds it.
                zone::Found::Made(records) => {
                    answer.extend(records);
                    return Answer::authoritative(answer);
                }
                // The name is here and holds nothing of this type, which is NOERROR with no
                // records rather than NXDOMAIN. An empty non-terminal comes back this way too:
                // `b.home.arpa` exists because `a.b.home.arpa` does, so saying the name does
                // not exist would deny the name under it as well (RFC 8020).
                zone::Found::NoData => {
                    return Answer::denied_locally(Rcode::NOERROR, holder, answer);
                }
                zone::Found::Missing => {
                    return Answer::denied_locally(Rcode::NXDOMAIN, holder, answer);
                }
                zone::Found::Alias(alias) => {
                    let RData::Cname(target) = &alias.rdata else {
                        // `Found::Alias` is a CNAME record by construction, so this arm is
                        // unreachable. SERVFAIL rather than a panic, because a query path that
                        // can panic is a query path a bug can stop.
                        return Answer::code(Rcode::SERVFAIL);
                    };
                    let target = target.clone();
                    answer.push(alias.clone());
                    // The same four classes the question's own name went through. A target a
                    // forward covers leaves this walk even where a zone this build serves holds
                    // it, because a forward beats that zone (`12-reverse-forwarding.md`). Review
                    // of the first draft found `Zones::covering` here, which sent such a target
                    // into the empty served zone instead of to the destination the operator named.
                    // The chase asks about the target with the question's own type and bits.
                    let chased = Question {
                        name: target.clone(),
                        qtype: question.qtype,
                        qclass: question.qclass,
                    };
                    match policy.route(&chased, dnssec_ok(request)) {
                        Route::Zone(next) => {
                            holder = next;
                            name = target;
                        }
                        Route::Forwarded(_) | Route::Upstream => {
                            return self
                                .chase_outside(request, answer, target, policy, deciding, recursion)
                                .await;
                        }
                    }
                }
                // A wildcard's CNAME, its owner already the name that was asked for. The chase
                // from here is the same as an ordinary alias, on an owned record instead of a
                // borrowed one (`10-local-zone-lite.md`).
                zone::Found::MadeAlias(alias) => {
                    let RData::Cname(target) = &alias.rdata else {
                        return Answer::code(Rcode::SERVFAIL);
                    };
                    let target = target.clone();
                    answer.push(alias);
                    let chased = Question {
                        name: target.clone(),
                        qtype: question.qtype,
                        qclass: question.qclass,
                    };
                    match policy.route(&chased, dnssec_ok(request)) {
                        Route::Zone(next) => {
                            holder = next;
                            name = target;
                        }
                        Route::Forwarded(_) | Route::Upstream => {
                            return self
                                .chase_outside(request, answer, target, policy, deciding, recursion)
                                .await;
                        }
                    }
                }
            }
        }
        // A chain longer than the budget, which a checked revision does not hold. SERVFAIL says
        // this server could not answer, which is true and is what an operator can act on.
        Answer::code(Rcode::SERVFAIL)
    }

    /// Follow a local alias whose target no local zone holds.
    ///
    /// The chase goes through the ordinary path, which is the cache and then the forwarder. So
    /// it takes what that path takes: the deadline of the request that caused it, because this
    /// runs inside the caller's timeout, and the forwarder of the revision the query is being
    /// answered under. The recursion access list of `11-first-deploy-safety.md` applies here for
    /// the same reason, and so do the forwarded suffixes of `12-reverse-forwarding.md`: the chase is
    /// an ordinary query and not a path beside one. So the destination is the one the target's own
    /// suffix names, which is not always the one the question's name would have used.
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
    /// The row this query logs is the row the chase earned. A query that went out says
    /// `forwarded`, and a target already remembered says `cache`. Two rows say `local`, and both
    /// are honest: a chase that nobody answered, because the SERVFAIL was written here, and a
    /// target the lists block, which carries the blocked policy beside it. A row saying `local`
    /// for a query that did go out would hide the query. The upstream column stays empty, because
    /// the resolver returns a message and not the address that gave it (`11-query-log.md` holds
    /// that task).
    async fn chase_outside<'a>(
        &self,
        request: &Message<'a>,
        aliases: Vec<Record<'a>>,
        target: Name<'static>,
        policy: &Arc<Policy>,
        deciding: Deciding<'_>,
        recursion: bool,
    ) -> Answer<'a> {
        let question = &request.questions[0];
        // The destination the target's own suffix names, and the ordinary list otherwise. The chase
        // is an ordinary query rather than a path beside one, so an alias into a forwarded suffix
        // goes where that suffix says (`12-reverse-forwarding.md`). The route is the one the caller
        // read, so a DS query with DO for `home.arpa` goes to the ordinary list here too, and not
        // to a forward for that suffix. Found by review.
        let chased = Question {
            name: target.clone(),
            qtype: question.qtype,
            qclass: question.qclass,
        };
        let chosen = match policy.route(&chased, dnssec_ok(request)) {
            Route::Forwarded(forwarder) => Some(Arc::clone(forwarder)),
            Route::Upstream | Route::Zone(_) => policy.forwarder.clone(),
        };
        let Some(forwarder) = chosen else {
            return Answer::authoritative(aliases);
        };
        if !request.flags.recursion_desired() || !recursion {
            return Answer::authoritative(aliases);
        }
        let Some(mut outside) = Request::from_query(request) else {
            return Answer::code(Rcode::FORMERR);
        };
        // The bits that go out are this server's where the route validates, so this path shares
        // the flight and the cache with every other (`07-dnssec-validation/01-chain-of-trust.md`).
        if forwarder.validator.is_some() {
            outside.dnssec_ok = true;
            outside.checking_disabled = true;
        }

        // The lists, before the query leaves. A blocked name never reaches an upstream, which is
        // the privacy half of blocking (`01-blocklist-engine.md`), and this path went out first
        // and blocked the answer on the way back: the target of a local alias told a stranger's
        // resolver what somebody's television asks for. Review found it.
        //
        // This is the answer-side test moved in front of the query it is about, so it asks the
        // group the same question that test asks: a group with `cname_blocking` off does not
        // block a name for being an alias target, here either (`08-cname-cloaking.md`). A
        // bypassed client and the disable switch read as "not blocked" inside `blocked`, so each
        // of them chases as before.
        //
        // What the client reads is still the answer-side test's own answer, because that runs on
        // the way out and replaces the chain with the blocked shape for the name that was asked.
        // This one decides whether a query leaves, not what comes back.
        //
        // The switch is read here, because `blocked` does not: `decide` reads it above this
        // path. Without it a local alias to a listed target stayed blocked while an operator
        // had blocking turned off. Found by review, in the first version of this fix.
        if !self.switch_is_off()
            && deciding.asker.group.cname_blocking
            && let (Some(blocked), _) = self.blocked(
                &chased,
                deciding.client,
                deciding.asker.group,
                policy,
                deciding.held,
                request.edns.is_some(),
            )
        {
            // The aliases stay in front of it. They are this server's own data and they are true,
            // whatever the target turned out to be, and a client that asked for the name in the
            // zone gets the chain that explains the answer.
            return Answer {
                arrived: None,
                records: aliases.into_iter().chain(blocked.records).collect(),
                authoritative: true,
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
        let chased = self
            .resolve(
                &forwarder,
                &outside,
                policy,
                deciding.client,
                deciding.asker(),
            )
            .await;
        // The aliases of a zone here are not judged, so the answer is no stronger than
        // `Unchecked`. A Bogus target stays Bogus.
        let verdict = chased.verdict.clone().map(|verdict| resolver::Verdict {
            validation: verdict
                .validation
                .weakest(ariadne_core::Validation::Unchecked),
            ..verdict
        });
        Answer {
            arrived: None,
            rcode: chased.rcode,
            records: aliases.into_iter().chain(chased.records).collect(),
            // The authority section of the chased answer, so a negative one stays worth
            // remembering downstream. It is the external zone's SOA and not this server's,
            // which is what the name in it says.
            authorities: chased.authorities,
            // Still true about the question's name, whoever answered for the target.
            authoritative: true,
            verdict,
            ..chased
        }
    }

    /// Ask somebody else for a name no local zone holds.
    ///
    /// The recursion access list is not tested here. `decide` refused every client outside it
    /// before this ran, for any name no local zone covers, which is every name that reaches this
    /// function (`11-first-deploy-safety.md`). A cached answer is guarded as much as a fetched
    /// one: it is the same work with the cost already paid, and handing it to a stranger answers a
    /// question they had no right to ask. Both come through here, so one gate above covers both.
    async fn ask_elsewhere<'a>(
        &self,
        request: &Message<'a>,
        policy: &Arc<Policy>,
        suffix: Option<Arc<Forwarder>>,
        deciding: &Deciding<'_>,
    ) -> Answer<'a> {
        let client = deciding.client;
        // The forwarder of this name's suffix, where it has one, and the ordinary list otherwise.
        // A suffix that names a destination is never NXDOMAIN for want of somewhere to ask, even on
        // a server with an empty `forwarders` (`12-reverse-forwarding.md`).
        // Code 20 says what that NXDOMAIN means: this server holds no zone for the name, and has
        // nobody to ask (`07-dnssec-validation/06-extended-dns-errors.md`).
        let Some(forwarder) = suffix.or_else(|| policy.forwarder.clone()) else {
            return Answer::code(Rcode::NXDOMAIN).with_extended(InfoCode::NOT_AUTHORITATIVE);
        };

        let Some(mut forward) = Request::from_query(request) else {
            return Answer::code(Rcode::FORMERR);
        };
        // Where the route validates, the bits that go out are its own, and they are both set.
        // The client's travel to the writer as `Asked`. So four clients with four combinations of
        // DO and CD share one query and one answer (`07-dnssec-validation/01-chain-of-trust.md`).
        // A route that does not validate sends the client's bits, as a server with validation off
        // does. The switch of the whole server first set them there too, and CD then turned off
        // the checks of an upstream while this server made none. Found by review.
        if forwarder.validator.is_some() {
            forward.dnssec_ok = true;
            forward.checking_disabled = true;
        }
        // The walk alone tells a server where a client is. A forwarder is a recursive resolver of
        // somebody else's, and the option is for the authoritative server that answers.
        if forwarder.walk.is_some() {
            forward.client_subnet =
                outbound_subnet(deciding.subnet, client, &policy.settings.subnets);
        }

        // RD clear means the client wants an answer only from this server's own data, which is
        // a zone or the cache. No zone holds this name, so the cache answers or nobody does.
        // Forwarding or walking anyway recurses for a client that asked this server not to. The
        // first version refused before it read the cache, so a client on the list never got the
        // answer this server already held (`05-recursive-resolver/06-recursion-acl.md`). The
        // cache is read under the same rules as `resolve` reads it.
        if !request.flags.recursion_desired() {
            return match bypassed(&forward, &forwarder) {
                false => self
                    .tailored(&forward, policy, deciding.asker(), None)
                    .map(|(answer, _)| answer)
                    .or_else(|| self.cached(&forward, policy, &forwarder)),
                true => None,
            }
            // Code 20, which RFC 8914 section 4.21 asks for here. The fix is on the client's side.
            .unwrap_or_else(|| {
                Answer::code(Rcode::REFUSED).with_extended(InfoCode::NOT_AUTHORITATIVE)
            });
        }

        self.resolve(&forwarder, &forward, policy, client, deciding.asker())
            .await
    }

    /// Whether blocking is off right now.
    ///
    /// Nothing owns a timer (`04-blocking-responses.md`): a timed disable expires by being
    /// read, and this is the read. Past its deadline, the first call to notice writes it back
    /// to `On` and logs the line that says blocking is back. Every later call finds `On`
    /// already there and says nothing, because the swap failed on a pointer that had moved.
    ///
    /// The gauge is not written here. `report_switch` in the binary samples it on its own clock,
    /// the same as the cache and blocklist gauges, because the switch changes while no query
    /// arrives: a disable on a quiet server left the gauge reading 0 until traffic came. Found
    /// by review.
    fn switch_is_off(&self) -> bool {
        let current = self.switch.load();
        let off = current.is_off(std::time::Instant::now());
        if !off && matches!(**current, ariadne_core::Switch::OffUntil(_)) {
            let previous = self
                .switch
                .compare_and_swap(&current, Arc::new(ariadne_core::Switch::On));
            if Arc::ptr_eq(&previous, &current) {
                tracing::info!("blocking is on again: the timed disable ended");
            }
        }
        off
    }

    /// What the blocklists say about this question, where they say anything.
    ///
    /// `None` for a client in `bypass`, answered as though no rule matched, the smallest form
    /// of the client model `05-client-identity.md` builds (`04-blocking-responses.md`). Checked
    /// before either set is read, and before the fast path for a file that names neither: a
    /// bypassed client reads `bypassed` in the query log whether or not anything else is
    /// configured.
    ///
    /// The second value is why `blocked` is empty, when it is, for the query log row: a
    /// client the policy never ran for, or simply one no rule matched.
    ///
    /// One read of the compiled sets and one key, whatever the answer. The key is built once
    /// and passed to every set, so a server with five sources reverses the name once
    /// (`01-blocklist-engine.md`).
    ///
    /// Steps 2 to 5 of the order `06-client-groups.md` sets. Step 1 is the switch, which
    /// `decide` reads before this: an operator who turned blocking off means off for
    /// everybody, group by group included.
    ///
    /// The pattern rules are the last step of each half, after the sorted sets, because a binary
    /// search over a buffer is cheaper than a pattern match (`07-regex-rules.md`). They run here
    /// rather than inside `blocklist::decide`, which that function's comment expected. `decide`
    /// takes a key and knows nothing of the text a pattern reads or of the query type, and the
    /// answer is the same either way: an allow beats a block wherever the two are found, so
    /// asking the allow patterns after `decide` returns a block gives the order the design
    /// wants.
    fn blocked<'a>(
        &self,
        question: &Question<'a>,
        client: std::net::IpAddr,
        group: &Group,
        policy: &Arc<Policy>,
        held: &blocklist::Sources,
        option: bool,
    ) -> (Option<Answer<'a>>, state::telemetry::Policy) {
        let blocking = &policy.settings.blocking;
        // Bypass first, whatever else the file names: a client in it reads `bypassed` even
        // where no source or entry is configured either, and the list stays short enough
        // (`04-blocking-responses.md`) that scanning it costs nothing worth saving for that
        // case. Found by review, which is why the order is written down.
        if blocking.bypass.iter().any(|net| net.contains(client)) {
            return (None, state::telemetry::Policy::Bypassed);
        }
        // Then the group, which is the third way to answer without testing anything. Its own
        // value in the log rather than `bypassed`: an operator who turned this group off
        // edits `clients.toml`, and one who wrote the bypass list edits `blocking.toml`.
        if !group.blocking {
            return (None, state::telemetry::Policy::GroupOff);
        }
        // Then the two built-in answers, ahead of the lists and the entries. An allow entry must
        // not answer the canary normally, because such an entry is a rule about advertising and
        // this answer is about which resolver a browser uses (`09-bypass-prevention.md`). They
        // sit after the three checks above rather than before, because each of those three is the
        // operator saying "stop filtering", and a server that filters nothing has no business
        // telling Firefox that it does. Codex review found the first draft, which ran them ahead
        // of the switch and so left `ariadne blocking disable` unable to bring Private Relay
        // back. Only `canary` and `private_relay` turn these off, and `built_in` reads both from
        // the group.
        if let Some(kind) = built_in(&question.name, group) {
            return (
                Some(self.built_in_answer(kind, group, policy, option)),
                state::telemetry::Policy::Applied,
            );
        }
        // Nothing configured for this group that can block a query of this type, so there is
        // nothing to test.
        if tests_nothing(group, blocking, held, question.qtype) {
            return (None, state::telemetry::Policy::Applied);
        }

        match hit_of(&question.name, question.qtype, group, blocking, held) {
            Some(hit) => (
                Some(self.blocked_answer(question, &hit, group, policy, option)),
                state::telemetry::Policy::Applied,
            ),
            // Allowed by a rule and unlisted are the same answer here: the query goes on the
            // way it would have without any list.
            None => (None, state::telemetry::Policy::Applied),
        }
    }

    /// The second blocking test: the names inside the answer rather than the name in the question.
    ///
    /// A query for `metrics.example.com` can come back as an alias chain that ends at a tracker on
    /// a list, and the name the client asked for is on no list at all. So the chain is walked and
    /// every target goes through the same decision the question went through
    /// (`08-cname-cloaking.md`).
    ///
    /// It runs where the first test found nothing, on the answer the cache or the resolver
    /// produced, and before that answer is written to the client. The caller holds it to that:
    /// this runs inside the arm that resolved an answer, so a query the first test answered never
    /// reaches here.
    ///
    /// The decision is not cached and the answer is. So a cached cloaked answer is tested again on
    /// every request, which buys one cache for every group and a policy change that takes effect
    /// on the next query rather than at the next expiry (ADR-004).
    ///
    /// An answer with no CNAME leaves here having allocated nothing. That is nearly every answer.
    fn cloaked<'a>(
        &self,
        question: &Question<'a>,
        answer: Answer<'a>,
        group: &Group,
        policy: &Policy,
        held: &blocklist::Sources,
        option: bool,
    ) -> Answer<'a> {
        let blocking = &policy.settings.blocking;
        if !group.cname_blocking {
            return answer;
        }
        // A query for the alias itself is answered with the alias, and the chain it starts is not
        // followed (RFC 1034 section 4.3.2). `resolver::assemble` reads the same rule. So the
        // answer to such a query is data rather than a chain, and walking it would replace a valid
        // CNAME answer with a block that no rule about the name asked for exists. Found by review.
        if question.qtype == RecordType::CNAME {
            return answer;
        }
        // A group with no rule that can block cannot block a target either, and the refusal below
        // must not happen where no rule exists to hide from. A fresh install blocks nothing, and
        // it has to answer a long chain rather than refuse it. Found by review.
        if tests_nothing(group, blocking, held, question.qtype) {
            return answer;
        }
        // A failure carries no chain worth reading. The records of a SERVFAIL or a REFUSED are
        // whatever the upstream sent with its failure, and the resolver recorded that failure
        // before this runs: a block built from them answers one query with a block and the next
        // from the cached failure. An NXDOMAIN needs no block either, because the last name of
        // its chain resolves for nobody. Found by review.
        if answer.rcode != Rcode::NOERROR {
            return answer;
        }
        let chain = chain_of(question, &answer.records);
        if chain.targets.is_empty() && chain.stop == Cut::Ended {
            return answer;
        }

        for target in &chain.targets {
            // An allow rule exempts the name it is about and nothing else, so a target it
            // exempts is a target this walks past rather than a chain it clears. A publisher who
            // owns one allowed name would otherwise carry any tracker behind it
            // (`08-cname-cloaking.md`).
            let Some(hit) = hit_of(target, question.qtype, group, blocking, held) else {
                continue;
            };
            let mut blocked = self.blocked_answer(question, &hit, group, policy, option);
            // Which name matched, and the chain it sits in. Filled here rather than in
            // `Answer::blocked`, because the first test has no chain to report.
            if let Some(carried) = blocked.blocked.as_mut()
                && policy.settings.store_names
            {
                carried.name = Some(target.to_string());
                carried.chain = chain_json(question, &chain);
            }
            return blocked;
        }

        // The walk stopped before the end of the chain, and nothing was blocked in the part it
        // covered. The answer is refused rather than sent: a target the walk never reached is a
        // target no rule was read against, and sending the answer would make a chain this cannot
        // read the way to reach a blocked tracker through this server (`08-cname-cloaking.md`).
        //
        // The name goes into the line only where the query log would hold it anyway. A line in
        // the journal is a name written down, which is the one thing `store_names = false` asks
        // this server not to do. Found by review.
        match (chain.stop, policy.settings.store_names) {
            (Cut::Ended, _) => answer,
            (Cut::TooLong, names) => {
                let reason = "an answer whose alias chain is longer than this server tests";
                match names {
                    true => tracing::warn!(name = %question.name, hops = MAX_CHAIN, "{reason}"),
                    false => tracing::warn!(hops = MAX_CHAIN, "{reason}"),
                }
                Answer::code(Rcode::SERVFAIL)
            }
            (Cut::Ambiguous, names) => {
                let reason = "an answer with two aliases of one name, which has no one chain";
                match names {
                    true => tracing::warn!(name = %question.name, "{reason}"),
                    false => tracing::warn!("{reason}"),
                }
                Answer::code(Rcode::SERVFAIL)
            }
            (Cut::Rewritten, names) => {
                let reason = "an answer that rewrites a name by a DNAME this server cannot follow";
                match names {
                    true => tracing::warn!(name = %question.name, "{reason}"),
                    false => tracing::warn!("{reason}"),
                }
                Answer::code(Rcode::SERVFAIL)
            }
        }
    }

    /// The blocked answer a hit produces, with the counter a person watches.
    ///
    /// Both tests of a request end here. Everything after a decision is the same work whichever
    /// name matched: the counter, the log strings, the report and the answer to send
    /// (`08-cname-cloaking.md`).
    fn blocked_answer<'a>(
        &self,
        question: &Question<'a>,
        hit: &Hit<'_>,
        group: &Group,
        policy: &Policy,
        option: bool,
    ) -> Answer<'a> {
        count_blocked(hit.held_by(), group, policy);
        Answer::blocked(
            question,
            hit,
            // Whether anything is worth rendering into strings. A log that is off has nothing to
            // do with them, and a blocked answer is a hot path on a home network. Found by
            // review.
            self.queries.is_some(),
            // And whether the rule in particular is, which is a name.
            policy.settings.store_names,
            // The group's answer, which a pattern rule with a `mode` of its own overrides
            // inside. `ttl` and `report` stay global on purpose: a lifetime per group is a
            // setting with no question behind it, and the report is about what this server
            // tells a device (`06-client-groups.md`).
            group.blocked,
            policy.settings.blocking.ttl,
            Report {
                on: policy.settings.blocking.report,
                option,
            },
        )
    }

    /// The answer for a name this server holds an opinion about itself.
    ///
    /// NXDOMAIN for every type, with no record and no SOA, which is what Mozilla asks for and what
    /// turns a Private Relay device back onto this resolver. No SOA, for the reason
    /// [`Answer::blocked`] gives: a SOA lets a client cache the refusal, and a cached refusal
    /// outlives the operator turning the setting off.
    ///
    /// It takes no [`Hit`], because there is none. No list holds the name, no operator wrote the
    /// rule, and the mode of the group says nothing about it. So the three things a hit answers are
    /// all absent here, and the log row says so (`09-bypass-prevention.md`).
    fn built_in_answer<'a>(
        &self,
        kind: BuiltIn,
        group: &Group,
        policy: &Policy,
        option: bool,
    ) -> Answer<'a> {
        // The same counter as a blocked name, under a label of its own, so an operator reading
        // "why is Firefox not using DNS over HTTPS" finds the answer in the metrics as well as in
        // the log.
        count_blocked(kind.label(), group, policy);
        Answer {
            arrived: None,
            source: Source::Blocked,
            // Only where a row will carry it, the same as a blocked answer. Nothing in it is a
            // name, so `store_names` has no say: the origin word is the whole row.
            blocked: self.queries.is_some().then(|| Blocked {
                origin: kind.origin(),
                list: None,
                rule: None,
                name: None,
                chain: None,
            }),
            ..Answer::code(Rcode::NXDOMAIN)
        }
        .with_block_code(
            Report {
                on: policy.settings.blocking.report,
                option,
            },
            || kind.report(),
        )
    }

    async fn resolve(
        &self,
        forwarder: &Arc<Forwarder>,
        request: &Request<'_>,
        policy: &Arc<Policy>,
        client: std::net::IpAddr,
        asker: Option<scoped::Asker>,
    ) -> Answer<'static> {
        let bypass = bypassed(request, forwarder);

        // A tailored answer for this client's network comes before the plain cache, for a name the
        // store holds one for. The plain cache first answered from the general entry for ever, and
        // broke the longest-prefix rule of RFC 7871 section 7.3.2.
        if !bypass
            && let Some((answer, claimed)) =
                self.tailored(request, policy, asker, policy.settings.prefetch)
        {
            // A due hit on a tailored answer refreshes with the client's own request, whose option
            // `outbound_subnet` built. That carries the longest SOURCE this server caches, unless
            // the client's own trusted option asked for fewer bits (RFC 7871 section 7.1.1).
            if claimed {
                self.prefetch(forwarder, request, policy, client);
            }
            return answer;
        }
        // The plain cache, counted here rather than inside the read, so a stale answer counts once,
        // in its own counter, and not as a hit or a miss as well (`06-advanced-cache/01-serve-stale.md`).
        let mut stale = None;
        if !bypass {
            match self.look(request, policy, forwarder, policy.settings.prefetch) {
                Some(found) if found.negative() != Some("failed") => {
                    // This read claimed the one prefetch of a due link's life, so the question is
                    // refreshed behind the answer (`06-advanced-cache/02-prefetch.md`).
                    if found.claimed {
                        self.prefetch(forwarder, request, policy, client);
                    }
                    // A client asked for this name in the entry's life, which the late counter of
                    // `02-prefetch.md` reads. Only here, after a client's hit.
                    if policy.settings.prefetch.is_some() {
                        let key = ariadne_core::CacheKey::new(
                            request.question.name.clone().into_owned(),
                            request.question.qclass,
                            policy.cache_generation,
                        );
                        self.cache.mark_asked(
                            &key,
                            &[request.question.qtype, RecordType::CNAME],
                            Instant::now(),
                        );
                    }
                    return from_cache(counted_hit(found), Source::Cache);
                }
                // A failure holds the question. Stale data behind it answers at once, with no
                // refresh: that is the failure recheck timer of RFC 8767 section 5.
                Some(failure) => {
                    if let Some(old) = self.stale(request, policy) {
                        counter!(cache::telemetry::STALE_SERVED, "reason" => "held").increment(1);
                        return from_cache(old, Source::Stale);
                    }
                    return from_cache(counted_hit(failure), Source::Cache);
                }
                None => {
                    self.note_late(request, policy);
                    stale = self.stale(request, policy);
                    if stale.is_none() {
                        counter!(cache::telemetry::MISSES).increment(1);
                    }
                }
            }
        }

        // Nothing cached, so somebody has to ask. Whoever gets here first does
        // it and the rest wait for that one answer: fifty clients asking for
        // one name in one moment is fifty misses, and without this it is fifty
        // upstream queries.
        //
        // A query that goes past the cache is coalesced too. What separates it
        // is what it may store, not who may share it: the key carries the DO
        // and CD bits, so a query that asked to see what validation hides can
        // only ever share with another that asked the same.
        // A name whose resolution failed at a cost for this client's prefix a second ago fails
        // again at once, rather than walking again for a failure nobody caches.
        let suppressible = !policy.settings.rates.bypasses(client);
        if suppressible
            && self
                .suppressed
                .holds(client, &request.question, Instant::now())
        {
            counter!(
                telemetry::RATE_LIMITED,
                "limit" => "suppressed",
                "scope" => "prefix",
            )
            .increment(1);
            // A prefix the suppression holds gets the stale answer, and starts no refresh.
            if let Some(old) = stale {
                counter!(
                    cache::telemetry::REFRESHES,
                    "trigger" => "stale",
                    "outcome" => "refused",
                )
                .increment(1);
                counter!(cache::telemetry::STALE_SERVED, "reason" => "refused").increment(1);
                return from_cache(old, Source::Stale);
            }
            return Answer::code(Rcode::SERVFAIL);
        }
        if let Some(old) = stale {
            return self
                .race(forwarder, request, policy, client, asker, old)
                .await;
        }
        let answer = self
            .resolve_new(forwarder, request, policy, client, asker, bypass)
            .await;
        if suppressible && answer.costly.is_some() {
            self.suppressed
                .hold(client, &request.question, Instant::now());
        }
        answer
    }

    /// The part of [`Self::resolve`] after the cache and the suppression: the single flight, and
    /// the resolution itself.
    async fn resolve_new(
        &self,
        forwarder: &Arc<Forwarder>,
        request: &Request<'_>,
        policy: &Arc<Policy>,
        client: std::net::IpAddr,
        asker: Option<scoped::Asker>,
        bypass: bool,
    ) -> Answer<'static> {
        let request = request.clone().into_owned();
        match self.refresh(
            forwarder,
            &request,
            policy,
            bypass,
            Trigger::Query { client },
        ) {
            Refresh::Leader(mut answer) => received(answer.recv().await),
            Refresh::Waiter(mut answer) => {
                // The cache again, after subscribing and before waiting. The
                // leader writes the cache before it sends, so a waiter that
                // subscribed after the send finds the answer here instead of
                // waiting for a message that has already gone.
                //
                // No test forces that window. It is a real race rather than an
                // ordering a test can arrange: the two lookups are separated
                // only by the join, so reaching the second with a different
                // answer in the cache needs another thread to write between
                // them. `resolver::inflight` has the test that shows why the
                // window exists, which is that a late subscriber hears nothing.
                // The network-aware store as well, which the leader can have written instead of
                // the plain cache. Found by review.
                if !bypass && let Some((answer, _)) = self.tailored(&request, policy, asker, None) {
                    return answer;
                }
                // A failure found here reads stale data the way `resolve` does, or a waiter that
                // subscribed a moment late got SERVFAIL where every other client got the stale
                // answer.
                if !bypass && let Some(found) = self.look(&request, policy, forwarder, None) {
                    if found.negative() != Some("failed") {
                        return from_cache(counted_hit(found), Source::Cache);
                    }
                    if let Some(old) = self.stale(&request, policy) {
                        counter!(cache::telemetry::STALE_SERVED, "reason" => "held").increment(1);
                        return from_cache(old, Source::Stale);
                    }
                    return from_cache(counted_hit(found), Source::Cache);
                }
                received(answer.recv().await)
            }
            Refresh::Refused(refusal) => refused(refusal),
        }
    }

    /// Refresh `request` behind the answer a hit found due, paid for by `client`, and wait for
    /// nothing (`06-advanced-cache/02-prefetch.md`).
    ///
    /// The client's own request, which is the query its miss sends, so it discloses nothing the
    /// miss does not, and a miss of the same request joins it in the single flight. A refusal is
    /// counted as a skipped prefetch and nowhere else: nothing was dropped, so no rate limit line
    /// and no rate limit counter.
    fn prefetch(
        &self,
        forwarder: &Arc<Forwarder>,
        request: &Request<'_>,
        policy: &Arc<Policy>,
        client: std::net::IpAddr,
    ) {
        let request = request.clone().into_owned();
        let skipped = match self.refresh(
            forwarder,
            &request,
            policy,
            false,
            Trigger::Prefetch { client },
        ) {
            Refresh::Leader(_) => return,
            Refresh::Waiter(_) => "joined",
            Refresh::Refused(Refusal::Spent | Refusal::Limited(_)) => "limited",
            Refresh::Refused(Refusal::Capacity) => "capacity",
            Refresh::Refused(Refusal::Full) => "busy",
        };
        counter!(
            cache::telemetry::PREFETCH_SKIPPED,
            "trigger" => "prefetch",
            "reason" => skipped,
        )
        .increment(1);
    }

    /// A query with stale data behind it: a refresh started or joined, and a wait of
    /// `stale_wait` for it (RFC 8767 section 5, `06-advanced-cache/01-serve-stale.md`).
    ///
    /// Three outcomes. A refresh that answers inside the wait answers the client, and `fetch`
    /// already wrote it to the cache. A refresh that fails inside the wait sends the stale answer
    /// at once, rather than waiting out the rest. And where the wait ends first, the cache is read
    /// once more, because the leader writes the cache before it sends. Without an answer there, the
    /// stale one goes out, and the refresh runs on in its own task.
    ///
    /// A refresh that does not start, because the client is past a limit or the server is at its
    /// cap, sends the stale answer with no refresh. A stale answer is from the cache, and a client
    /// past its limit is still answered from the cache.
    async fn race(
        &self,
        forwarder: &Arc<Forwarder>,
        request: &Request<'_>,
        policy: &Arc<Policy>,
        client: std::net::IpAddr,
        asker: Option<scoped::Asker>,
        old: resolver::CachedAnswer,
    ) -> Answer<'static> {
        let until = tokio::time::Instant::now() + policy.settings.stale_wait;
        let request = request.clone().into_owned();
        let served = |reason: &'static str| {
            counter!(cache::telemetry::STALE_SERVED, "reason" => reason).increment(1);
            from_cache(old.clone(), Source::Stale)
        };
        let mut answer = match self.refresh(
            forwarder,
            &request,
            policy,
            false,
            Trigger::Stale { client },
        ) {
            Refresh::Leader(answer) | Refresh::Waiter(answer) => answer,
            Refresh::Refused(refusal) => {
                // The side effects a refusal has on a query with no stale data: the limit noted,
                // the capacity counted, and a prefix that found the server full held off for a
                // second. Only the answer differs. Found by review.
                match refusal {
                    Refusal::Limited(over) => note_limited(over),
                    Refusal::Capacity | Refusal::Full | Refusal::Spent => {
                        if matches!(refusal, Refusal::Capacity) {
                            counter!(telemetry::CAPACITY_REFUSED).increment(1);
                        }
                        if !policy.settings.rates.bypasses(client) {
                            self.suppressed
                                .hold(client, &request.question, Instant::now());
                        }
                    }
                }
                counter!(
                    cache::telemetry::REFRESHES,
                    "trigger" => "stale",
                    "outcome" => "refused",
                )
                .increment(1);
                return served("refused");
            }
        };
        match tokio::time::timeout_at(until, answer.recv()).await {
            Ok(Ok(fetched)) if refreshes(&fetched) => {
                counter!(cache::telemetry::MISSES).increment(1);
                (*fetched).clone()
            }
            // A costly failure holds this client's prefix off, as it holds a waiter's that asked
            // with no stale data. A prefetch leader holds none, because no client asked. Found by
            // review.
            Ok(Ok(fetched)) => {
                if fetched.costly.is_some() && !policy.settings.rates.bypasses(client) {
                    self.suppressed
                        .hold(client, &request.question, Instant::now());
                }
                served("failed")
            }
            Ok(Err(_)) => served("failed"),
            Err(_) => {
                if let Some((answer, _)) = self.tailored(&request, policy, asker, None) {
                    return answer;
                }
                match self.look(&request, policy, forwarder, None) {
                    Some(found) if found.negative() != Some("failed") => {
                        from_cache(counted_hit(found), Source::Cache)
                    }
                    _ => served("waited"),
                }
            }
        }
    }

    /// Count a miss auto prefetch would have prevented, where prefetch is on
    /// (`06-advanced-cache/02-prefetch.md`). The cache still holds the expired entry of such a
    /// miss, because expiry is lazy and serve-stale keeps it for the stale window.
    fn note_late(&self, request: &Request<'_>, policy: &Policy) {
        let Some(rule) = policy.settings.prefetch else {
            return;
        };
        let late = resolver::due_at(
            &self.cache,
            &request.question,
            policy.cache_generation,
            rule,
            Instant::now(),
        )
        .is_some_and(|due| due.asked && due.expired);
        if late {
            counter!(cache::telemetry::PREFETCH_LATE).increment(1);
        }
    }

    /// The stale answer for `request` from the plain cache, where serve-stale is on and the cache
    /// holds one (`06-advanced-cache/01-serve-stale.md`).
    ///
    /// The plain cache alone. The network-aware store of `05-recursive-resolver/08-ecs.md` keeps no
    /// stale window, so a stale answer covers every client and goes out with SCOPE 0. An answer
    /// whose every link is fresh is not stale, so it is `None` here: the fresh reads own it.
    fn stale(&self, request: &Request<'_>, policy: &Policy) -> Option<resolver::CachedAnswer> {
        if self.cache.stale_limits().window() == Ttl::ZERO {
            return None;
        }
        resolver::assemble_stale(
            &self.cache,
            &request.question,
            policy.cache_generation,
            wall_seconds(),
            Instant::now(),
        )
        .filter(|found| found.freshness == cache::Freshness::Stale)
        // An entry the clock gate made has no stale window. A window of three days makes a short
        // deviation a long one (`07-dnssec-validation/05-clock-sanity-gate.md`).
        .filter(|found| {
            found.validation
                != ariadne_core::Validation::Indeterminate(ariadne_core::Undecided::Clock)
        })
    }

    /// A resolution of one question, started or joined, with nobody obliged to wait for it
    /// (`06-advanced-cache/01-serve-stale.md`).
    ///
    /// The one place a resolution starts. A query waits on what this answers with no bound, a stale
    /// query waits on it for `stale_max_wait_ms`, and a prefetch does not wait at all. So the three
    /// share one single flight, one task, one match that takes the permits, and one write to the
    /// cache.
    ///
    /// The permits are taken under the lock the single flight holds, so a cache hit and a waiter
    /// cost nothing against them, and a leader refused a permit opens no slot for others to wait on
    /// (`05-recursive-resolver/07-rate-limiting.md`). The server's own cap is asked first, so a
    /// client the cap refuses spends none of its own budget. Both permits come back together to the
    /// leader, and neither leaves a slot open where the other refused (`09-outbound-network.md`).
    fn refresh(
        &self,
        forwarder: &Arc<Forwarder>,
        request: &Request<'static>,
        policy: &Arc<Policy>,
        bypass: bool,
        trigger: Trigger,
    ) -> Refresh {
        let joined = policy.asking.join_admitted(request, || match trigger {
            Trigger::Query { client } | Trigger::Stale { client } => {
                let running = self
                    .capacity
                    .start(policy.settings.max_resolutions)
                    .ok_or(Refusal::Capacity)?;
                let permit = self
                    .rates
                    .start_resolution(client, &policy.settings.rates, Instant::now())
                    .map_err(Refusal::Limited)?;
                Ok((running, permit))
            }
            // Half the cap and half the client's budget, so a refresh nobody waits on never
            // refuses a query somebody waits on (ADR-039).
            Trigger::Prefetch { client } => {
                let running = self
                    .capacity
                    .start(policy.settings.max_resolutions / 2)
                    .ok_or(Refusal::Capacity)?;
                let permit = self
                    .rates
                    .start_prefetch(client, &policy.settings.rates, Instant::now())
                    .ok_or(Refusal::Spent)?;
                Ok((running, permit))
            }
        });
        match joined {
            Err(refusal) => Refresh::Refused(refusal),
            Ok(Admitted::Refused) => Refresh::Refused(Refusal::Full),
            Ok(Admitted::Waiter(answer)) => Refresh::Waiter(answer),
            Ok(Admitted::Leader(leader, resolving)) => {
                // In a task of its own, so no client's disconnection ends a
                // query that others are waiting for. The caller then waits on
                // the same channel as everybody else, or does not wait at all.
                let answer = leader.subscribe();
                let service = self.clone();
                let forwarder = Arc::clone(forwarder);
                let request = request.clone();
                // The task outlives this call, so it owns the policy it was
                // started under rather than borrowing it. That is also what
                // makes the coalesced answer consistent: every waiter gets the
                // answer the leader fetched under one generation.
                let policy = Arc::clone(policy);
                let client = trigger.client();
                let suppressible = trigger.waited_on() && !policy.settings.rates.bypasses(client);
                tokio::spawn(async move {
                    let fetched = service
                        .fetch(&forwarder, &request, bypass, policy, trigger)
                        .await;
                    // A plain miss is counted by the miss counter, so only a refresh is counted
                    // here, by what triggered it.
                    if let Some(label) = trigger.refresh_label() {
                        let outcome = match refreshes(&fetched) {
                            true => "refreshed",
                            false => "failed",
                        };
                        counter!(
                            cache::telemetry::REFRESHES,
                            "trigger" => label,
                            "outcome" => outcome,
                        )
                        .increment(1);
                    }
                    // The leader's own prefix is held off before the flight closes, the way the
                    // cache is written before it. A query from that prefix arriving between the
                    // two otherwise walked again. Found by review. Each waiter holds its own
                    // prefix when its answer comes back.
                    if suppressible && fetched.costly.is_some() {
                        service
                            .suppressed
                            .hold(client, &request.question, Instant::now());
                    }
                    // The cache is written before the answer is sent and the
                    // question is forgotten after it, which is what lets a
                    // late waiter find the answer rather than wait for one
                    // that has already gone.
                    match trigger.waited_on() {
                        true => leader.finish(Arc::new(fetched)),
                        false => leader.finish_unwatched(Arc::new(fetched)),
                    }
                    // The client's place among its resolutions in flight comes back when the
                    // resolution ends, whether or not that client is still waiting.
                    drop(resolving);
                });
                Refresh::Leader(answer)
            }
        }
    }

    /// The tailored answer the network-aware store holds for this client, if it holds one.
    ///
    /// The client is matched by the address its option named where the query carries one, and by
    /// its own address otherwise. An entry stored for an exact source length answers only a query
    /// whose option has that length (RFC 7871 section 7.3.2).
    fn tailored(
        &self,
        request: &Request<'_>,
        policy: &Policy,
        asker: Option<scoped::Asker>,
        prefetch: Option<ariadne_core::Prefetch>,
    ) -> Option<(Answer<'static>, bool)> {
        let asker = asker?;
        if self.scoped.is_empty() {
            return None;
        }
        let found = self.scoped.get(
            &request.question.name,
            request.question.qtype,
            request.question.qclass,
            policy.cache_generation,
            asker,
            prefetch,
            Instant::now(),
        )?;
        // The same rule as the plain cache: an entry the clock gate made is a miss once the gate
        // trusts the clock. The tailored read skipped it first. Found by review.
        if !self.decided(found.validation, policy) {
            return None;
        }
        counter!(cache::telemetry::HITS).increment(1);
        let answer = Answer {
            arrived: None,
            records: found.records,
            authorities: found.authorities,
            source: Source::Cache,
            scope: found.scope,
            // The state it was stored with. No set of it is judged again
            // (`07-dnssec-validation/01-chain-of-trust.md`).
            verdict: (found.validation != ariadne_core::Validation::Unchecked).then(|| {
                resolver::Verdict {
                    validation: found.validation,
                    sets: Vec::new(),
                }
            }),
            ..Answer::code(Rcode::NOERROR)
        };
        // The claim goes back beside the answer, so the caller that passed the rule starts the
        // refresh.
        Some((answer, found.claimed))
    }

    /// The answer the cache already holds, if it holds one.
    fn cached(
        &self,
        request: &Request<'_>,
        policy: &Policy,
        forwarder: &Forwarder,
    ) -> Option<Answer<'static>> {
        // One hit or one miss for one query, however many lookups the answer
        // took. An answer behind an alias is a chain of them, and an operator
        // reading a hit ratio means "how many queries did this save", not "how
        // many map lookups succeeded".
        match self.look(request, policy, forwarder, None) {
            Some(found) => Some(from_cache(counted_hit(found), Source::Cache)),
            None => {
                counter!(cache::telemetry::MISSES).increment(1);
                None
            }
        }
    }

    /// What the plain cache holds for `request`, fresh, and counted nowhere. The caller counts it
    /// where it chooses the answer, so a query moves one of the cache counters and not three.
    fn look(
        &self,
        request: &Request<'_>,
        policy: &Policy,
        forwarder: &Forwarder,
        prefetch: Option<ariadne_core::Prefetch>,
    ) -> Option<resolver::CachedAnswer> {
        let found = self.read(request, policy, forwarder, prefetch);
        // An entry the clock gate made is a miss once the gate trusts the clock, so the first query
        // after a time client sets it validates again, and no client waits out the 30 seconds with a
        // SERVFAIL (`07-dnssec-validation/05-clock-sanity-gate.md`).
        found.filter(|found| self.decided(found.validation, policy))
    }

    /// Whether a state the cache holds still stands. Every state but the clock's does. A clock the
    /// gate now trusts makes its own entries a miss.
    fn decided(&self, state: ariadne_core::Validation, policy: &Policy) -> bool {
        if state != ariadne_core::Validation::Indeterminate(ariadne_core::Undecided::Clock) {
            return true;
        }
        policy.settings.dnssec.as_ref().is_none_or(|validator| {
            validator
                .clock
                .clock(std::time::SystemTime::now(), Instant::now())
                .grace()
        })
    }

    /// The three readers of the cache, by the route.
    fn read(
        &self,
        request: &Request<'_>,
        policy: &Policy,
        forwarder: &Forwarder,
        prefetch: Option<ariadne_core::Prefetch>,
    ) -> Option<resolver::CachedAnswer> {
        // A name the walk answers reads a denial of a name above as well (RFC 8020), stopped at the
        // cuts the walk knows. Only such a name, and not every name of the recursive mode: a name
        // under a `[[forward]]` goes to that forward, and a denial the walk cached for its parent
        // says nothing about what the router there holds. Review found the first version reading
        // the reach for every route. A forwarded NXDOMAIN carries no proof of the zone that said
        // it, so the forwarding mode reads the name alone.
        match &forwarder.walk {
            Some(walk) => resolver::assemble_reaching(
                &self.cache,
                &request.question,
                policy.cache_generation,
                walk.delegations(),
                prefetch,
                Instant::now(),
            ),
            None => assemble(
                &self.cache,
                &request.question,
                policy.cache_generation,
                prefetch,
                Instant::now(),
            ),
        }
    }

    /// Ask upstream and remember what comes back.
    ///
    /// `bypass` says the answer must not be remembered: a query with checking
    /// disabled or with DNSSEC OK is shared with the clients that asked the
    /// same way, and stored for nobody.
    ///
    /// The rebinding check runs here, ahead of both: ahead of the cache, so a refused answer is
    /// never stored and the next query asks again, and ahead of the `bypass` return, so a query
    /// with CD or DO set does not walk past the rule. This is the one place an upstream answer
    /// enters the server, so one test here covers the leader, every waiter behind it and the
    /// cache (`04-blocking-and-first-deploy/11-first-deploy-safety.md`).
    async fn fetch(
        &self,
        forwarder: &Forwarder,
        request: &Request<'_>,
        bypass: bool,
        policy: Arc<Policy>,
        trigger: Trigger,
    ) -> Answer<'static> {
        // Read before the resolution starts, so a flush while it runs drops what it stores below
        // (`06-advanced-cache/04-cache-api.md`). The walk reads the same count at its own start.
        let seen = self.flushes.seen();
        let answer = forwarder
            .forward(request, &policy, Some((seen, &self.flushes)))
            .await;
        // The rebinding check reads the answer as it arrived, because a volunteered record with a
        // private address in it is what says this upstream is hostile. A refusal for the whole
        // answer beats a quiet drop of the record that earned it. So the scrub below runs after
        // this and not before it.
        match self.rebound(request, &answer, &policy, forwarder) {
            Rebound::Ordinary => {}
            Rebound::Refused(refusal) => return refusal,
            // An answer the allow list covers goes to the clients that asked and no further. The
            // cache is keyed by name and shared by everybody, and `resolver::cacheable` stores the
            // set at the end of the chain under its own name. Storing it would answer a later
            // question for that name, from any client, with an address an exception was written for
            // one name. Review found it.
            Rebound::Allowed => return without_volunteered(request, answer),
        }
        let mut answer = without_volunteered(request, answer);
        if bypass {
            // A query with DNSSEC OK or checking disabled skips the failure cache, so a failure it
            // met is held off for its prefix instead. Each one otherwise spent a whole deadline
            // again. Found by review.
            // The kind is never read here: such a query neither reads nor writes the cache, so no
            // stale data stands behind it.
            // A client with CD set gets the data of a Bogus answer, so it met no failure.
            let served = request.checking_disabled && bogus(answer.verdict.as_ref());
            if answer.failed && !served {
                answer.costly = answer.costly.or(Some(Cost::Question));
            }
            return answer;
        }

        // The time the answer arrived, taken after the wait rather than before
        // it. A time to live counts down from when the answer was received
        // (RFC 1035 section 3.2.1), so measuring from when the query arrived
        // would enter a one second answer into the cache already expired after
        // a two second upstream. A forward takes it before the chase of its
        // reply, so a chase that asks for seconds does not add them. A failure
        // hold is this server's own lifetime, so it starts `now`, and a long
        // chase does not spend it. Found by review.
        let now = Instant::now();
        let arrived = answer.arrived.unwrap_or(now);
        // A flush since this resolution started drops every write below. The answer can come from a
        // cut or a server the flush removed, and storing it would undo the flush. The clients that
        // asked still get it, and the SCOPE they are told is the same either way.
        // Asked again before each write, so the time between two writes is not a window as well.
        let unflushed = || !self.flushes.since(seen);
        // An answer a server tailored to the client's network goes to the network-aware store,
        // under the network the rules of RFC 7871 section 7.3.1 decide, and not to the plain cache.
        // A denial is not network-specific, which section 7.4 asks a resolver to assume, so it goes
        // to the plain cache below whatever its scope.
        // A chain whose alias was tailored and whose target is denied stores the alias as tailored
        // and the denial as general. Found by review.
        let tailored = request.client_subnet.and_then(|option| {
            let most = policy.settings.subnets.bits_for(option.address())?;
            scoped::stored_under(option.address(), option.source(), answer.scope, most)
        });
        // A Bogus answer that a server tailored to one network is not a failure of every network.
        let tailored_answer = tailored.is_some();
        if let Some((stored, matches)) = tailored {
            // The bounds the plain cache puts on every answer, applied here because this store
            // holds its answers apart from it. The first version stored them as they arrived, so
            // a tailored answer with a lifetime of a week lived a week. Found while designing
            // `06-advanced-cache/02-prefetch.md`. A set with a lifetime of zero keeps the whole
            // answer out, which is RFC 2181 section 8, and a chain with a set left out is not an
            // answer.
            // `with_ttl` keeps the signatures of each set, which the rebuild from its records
            // dropped. The state of each set bounds it as it bounds the plain cache, and a Bogus
            // answer is not stored here either.
            let limits = self.cache.limits();
            let bounded: Option<Vec<RecordSet>> = answer
                .cacheable
                .iter()
                .map(|set| {
                    let unsigned = set.signatures().is_empty();
                    let kept = answer.kept(set.name(), set.class(), Some(set.rtype()), unsigned)?;
                    match set.ttl() == Ttl::ZERO {
                        true => None,
                        false => {
                            let ttl = cache::kept_ttl(limits.clamp(set.ttl()), kept);
                            Some(answer.proved(set).with_ttl(ttl))
                        }
                    }
                })
                .collect();
            if let Some(sets) = bounded
                && unflushed()
            {
                self.scoped.insert(
                    &request.question.name,
                    request.question.qtype,
                    request.question.qclass,
                    policy.cache_generation,
                    stored,
                    matches,
                    sets,
                    answer.validation(),
                    arrived,
                );
            }
            answer.scope = stored.prefix();
        } else {
            answer.scope = 0;
            // Each set with its own state. A Bogus one is not stored here: its failure entry is
            // `Cache::fail_bogus` (`07-dnssec-validation/01-chain-of-trust.md`).
            for set in answer.cacheable.iter().filter(|_| unflushed()) {
                let unsigned = set.signatures().is_empty();
                if let Some(kept) =
                    answer.kept(set.name(), set.class(), Some(set.rtype()), unsigned)
                {
                    self.cache
                        .insert(policy.cache_generation, answer.proved(set), kept, arrived);
                }
            }
        }
        if let Some(denial) = &answer.denial
            && unflushed()
            && let Some(kept) = answer.kept(&denial.name, denial.class, denial.rtype, false)
        {
            self.cache
                .deny(policy.cache_generation, denial, kept, arrived);
        }
        // The NSEC and NSEC3 sets that proved a denial answer later names of their zone. The chase
        // gives them only for a proof that held against a trusted clock.
        if let Some(verdict) = &answer.verdict
            && unflushed()
        {
            let via = forwarder.via();
            resolver::learn(&self.cache, policy.cache_generation, verdict, &via, arrived);
        }
        // Only when the **whole** resolution failed, which is what the
        // forwarder reports: every upstream tried, or the deadline spent. A
        // fast SERVFAIL from one upstream must never beat a slower real answer
        // from another, and it does not, because this is written after the
        // resolution gave up rather than after an attempt did.
        //
        // With stale data behind the question, a failed refresh writes the failure recheck entry of
        // RFC 8767 section 5 instead, for `stale_reset_ttl`. While it lives, the stale answer goes
        // out at once. That covers a walk that spent a budget or its deadline on this question,
        // which phase 05 does not cache, because the entry sends no client SERVFAIL, it sends them
        // the stale answer. A failure of the machine is left to the prefix, because the entry is
        // shared, and one client that spent the socket budget would otherwise stop every refresh
        // it touched, for everybody (ADR-038).
        //
        // A failed prefetch writes the stale rule above and nothing else
        // (`06-advanced-cache/02-prefetch.md`). A plain entry still inside its time to live keeps
        // answering, and one that went stale during the refresh gets the recheck entry. A tailored
        // entry has no stale window, and a failure in the plain cache would answer every client for
        // a failure one network met, so it writes nothing in either store.
        let prefetching = matches!(trigger, Trigger::Prefetch { .. });
        // A Bogus answer is held whole as the failure of its question, for a client with CD set.
        // The lifetime is a failure's, or `stale_reset_ttl` where stale data stands behind it, and
        // a prefetch writes no failure, as for any other (`07-dnssec-validation/01-chain-of-trust.md`).
        let bogus = matches!(answer.validation(), ariadne_core::Validation::Bogus(_));
        if let ariadne_core::Validation::Bogus(fault) = answer.validation()
            && !tailored_answer
        {
            let lifetime = match self.stale(request, &policy).is_some() {
                true => Some(policy.settings.stale_reset_ttl),
                false => (!prefetching).then_some(policy.settings.failure_ttl),
            };
            let bad = ariadne_core::BadAnswer {
                rcode: answer.rcode,
                answers: answer.records.clone(),
                authorities: answer.authorities.clone(),
            };
            if let Some(lifetime) = lifetime
                && unflushed()
                && self.cache.fail_bogus(
                    policy.cache_generation,
                    &request.question,
                    bad,
                    fault,
                    lifetime,
                    now,
                )
            {
                counter!(cache::telemetry::FAILURES).increment(1);
            }
        }
        // A Bogus answer has its own failure entry above, and this one would replace it.
        let lifetime = match (self.stale(request, &policy).is_some(), answer.costly) {
            _ if bogus => None,
            (true, Some(Cost::Machine)) => None,
            (true, _) => (!refreshes(&answer)).then_some(policy.settings.stale_reset_ttl),
            (false, _) if prefetching => None,
            (false, _) => answer.failed.then_some(policy.settings.failure_ttl),
        };
        if let Some(lifetime) = lifetime
            && unflushed()
            && self.cache.fail(
                policy.cache_generation,
                request.question.name.clone().into_owned(),
                request.question.qclass,
                request.question.qtype,
                lifetime,
                now,
            )
        {
            // Counted after the write, not before it. The cache can refuse an
            // entry, and a counter that says one was made when none was would
            // have an operator looking for a suppression that is not happening.
            counter!(cache::telemetry::FAILURES).increment(1);
        }
        answer
    }

    /// What to do with an upstream answer that points at an address inside the network.
    ///
    /// [`Rebound::Ordinary`] for every answer on an ordinary server. The chain walk runs only where
    /// the check can act: the setting off returns before the walk rather than after it
    /// (`04-blocking-and-first-deploy/11-first-deploy-safety.md`).
    ///
    /// The refusal carries no records and is remembered nowhere, so the next query reaches a
    /// corrected upstream. The cost of the rule is one forwarded query per client that asks.
    fn rebound(
        &self,
        request: &Request<'_>,
        answer: &Answer<'_>,
        policy: &Policy,
        forwarder: &Forwarder,
    ) -> Rebound {
        let rebinding = &policy.settings.rebinding;
        if !rebinding.is_on() {
            return Rebound::Ordinary;
        }
        // A failure carries no answer to read, and the records of a SERVFAIL or a REFUSED are
        // whatever the upstream sent beside it. Refusing one of those would replace a failure the
        // resolver already recorded with a second failure that the failure cache never sees, so
        // every client would ask again. `cloaked` stops at the same place. Found by review.
        if answer.rcode != Rcode::NOERROR {
            return Rebound::Ordinary;
        }
        // A query for the alias itself is answered with the alias, and the chain it starts is not
        // followed (RFC 1034 section 4.3.2). `cloaked` reads the same rule. Such an answer holds
        // the alias and nothing a client connects to. Found by review.
        if request.question.qtype == RecordType::CNAME {
            return Rebound::Ordinary;
        }
        let chain = chain_of(&request.question, &answer.records);
        // A walk that stopped early leaves a name no rule was read against, and the address can sit
        // on exactly that name. `cloaked` refuses such an answer already, but only where a rule
        // tests the question at all, so a server that blocks nothing serves it. This check is not
        // about blocking, so it reads every record of the answer instead. Found by review.
        let reach = match chain.stop {
            Cut::Ended => ariadne_core::Reach::Walked(&chain.targets),
            Cut::TooLong | Cut::Ambiguous | Cut::Rewritten => ariadne_core::Reach::Unknown,
        };
        // The subtree this destination is allowed to answer private addresses for, and `None` for
        // every other query. A `[[forward]]` to a resolver on this network exists to answer those,
        // and an entry says so with `rebind_protection = false`. `Policy::exempts` is the rule: a
        // record passes where the forward covering its own name is the one that answered. So one
        // answer cannot carry a private address for a name nobody forwarded, and a nested forward
        // keeps its own names (`12-reverse-forwarding.md`).
        // An alias into this network, checked before an address. The address check reads the rdata of
        // each record for one that points inside, and the rdata of a CNAME holds a name. So
        // `evil.example CNAME nas.home.arpa` carries no address and passes it, the client asks for
        // the target next, and a zone here answers it with the private address. The browser's origin
        // stays `evil.example`, which is the whole of a rebinding attack.
        if let Some((record, target)) = alias_inside(&request.question, answer, policy, forwarder) {
            if rebinding.allows(&request.question.name) {
                return Rebound::Allowed;
            }
            let reason = "refused an answer whose alias points into this network";
            match policy.settings.store_names {
                true => tracing::warn!(
                    question = %request.question.name,
                    owner = %record.name,
                    %target,
                    "{reason}"
                ),
                // The target stays, and the question goes. The question is the name somebody
                // browsed to, which is what the setting keeps out of a log. The target is a name in
                // the operator's own network, chosen by whoever wrote the hostile answer rather than
                // by a client, so it reveals no browsing and it is the one field an operator needs to
                // act (`12-privacy-levels.md`). Review found the first version logging neither.
                false => tracing::warn!(%target, "{reason}"),
            }
            counter!(
                telemetry::REFUSED,
                "reason" => telemetry::REFUSED_REBINDING,
            )
            .increment(1);
            return Rebound::Refused(Answer::code(Rcode::SERVFAIL));
        }
        let Some((record, address)) =
            rebinding.refuses(&request.question, reach, &answer.records, |name| {
                policy.exempts(forwarder.exempt.as_ref(), name)
            })
        else {
            return Rebound::Ordinary;
        };
        if rebinding.allows(&request.question.name) {
            return Rebound::Allowed;
        }
        // The name asked for and the name that answered, because a refusal an operator cannot act
        // on is a refusal they turn off. A chain that ends inside the network is refused over its
        // last hop, and the question alone does not say which name carried the address.
        //
        // Both are names, so `store_names = false` takes them out and leaves the address, which is
        // the part that is not somebody's browsing (`12-privacy-levels.md`). `cloaked` writes its
        // own refusal the same way. Found by review.
        let reason = "refused an answer that points at a private address";
        match policy.settings.store_names {
            true => tracing::warn!(
                question = %request.question.name,
                owner = %record.name,
                %address,
                "{reason}"
            ),
            false => tracing::warn!(%address, "{reason}"),
        }
        counter!(
            telemetry::REFUSED,
            "reason" => telemetry::REFUSED_REBINDING,
        )
        .increment(1);
        // SERVFAIL rather than REFUSED. REFUSED says this server will not do the work for policy
        // reasons (RFC 1035 section 4.1.1), and it did the work. What came back is the thing at
        // fault, so the failure is this server's to report.
        Rebound::Refused(Answer::code(Rcode::SERVFAIL))
    }

    /// Answer SERVFAIL when the real response cannot be written.
    ///
    /// The failure is written inside the same budget as any other answer. It
    /// carries no records, but it does echo the question section, and a query
    /// with many questions has a question section that does not fit. Writing it
    /// unbounded put a datagram on the wire larger than the client asked for,
    /// and made this server amplify by the size of the questions it echoed. A
    /// fuzzer found it: nine questions in 345 bytes came back as 586 against a
    /// budget of 512.
    ///
    /// When even the failure does not fit, silence is all that is left. The
    /// client asked for an answer it cannot receive.
    fn failure<'a>(
        &self,
        request: &Message<'a>,
        ctx: &QueryContext,
        policy: &Policy,
    ) -> Message<'a> {
        let mut response = Message::response_to(request, ctx.max_udp_payload);
        response.set_rcode(Rcode::SERVFAIL);
        // The same recursion flag the successful path sets. A client that reads
        // RA from this reply must not conclude the server stopped offering
        // recursion because one answer failed to serialize.
        response.flags = response
            .flags
            .with_recursion_available(policy.offers_recursion());
        response
    }
}

impl Forwarder {
    /// The route of the names this destination answers, which keeps the spans of one route from
    /// answering a name of another (`07-dnssec-validation/03-denial-of-existence.md`).
    /// `Policy::route` picks the destination, so its suffix is the route.
    fn via(&self) -> Via {
        match &self.suffix {
            Some(suffix) => Via::Forward(suffix.clone()),
            None => Via::Upstream,
        }
    }

    /// Ask upstream, and turn what comes back into an answer for the client.
    ///
    /// The upstream's answer is not passed through whole. Its identifier,
    /// question section, and OPT record belong to the exchange between us and
    /// that upstream, and the response template rebuilds all three for the
    /// client. What crosses over is the data: the response code, the answer
    /// records, and the authority section a negative answer needs.
    ///
    /// Where this route validates, the reply is judged by the chain of trust before `cacheable`
    /// reads it (`07-dnssec-validation/01-chain-of-trust.md`). `policy` routes the chain questions.
    async fn forward(
        &self,
        request: &Request<'_>,
        policy: &Arc<Policy>,
        seen: Option<(ariadne_core::Seen, &Arc<ariadne_core::Flushes>)>,
    ) -> Answer<'static> {
        if let Some(walk) = &self.walk {
            return self.recurse(walk, request).await;
        }
        // One deadline for the resolution and the chase of its reply.
        let deadline = tokio::time::Instant::now() + self.resolution.deadline();
        match self
            .resolution
            .resolve(request, &self.upstreams, &self.health)
            .await
        {
            Ok(reply) => {
                let arrived = Instant::now();
                // A failure code carries nothing to judge.
                let verdict = match &self.validator {
                    Some(validator) if !resolver::is_failure_code(reply.rcode()) => {
                        match self
                            .chase(validator, &reply, request, policy, seen, deadline)
                            .await
                        {
                            Some(verdict) => Some(verdict),
                            None => return unvalidated(),
                        }
                    }
                    _ => None,
                };
                // A reply arrived, and it can still be a failure: every upstream
                // answered SERVFAIL or REFUSED, and the last of those codes is
                // what the client gets. That is a failed forward from the
                // client's side, so it is counted as one. The per-code
                // breakdown is on the resolver's own rejection counter.
                // Every upstream answered with a failure code and the last of
                // them is what the client gets. No answer was obtained, which
                // is what RFC 9520 section 3.2 calls a resolution failure,
                // whether it arrived as a response code or as silence.
                let failed = resolver::is_failure_code(reply.rcode());
                if failed {
                    counter!(telemetry::FORWARD_FAILURES, "reason" => "rejected").increment(1);
                }
                let kept = cacheable(&reply, &request.question);
                // The client counts a time to live from when it gets the answer, so the seconds the
                // chase took come off, as they come off in the cache. Found by review.
                let spent = u32::try_from(arrived.elapsed().as_secs()).unwrap_or(u32::MAX);
                Answer {
                    arrived: Some(arrived),
                    extended: Vec::new(),
                    rcode: reply.rcode(),
                    source: Source::Forwarded,
                    // Which upstream answered is not in the reply. `resolve`
                    // returns a message and the address that gave it is inside the
                    // attempt loop, so naming it needs the resolver to report it
                    // (`11-query-log.md` says which task is waiting on that).
                    upstream: None,
                    cacheable: kept.sets,
                    denial: kept.denial,
                    // A Bogus answer is a failed resolution to the failure cache and to
                    // serve-stale (`07-dnssec-validation/01-chain-of-trust.md`).
                    failed: failed || bogus(verdict.as_ref()),
                    records: aged(reply.answers, spent),
                    authorities: aged(reply.authorities, spent),
                    // Never. We are repeating somebody else's answer, and AA
                    // would claim this server owns the zone.
                    authoritative: false,
                    blocked: None,
                    limited: false,
                    costly: None,
                    scope: 0,
                    verdict,
                    held: None,
                }
            }
            Err(error) => {
                // The suffix, where this client belongs to one. A router that went quiet makes
                // every name under its suffix fail, and a line naming no suffix reads as the
                // ordinary upstream list going down (`12-reverse-forwarding.md`).
                match &self.suffix {
                    Some(suffix) => tracing::debug!(%error, %suffix, "forwarding failed"),
                    None => tracing::debug!(%error, "forwarding failed"),
                }
                counter!(telemetry::FORWARD_FAILURES, "reason" => error.label()).increment(1);
                let mut answer = Answer::code(Rcode::SERVFAIL);
                // A full socket budget and a deadline spent before any attempt are this server's
                // own, and say nothing about the upstreams. Caching one answered every client
                // SERVFAIL for a failure one client's flood caused, so they are costly instead,
                // which holds off that client's prefix alone. Found by review.
                let own = matches!(
                    error,
                    resolver::UpstreamError::NoSocketsLeft { .. }
                        | resolver::UpstreamError::DeadlineSpent { .. }
                );
                answer.failed = !own;
                answer.costly = own.then_some(Cost::Machine);
                answer
            }
        }
    }
}

impl Forwarder {
    /// Judge a forwarded reply by the chain of trust, or `None` where the chain cannot be built.
    ///
    /// No zone is known, so the speaker is a resolver. Each chain question goes through the route
    /// that holds its answer, which `Policy::chain_route` names, and joins the single flight of
    /// that route's chain store. The leader hands the reply over only after its chase stored what
    /// the reply proved, so a waiter that wakes reads the store first. The questions run inside
    /// the resolution's deadline, and they take no permit of their own, because they run in the
    /// task of the leader.
    async fn chase(
        &self,
        validator: &Arc<resolver::Validator>,
        reply: &Message<'_>,
        request: &Request<'_>,
        policy: &Arc<Policy>,
        seen: Option<(ariadne_core::Seen, &Arc<ariadne_core::Flushes>)>,
        deadline: tokio::time::Instant,
    ) -> Option<resolver::Verdict> {
        use resolver::{Chased, Joined};
        let system_time = std::time::SystemTime::now();
        let wall = validator.wall(&request.question.name, system_time, Instant::now());
        let anchors = validator.anchors.load();
        // One reading of the list for the whole answer, as of the anchors.
        let negative = validator.negative.load_full();
        let mut chase = resolver::Chase::new(reply, &request.question, resolver::Speaker::Resolver);
        // Each step runs on the blocking pool, so it owns what it reads
        // (`resolver::Chase::next_blocking`).
        let step = |chase: resolver::Chase| {
            let (validator, anchors, negative, policy) = (
                Arc::clone(validator),
                Arc::clone(&anchors),
                Arc::clone(&negative),
                Arc::clone(policy),
            );
            let seen = seen.map(|(seen, flushes)| (seen, Arc::clone(flushes)));
            chase.next_blocking(deadline, move |chase| {
                let chains = |zone: &Name<'_>| policy.chain_store(zone, &validator.chain);
                let trust = resolver::Trust {
                    anchors: &anchors,
                    chains: &chains,
                    seen: seen.as_ref().map(|(seen, flushes)| (*seen, &**flushes)),
                    cuts: None,
                    wall,
                    negative: &negative,
                    system_time,
                    support: validator.support,
                    failure_ttl: validator.failure_ttl,
                };
                chase.next(&trust, Instant::now())
            })
        };
        // A step the leader already took, so it stored its links before it handed the reply on.
        let mut taken: Option<Chased> = None;
        loop {
            if tokio::time::Instant::now() >= deadline {
                return None;
            }
            let next = match taken.take() {
                Some(next) => next,
                // A late step ends the chase, and the budget went with it.
                None => match step(chase).await {
                    Ok((back, next)) => {
                        chase = back;
                        next
                    }
                    Err(_) => return None,
                },
            };
            let question = match next {
                Chased::Ask(question) => question,
                Chased::Done(verdict) => return Some(verdict),
                Chased::Unresolvable => return None,
            };
            // A zone this server holds answers no chain question.
            let Some(route) = policy.chain_route(&question) else {
                chase.hear(&question, None);
                continue;
            };
            let asked = || async {
                tokio::time::timeout_at(deadline, route.ask_chain(&question))
                    .await
                    .ok()
                    .flatten()
                    .map(Arc::new)
            };
            let store = route
                .validator
                .as_ref()
                .map_or(&validator.chain, |validator| &validator.chain);
            // A waiter whose flight ended with nothing joins again, twice at most, and then asks
            // on its own. So one failed leader does not send every waiter to the upstream.
            let mut heard = None;
            let mut led = None;
            for _ in 0..3 {
                match store.ask(&question) {
                    Joined::Leader(leader) => {
                        heard = asked().await;
                        led = Some(leader);
                        break;
                    }
                    Joined::Waiter(mut waiting) => {
                        match tokio::time::timeout_at(deadline, waiting.recv()).await {
                            Ok(Ok(Some(reply))) => {
                                heard = Some(reply);
                                break;
                            }
                            Ok(Ok(None) | Err(_)) => {}
                            Err(_) => return None,
                        }
                    }
                    // The flights are full. The question goes out on this resolution alone.
                    Joined::Refused => break,
                }
            }
            if heard.is_none() && led.is_none() {
                heard = asked().await;
            }
            chase.hear(&question, heard.as_deref());
            if let Some(leader) = led {
                // A late step stored nothing yet, and the waiters judge the reply themselves.
                let Ok((back, next)) = step(chase).await else {
                    leader.finish(heard);
                    return None;
                };
                chase = back;
                taken = Some(next);
                leader.finish(heard);
            }
        }
    }

    /// The reply to one chain question from this route, with DO and CD set: from the upstreams,
    /// or from the walk. `None` where no usable reply came. Nothing here judges it, because the
    /// chase checks the sets it asked for itself. It reads no cache and writes none.
    async fn ask_chain(&self, question: &Question<'static>) -> Option<Message<'static>> {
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
        self.ask_with_dnssec(question).await
    }

    /// Ask this route one question with DO and CD set, and give back the reply nobody judged.
    ///
    /// Apart from [`Self::ask_chain`] because the counter belongs to the chain of trust. The probe of
    /// the routes asks the same way and is not a chain question, and counting it would make every
    /// reload look like validation work (`07-dnssec-validation/01-chain-of-trust.md`).
    async fn ask_with_dnssec(&self, question: &Question<'static>) -> Option<Message<'static>> {
        let request = Request {
            dnssec_ok: true,
            checking_disabled: true,
            ..Request::new(question.clone())
        };
        match &self.walk {
            Some(walk) => {
                let deadline = tokio::time::Instant::now() + self.resolution.deadline();
                walk.resolve_unjudged(&request, deadline).await.ok()
            }
            None => self
                .resolution
                .resolve(&request, &self.upstreams, &self.health)
                .await
                .ok()
                .filter(|reply| !resolver::is_failure_code(reply.rcode())),
        }
    }
}

impl Forwarder {
    /// The state of each reply to the SOA question of a probe, `None` where no reply came. The
    /// walk asks each server of the zone, and an upstream list gives one reply. `validator` judges
    /// the reply of an upstream list, with every negative trust anchor ignored. The walk judges
    /// with its own validator in the same way (`resolver::Iteration::probe`).
    async fn probe(
        &self,
        validator: &resolver::Validator,
        question: &Question<'static>,
        policy: &Arc<Policy>,
    ) -> Vec<Option<ariadne_core::Validation>> {
        let deadline = tokio::time::Instant::now() + self.resolution.deadline();
        if let Some(walk) = &self.walk {
            return walk.probe(&question.name, deadline).await;
        }
        let Some(reply) = self.ask_with_dnssec(question).await else {
            return vec![None];
        };
        let validator = Arc::new(validator.ignoring_negative_anchors());
        let request = Request {
            dnssec_ok: true,
            ..Request::new(question.clone())
        };
        let verdict = self
            .chase(&validator, &reply, &request, policy, None, deadline)
            .await;
        vec![verdict.map(|verdict| verdict.validation)]
    }
}

impl Forwarder {
    /// Walk to the answer, and turn it into one for the client the way a forwarded one is.
    ///
    /// The walk answers with a reply as a name server sends one, so `cacheable` reads it by the
    /// rules it reads any other reply by. A failure the network caused is marked failed, so the
    /// failure cache remembers it. A failure this server caused is not: a spent budget, a deadline,
    /// a full socket budget and a root that could not be primed say nothing about the name, and
    /// caching one denies a name that works (RFC 9520 section 3,
    /// `05-recursive-resolver/01-iterative-resolution.md`).
    async fn recurse(&self, walk: &resolver::Iteration, request: &Request<'_>) -> Answer<'static> {
        let deadline = tokio::time::Instant::now() + self.resolution.deadline();
        match walk.resolve(request, deadline).await {
            Ok(walked) => {
                let verdict = walked.verdict;
                let failed = bogus(verdict.as_ref());
                let reply = walked.reply;
                // The client counts a time to live from when it gets the answer, so the seconds the
                // walk spent after its earliest reply come off, as they come off in the cache.
                let spent = walked.arrived.map_or(0, |arrived| {
                    u32::try_from(arrived.elapsed().as_secs()).unwrap_or(u32::MAX)
                });
                let kept = cacheable(&reply, &request.question);
                // The SCOPE the servers returned to the client subnet option, which the walk
                // carries back on its reply. None came back is SCOPE 0.
                let scope = reply
                    .edns
                    .as_ref()
                    .and_then(Edns::client_subnet)
                    .and_then(Result::ok)
                    .map_or(0, |option| option.scope());
                Answer {
                    arrived: walked.arrived,
                    extended: Vec::new(),
                    scope,
                    verdict,
                    held: None,
                    rcode: reply.rcode(),
                    source: Source::Recursed,
                    upstream: None,
                    cacheable: kept.sets,
                    denial: kept.denial,
                    failed,
                    records: aged(reply.answers, spent),
                    authorities: aged(reply.authorities, spent),
                    // Never. This server walked to the answer and does not hold the zone.
                    authoritative: false,
                    blocked: None,
                    limited: false,
                    costly: None,
                }
            }
            Err(error) => {
                tracing::debug!(%error, "recursion failed");
                counter!(telemetry::RECURSION_FAILURES, "reason" => error.label()).increment(1);
                let mut answer = Answer::code(Rcode::SERVFAIL);
                answer.failed = error.is_network();
                // Spent its budget, reached its deadline, or found this server at capacity. Each
                // one cost a walk, and none says anything about the name, so none is cached. A
                // budget or a deadline spent on this question is the question's. No socket left is
                // the machine's.
                answer.costly = match error {
                    resolver::IterationError::Spent(
                        resolver::Bound::Queries
                        | resolver::Bound::Lookups
                        | resolver::Bound::Chain,
                    )
                    | resolver::IterationError::DeadlineSpent => Some(Cost::Question),
                    resolver::IterationError::NoSocketsLeft { .. } => Some(Cost::Machine),
                    _ => None,
                };
                answer
            }
        }
    }
}

/// Which kind of costly failure an answer is (`06-advanced-cache/01-serve-stale.md`).
///
/// Both are held off the client's prefix for a second, and neither is cached for everybody. They
/// differ where stale data stands behind the question: a failure of the question may then write the
/// shared failure recheck entry, and a failure of the machine may not. One client that spends the
/// socket budget otherwise stops the refresh of every name it touched, for everybody.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Cost {
    /// The question's own: a walk that spent a budget or its deadline on it.
    Question,
    /// This server's own: no socket left, a forward whose deadline passed before any attempt, the
    /// cap on resolutions, or the table of questions in flight full.
    Machine,
}

/// What a restore of the answer cache did (`06-advanced-cache/03-persistent-cache.md`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CacheRestore {
    pub restored: cache::Restored,
    /// Denials of a whole name left out in the recursive mode.
    pub denials_dropped: usize,
    /// Names left out because they are at or below a `[[negative_trust_anchor]]` of the file.
    pub negative_dropped: usize,
}

/// Why a snapshot of the answer cache was not restored. Each one is a cold start and a log line.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum RestoreProblem {
    /// The file does not read.
    #[error("the file {0}")]
    Unreadable(cache::snapshot::SnapshotProblem),
    /// The file was written under a configuration that answers differently.
    #[error("the file was written under another configuration of what an answer depends on")]
    OtherConfiguration,
    /// The file was written under other trust anchors.
    #[error("the file was written under other trust anchors")]
    OtherAnchors,
    /// The wall clock reads earlier than the write.
    #[error("the clock reads earlier than the moment the file was written")]
    ClockBehind,
}

/// Why a leader was not admitted.
enum Refusal {
    /// The server runs as many resolutions as its cap allows.
    Capacity,
    /// The client is past one of its own limits.
    Limited(rate::Over),
    /// Too many distinct questions are in flight, which is the bound of the single flight
    /// (`02-forwarder-and-cache/04-request-coalescing.md`).
    Full,
    /// The payer of a prefetch spent the first half of its resolution budget, which is all a
    /// prefetch may spend (ADR-039). Counted as a skipped prefetch and nowhere else.
    Spent,
}

/// A resolution of one question, started or joined by [`DnsService::refresh`]. The variants carry
/// the names of `resolver::Admitted`, which is what they come from.
enum Refresh {
    /// This call started it, in a task of its own. The receiver hears the answer.
    Leader(tokio::sync::broadcast::Receiver<Arc<Answer<'static>>>),
    /// One was running already, and this call joined it.
    Waiter(tokio::sync::broadcast::Receiver<Arc<Answer<'static>>>),
    /// None started, and the `Refusal` says why.
    Refused(Refusal),
}

/// Why a resolution was wanted, and who pays for it (`06-advanced-cache/01-serve-stale.md`).
///
/// The client lives inside the variants that have one. A resolution no client asked for then has
/// no client to invent, which is the auto prefetch of `02-prefetch.md`.
#[derive(Debug, Clone, Copy)]
enum Trigger {
    /// A client asked, and waits with no bound.
    Query { client: std::net::IpAddr },
    /// A client asked, found stale data, and waits `stale_max_wait_ms` at most.
    Stale { client: std::net::IpAddr },
    /// A client's hit found the entry due, and the client pays. Nobody waits
    /// (`06-advanced-cache/02-prefetch.md`).
    Prefetch { client: std::net::IpAddr },
}

impl Trigger {
    /// The client whose query caused the work.
    fn client(self) -> std::net::IpAddr {
        match self {
            Self::Query { client } | Self::Stale { client } | Self::Prefetch { client } => client,
        }
    }

    /// Whether a client waits on this resolution. A costly failure of one that nobody waits on
    /// holds no prefix, because no client asked (`06-advanced-cache/02-prefetch.md`).
    fn waited_on(self) -> bool {
        match self {
            Self::Query { .. } | Self::Stale { .. } => true,
            Self::Prefetch { .. } => false,
        }
    }

    /// The label on `dns_cache_refreshes_total`, or `None` for a plain miss, which the miss
    /// counter counts.
    fn refresh_label(self) -> Option<&'static str> {
        match self {
            Self::Query { .. } => None,
            Self::Stale { .. } => Some("stale"),
            Self::Prefetch { .. } => Some("prefetch"),
        }
    }
}

/// A cache hit, counted: a hit, and a negative hit of its kind where it is one.
fn counted_hit(found: resolver::CachedAnswer) -> resolver::CachedAnswer {
    counter!(cache::telemetry::HITS).increment(1);
    if let Some(kind) = found.negative() {
        counter!(cache::telemetry::NEGATIVE_HITS, "kind" => kind).increment(1);
    }
    found
}

/// Whether this query goes past the cache in both directions.
///
/// Where this server validates, nothing does. Every entry was fetched with DO, so a DO query reads
/// the same entries and the writer adds the signatures. A CD query reads them too: a Secure or
/// Insecure entry is what the upstream returned, and a Bogus one is the failure entry that holds
/// the data (`07-dnssec-validation/01-chain-of-trust.md`).
///
/// Where the route does not validate, the two bits of phase 02 still bypass it. A query with
/// checking disabled asks the upstream for data it would otherwise refuse, and storing that would
/// serve it to the next client. A query with DO wants signatures that nothing stores, and a cached
/// answer would hand a validating client an unsigned copy of a signed name. A `[[forward]]` with
/// `dnssec = "insecure"` is such a route on a server that validates.
fn bypassed(request: &Request<'_>, forwarder: &Forwarder) -> bool {
    forwarder.validator.is_none() && (request.checking_disabled || request.dnssec_ok)
}

/// The wall clock in seconds since 1970, which a signature is judged against. A clock before 1970
/// reads as zero, and every signature is then past, which is the strict side. The count wraps at
/// 2106, as the serial time of RFC 1982 does.
fn wall_seconds() -> u32 {
    let since = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |since| since.as_secs());
    since as u32
}

/// Whether a verdict says the answer failed validation.
fn bogus(verdict: Option<&resolver::Verdict>) -> bool {
    verdict.is_some_and(|verdict| matches!(verdict.validation, ariadne_core::Validation::Bogus(_)))
}

/// The client's own DNSSEC bits, read from its query. The bits of an outgoing query are this
/// server's where it validates, so these travel to the writer on their own
/// (`07-dnssec-validation/01-chain-of-trust.md`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Asked {
    /// DO: the client wants the DNSSEC records (RFC 3225).
    dnssec_ok: bool,
    /// CD: the client wants the data, even data that failed validation (RFC 4035 section 3.2.2).
    checking_disabled: bool,
    /// AD in a query: the client reads the AD bit of the answer (RFC 6840 section 5.7).
    authentic_data: bool,
}

impl Asked {
    fn of(query: &Message<'_>) -> Self {
        Self {
            dnssec_ok: dnssec_ok(query),
            checking_disabled: query.flags.checking_disabled(),
            authentic_data: query.flags.authentic_data(),
        }
    }
}

/// The answer a client with CD set reads in place of the SERVFAIL of a name that failed
/// validation: what the failure entry holds (RFC 4035 section 3.2.2). Every other client reads the
/// answer as it is, which is that SERVFAIL.
fn with_held(mut answer: Answer<'_>, asked: Asked) -> Answer<'_> {
    if let Some(held) = answer.held.take()
        && asked.checking_disabled
    {
        let ariadne_core::BadAnswer {
            rcode,
            answers,
            authorities,
        } = *held;
        answer.rcode = rcode;
        answer.records = answers;
        answer.authorities = authorities;
    }
    answer
}

/// What the clock gate does to an answer it could not judge: the data for a grace name, and
/// SERVFAIL for any other (`07-dnssec-validation/05-clock-sanity-gate.md`).
///
/// A client with CD set asked for the data, so it gets it whatever the clock says. `Indeterminate`
/// for another reason, such as a trust point that was deleted, is not this file's: it stays the
/// data with AD clear, and `04-trust-anchors.md` owns it.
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
        Some(ariadne_core::Validation::Bogus(
            ariadne_core::Fault::Expired | ariadne_core::Fault::NotYetValid
        ))
    );
    if on_times
        && validator
            .clock
            .clock(std::time::SystemTime::now(), Instant::now())
            == ariadne_core::Clock::Assumed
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
fn written<'a>(
    mut answer: Answer<'a>,
    question: Option<&Question<'_>>,
    asked: Asked,
    policy: &Policy,
) -> (Answer<'a>, bool) {
    let qtype = question.map(|question| question.qtype);
    // The clock gate first: a name it cannot judge is the data or a SERVFAIL, by the name asked
    // (`07-dnssec-validation/05-clock-sanity-gate.md`).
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
        matches!(validation, ariadne_core::Validation::Bogus(_)) && !asked.checking_disabled;
    if !failed {
        let negative = negative_codes(&answer, question, asked, policy);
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
    let positive = answer.rcode == Rcode::NOERROR
        && answer.records.iter().any(|record| {
            qtype.is_some_and(|qtype| record.record_type() == qtype || qtype == RecordType::ANY)
        });
    // A positive answer that was judged goes out with no authority records but the proof of a
    // set that a wildcard made. Nobody judged the state of the rest, so AD covers what is sent. An
    // answer with validation off keeps them, as it did.
    if positive && let Some(verdict) = &answer.verdict {
        let proofs = proofs_of(verdict, answer.source);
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
    let authentic = validation == ariadne_core::Validation::Secure
        && judged
        && (asked.dnssec_ok || asked.authentic_data);
    (answer, authentic)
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
        Source::Cache | Source::Stale => Proofs::Stored,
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
/// reason among its sets. A trust point that was deleted is `04-trust-anchors.md`'s, and it stays
/// the data with AD clear. The gate acts on this verdict alone, and its codes say so.
fn clock_alone(verdict: &resolver::Verdict) -> bool {
    let of = |state: ariadne_core::Validation| match state {
        ariadne_core::Validation::Indeterminate(reason) => Some(reason),
        _ => None,
    };
    of(verdict.validation) == Some(ariadne_core::Undecided::Clock)
        && verdict
            .sets
            .iter()
            .filter_map(|judged| of(judged.validation))
            .all(|reason| reason == ariadne_core::Undecided::Clock)
}

/// The Extended DNS Error that says why the state of `answer` is not Secure, as this client gets it
/// (`07-dnssec-validation/06-extended-dns-errors.md`).
///
/// It is decided here rather than where the state was judged, because two facts of this client
/// decide it. The CD bit is one: the clock gate does not act for a client with CD set, so that
/// client gets no code for the clock (`05-clock-sanity-gate.md`). The other is the response code
/// the gate left. An answer shared by the single flight gets it once for each waiter. An answer
/// this server wrote itself was judged by nobody, so it gets none.
fn validation_code(
    answer: &Answer<'_>,
    asked: Asked,
    policy: &Policy,
) -> Option<ExtendedError<'static>> {
    use ariadne_core::{Clock, Undecided, Validation};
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
/// the order of the alias chain (`07-dnssec-validation/06-extended-dns-errors.md`).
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
    policy: &Policy,
) -> Vec<ExtendedError<'static>> {
    let (Some(verdict), Some(validator), Some(question)) = (
        answer.verdict.as_ref(),
        policy.settings.dnssec.as_ref(),
        question,
    ) else {
        return Vec::new();
    };
    if verdict.validation == ariadne_core::Validation::Secure
        || !matches!(answer.rcode, Rcode::NOERROR | Rcode::NXDOMAIN)
    {
        return Vec::new();
    }
    let standing = validator.negative.load();
    let mut entries: Vec<&ariadne_core::NegativeAnchor> = verdict.passed();
    if verdict.sets.is_empty() && !standing.is_empty() {
        let now = std::time::SystemTime::now();
        let chain = chain_of(question, &answer.records);
        for name in std::iter::once(&question.name).chain(chain.targets) {
            let Some(entry) = standing.covering(name, now) else {
                continue;
            };
            let asked_here = Question {
                name: name.clone(),
                ..question.clone()
            };
            if !matches!(policy.route(&asked_here, asked.dnssec_ok), Route::Zone(_)) {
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
fn moment_text(at: std::time::SystemTime) -> String {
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
fn codes_received(extended: &[ExtendedError<'_>], opt: bool, kept: dns_proto::Kept) -> Vec<u16> {
    match (opt, kept) {
        (false, _) | (true, dns_proto::Kept::Nothing) => Vec::new(),
        (true, dns_proto::Kept::Whole | dns_proto::Kept::Codes) => {
            extended.iter().map(|error| error.code().value()).collect()
        }
    }
}

/// The codes of one answer in the order the wire carries them, each code once
/// (`07-dnssec-validation/06-extended-dns-errors.md`).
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

/// The answer where the chain of trust cannot be built: a chain question got no answer, or the
/// chase spent its budget. SERVFAIL, costly for the question and not cached, because nothing was
/// proved broken (`07-dnssec-validation/01-chain-of-trust.md`).
/// `records` with `seconds` taken off each time to live, and none below zero.
fn aged(mut records: Vec<Record<'static>>, seconds: u32) -> Vec<Record<'static>> {
    if seconds > 0 {
        for record in &mut records {
            record.ttl =
                Ttl::new(record.ttl.seconds().saturating_sub(seconds)).unwrap_or(Ttl::ZERO);
        }
    }
    records
}

fn unvalidated() -> Answer<'static> {
    let mut answer = Answer::code(Rcode::SERVFAIL);
    answer.costly = Some(Cost::Question);
    answer
}

/// The answer a client gets from what the cache holds.
///
/// The records carry what is left of their time to live, not what arrived (RFC 2181 section 8),
/// so every cache downstream expires in step with this one. A denial comes back with its own
/// response code and the SOA that says how long it is good for. A stale answer carries the stale
/// answer time to live on every stale link, which the cache gave it.
///
/// A stale answer carries code 3, and a stale NXDOMAIN code 19 alone, because section 4.20 of RFC
/// 8914 defines 19 for that answer and 3 beside it says nothing more
/// (`07-dnssec-validation/06-extended-dns-errors.md`).
fn from_cache(found: resolver::CachedAnswer, source: Source) -> Answer<'static> {
    let extended = match (source, found.rcode) {
        (Source::Stale, Rcode::NXDOMAIN) => {
            vec![ExtendedError::new(InfoCode::STALE_NXDOMAIN_ANSWER)]
        }
        (Source::Stale, Rcode::NOERROR) => vec![ExtendedError::new(InfoCode::STALE_ANSWER)],
        _ => Vec::new(),
    };
    Answer {
        arrived: None,
        extended,
        rcode: found.rcode,
        records: found.records,
        source,
        upstream: None,
        authorities: found.authorities,
        // Already remembered, which is how it came to be here.
        cacheable: Vec::new(),
        denial: None,
        failed: false,
        authoritative: false,
        blocked: None,
        limited: false,
        costly: None,
        scope: 0,
        // The weakest state of the links it was read from. No set of it is judged again.
        held: found.held,
        verdict: (found.validation != ariadne_core::Validation::Unchecked).then(|| {
            resolver::Verdict {
                validation: found.validation,
                sets: Vec::new(),
            }
        }),
    }
}

/// Whether an answer refreshes the question it answers (RFC 8767 section 4,
/// `06-advanced-cache/01-serve-stale.md`).
///
/// NOERROR or NXDOMAIN, and not a failure, a costly failure, a refusal by a limit or an answer
/// that failed validation. Whether the
/// cache stored it does not matter: the client gets a current answer either way. The response code
/// is read here rather than trusted from `failed`, because a walk's reply comes back as an answer
/// whatever its code. REFUSED does not refresh, although RFC 8767 section 6 allows it: every
/// upstream refusing this server is an outage from the client's side.
fn refreshes(answer: &Answer<'_>) -> bool {
    matches!(answer.rcode, Rcode::NOERROR | Rcode::NXDOMAIN)
        && !answer.failed
        && answer.costly.is_none()
        && !answer.limited
        // An answer that failed validation is no fresher than the stale one it would replace.
        && !matches!(answer.validation(), ariadne_core::Validation::Bogus(_))
}

/// What a query waiting with no bound is told, from what its resolution sent.
fn received(
    answer: Result<Arc<Answer<'static>>, tokio::sync::broadcast::error::RecvError>,
) -> Answer<'static> {
    match answer {
        Ok(answer) => (*answer).clone(),
        // The leader's task ended without sending, which a panic inside it would do. SERVFAIL is
        // what this server says when it could not resolve.
        Err(_) => Answer::code(Rcode::SERVFAIL),
    }
}

/// What a query whose resolution was refused is told.
fn refused(refusal: Refusal) -> Answer<'static> {
    match refusal {
        Refusal::Limited(over) => {
            note_limited(over);
            Answer {
                arrived: None,
                limited: true,
                ..Answer::code(Rcode::REFUSED)
            }
        }
        // The server is full. SERVFAIL rather than silence, because this is the server's own
        // condition rather than an attacker's traffic, and not a queue, because a queue here is
        // memory an attacker chooses the size of. It is a capacity failure, so it is not cached,
        // and the prefix that asked is held off for a second.
        Refusal::Capacity => {
            counter!(telemetry::CAPACITY_REFUSED).increment(1);
            Answer {
                arrived: None,
                costly: Some(Cost::Machine),
                ..Answer::code(Rcode::SERVFAIL)
            }
        }
        // Too many distinct questions at once. Refusing is the answer: a queue here is memory a
        // client chooses the size of. It is this server at capacity, which is a costly failure.
        Refusal::Full | Refusal::Spent => Answer {
            arrived: None,
            costly: Some(Cost::Machine),
            ..Answer::code(Rcode::SERVFAIL)
        },
    }
}

/// What a query's EDNS Client Subnet option means to this server.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Subnet {
    /// The query carried none, or one this server refused as FORMERR.
    Absent,
    /// An option from a sender this server does not trust, or with the inbound direction off. It
    /// is read, answered with SCOPE 0, and used for nothing: not a query this server sends, not
    /// the cache, and not who the client is.
    Ignored(ClientSubnet),
    /// An option from a trusted sender. It names the client behind that sender.
    Honoured(ClientSubnet),
}

impl Subnet {
    /// The option the query carried, honoured or not, which the answer mirrors.
    fn option(self) -> Option<ClientSubnet> {
        match self {
            Self::Absent => None,
            Self::Ignored(option) | Self::Honoured(option) => Some(option),
        }
    }
}

impl Deciding<'_> {
    /// Who this query reads the network-aware store as, or `None` where it reads nothing there.
    ///
    /// An honoured option is read by the network it names, SOURCE included, so a SOURCE of zero
    /// reads only what a zero source stored. An ignored option reads nothing: it never reaches the
    /// cache, and reading by the sender's own address answered with SCOPE 0 for an answer that was
    /// tailored. A query with no option is read by its own address. Found by review.
    fn asker(&self) -> Option<scoped::Asker> {
        match self.subnet {
            Subnet::Honoured(option) => Some(scoped::Asker {
                address: option.address(),
                source: Some(option.source()),
            }),
            Subnet::Ignored(_) => None,
            Subnet::Absent => Some(scoped::Asker {
                address: self.client,
                source: None,
            }),
        }
    }
}

/// Read the query's EDNS Client Subnet option against `policy`, for a query from `sender`.
///
/// An untrusted option is ignored rather than refused. Sections 7.1.1, 7.3.2 and 7.5 of RFC 7871
/// recommend REFUSED for a resolver unwilling to use what a client sent, and this build answers
/// the query instead, with SCOPE 0. A stub that adds the option by default is common, and its user
/// asked for nothing unusual. Refusing that query breaks a name this server answers well, and the
/// client has no way to learn that dropping one option fixes it. SCOPE 0 is true: this server used
/// no part of the address, so the answer is good for every client (`05-recursive-resolver/08-ecs.md`).
fn inbound_subnet(
    request: &Message<'_>,
    sender: std::net::IpAddr,
    policy: &ariadne_core::SubnetPolicy,
) -> Subnet {
    let Some(Some(Ok(option))) = request.edns.as_ref().map(Edns::client_subnet) else {
        return Subnet::Absent;
    };
    if option.scope() != 0 {
        return Subnet::Absent;
    }
    counter!(telemetry::ECS_RECEIVED).increment(1);
    match policy.trusts(sender) {
        true => Subnet::Honoured(option),
        false => {
            counter!(telemetry::ECS_IGNORED).increment(1);
            Subnet::Ignored(option)
        }
    }
}

/// The client subnet a query this server sends carries, or `None` where it carries none
/// (RFC 7871 section 7.1).
///
/// None where the outbound direction is off. None where the client's option was not honoured,
/// because an option this server did not honour turns the outbound direction off for that
/// resolution: the sender's own address in its place is neither what the client asked for nor a
/// network this server was told to speak about. None for a SOURCE of zero, which asks that no
/// address be used, in any query of the resolution. None where the address does not route on the
/// internet, which an authoritative server is told to ignore (sections 10 and 11.3). Otherwise the
/// address, truncated to the shorter of the configured bits and the client's own SOURCE.
fn outbound_subnet(
    subnet: Subnet,
    client: std::net::IpAddr,
    policy: &ariadne_core::SubnetPolicy,
) -> Option<ClientSubnet> {
    let (address, asked) = match subnet {
        Subnet::Ignored(_) => return None,
        Subnet::Honoured(option) => (option.address(), Some(option.source())),
        Subnet::Absent => (client, None),
    };
    let most = policy.bits_for(address)?;
    let bits = asked.map_or(most, |asked| asked.min(most));
    (bits > 0 && ariadne_core::destination::routes_publicly(address))
        .then(|| ClientSubnet::new(address, bits))
}

/// Count a query a rate limit refused, and log the first refusal of its key's window for that
/// limit, so a flood makes one line a minute rather than one per query.
fn note_limited(over: rate::Over) {
    counter!(
        telemetry::RATE_LIMITED,
        "limit" => over.limit.label(),
        "scope" => over.scope.label(),
    )
    .increment(1);
    if over.first {
        tracing::warn!(
            key = %over.key,
            scope = over.scope.label(),
            limit = over.limit.label(),
            "a client reached a rate limit, and this server drops what goes past it"
        );
    }
}

/// What a query a rate limit refused gets: nothing over UDP, and a bare REFUSED with the
/// connection closed after it over a stream.
///
/// Over UDP the query is dropped: REFUSED is an answer, and an answer is what an attacker using
/// this server as a reflector wants. Over a stream, silence protects nothing, because the
/// connection already cost this server its state.
fn limited_response(query: &[u8], ctx: &QueryContext, out: &mut Vec<u8>) -> Response {
    out.clear();
    if ctx.transport.is_datagram() {
        return Response::Drop;
    }
    out.extend_from_slice(&refused_header(query));
    Response::AnsweredThenClose
}

/// A REFUSED with nothing in it but a header, built from the query's first bytes without
/// parsing it: the identifier, the opcode and the RD bit copied, and every count zero. Twelve
/// bytes, for a stream the rate limit is about to close. A query too short to carry an
/// identifier gets zero.
fn refused_header(query: &[u8]) -> [u8; 12] {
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

/// Whether the client set the DNSSEC OK bit.
///
/// It travels in the EDNS record, so a query with no EDNS record has it clear. One function, because
/// two readers of [`Policy::route`] ask it and reaching into the record twice is how the two come to
/// disagree.
fn dnssec_ok(request: &Message<'_>) -> bool {
    request.edns.as_ref().is_some_and(|edns| edns.dnssec_ok)
}

/// What the log needs from an answer, taken before the answer is taken apart.
///
/// One value rather than three parameters, because the three are one thing: what this query
/// turned out to be.
#[derive(Debug, Clone)]
struct Outcome {
    source: Source,
    /// The DNSSEC state of the answer, where a route judged it. `None` for an answer this server
    /// wrote itself, and for a server with validation off
    /// (`07-dnssec-validation/01-chain-of-trust.md`).
    validation: Option<ariadne_core::Validation>,
    /// Which upstream answered, when one did.
    upstream: Option<String>,
    /// Which rule blocked it, when one did.
    blocked: Option<Blocked>,
    /// Why `blocked` is empty, when it is: a name nobody blocked, or a client the policy
    /// never ran for.
    policy: state::telemetry::Policy,
    /// The Extended DNS Error codes the client received, in wire order.
    extended_errors: Vec<u16>,
}

/// Who asked, and the policy that client runs under.
///
/// One value rather than two arguments, because they are resolved together and read together:
/// the group comes from the client (`06-client-groups.md`). `Copy`, because it is an index and
/// a borrow.
#[derive(Debug, Clone, Copy)]
struct Asker<'a> {
    /// Which row of the client table the address resolved to. It never leaves the request,
    /// because a later revision numbers the table again.
    client: ariadne_core::ClientId,
    /// The group that row names.
    group: &'a Group,
}

/// Who asked, what the lists hold, and where the query came from.
///
/// One value rather than three parameters, because the local path passes them through two
/// functions to reach the blocking test and each of those had run out of room. They travel
/// together everywhere they travel at all.
#[derive(Clone, Copy)]
struct Deciding<'a> {
    asker: Asker<'a>,
    /// The address the query came from, which the bypass list reads.
    client: std::net::IpAddr,
    /// The query's client subnet option, and whether it was honoured
    /// (`05-recursive-resolver/08-ecs.md`).
    subnet: Subnet,
    /// The compiled sets this query is answered against, held for the whole query so a refresh
    /// cannot change them halfway (`02-atomic-list-compilation.md`).
    held: &'a blocklist::Sources,
}

/// One answered query, as the log records it.
///
/// The redaction happens here, where the row is made, and not on the way out:
/// what is not written cannot leak, through a backup or through an endpoint
/// somebody adds in two years (`12-privacy-levels.md`).
fn row_for(
    request: &Message<'_>,
    response: &Message<'_>,
    ctx: &QueryContext,
    settings: &Settings,
    asker: Asker<'_>,
    outcome: Outcome,
    waited: Duration,
) -> state::QueryRow {
    let Outcome {
        source,
        upstream,
        blocked,
        policy,
        validation,
        extended_errors,
    } = outcome;
    let question = request.questions.first();
    // When the query **arrived**, which is what a range query asks about. The clock
    // is read here and the wait is taken off it, because a slow query recorded at
    // the moment it finished lands in the wrong minute. Found by review.
    let arrived = unix_millis().saturating_sub(i64::try_from(waited.as_millis()).unwrap_or(0));
    state::QueryRow {
        // A row without the address is still a row, so the totals stay right and
        // only the machine is removed.
        client: settings.store_clients.then(|| ctx.client.ip()),
        // Who asked, by the name the operator wrote (`05-client-identity.md`). The id was
        // resolved in `handle`, before the decision, because the group it names decides
        // what the query is answered (`06-client-groups.md`). The row keeps the name and
        // never the id, because a later revision numbers the table again.
        //
        // The name and not `Option`: the table answers for every query, and a query
        // nothing matches is the `default` client. So a row with the address stored and
        // no name means an older build wrote it.
        client_name: settings.store_clients.then(|| {
            settings
                .clients
                .name(asker.client)
                .map_or_else(|| String::from(ClientName::FALLBACK), ToString::to_string)
        }),
        name: settings
            .store_names
            .then(|| question.map(|question| question.name.to_string()))
            .flatten(),
        answers: u32::try_from(response.answers.len()).unwrap_or(u32::MAX),
        elapsed_us: u64::try_from(waited.as_micros()).unwrap_or(u64::MAX),
        upstream,
        policy,
        // Which list and which rule, for the operator asking why a name was blocked. The rule
        // is a name, so it follows `store_names`: a server told not to store the name asked
        // for must not store the name that matched it either (`12-privacy-levels.md`).
        // Which kind of rule it was, beside the list. Under neither switch: it names a kind of
        // rule, and neither the machine that asked nor the name it asked for. With
        // `store_names` off, `block_rule` is empty and this still says what matched
        // (`12-privacy-levels.md`).
        block_origin: blocked.as_ref().map(|blocked| blocked.origin),
        block_list: blocked.as_ref().and_then(|blocked| blocked.list.clone()),
        block_rule: blocked.as_ref().and_then(|blocked| blocked.rule.clone()),
        // Which name in the answer matched, and the chain it sits in. Both are names, so both
        // are cleared with the rule above, and both are empty for a block on the name asked for
        // (`08-cname-cloaking.md`).
        block_name: blocked.as_ref().and_then(|blocked| blocked.name.clone()),
        chain: blocked.as_ref().and_then(|blocked| blocked.chain.clone()),
        // Whose policy blocked it (`06-client-groups.md`). It follows `store_clients` rather
        // than `store_names`: a group of one machine is that machine's name, which is the
        // reason `05-client-identity.md` gives for the address and the client name.
        block_group: blocked
            .as_ref()
            .filter(|_| settings.store_clients)
            .map(|_| asker.group.name.as_str().to_owned()),
        // The state the chain of trust judged, in one word. Empty for an answer this server wrote
        // itself and for a server with validation off (`07-dnssec-validation/01-chain-of-trust.md`).
        dnssec: validation.map(|state| state.word().to_owned()),
        // The numbers under neither switch: a code is neither the machine nor the name. The
        // text is not kept, because it holds the list, the rule or the note that the columns
        // above hold under the switches (`07-dnssec-validation/06-extended-dns-errors.md`).
        extended_errors: Some(extended_errors),
        ..state::QueryRow::new(
            arrived,
            question.map_or(0, |question| question.qtype.value()),
            response.rcode().value(),
            source,
        )
    }
}

/// Now, in milliseconds since the Unix epoch.
///
/// The wall clock, because a row's time has to mean something to somebody reading
/// it tomorrow. A clock before 1970 gives zero rather than a panic: a wrong
/// timestamp on one row is better than a query path that stops.
fn unix_millis() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |since| {
            i64::try_from(since.as_millis()).unwrap_or(i64::MAX)
        })
}

/// What the routing stage decided, before it becomes a message.
///
/// `Clone` because coalescing hands one answer to every client waiting for it.
/// The shared copy is behind an `Arc`, so a waiter that goes away costs a
/// refcount rather than a copy of the records.
#[derive(Debug, Clone)]
struct Answer<'a> {
    rcode: Rcode,
    records: Vec<Record<'a>>,
    /// Where this came from, for the query log (`11-query-log.md`). One value and
    /// not a set of flags: a query has exactly one outcome.
    source: Source,
    /// Which upstream answered, when one did.
    upstream: Option<String>,
    /// The record sets worth remembering, which are not the records being sent.
    /// A reply carries what the upstream chose to include; this is what the
    /// question actually reached (`resolver::cacheable`).
    cacheable: Vec<RecordSet>,
    /// The negative answer worth remembering, when the reply was one.
    denial: Option<NegativeAnswer>,
    /// Whether the whole resolution failed, which is worth remembering for a
    /// different reason: not because of what it says about the name, but
    /// because asking again immediately would not work either.
    failed: bool,
    /// The authority section. Empty for anything this server answers itself,
    /// and carrying the SOA of a negative answer when the answer was forwarded.
    /// Dropping it would make a forwarded NXDOMAIN uncacheable downstream, which
    /// RFC 2308 section 5 says needs that record.
    authorities: Vec<Record<'a>>,
    authoritative: bool,
    /// Which rule blocked it, for the log row. `None` for every answer that no rule decided.
    blocked: Option<Blocked>,
    /// Whether a rate limit refused the resolution this answer needed. Such a query is dropped
    /// over UDP and refused with the connection closed over a stream, as a query over the query
    /// limit is (`05-recursive-resolver/07-rate-limiting.md`).
    limited: bool,
    /// Whether the resolution failed at a cost, and of which kind: it spent its budget, reached
    /// its deadline, or found this server at capacity. Such a failure is not cached, so the same
    /// client asking again walks again, and the one-second suppression is what stops that
    /// (`05-recursive-resolver/07-rate-limiting.md`). The kind decides whether serve-stale may
    /// share it (`06-advanced-cache/01-serve-stale.md`).
    costly: Option<Cost>,
    /// The SCOPE this answer covers, which the answer to a client carries in its client subnet
    /// option: the length of the network a tailored answer is stored under, and 0 for an answer
    /// that covers every client (`05-recursive-resolver/08-ecs.md`).
    scope: u8,
    /// The DNSSEC state of each set of the answer, where a route validated it
    /// (`07-dnssec-validation/01-chain-of-trust.md`). `None` for everything else.
    verdict: Option<resolver::Verdict>,
    /// The answer that failed validation, which the cache holds as the failure of this question.
    /// A client with CD set reads it, and every other client gets the SERVFAIL this answer is
    /// (RFC 4035 section 3.2.2).
    held: Option<Box<ariadne_core::BadAnswer>>,
    /// When the reply arrived from an upstream, taken before its chase. A time to live counts
    /// from then (RFC 1035 section 3.2.1), so the time a chase takes comes off every record.
    /// The walk gives the time its earliest reply arrived, because its answer joins several.
    /// `None` where the store takes the time it runs. Found by review.
    arrived: Option<Instant>,
    /// The Extended DNS Errors this answer carries (`07-dnssec-validation/06-extended-dns-errors.md`).
    /// Empty for nearly every answer, so it costs no allocation there. Each code is pushed where
    /// the fact that causes it is known, and `handle` writes the list into the OPT record.
    extended: Vec<ExtendedError<'static>>,
}

/// What a blocked answer tells the query log.
///
/// The kind of rule, the list and the rule, and nothing about the group. Whoever asks gets the
/// answer, so a group name in it tells a device in the house which policy the house put it under
/// (`04-blocking-responses.md`).
#[derive(Debug, Clone, PartialEq, Eq)]
struct Blocked {
    /// Which kind of rule matched, which is the `block_origin` column
    /// (`06-client-groups.md`). Not an `Option` here: every rule that answers came from
    /// somewhere, and the column is empty only for a query nothing blocked.
    origin: state::telemetry::Origin,
    /// The source that holds the rule, or `None` for the operator's own entry.
    list: Option<String>,
    /// The rule as this server compiled it, which is `name` or `*.name`. `None` where names are
    /// not stored: a rule is a name, and the list and the group are not. Suppressing all three
    /// took away two columns that carry no name. Found by review.
    rule: Option<String>,
    /// The name in the answer's alias chain that matched, which is the `block_name` column.
    ///
    /// `None` for a block on the name asked for, which is how a row says which of the two tests
    /// fired. It is a name, so it follows `store_names` (`08-cname-cloaking.md`).
    name: Option<String>,
    /// The whole chain as JSON, the question's name first, which is the `chain` column.
    ///
    /// `None` where the answer held no alias. It is a list of names, so it follows `store_names`.
    chain: Option<String>,
}

/// One record of a blocked answer, with the short lifetime a blocked answer has.
///
/// Two seconds, which is what a common blocker uses and for the same reason: an operator adds an allow
/// entry, and a client holding a five minute answer keeps failing for five minutes. The cost is
/// one query per client per two seconds for a name that stays blocked, and a blocked answer is
/// built from memory (`04-blocking-responses.md`).
fn blocked_record<'a>(question: &Question<'a>, rdata: RData<'a>, ttl: Ttl) -> Record<'a> {
    Record {
        name: question.name.clone(),
        class: Class::IN,
        ttl,
        rdata,
    }
}

/// Counts one blocked answer, labelled by whose rule it was.
///
/// One function for both answer paths, so the group label is decided once. A rule of the
/// operator's own belongs to no list, so it counts under its own label rather than an empty one,
/// and a built-in answer counts under a bracketed label that no source id can spell
/// (`blocklist::telemetry`).
///
/// The group label follows `store_clients`, the same as the log column: a counter per group is
/// behavior per machine where a group holds one machine (`12-privacy-levels.md`). Found by review,
/// twice. The second time was Codex, on the copy of this that `built_in_answer` held, which a
/// later privacy change could have missed.
fn count_blocked(source: &str, group: &Group, policy: &Policy) {
    counter!(
        blocklist::telemetry::BLOCKED,
        "group" => match policy.settings.store_clients {
            true => group.name.as_str().to_owned(),
            false => String::from(blocklist::telemetry::HIDDEN_GROUP),
        },
        "source" => source.to_owned(),
    )
    .increment(1);
}

/// The log row's word for the tier that answered.
///
/// Two enums for one idea, because the crates cannot share one. `blocklist` borrows a
/// `SourceId` in its variant and depends on nothing, and `state` holds what the column stores
/// and cannot name a `blocklist` type (`00-project/01-architecture.md`). So the translation
/// lives here, where both are in view.
const fn origin_of(origin: blocklist::Origin<'_>) -> state::telemetry::Origin {
    match origin {
        blocklist::Origin::Source(_) => state::telemetry::Origin::Source,
        blocklist::Origin::Baseline => state::telemetry::Origin::Baseline,
        blocklist::Origin::Group => state::telemetry::Origin::Group,
    }
}

/// What a group's rules say about one name, or `None` where they say nothing.
///
/// The name-by-name half of the order `06-client-groups.md` fixes, which the two tests of one
/// request share: the question, before the lookup, and every target of the answer's alias chain
/// afterward (`08-cname-cloaking.md`). One function for both, because a rule about a name means
/// the same thing wherever the name came from.
///
/// The guards that answer without testing anything are not here. The switch, the bypass list and
/// a group that tests nothing are about the client rather than the name, so they run once per
/// request in [`DnsService::blocked`].
///
/// Allowed and unlisted are one answer. A caller that needs to know which of the two it is does
/// not exist: the question goes on either way, and a target of a chain is walked past either way,
/// because an allow rule exempts the name it is about and nothing else.
///
/// One read of the compiled sets and one key, whatever the answer. The key is built once and
/// passed to every set, so a server with five sources reverses the name once
/// (`01-blocklist-engine.md`).
fn hit_of<'h>(
    name: &Name<'_>,
    qtype: RecordType,
    group: &'h Group,
    blocking: &'h Blocking,
    held: &'h blocklist::Sources,
) -> Option<Hit<'h>> {
    // The labels of the name, lower-cased as the key is built. A name this cannot key is a name
    // no rule can be about.
    let key = blocklist::Key::new(name.labels())?;
    // The sets this group asked for, in the order it named them, looked up by the key that
    // carries the fingerprint. A set compiled under other settings answers to another key, so
    // this finds nothing rather than the wrong thing (`02-atomic-list-compilation.md`).
    //
    // An iterator rather than a collected `Vec`: this runs on every query, and the allocation
    // bought nothing. Found by review.
    let named = group
        .sources
        .iter()
        .filter_map(|key| held.get(key))
        .map(std::sync::Arc::as_ref);
    // The group's own entries, then the baseline entries, then the group's sources. The narrow
    // tier first is what lets a group allow a name the baseline blocks (`06-client-groups.md`).
    //
    // Each tier says what a hit from it is called, because a `Rules` is four sets with no name of
    // its own. That word is the `block_origin` column (`06-client-groups.md`).
    let by_name = blocklist::decide(
        &[
            (blocklist::Origin::Group, &group.entries),
            (blocklist::Origin::Baseline, &blocking.entries),
        ],
        named,
        &key,
    );
    // An allow rule of a name answers, and no pattern runs. A block rule of a name is held
    // rather than answered, because the allow half is not finished: an allow pattern is the last
    // chance to cancel it (`07-regex-rules.md`).
    let found = match by_name {
        blocklist::Decision::Allowed(_) => return None,
        blocklist::Decision::Blocked(matched) => Some(Hit::Name(matched)),
        blocklist::Decision::Unlisted => None,
    };

    // The text the patterns read, built once for both halves and only where a half will read it.
    // It allocates and it escapes, so a group with no pattern pays nothing, and neither does a
    // name a list already blocked in a group whose allow half is empty
    // (`blocklist::escaped_text_of`). Review asked for the second case.
    let reads_text = !group.patterns.allow().is_empty()
        || (found.is_none() && !group.patterns.block().is_empty());
    // One search, which both halves read. The revision compiles every pattern into one program,
    // so a second search for the second half would be the same work twice (ADR-034). The answer
    // carries the group it came from, so neither half reads it against the rules of another group.
    let searched = reads_text.then(|| group.patterns.search(&key.escaped_text()));
    // The end of the allow half: after the group's entries, the baseline entries and the global
    // exceptions of the group's sources, which `decide` read above.
    if searched
        .as_ref()
        .and_then(|search| search.allow(qtype))
        .is_some()
    {
        return None;
    }
    // Then the end of the block half. A name a list blocked keeps that rule, because the block
    // patterns cannot beat a block that already answered.
    found.or_else(|| {
        searched
            .as_ref()
            .and_then(|search| search.block(qtype))
            .map(Hit::Pattern)
    })
}

/// Whether this group holds a block rule that can answer a query of this type.
///
/// Four things can hold one, and the block patterns are in the list because a group can hold
/// patterns and nothing else. A fast path that forgot them would answer without testing them.
///
/// Every one of the four is counted rather than tested for emptiness, which review asked for. A
/// container can be full of rules that block nothing:
///
/// - Entries that are all allow rules. An allow rule answers only where a block rule found the
///   name first, so a tier of them alone blocks nothing.
/// - A source the group names that the map does not hold. A list that never fetched, or one whose
///   compiled set answers to another key, is a source no query can read
///   (`02-atomic-list-compilation.md`).
/// - A source whose compiled set holds allow rules only, which a list of exceptions is.
/// - Block patterns that are all about another query type. A rule with a `qtype` is about that type
///   and no other (`07-regex-rules.md`).
///
/// The allow patterns are not in the list, for the reason the allow entries are counted out of it:
/// a group whose only rules are allow rules answers what an allow rule answers, so matching them
/// costs a pattern run per query and changes no answer.
///
/// Both tests of a request read this. The second one has to: a group that blocks nothing must
/// refuse nothing either, whatever shape an answer arrives in (`08-cname-cloaking.md`). Review
/// found the second case, after the first was written as a fast path here.
fn tests_nothing(
    group: &Group,
    blocking: &Blocking,
    held: &blocklist::Sources,
    qtype: RecordType,
) -> bool {
    group.entries.block_rules() == 0
        && blocking.entries.block_rules() == 0
        && !group
            .sources
            .iter()
            .any(|key| held.get(key).is_some_and(|set| set.rules.block_rules() > 0))
        && !group.patterns.block().any_applies(qtype)
}

/// The names this server answers about itself rather than from a list.
///
/// Two answers that keep a client asking this server rather than somebody else's. Neither is a
/// list entry: they are not a list an operator curates, and a list entry for them is one an update
/// removes (`09-bypass-prevention.md`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BuiltIn {
    /// Mozilla's canary domain, answered NXDOMAIN so Firefox keeps the resolver it was given.
    Canary,
    /// A Private Relay start-up name, answered NXDOMAIN where an operator asked for that.
    PrivateRelay,
}

impl BuiltIn {
    /// Which kind of answer this is, which is the `block_origin` column.
    const fn origin(self) -> state::telemetry::Origin {
        match self {
            Self::Canary => state::telemetry::Origin::Canary,
            Self::PrivateRelay => state::telemetry::Origin::PrivateRelay,
        }
    }

    /// The `source` label of the blocked counter for this answer.
    ///
    /// Its own word rather than the label of the operator's own entries, because an operator
    /// watching the counter wants to know that the canary is what answers. The brackets keep it
    /// apart from a source id, the same as `blocklist::telemetry::OWN_ENTRIES`.
    const fn label(self) -> &'static str {
        match self {
            Self::Canary => "(canary)",
            Self::PrivateRelay => "(private-relay)",
        }
    }

    /// The extra text of the Extended DNS Error on this answer, where `block_report` is on. It
    /// names the origin with the words the query log uses (`06-extended-dns-errors.md`).
    const fn report(self) -> &'static str {
        match self {
            Self::Canary => "blocked by ariadne: canary",
            Self::PrivateRelay => "blocked by ariadne: private-relay",
        }
    }
}

/// Which built-in answer covers this name, if any.
///
/// The group carries both settings, resolved, so this reads no other file. A group with `canary`
/// off reads the canary as an ordinary name, which is the only way to turn either answer off
/// (`09-bypass-prevention.md`).
///
/// The names are compiled in as wire bytes and parsed where they are compared, which allocates
/// nothing: `Name::parse` borrows the slice it reads, and `Name` compares case-insensitively. The
/// design said to build a `blocklist::Key` for each. A key exists to binary-search a compiled set,
/// and there is no set here, so three name comparisons are the cheaper shape and the one the local
/// zone already uses.
fn built_in(name: &Name<'_>, group: &Group) -> Option<BuiltIn> {
    /// `use-application-dns.net`, which Firefox asks for before it turns on its own resolver.
    const CANARY: &[u8] = b"\x13use-application-dns\x03net\x00";
    /// The two names a device starts Private Relay through, which Apple documents.
    const RELAY: [&[u8]; 2] = [
        b"\x04mask\x06icloud\x03com\x00",
        b"\x07mask-h2\x06icloud\x03com\x00",
    ];
    let is = |wire: &[u8]| Name::parse(wire, 0).is_ok_and(|(held, _)| &held == name);
    if group.canary && is(CANARY) {
        return Some(BuiltIn::Canary);
    }
    if group.private_relay_blocked && RELAY.iter().any(|wire| is(wire)) {
        return Some(BuiltIn::PrivateRelay);
    }
    None
}

/// The most hops of an alias chain this server tests.
///
/// Sixteen, which is the bound `resolver::cacheable` walks a chain under. A chain that goes past
/// it is not walked further, and [`DnsService::cloaked`] refuses the answer rather than sending
/// it. The first draft of the design said the resolver's bound covered this, and review was right
/// that it does not: a forwarded answer arrives whole from somebody else, so a walk over an answer
/// needs a number of its own (`08-cname-cloaking.md`).
const MAX_CHAIN: usize = 16;

/// The alias chain inside an answer, from the question's name forward.
///
/// The names are borrowed from the answer, so an answer with no CNAME builds an empty one and
/// allocates nothing. That is nearly every answer.
///
/// The question's own name is not a target. The first test read it before the lookup, and reading
/// it twice is work with no answer in it (`08-cname-cloaking.md`).
#[derive(Debug, Default)]
struct Chain<'a> {
    /// The targets, in the order the chain reaches them.
    targets: Vec<&'a Name<'a>>,
    /// Why the walk stopped where it did.
    stop: Cut,
}

/// Why a walk of an answer's alias chain stopped.
///
/// One value rather than a flag for each reason: the two reasons that are not `Ended` each refuse
/// the answer, and they refuse it with a different line in the log. An enum keeps a third reason
/// from arriving as a third flag that the caller can forget (ADR-011).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
enum Cut {
    /// The chain ran out, or it returned to a name the walk had been to. Every target was read.
    #[default]
    Ended,
    /// A CNAME continued past [`MAX_CHAIN`], so there is a target no rule was read against.
    TooLong,
    /// Two CNAMEs of one name point at two targets, so the answer has no one chain to walk.
    Ambiguous,
    /// A DNAME rewrites the name the walk stopped at, and this server cannot say into what.
    Rewritten,
}

/// The first rewrite in this answer that leads into this network, if any.
///
/// The rebinding check reads addresses, and a rewrite carries a name. So an answer from outside can
/// point a public name at `nas.home.arpa` and carry no address at all, and the client asks for that
/// target next. This server answers it from a zone, with no check over the answer, and the client's
/// origin is still the public name. That is a rebinding attack with the address arriving one query
/// later (`04-blocking-and-first-deploy/11-first-deploy-safety.md`).
///
/// Two record types rewrite a name. A CNAME names one name, so what it leads to is looked up. A DNAME
/// rewrites a whole subtree (RFC 6672), so the name a client ends up asking for is not in the answer
/// and the subtree is what gets tested. A first version read CNAME alone, and a bare DNAME walked
/// past it. Review found that, and also that the only other rule reading DNAMEs is a blocking rule,
/// which does nothing on a server that blocks nothing.
///
/// Only for a question that carries an address, because the attack needs a client to connect. A
/// question for MX or TXT that gets an alias into a local zone leads to an MX or a TXT record there,
/// and nothing connects to one. `ANY` counts, because an address is among what it asks for. An
/// address inside an SVCB or HTTPS hint is a gap this shares with the address rule, and it is a task
/// of its own.
///
/// A rewrite the exemption covers is skipped, which is [`Policy::exempts`] and the same rule the
/// address check reads. A `[[forward]]` to a router exists to answer the names of its own suffix, and
/// a rewrite between two of them is that router's business. One owned by a name that forward does not
/// answer for is not, and it is read (`12-reverse-forwarding.md`).
///
/// Every record of the answer, rather than the chain the question walked. A chain walk that stopped
/// early leaves a record no rule was read against, and the rewrite can be exactly that record.
fn alias_inside<'a>(
    question: &Question<'_>,
    answer: &'a Answer<'a>,
    policy: &Policy,
    forwarder: &Forwarder,
) -> Option<(&'a Record<'a>, Name<'a>)> {
    if !matches!(
        question.qtype,
        RecordType::A | RecordType::AAAA | RecordType::ANY
    ) {
        return None;
    }
    answer.records.iter().find_map(|record| {
        // The type first, because most records in an answer are not a rewrite, and both tests after
        // this one walk something. Review found this the other way round.
        let rewrites =
            matches!(&record.rdata, RData::Cname(_)) || record.record_type() == RecordType::DNAME;
        if !rewrites || policy.exempts(forwarder.exempt.as_ref(), &record.name) {
            return None;
        }
        match &record.rdata {
            RData::Cname(target) => policy
                .leads_into_this_network(target, question.qtype)
                .then(|| (record, target.clone())),
            // A DNAME rewrites the question rather than naming one name, so the name a client ends
            // up asking for is worked out and then read by the same rule. A first version tested the
            // whole target subtree, which refused a rewrite into an empty served zone and broke three
            // of this crate's own tests.
            _ if record.record_type() == RecordType::DNAME => {
                let target = dname_target(&record.rdata)?;
                let asked = rewritten_by(&question.name, &record.name, &target)?;
                policy
                    .leads_into_this_network(&asked, question.qtype)
                    .then_some((record, asked))
            }
            _ => None,
        }
    })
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

/// The name a DNAME rewrites into, read out of its payload.
///
/// `dns-proto` keeps a DNAME opaque on purpose, because synthesizing the alias one implies is the
/// query path's job rather than the wire format's. So the target is parsed here, out of the bytes.
/// RFC 6672 section 2.1 forbids compression in that payload, which is what makes reading it without
/// the whole message possible.
///
/// A payload this cannot read answers with the root, which every name is under, so such a record
/// counts as rewriting into whatever this server holds. A DNAME from the internet that this cannot
/// parse is a record a client acts on and this server cannot judge, and serving it is the worse of the
/// two answers.
fn dname_target(rdata: &RData<'_>) -> Option<Name<'static>> {
    let RData::Unknown(unknown) = rdata else {
        return None;
    };
    match Name::parse(unknown.data(), 0) {
        Ok((target, _)) => Some(target.into_owned()),
        Err(_) => Some(Name::root()),
    }
}

/// What this server's own data says about a name an alias points at.
///
/// Three answers rather than a boolean, because a local alias has to be followed. A zone holding
/// `away IN CNAME outside.example.com.` leads out, and treating every alias as leading in refuses a
/// legitimate answer. Review found that.
#[derive(Debug)]
enum LeadsTo {
    /// An address on this network. An alias here is the attack.
    Inside,
    /// Nothing that leads in: no record, a public address, or a destination whose answers are read.
    Outside,
    /// An alias of this server's own, to follow.
    Alias(Name<'static>),
}

impl LeadsTo {
    /// What a zone's answer means for the rule.
    ///
    /// `Rebinding::points_inside` decides what inside means, so this rule and the rule that reads
    /// addresses cannot drift apart. That is also where an operator's own prefixes arrive, and a
    /// routed IPv6 prefix a zone answers with is inside for the same reason a private address is.
    /// NODATA and a name the zone does not hold lead nowhere, which is what every empty served zone
    /// answers.
    fn of(found: zone::Found<'_>, rebinding: &ariadne_core::Rebinding) -> Self {
        match found {
            zone::Found::Data(records) => Self::from_records(records, rebinding),
            zone::Found::Made(records) => Self::from_records(&records, rebinding),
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
            zone::Found::NoData | zone::Found::Missing => Self::Outside,
        }
    }

    fn from_records(records: &[Record<'_>], rebinding: &ariadne_core::Rebinding) -> Self {
        match records
            .iter()
            .any(|record| record_points_inside(record, rebinding))
        {
            true => Self::Inside,
            false => Self::Outside,
        }
    }
}

/// Whether one record holds an address that belongs to this network.
fn record_points_inside(record: &Record<'_>, rebinding: &ariadne_core::Rebinding) -> bool {
    match &record.rdata {
        RData::A(four) => rebinding.points_inside(std::net::IpAddr::V4(*four)),
        RData::Aaaa(six) => rebinding.points_inside(std::net::IpAddr::V6(*six)),
        _ => false,
    }
}

/// What the rebinding check says about an answer that arrived from outside.
///
/// Three outcomes rather than an `Option`, because an answer the allow list covers is neither
/// refused nor ordinary. It goes to the client that asked and it stays out of the cache, and an
/// `Option` would have the caller read the allow list a second time to tell those two apart
/// (`04-blocking-and-first-deploy/11-first-deploy-safety.md`).
#[derive(Debug)]
enum Rebound {
    /// Nothing the question reaches points inside, or the check is off. The answer is cached as any
    /// other is.
    Ordinary,
    /// The answer points inside and `rebind_allow` names the question. Serve it, store nothing.
    Allowed,
    /// The answer points inside and no exception covers it.
    Refused(Answer<'static>),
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
/// refused one. Such an answer is refused where the blocking policy runs (`08-cname-cloaking.md`),
/// and the task list of that file carries making the refusal reach every path. Review found the
/// truncated chain, and was right again that leaving the answer alone is a bypass until that task
/// lands.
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
fn without_volunteered<'a>(request: &Request<'_>, mut answer: Answer<'a>) -> Answer<'a> {
    // Owned, because `chain_of` ties the question's lifetime to the records it walks and the
    // records here outlive the request. One name and one per hop, on the path that just waited
    // for an upstream.
    // The DNSSEC records stay here, whoever asked. The writer takes them out for a client that
    // set no DO (RFC 4035 section 3.2.1), so each client of one coalesced answer gets what its own
    // bit asks for (`07-dnssec-validation/01-chain-of-trust.md`).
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
            chain
                .targets
                .iter()
                .map(|target| (*target).clone().into_owned())
                .collect()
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
/// [`dname_target`] answers the root for a payload it cannot read, which is the safe reading where a
/// DNAME refuses an answer: a rewrite of everything is the worst it can be. Here the safe reading is
/// the other one, because the answer is whether a record travels. A payload this cannot read whole
/// explains nothing, so the record goes. Found by review.
fn dname_rewrite(rdata: &RData<'_>) -> Option<Name<'static>> {
    let RData::Unknown(unknown) = rdata else {
        return None;
    };
    let (target, end) = Name::parse(unknown.data(), 0).ok()?;
    (end == unknown.data().len()).then(|| target.into_owned())
}

/// The type a signature covers (RFC 4034 section 3.1.1), or `None` for a record that is not one.
///
/// A signature is `RData::Rrsig`, typed since phase 07, and never `RData::Unknown`: the parser
/// types every record of the type, and `UnknownRdata::new` refuses it.
fn type_covered(rdata: &RData<'_>) -> Option<RecordType> {
    match rdata {
        RData::Rrsig(signature) => Some(signature.type_covered()),
        _ => None,
    }
}

/// The chain of an answer, walked by CNAME owner from the question's name.
///
/// Owners rather than the order of the answer section. A section holds the records a resolver
/// collected, and their order is not the chain's order. A forwarded answer can hold a record about
/// a name the chain never reaches, and testing that name blocks an answer for a reason nobody can
/// see in it. Review asked for this correction (`08-cname-cloaking.md`).
///
/// A DNAME record itself is not walked, because `dns_proto` has no type for one and an unknown
/// type is an opaque payload. A server that answers from a DNAME can send the CNAME it
/// synthesized beside it (RFC 6672 section 3.1), and this walks that CNAME the same as any other.
/// A DNAME with no CNAME beside it is a permitted answer as well (RFC 6672 section 5.3.1), and a
/// resolver that knows the type follows it. So such an answer carries a rewrite this walk cannot
/// compute, and [`rewritten`] sets [`Cut::Rewritten`] for it rather than calling the chain ended.
/// Review corrected this twice: the first wording called a tracker behind a DNAME invisible here,
/// and the second called a bare DNAME an answer that leads a client nowhere.
///
/// The class travels with the question, the same as in `resolver::cacheable`: an alias in one
/// class does not carry a query in another to a name it could not otherwise reach.
fn chain_of<'a>(question: &Question<'a>, records: &'a [Record<'a>]) -> Chain<'a> {
    let mut chain = Chain::default();
    // The name the walk stopped at, which is what the DNAME test below reads. It leaves the walk
    // with the reason rather than after it, because every way out of the loop stops somewhere.
    let mut at = &question.name;
    let stopped = 'walk: {
        for _ in 0..MAX_CHAIN {
            let target = match alias_at(records, at, question.qclass) {
                Alias::One(target) => target,
                Alias::None => break 'walk at,
                Alias::Many => {
                    chain.stop = Cut::Ambiguous;
                    break 'walk at;
                }
            };
            // A chain that returns to a name it has been to is a loop, and an upstream sends what
            // it likes. The bound below would stop it, and stopping here says why.
            if *target == question.name || chain.targets.contains(&target) {
                break 'walk at;
            }
            chain.targets.push(target);
            at = target;
        }
        // A hop past the bound, which the caller refuses the answer for. A hop that comes back to
        // a name the walk already read is not one: every name in the answer went through a rule,
        // so there is nothing untested to refuse the answer over. Found by review.
        chain.stop = match alias_at(records, at, question.qclass) {
            Alias::One(target) if *target != question.name && !chain.targets.contains(&target) => {
                Cut::TooLong
            }
            Alias::Many => Cut::Ambiguous,
            _ => Cut::Ended,
        };
        at
    };

    // Only where the walk read every name it found. The other two reasons refuse the answer
    // already, and a third reason for the same refusal buys nothing but a second log line.
    if chain.stop == Cut::Ended && rewritten(records, stopped, question.qclass) {
        chain.stop = Cut::Rewritten;
    }
    chain
}

/// Whether the answer rewrites the name the walk stopped at, by a DNAME this cannot follow.
///
/// A DNAME rewrites every name strictly below its owner and never the owner itself (RFC 6672
/// section 2.3). So the owner has to be a proper ancestor of the name the walk stopped at.
///
/// The record's payload is opaque here, which is why the answer is a refusal rather than another
/// hop: the name the rewrite leads to is the one thing a rule would have to be read against.
/// Where the answer also carries the synthesized CNAME, the walk follows it and stops at a name
/// the DNAME owner does not cover, so this finds nothing. Found by review, which was right that a
/// bare DNAME is an answer a DNAME-aware client acts on (RFC 6672 section 5.3.1).
fn rewritten(records: &[Record<'_>], stopped: &Name<'_>, qclass: Class) -> bool {
    records.iter().any(|record| {
        record.record_type() == RecordType::DNAME
            && record.class == qclass
            && *stopped != record.name
            && stopped.is_subdomain_of(&record.name)
    })
}

/// What an answer says the name `name` is an alias of.
#[derive(Debug)]
enum Alias<'a> {
    /// No CNAME owns the name, so the chain ends here.
    None,
    /// One target, which is the next hop.
    One(&'a Name<'a>),
    /// Two CNAMEs of this name point at two targets.
    Many,
}

/// What the answer makes of `name`: one alias, none, or an answer that cannot be walked.
///
/// A name owns one CNAME and nothing beside it (RFC 1034 section 3.6.2). Two of them with two
/// targets are a bypass rather than a shape to pick from: whichever record this read first would
/// decide the answer, so an upstream that puts a harmless target above a blocked one gets the
/// blocked one past the test. `resolver::cacheable` refuses the same shape, and this refuses it
/// too (`08-cname-cloaking.md`). Found by review.
///
/// Two records of one name and one target are the same alias written twice. That has one next hop,
/// so it is walked rather than refused.
fn alias_at<'a>(records: &'a [Record<'a>], name: &Name<'_>, qclass: Class) -> Alias<'a> {
    let mut found: Option<&'a Name<'a>> = None;
    for target in records.iter().filter_map(|record| match &record.rdata {
        RData::Cname(target) if record.name == *name && record.class == qclass => Some(target),
        _ => None,
    }) {
        match found {
            None => found = Some(target),
            Some(seen) if *seen == *target => {}
            Some(_) => return Alias::Many,
        }
    }
    match found {
        Some(target) => Alias::One(target),
        None => Alias::None,
    }
}

/// The chain as the query log stores it: a JSON array of names, the question's name first.
///
/// JSON because the column holds a list, and a list in a column is a list whole or it is nothing.
/// Built only where a block happened: serializing a chain for every answer is work for a column
/// nobody reads (`08-cname-cloaking.md`).
///
/// `None` where the answer held no alias, and where the names do not serialize, which nothing in a
/// `Vec<String>` does.
///
/// `None` as well where the text is longer than the column holds. The queue cuts a long column to
/// its bound, and a cut JSON array is a column no reader can parse, so a chain that does not fit
/// is left out whole. Sixteen names of escaped labels can pass four kilobytes. The row still names
/// the target that matched, which is the part an operator acts on. Found by review.
fn chain_json(question: &Question<'_>, chain: &Chain<'_>) -> Option<String> {
    if chain.targets.is_empty() {
        return None;
    }
    let names: Vec<String> = std::iter::once(question.name.to_string())
        .chain(chain.targets.iter().map(ToString::to_string))
        .collect();
    serde_json::to_string(&names)
        .ok()
        .filter(|text| text.len() <= state::telemetry::MAX_CHAIN_TEXT)
}

/// Which rule blocked a query: a name in a sorted set, or a pattern.
///
/// One type for the two kinds, because everything after the decision is the same work: the
/// counter, the log row, the report string and the answer to send. Two kinds handled apart would
/// be two copies of all four, and a fix applied to one of them.
///
/// `blocklist::Matched` cannot carry a pattern. Its rule is an encoded name, and its `Origin`
/// names the three tiers of sorted sets, while a pattern belongs to the revision rather than to a
/// tier (`07-regex-rules.md`).
#[derive(Debug, Clone, Copy)]
enum Hit<'a> {
    /// A name rule, from a source, the baseline entries or the group's entries.
    Name(blocklist::Matched<'a>),
    /// A `[[regex]]` rule of this revision.
    Pattern(&'a blocklist::RegexRule),
}

impl Hit<'_> {
    /// The kind of rule, which is the `block_origin` column.
    const fn origin(&self) -> state::telemetry::Origin {
        match self {
            Self::Name(matched) => origin_of(matched.origin),
            Self::Pattern(_) => state::telemetry::Origin::Regex,
        }
    }

    /// The source that holds the rule, which is the `block_list` column.
    ///
    /// `None` for a rule of the operator's own, of either kind. A pattern belongs to a revision
    /// rather than to a published list, so nothing goes in the column
    /// (`07-regex-rules.md`).
    fn list(&self) -> Option<&str> {
        match self {
            Self::Name(matched) => matched.origin.list().map(blocklist::SourceId::as_str),
            Self::Pattern(_) => None,
        }
    }

    /// The rule as an operator reads it: a name, `*.name`, or the pattern as it was written.
    ///
    /// It is the `block_rule` column, and `store_names` clears it for both kinds. A pattern is
    /// often a name with a character escaped, so a server told not to store a name must not store
    /// the pattern either (`07-regex-rules.md`).
    fn rule(&self) -> String {
        match self {
            Self::Name(matched) => matched.rule(),
            Self::Pattern(rule) => rule.pattern.clone(),
        }
    }

    /// What holds the rule, for the counter's `source` label and for the TXT report.
    ///
    /// A source id where a list matched, and a bracketed word for a rule of the operator's own.
    /// Two words rather than one, because a pattern is not an entry and an operator watching the
    /// counter wants to know which of their own rules does the blocking
    /// (`blocklist::telemetry`).
    fn held_by(&self) -> &str {
        match self {
            Self::Name(_) => self.list().unwrap_or(blocklist::telemetry::OWN_ENTRIES),
            Self::Pattern(_) => blocklist::telemetry::OWN_PATTERNS,
        }
    }

    /// What a blocked answer is for this rule, given the group's answer.
    ///
    /// A pattern rule can carry a `mode` of its own, and it wins where it is written. A name rule
    /// cannot, so the group's answer is what it gets (`07-regex-rules.md`).
    fn answer(&self, group: ariadne_core::Blocked) -> ariadne_core::Blocked {
        match self {
            Self::Name(_) => group,
            Self::Pattern(rule) => rule.mode.unwrap_or(group),
        }
    }
}

/// The query log column holds the longest pattern a revision can carry, whole.
///
/// Two crates own the two numbers, and `state` cannot read `blocklist`, so this is the check in
/// the crate that reads both. It fails the build rather than a test, because a pattern the column
/// cuts is a row that names a rule nobody wrote. Cutting at the row limit made two patterns with
/// the same first 512 bytes one row that names neither, which review found
/// (`04-blocking-and-first-deploy/07-regex-rules.md`).
const _: () = assert!(blocklist::pattern::MAX_PATTERN_BYTES <= state::telemetry::MAX_RULE_TEXT);

/// The string a TXT question about a blocked name answers with.
///
/// One RFC 1035 section 3.3.14 character string, 255 octets at most. A source id is 40 bytes at
/// most and a rule is a name, so an ordinary answer fits with room. A rule too long for it is
/// cut, and the string ends `...`, so nobody reads a cut rule as the whole one. A pattern is up
/// to 1024 bytes, so a long one is cut the same way. The report is never split into a second
/// string, because a client reading the first string alone reads half a sentence
/// (`04-blocking-responses.md`).
fn report_of(hit: &Hit<'_>) -> String {
    const MAX_OCTETS: usize = 255;
    let mut text = format!(
        "blocked by ariadne: list {}, rule {}",
        hit.held_by(),
        hit.rule()
    );
    if text.len() > MAX_OCTETS {
        let mut end = MAX_OCTETS - 3;
        while !text.is_char_boundary(end) {
            end -= 1;
        }
        text.truncate(end);
        text.push_str("...");
    }
    text
}

/// What a blocked answer tells the client about the rule that blocked it.
///
/// Two facts, because each one decides a different part. `block_report` decides whether a TXT
/// question reads the report and whether the Extended DNS Error carries it as its text. The OPT
/// record of the query decides whether a code goes out at all, because the code travels in the OPT
/// record of the response and a query with none gets none. The code and its text are built only
/// where one goes out, because a blocked answer comes from memory (`06-extended-dns-errors.md`).
#[derive(Debug, Clone, Copy)]
struct Report {
    /// `block_report` is on.
    on: bool,
    /// The query carries an OPT record.
    option: bool,
}

/// The TXT record a blocked name answers with, where the report is on, and the report it holds.
///
/// The report comes back as well, because the Extended DNS Error of the answer carries the same
/// sentence, and building it once is the cheaper way (`06-extended-dns-errors.md`).
fn report_record<'a>(question: &Question<'a>, hit: &Hit<'_>, ttl: Ttl) -> (Record<'a>, String) {
    let text = report_of(hit);
    let mut bytes = Vec::with_capacity(text.len() + 1);
    bytes.push(u8::try_from(text.len()).expect("cut to 255 octets or fewer above"));
    bytes.extend_from_slice(text.as_bytes());
    let txt = TxtData::new(&bytes)
        .expect("one length-prefixed string")
        .into_owned();
    (blocked_record(question, RData::Txt(txt), ttl), text)
}

/// How long a blocked answer lives where nothing says otherwise.
///
/// The same number `config::blocking::ANSWER_TTL_SECONDS` is, for a caller that builds an answer
/// without a configuration: the tests here, and `Settings::default`.
pub const BLOCKED_TTL: Ttl = match Ttl::new(2) {
    Some(ttl) => ttl,
    None => Ttl::ZERO,
};

impl<'a> Answer<'a> {
    /// The weakest state of the answer, or `Unchecked` where no route validated it.
    fn validation(&self) -> ariadne_core::Validation {
        self.verdict
            .as_ref()
            .map_or(ariadne_core::Validation::Unchecked, |verdict| {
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
    fn kept(
        &self,
        owner: &Name<'_>,
        class: Class,
        rtype: Option<RecordType>,
        unsigned: bool,
    ) -> Option<ariadne_core::Kept> {
        let Some(verdict) = &self.verdict else {
            return Some(ariadne_core::Kept::UNCHECKED);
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
            && kept.validation() == ariadne_core::Validation::Secure;
        Some(kept.with_synthesized(synthesized))
    }

    /// The set as the cache stores it: with the proof the chase judged, where a wildcard made it,
    /// so a later hit gives a client with DO the proof as well
    /// (`07-dnssec-validation/01-chain-of-trust.md`).
    fn proved(&self, set: &RecordSet) -> RecordSet {
        let judged = self.verdict.as_ref().and_then(|verdict| {
            verdict.sets.iter().find(|judged| {
                judged.owner == *set.name()
                    && judged.class == set.class()
                    && judged.rtype == Some(set.rtype())
                    && !judged.proof.is_empty()
            })
        });
        match judged {
            Some(judged) => set.clone().with_proof(judged.proof.clone()),
            None => set.clone(),
        }
    }

    fn code(rcode: Rcode) -> Self {
        Self {
            arrived: None,
            extended: Vec::new(),
            rcode,
            records: Vec::new(),
            // Decided here, without asking anybody, which is what `local` means.
            source: Source::Local,
            upstream: None,
            cacheable: Vec::new(),
            denial: None,
            failed: false,
            authorities: Vec::new(),
            authoritative: false,
            blocked: None,
            limited: false,
            costly: None,
            scope: 0,
            verdict: None,
            held: None,
        }
    }

    /// The same answer with one more Extended DNS Error, with no text. It goes after the codes the
    /// answer holds already.
    fn with_extended(mut self, code: InfoCode) -> Self {
        self.extended.push(ExtendedError::new(code));
        self
    }

    /// The same answer with the Extended DNS Error of a block, where the query carries an OPT
    /// record. Code 4 (Forged Answer) where the answer holds records, and code 15 (Blocked) where
    /// it holds none (RFC 8914 section 4.5). The answer reads which of the two it is, so no caller
    /// chooses the code. `text` runs only where a code goes out and `block_report` is on.
    fn with_block_code<T>(mut self, report: Report, text: impl FnOnce() -> T) -> Self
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
    /// answer for every other type (`04-blocking-responses.md`). It is what common blockers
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
    /// stays policy-neutral (ADR-004).
    fn blocked(
        question: &Question<'a>,
        hit: &Hit<'_>,
        record: bool,
        name: bool,
        group_answer: ariadne_core::Blocked,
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
            // is the test that has a chain to report (`08-cname-cloaking.md`).
            name: None,
            chain: None,
        });
        // The rule's own answer where it has one, which is a pattern rule with a `mode`. Resolved
        // here rather than by the caller, so no caller can forget the override
        // (`07-regex-rules.md`).
        let answer = hit.answer(group_answer);
        // No transfer arrives here. The policy step refuses one above the blocking test, for every
        // name, so nothing about the lists decides it. A branch here used to answer the refusal and
        // attribute it to the rule, which said the lists refused the transfer. They did not.
        // Found by review.

        // A TXT question about a blocked name explains itself, whatever the mode says for every
        // other type. This runs ahead of the mode below, so `nxdomain` does not hide the report
        // (`04-blocking-responses.md`).
        if report.on && question.qtype == RecordType::TXT {
            let (record, text) = report_record(question, hit, ttl);
            let answer = Self {
                source: Source::Blocked,
                records: vec![record],
                blocked,
                ..Self::code(Rcode::NOERROR)
            };
            return answer.with_block_code(report, || text);
        }
        // NXDOMAIN says the name does not exist, for every type. It blocks harder and breaks harder:
        // a resolver may take it as "and nothing under it exists either" (RFC 8020), so one blocked
        // name can take a name under it that nobody blocked (`04-blocking-responses.md`).
        if matches!(answer, ariadne_core::Blocked::NxDomain) {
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
            ariadne_core::Blocked::Zero => (
                Some(std::net::Ipv4Addr::UNSPECIFIED),
                Some(std::net::Ipv6Addr::UNSPECIFIED),
            ),
            ariadne_core::Blocked::NoData | ariadne_core::Blocked::NxDomain => (None, None),
            ariadne_core::Blocked::V4(four) => (Some(four), None),
            ariadne_core::Blocked::V6(six) => (None, Some(six)),
            ariadne_core::Blocked::Both(four, six) => (Some(four), Some(six)),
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
            arrived: None,
            extended: Vec::new(),
            rcode: Rcode::NOERROR,
            records,
            source: Source::Blocked,
            upstream: None,
            cacheable: Vec::new(),
            denial: None,
            failed: false,
            authorities: Vec::new(),
            // Not authoritative. This server holds no zone for the name.
            authoritative: false,
            blocked,
            limited: false,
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
    fn denied_locally(rcode: Rcode, zone: &zone::Zone, records: Vec<Record<'a>>) -> Self {
        Self {
            records,
            authorities: vec![zone.negative_soa()],
            authoritative: true,
            ..Self::code(rcode)
        }
    }

    fn authoritative(records: Vec<Record<'a>>) -> Self {
        Self {
            arrived: None,
            extended: Vec::new(),
            rcode: Rcode::NOERROR,
            records,
            source: Source::Local,
            upstream: None,
            // This server owns the name, so there is nothing to remember: the
            // answer is already as close to hand as a cached one would be.
            cacheable: Vec::new(),
            denial: None,
            failed: false,
            authorities: Vec::new(),
            authoritative: true,
            blocked: None,
            limited: false,
            costly: None,
            scope: 0,
            verdict: None,
            held: None,
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use dns_proto::Edns;
    use std::sync::atomic::{AtomicUsize, Ordering};

    /// The seconds a chase took come off each time to live the client gets, and a time to live
    /// shorter than them becomes zero.
    #[test]
    fn aged_records_lose_the_seconds_spent() {
        let short = Record {
            ttl: Ttl::new(2).unwrap(),
            ..a_record("short.example")
        };
        let after = aged(vec![a_record("www.example"), short], 3);
        let left: Vec<u32> = after.iter().map(|record| record.ttl.seconds()).collect();
        assert_eq!(left, [297, 0]);
        let kept = aged(vec![a_record("www.example")], 0);
        assert_eq!(kept[0].ttl.seconds(), 300);
    }

    fn context(transport: Transport) -> QueryContext {
        QueryContext {
            client: "192.0.2.1:53535".parse().expect("valid address"),
            arrived_on: "192.0.2.53:53".parse().expect("valid address"),
            transport,
            max_udp_payload: Edns::DEFAULT_PAYLOAD_SIZE,
            received_at: Instant::now(),
        }
    }

    /// A recursion access list that holds every client, of either family.
    ///
    /// Not a value an operator writes. It is what a test that is not about the list needs
    /// (`04-blocking-and-first-deploy/11-first-deploy-safety.md`).
    ///
    /// A range that stops reading panics rather than being dropped. `filter_map` here would
    /// silently narrow the list, and every test that expects an answer would then fail with a
    /// refusal that names nothing. Found by review.
    fn everybody() -> ariadne_core::Recursion {
        ariadne_core::Recursion::of(
            ["0.0.0.0/0", "::/0"]
                .iter()
                .map(|text| {
                    ariadne_core::IpNet::parse(text).unwrap_or_else(|| panic!("{text} is a range"))
                })
                .collect(),
        )
    }

    /// The settings a test starts from: the defaults, with recursion open to every client.
    ///
    /// A client here is a documentation address (RFC 5737), and the default list holds loopback
    /// and the private ranges, so the default answers REFUSED wherever a test expects a cached
    /// or a forwarded answer. Opening it in one place keeps the client addresses of every other
    /// test saying what they say. The tests of the list itself write the list they mean.
    fn settings() -> Settings {
        Settings {
            recursion: everybody(),
            // No limit, for the same reason: a test that sends a hundred misses from one address
            // is about the misses. The tests of the limits write the limits they mean.
            rates: ariadne_core::RateLimits::off(),
            ..Settings::default()
        }
    }

    /// A service running [`settings`], which is where nearly every test below starts.
    fn service() -> DnsService {
        DnsService::new().built_with(settings())
    }

    /// A table of one client, holding one exact address.
    ///
    /// Built here rather than read from a file, because `pipeline` cannot name `config`
    /// and the table is what this crate reads (`05-client-identity.md`).
    fn named(name: &str, address: &str) -> ariadne_core::Clients {
        let mut clients = ariadne_core::Clients::default();
        let id = clients
            .add(
                ClientName::new(name).expect("a name this test wrote"),
                ariadne_core::GroupId::DEFAULT,
            )
            .expect("an empty table takes a name");
        clients
            .claim_address(address.parse().expect("valid address"), id)
            .expect("an empty table takes an address");
        clients
    }

    fn query_for(name: &[u8], qtype: RecordType) -> Vec<u8> {
        let mut bytes = vec![0x12, 0x34, 0x01, 0x00];
        bytes.extend_from_slice(&1u16.to_be_bytes());
        bytes.extend_from_slice(&0u16.to_be_bytes());
        bytes.extend_from_slice(&0u16.to_be_bytes());
        bytes.extend_from_slice(&0u16.to_be_bytes());
        bytes.extend_from_slice(name);
        bytes.extend_from_slice(&qtype.value().to_be_bytes());
        bytes.extend_from_slice(&Class::IN.value().to_be_bytes());
        bytes
    }

    /// A query carrying an OPT record that advertises `payload`.
    ///
    /// Without one the peer is held to 512 bytes, so a test that means to
    /// exercise a larger budget has to send this.
    fn query_with_edns(name: &[u8], qtype: RecordType, payload: u16) -> Vec<u8> {
        let mut bytes = query_for(name, qtype);
        bytes[10..12].copy_from_slice(&1u16.to_be_bytes()); // arcount
        bytes.push(0); // root owner name
        bytes.extend_from_slice(&41u16.to_be_bytes()); // OPT
        bytes.extend_from_slice(&payload.to_be_bytes()); // the advertised size
        bytes.extend_from_slice(&0u32.to_be_bytes()); // version, flags
        bytes.extend_from_slice(&0u16.to_be_bytes()); // no options
        bytes
    }

    /// A query with the DNSSEC OK bit set, which is the top bit of the OPT record's flags.
    ///
    /// The TTL field of an OPT record carries the extended response code, the version and then the
    /// flags, so the bit sits in the last two of those four bytes.
    fn query_with_dnssec_ok(name: &[u8], qtype: RecordType) -> Vec<u8> {
        let mut bytes = query_with_edns(name, qtype, 1232);
        let ttl = bytes.len() - 6;
        bytes[ttl..ttl + 4].copy_from_slice(&0x0000_8000u32.to_be_bytes());
        bytes
    }

    /// A DS query for `home.arpa` with the DNSSEC OK bit set leaves this server.
    ///
    /// RFC 8375 section 4 item B: that question must get the real answer, with the records that
    /// prove no DS record exists. The proof lives in the `arpa` zone, so the served zone cannot
    /// write it (`11-first-deploy-safety.md`). Every other question for the name stays here, which
    /// the second half asserts.
    #[tokio::test]
    async fn a_ds_query_for_home_arpa_with_dnssec_ok_goes_upstream() {
        let upstream = fake_upstream([198, 51, 100, 7]).await;
        let service = forwarding_suffixes(served_zones_from(&[]), Vec::new(), vec![upstream]);

        // With the bit, it reaches the upstream, which answers this test's address.
        let query = query_with_dnssec_ok(b"\x04home\x04arpa\x00", RecordType::DS);
        let mut out = Vec::new();
        service
            .handle(&query, context(Transport::Udp), &mut out)
            .await;
        let message = Message::parse(&out).unwrap();
        assert_eq!(message.rcode(), Rcode::NOERROR, "{message:?}");
        assert!(
            !message.flags.authoritative(),
            "the answer came from the upstream"
        );

        // Without the bit, the served zone answers, and it holds no DS record.
        let query = query_for(b"\x04home\x04arpa\x00", RecordType::DS);
        let mut out = Vec::new();
        service
            .handle(&query, context(Transport::Udp), &mut out)
            .await;
        let message = Message::parse(&out).unwrap();
        assert_eq!(message.rcode(), Rcode::NOERROR, "the apex exists");
        assert!(message.answers.is_empty(), "and holds no DS record");
        assert!(message.flags.authoritative(), "this server holds the zone");

        // And a name under it keeps its own answer, bit or no bit. The exception is the one name.
        let query = query_with_dnssec_ok(b"\x03nas\x04home\x04arpa\x00", RecordType::DS);
        let mut out = Vec::new();
        service
            .handle(&query, context(Transport::Udp), &mut out)
            .await;
        let message = Message::parse(&out).unwrap();
        assert_eq!(message.rcode(), Rcode::NXDOMAIN);
        assert!(message.flags.authoritative());
    }

    /// The recursion list applies to that DS query, because it leaves the machine.
    #[tokio::test]
    async fn a_client_outside_the_list_is_refused_for_the_home_arpa_ds_query() {
        let upstream = fake_upstream([198, 51, 100, 7]).await;
        let service = service().with_upstreams(vec![upstream]);
        let settings = Settings {
            zones: served_zones_from(&[]),
            recursion: ariadne_core::Recursion::default(),
            ..settings_of(&service)
        };
        let service = service.built_with(settings);
        let query = query_with_dnssec_ok(b"\x04home\x04arpa\x00", RecordType::DS);

        let outside = QueryContext {
            client: "198.51.100.9:53535".parse().expect("valid address"),
            ..context(Transport::Udp)
        };
        let mut out = Vec::new();
        service.handle(&query, outside, &mut out).await;
        assert_eq!(
            Message::parse(&out).unwrap().rcode(),
            Rcode::REFUSED,
            "a stranger does not get this server to ask the arpa zone for them"
        );
    }

    /// The same, with an EDNS version number the caller chooses. The OPT
    /// record's TTL field carries the extended response code, then the
    /// version, then the flags.
    fn query_with_edns_version(name: &[u8], qtype: RecordType, version: u8) -> Vec<u8> {
        let mut bytes = query_with_edns(name, qtype, 1232);
        let ttl = bytes.len() - 6;
        bytes[ttl + 1] = version;
        bytes
    }

    /// A query whose OPT record asks for DNSSEC records.
    fn query_with_dnssec(name: &[u8], qtype: RecordType) -> Vec<u8> {
        let mut bytes = query_with_edns(name, qtype, 1232);
        // The DO bit is the top bit of the OPT record's flags, which are the
        // last two bytes of its TTL field.
        let flags = bytes.len() - 4;
        bytes[flags] |= 0b1000_0000;
        bytes
    }

    async fn answer(query: &[u8], transport: Transport) -> (Response, Vec<u8>) {
        answer_within(query, transport, Edns::DEFAULT_PAYLOAD_SIZE).await
    }

    /// Answer with `server_limit` as what this server is willing to send over
    /// UDP, which is the other half of the budget.
    async fn answer_within(
        query: &[u8],
        transport: Transport,
        server_limit: u16,
    ) -> (Response, Vec<u8>) {
        let mut out = Vec::new();
        let ctx = QueryContext {
            max_udp_payload: server_limit,
            ..context(transport)
        };
        let service = service();
        service.reload(
            1,
            Settings {
                zones: zoned(),
                ..settings()
            },
        );
        let response = service.handle(query, ctx, &mut out).await;
        (response, out)
    }

    /// How many addresses `big.example.test` holds.
    ///
    /// Each record costs sixteen bytes once its owner name is a pointer, so this is about two
    /// kilobytes: over the 1232 byte default, and well over the 512 byte floor. One name, one
    /// type, one class, so it is a single record set, and the writer drops a set whole rather
    /// than in part.
    const BIG_ANSWER_RECORDS: u8 = 120;

    /// The zone the tests answer from: `example.test`.
    ///
    /// A real zone, read from a master file the way a revision reads one. Phase 01 held two
    /// compiled-in names here instead, because there was no zone to read them out of.
    ///
    /// It holds what the tests need. The apex has one address. `big` has enough of them that
    /// the answer does not fit a UDP datagram, which is what the truncation tests are about.
    /// `files` is an alias inside the zone, `away` is one that leaves it, and `a.b` makes
    /// `b.example.test` a name that exists with nothing on it.
    ///
    /// The apex address is not `127.0.0.1`, which is what the deleted phase-01 stub answered
    /// with. A test asserting that address passes on a server that grew a compiled-in answer
    /// back, and it is the zone being read that these tests are about. Found by review.
    fn zoned() -> Arc<zone::Zones> {
        let mut text = String::from(
            "$TTL 300\n\
             @     IN SOA ns.example.test. admin.example.test. ( 1 3600 600 604800 300 )\n\
             @     IN NS  ns.example.test.\n\
             @     IN A   192.168.1.1\n\
             ns    IN A   192.168.1.1\n\
             nas   IN A   192.168.1.10\n\
             nas   IN AAAA 2001:db8::10\n\
             files IN CNAME nas\n\
             away  IN CNAME outside.example.com.\n\
             a.b   IN TXT \"so b.example.test is a name with nothing on it\"\n",
        );
        for last in 1..=BIG_ANSWER_RECORDS {
            text.push_str(&format!("big IN A 10.0.0.{last}\n"));
        }
        zones_from(&[("example-test", "example.test.", &text)])
    }

    /// One `Zones` from a master file per zone, as the directory name, the apex and the text.
    ///
    /// The built-in locally served zones stay out, so a test sees the zones it wrote and
    /// nothing else. [`served_zones_from`] is the one that puts them in.
    fn zones_from(each: &[(&str, &str, &str)]) -> Arc<zone::Zones> {
        built(each, zone::Served::Upstream)
    }

    /// One `Zones` from a master file per zone, beside the built-in locally served zones.
    fn served_zones_from(each: &[(&str, &str, &str)]) -> Arc<zone::Zones> {
        built(each, zone::Served::Locally)
    }

    fn built(each: &[(&str, &str, &str)], served: zone::Served) -> Arc<zone::Zones> {
        let read = each
            .iter()
            .map(|(id, apex, text)| {
                zone::Zone::read(
                    zone::ZoneId::new(id).expect("an id this test wrote"),
                    Name::from_text(apex).expect("a name this test wrote"),
                    text,
                )
                .expect("a zone this test wrote")
            })
            .collect();
        Arc::new(zone::Zones::new(read, served).expect("zones this test wrote"))
    }

    /// The observed part of an identity is the three things about the sender,
    /// and none of the two about the answer.
    #[test]
    fn the_observed_part_carries_the_socket_and_nothing_else() {
        let ctx = context(Transport::Tcp);
        let observed = ctx.observed();
        assert_eq!(observed.client, ctx.client);
        assert_eq!(observed.arrived_on, ctx.arrived_on);
        assert_eq!(observed.transport, Transport::Tcp);
    }

    /// A query with many questions gets FORMERR, and the response echoes every
    /// question it was sent. That echo can be larger than the budget, and the
    /// failure path used to write it unbounded: a datagram bigger than the
    /// client asked for, and this server amplifying by the size of the question
    /// section. The `pipeline` fuzz target found it in seconds.
    #[tokio::test]
    async fn a_failure_answer_never_leaves_the_udp_budget() {
        // Twenty questions, each with a name of its own, so the section the
        // response has to echo is larger than the budget even after compression.
        const QUESTIONS: u16 = 20;
        let mut query = vec![0x12, 0x34, 0x01, 0x00];
        query.extend_from_slice(&QUESTIONS.to_be_bytes()); // qdcount
        query.extend_from_slice(&0u16.to_be_bytes());
        query.extend_from_slice(&0u16.to_be_bytes());
        query.extend_from_slice(&0u16.to_be_bytes());
        for n in 0..QUESTIONS {
            let label = format!("question-number-{n}-padded-out-to-be-long");
            query.push(label.len() as u8);
            query.extend_from_slice(label.as_bytes());
            query.extend_from_slice(b"\x07example\x04test\x00");
            query.extend_from_slice(&RecordType::A.value().to_be_bytes());
            query.extend_from_slice(&Class::IN.value().to_be_bytes());
        }

        let (response, out) = answer_within(&query, Transport::Udp, 512).await;

        // Whatever it decides, it must not put an oversized datagram on the wire.
        match response {
            Response::Drop => assert!(out.is_empty(), "silence means no bytes"),
            Response::Answered => {
                assert!(out.len() <= 512, "wrote {} bytes into 512", out.len());
                let message = Message::parse(&out).expect("an answer must parse");
                assert_eq!(message.rcode(), Rcode::FORMERR);
            }
            Response::AnsweredThenClose => unreachable!("a datagram never ends a connection"),
        }
    }

    /// The oversized name is the fixture the phase needs to show a truncated
    /// answer on the wire. The budget is the smaller of what the peer asks for
    /// and what this server will send, and a peer that sends no OPT record is
    /// held to 512 bytes, so each of those gets its own case. Without them, a
    /// server that always clamped UDP to 512 would pass.
    #[tokio::test]
    async fn the_oversized_name_truncates_on_every_udp_budget() {
        const BIG: &[u8] = b"\x03big\x07example\x04test\x00";
        let server_limit = Edns::DEFAULT_PAYLOAD_SIZE;

        let cases = [
            (
                "no OPT record, so 512",
                query_for(BIG, RecordType::A),
                512usize,
            ),
            (
                "OPT asking for 512",
                query_with_edns(BIG, RecordType::A, 512),
                512,
            ),
            (
                "OPT asking for the default",
                query_with_edns(BIG, RecordType::A, server_limit),
                usize::from(server_limit),
            ),
            (
                "OPT asking for more than we send",
                query_with_edns(BIG, RecordType::A, 4096),
                usize::from(server_limit),
            ),
        ];

        for (label, query, budget) in cases {
            let (response, out) = answer_within(&query, Transport::Udp, server_limit).await;

            assert_eq!(response, Response::Answered, "{label}");
            assert!(out.len() <= budget, "{label}: wrote {} bytes", out.len());

            let message = Message::parse(&out).expect("a truncated answer still parses");
            assert!(message.flags.truncated(), "{label}: the client must retry");
            assert!(
                message.answers.is_empty(),
                "{label}: one record set is written whole or not at all"
            );
        }
    }

    /// The other side of the same rule: raise both halves of the budget above
    /// the answer and it goes out over UDP whole, with no TC bit. Without this
    /// the truncation cases above would also pass on a server that never
    /// answers anything.
    #[tokio::test]
    async fn the_oversized_name_fits_udp_when_the_budget_is_large_enough() {
        const BIG: &[u8] = b"\x03big\x07example\x04test\x00";
        let query = query_with_edns(BIG, RecordType::A, 4096);

        let (response, out) = answer_within(&query, Transport::Udp, 4096).await;

        assert_eq!(response, Response::Answered);
        let message = Message::parse(&out).expect("the whole answer parses");
        assert!(
            !message.flags.truncated(),
            "it fits, so nothing was dropped"
        );
        assert_eq!(message.answers.len(), usize::from(BIG_ANSWER_RECORDS));
        assert!(
            out.len() > usize::from(Edns::DEFAULT_PAYLOAD_SIZE),
            "the fixture has to exceed the default budget, or it proves nothing"
        );
    }

    /// A stream transport has no datagram limit, so the whole set goes out.
    #[tokio::test]
    async fn the_oversized_name_fits_on_tcp() {
        let query = query_for(b"\x03big\x07example\x04test\x00", RecordType::A);

        let (response, out) = answer(&query, Transport::Tcp).await;

        assert_eq!(response, Response::Answered);
        let message = Message::parse(&out).expect("the whole answer parses");
        assert!(!message.flags.truncated());
        assert_eq!(message.answers.len(), usize::from(BIG_ANSWER_RECORDS));
    }

    #[tokio::test]
    async fn answers_the_test_zone() {
        let query = query_for(b"\x07example\x04test\x00", RecordType::A);
        let (response, out) = answer(&query, Transport::Udp).await;

        assert_eq!(response, Response::Answered);
        let message = Message::parse(&out).unwrap();
        assert_eq!(message.id, 0x1234, "the identifier is echoed");
        assert_eq!(message.flags.kind(), MessageKind::Response);
        assert!(message.flags.authoritative());
        assert_eq!(message.rcode(), Rcode::NOERROR);
        assert_eq!(message.answers.len(), 1);
        assert!(
            matches!(
                message.answers[0].rdata,
                RData::A(address) if address == std::net::Ipv4Addr::new(192, 168, 1, 1)
            ),
            "the apex address the master file states"
        );
        assert_eq!(message.questions, Message::parse(&query).unwrap().questions);
    }

    /// A service answering from these zones, and forwarding to these upstreams.
    ///
    /// An empty upstream list is a server with no forwarder, which is what the tests of a name
    /// outside every zone need.
    fn serving(zones: Arc<zone::Zones>, upstreams: Vec<Upstream>) -> DnsService {
        let service = service().with_upstreams(upstreams);
        let settings = Settings {
            zones,
            ..settings_of(&service)
        };
        service.built_with(settings)
    }

    /// The defaults with the test zone in them.
    ///
    /// For a test that changes one field and spells the rest. `settings()` holds no
    /// zone, so a test that asked for `example.test` under it lost the answer it was about.
    fn zoned_settings() -> Settings {
        Settings {
            zones: zoned(),
            ..settings()
        }
    }

    /// The SOA of the zone that said no, with the negative lifetime rather than its own TTL.
    ///
    /// [RFC 2308](https://datatracker.ietf.org/doc/html/rfc2308) section 3 puts it in the
    /// authority section of both negative answers, which is what a resolver caches the denial
    /// against. This zone states a TTL of 300 and a minimum of 60, so 60 is the number that
    /// proves the pipeline sends the smaller of the two.
    #[tokio::test]
    async fn a_negative_answer_carries_the_soa_of_the_zone_that_denied_it() {
        let zones = zones_from(&[(
            "example-test",
            "example.test.",
            "$TTL 300\n\
             @   IN SOA ns.example.test. admin.example.test. ( 1 3600 600 604800 60 )\n\
             @   IN NS  ns.example.test.\n\
             nas IN A   192.168.1.10\n",
        )]);
        let service = serving(zones, Vec::new());

        for (name, qtype, rcode) in [
            (
                b"\x07nothing\x07example\x04test\x00".as_slice(),
                RecordType::A,
                Rcode::NXDOMAIN,
            ),
            (
                b"\x03nas\x07example\x04test\x00".as_slice(),
                RecordType::MX,
                Rcode::NOERROR,
            ),
        ] {
            let message = answer_from(&service, &query_for(name, qtype)).await;

            assert_eq!(message.rcode(), rcode);
            assert!(message.answers.is_empty(), "{rcode:?} answers with nothing");
            assert!(message.flags.authoritative(), "{rcode:?} is our own answer");
            assert_eq!(message.authorities.len(), 1, "{rcode:?} carries one record");
            let soa = &message.authorities[0];
            assert_eq!(soa.name.to_string(), "example.test.", "{rcode:?}");
            assert!(matches!(soa.rdata, RData::Soa(_)), "{rcode:?}");
            assert_eq!(soa.ttl.seconds(), 60, "{rcode:?} takes the smaller number");
        }
    }

    /// A name that exists because something is under it is NODATA, not NXDOMAIN.
    ///
    /// `a.b.example.test` makes `b.example.test` a name with no records on it, which [RFC
    /// 1034](https://datatracker.ietf.org/doc/html/rfc1034) section 4.3.2 answers NOERROR. A
    /// resolver told NXDOMAIN caches the denial for the whole subtree and stops asking for
    /// `a.b.example.test` as well.
    #[tokio::test]
    async fn an_empty_non_terminal_is_nodata_rather_than_nxdomain() {
        let service = serving(zoned(), Vec::new());
        let query = query_for(b"\x01b\x07example\x04test\x00", RecordType::A);

        let message = answer_from(&service, &query).await;

        assert_eq!(message.rcode(), Rcode::NOERROR);
        assert!(message.answers.is_empty());
        assert_eq!(message.authorities.len(), 1, "the SOA is still there");
        assert_eq!(message.authorities[0].name.to_string(), "example.test.");
        assert!(matches!(message.authorities[0].rdata, RData::Soa(_)));
    }

    /// A question for the alias itself is answered with the alias and nothing else.
    ///
    /// Chasing it would answer a question the client did not ask: `dig files.example.test
    /// CNAME` wants the alias, and the target's address belongs to the question for the target.
    #[tokio::test]
    async fn a_cname_question_at_a_local_alias_is_answered_with_the_alias() {
        let service = serving(zoned(), Vec::new());
        let query = query_for(b"\x05files\x07example\x04test\x00", RecordType::CNAME);

        let message = answer_from(&service, &query).await;

        assert_eq!(message.rcode(), Rcode::NOERROR);
        assert_eq!(message.answers.len(), 1, "the alias, and no target record");
        assert_eq!(message.answers[0].record_type(), RecordType::CNAME);
        assert!(matches!(
            &message.answers[0].rdata,
            RData::Cname(target) if target.to_string() == "nas.example.test."
        ));
        assert!(message.flags.authoritative());
    }

    /// An alias inside the zone is followed here, and both records are in one answer.
    ///
    /// A client that got the CNAME alone would ask again for the target, which doubles the
    /// queries for every alias an operator writes.
    #[tokio::test]
    async fn a_local_alias_is_chased_inside_the_zone() {
        let service = serving(zoned(), Vec::new());
        let query = query_for(b"\x05files\x07example\x04test\x00", RecordType::A);

        let message = answer_from(&service, &query).await;

        assert_eq!(message.rcode(), Rcode::NOERROR);
        assert_eq!(message.answers.len(), 2, "the alias, then the address");
        assert_eq!(message.answers[0].record_type(), RecordType::CNAME);
        assert_eq!(message.answers[0].name.to_string(), "files.example.test.");
        assert_eq!(message.answers[1].name.to_string(), "nas.example.test.");
        assert!(matches!(
            message.answers[1].rdata,
            RData::A(address) if address == std::net::Ipv4Addr::new(192, 168, 1, 10)
        ));
        assert!(message.flags.authoritative());
    }

    /// An alias leaving the zone is resolved, and the answer stays authoritative.
    ///
    /// The AA bit is about the question, and the question named a name this server holds. A
    /// server that cleared it would make every alias out of the zone look like a forwarded
    /// answer to the client.
    #[tokio::test]
    async fn an_alias_that_leaves_the_zone_is_chased_with_aa_still_set() {
        let (upstream, asked) = counting_upstream([203, 0, 113, 7]).await;
        let service = serving(zoned(), vec![upstream]);
        let query = query_for(b"\x04away\x07example\x04test\x00", RecordType::A);

        let message = answer_from(&service, &query).await;

        assert_eq!(message.rcode(), Rcode::NOERROR);
        assert_eq!(asked.load(Ordering::Relaxed), 1, "the target was asked for");
        assert_eq!(message.answers.len(), 2, "the local alias, then the answer");
        assert_eq!(message.answers[0].record_type(), RecordType::CNAME);
        assert_eq!(message.answers[1].name.to_string(), "outside.example.com.");
        assert!(
            matches!(
                message.answers[1].rdata,
                RData::A(address) if address == std::net::Ipv4Addr::new(203, 0, 113, 7)
            ),
            "the address the forwarder answered with"
        );
        assert!(message.flags.authoritative(), "the question was ours");
    }

    /// A client that cleared RD gets the alias and no chase.
    ///
    /// RD clear asks for this server's own data. Following the alias off the zone would
    /// recurse for a client that asked us not to, so the answer stops at the CNAME.
    #[tokio::test]
    async fn an_alias_that_leaves_the_zone_is_not_chased_without_rd() {
        let (upstream, asked) = counting_upstream([203, 0, 113, 7]).await;
        let service = serving(zoned(), vec![upstream]);
        let mut query = query_for(b"\x04away\x07example\x04test\x00", RecordType::A);
        query[2] &= !0x01; // clear RD

        let message = answer_from(&service, &query).await;

        assert_eq!(message.rcode(), Rcode::NOERROR);
        assert_eq!(asked.load(Ordering::Relaxed), 0, "nothing went out");
        assert_eq!(message.answers.len(), 1);
        assert_eq!(message.answers[0].record_type(), RecordType::CNAME);
        assert!(message.flags.authoritative());
    }

    /// A local alias whose target the lists block sends no query at all.
    ///
    /// The privacy half of blocking is that a blocked name never reaches an upstream
    /// (`01-blocklist-engine.md`). This path chased first and blocked the answer on the way
    /// back, so the target of a local alias told a stranger's resolver what somebody's
    /// television asks for. Found by review.
    #[tokio::test]
    async fn a_local_alias_to_a_blocked_target_sends_nothing() {
        let (upstream, asked) = counting_upstream([203, 0, 113, 7]).await;
        let service =
            blocking(&["outside.example.com"], &[], &[], &[]).with_upstreams(vec![upstream]);
        let query = query_for(b"\x04away\x07example\x04test\x00", RecordType::A);

        let message = answer_from(&service, &query).await;

        assert_eq!(
            asked.load(Ordering::Relaxed),
            0,
            "the query went out anyway"
        );
        assert_eq!(message.rcode(), Rcode::NOERROR);
        // The blocked shape for the name that was asked, which the answer-side test writes on
        // the way out. What this test is about is the query that did not leave.
        assert!(
            message.answers.iter().any(|record| matches!(
                record.rdata,
                RData::A(address) if address == std::net::Ipv4Addr::UNSPECIFIED
            )),
            "{:?} holds no blocked address",
            message.answers
        );

        // And a target no list holds still goes out, so the gate is the lists rather than the
        // chase itself.
        let (upstream, asked) = counting_upstream([203, 0, 113, 7]).await;
        let service =
            blocking(&["somewhere.else.test"], &[], &[], &[]).with_upstreams(vec![upstream]);
        answer_from(&service, &query).await;
        assert_eq!(asked.load(Ordering::Relaxed), 1, "the chase stopped");
    }

    /// The answer-side test does not run for a client this server does not resolve for.
    ///
    /// Such a client is answered from a local zone without the question going through the lists,
    /// and the row reads `applied` because no rule was skipped for them (`manual/query-log.md`).
    /// Reading that value alone ran the answer-side test for them, so a local alias chain came
    /// back blocked, with the disable switch off as well. Found by review.
    #[tokio::test]
    async fn the_answer_side_test_does_not_run_outside_the_recursion_list() {
        let query = query_for(b"\x04away\x07example\x04test\x00", RecordType::A);
        // A stranger, for a name a zone of this server holds.
        let outside = QueryContext {
            client: "198.51.100.7:53535".parse().expect("valid address"),
            ..context(Transport::Udp)
        };

        // With the switch on and with it off, because the row value carried both cases.
        for switch in [
            ariadne_core::Switch::On,
            ariadne_core::Switch::OffUntilRestart,
        ] {
            let service = blocking(&["outside.example.com"], &[], &[], &[]);
            let settings = Settings {
                recursion: ariadne_core::Recursion::default(),
                ..settings_of(&service)
            };
            let service = service
                .built_with(settings)
                .with_switch(Arc::new(ArcSwap::from_pointee(switch)));

            let mut out = Vec::new();
            service.handle(&query, outside, &mut out).await;
            let message = Message::parse(&out).unwrap();

            assert_eq!(message.rcode(), Rcode::NOERROR, "{switch:?}");
            assert_eq!(
                message.answers.len(),
                1,
                "{switch:?}: the alias alone, because no forwarder holds the target"
            );
            assert_eq!(
                message.answers[0].record_type(),
                RecordType::CNAME,
                "{switch:?}"
            );
        }
    }

    /// The disable switch reaches the test that runs before a chase leaves.
    ///
    /// `blocked` does not read the switch: `decide` reads it above the path that calls it. So the
    /// first version of the early test blocked a local alias to a listed target while an operator
    /// had blocking turned off. Found by review.
    #[tokio::test]
    async fn the_switch_reaches_the_test_before_a_chase() {
        let (upstream, asked) = counting_upstream([203, 0, 113, 7]).await;
        let service = blocking(&["outside.example.com"], &[], &[], &[])
            .with_upstreams(vec![upstream])
            .with_switch(Arc::new(ArcSwap::from_pointee(
                ariadne_core::Switch::OffUntilRestart,
            )));
        let query = query_for(b"\x04away\x07example\x04test\x00", RecordType::A);

        let message = answer_from(&service, &query).await;

        assert_eq!(asked.load(Ordering::Relaxed), 1, "the chase was blocked");
        assert_eq!(message.answers.len(), 2, "the alias, then the target");
        assert_eq!(message.answers[0].record_type(), RecordType::CNAME);
    }

    /// With no forwarder, an alias out of the zone answers the alias alone.
    ///
    /// The alternative is SERVFAIL, which throws away a record this server does hold. A client
    /// that wants the target can ask another server for it.
    #[tokio::test]
    async fn with_no_forwarder_an_alias_that_leaves_the_zone_answers_the_alias() {
        let service = serving(zoned(), Vec::new());
        let query = query_for(b"\x04away\x07example\x04test\x00", RecordType::A);

        let message = answer_from(&service, &query).await;

        assert_eq!(message.rcode(), Rcode::NOERROR);
        assert_eq!(message.answers.len(), 1);
        assert_eq!(message.answers[0].record_type(), RecordType::CNAME);
        assert!(matches!(
            &message.answers[0].rdata,
            RData::Cname(target) if target.to_string() == "outside.example.com."
        ));
    }

    /// A chase does not let a query outlive the deadline of the query that caused it.
    ///
    /// The chase runs inside the caller's timeout, so a target that never answers costs the
    /// deadline and not more. A chase that took a timeout of its own would double the wait a
    /// client sees, and a client that gave up already is a client this server answers into
    /// nowhere.
    ///
    /// The silent upstream counts what it is asked. Without that count, a chase that never
    /// started would pass this test by being fast. What is measured is the wait the client
    /// sees. The forward task behind it is detached and outlives the answer by design, which
    /// is how a late reply still reaches the cache.
    #[tokio::test]
    async fn a_chase_inherits_the_deadline() {
        // A bound socket that reads and never replies, so the chase spends the whole deadline.
        let socket = tokio::net::UdpSocket::bind(("127.0.0.1", 0)).await.unwrap();
        let dead = Upstream::udp([socket.local_addr().unwrap()]);
        let asked = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&asked);
        tokio::spawn(async move {
            let mut buffer = vec![0u8; 4096];
            while socket.recv_from(&mut buffer).await.is_ok() {
                counter.fetch_add(1, Ordering::Relaxed);
            }
        });
        let deadline = Duration::from_millis(200);
        let service = serving(zoned(), vec![dead]).with_deadline(deadline);
        // Every other timer far above the window below, so the window proves which one fired.
        // Review pointed out that a SERVFAIL from any timer between one deadline and three passes
        // the assertions, and the resolver carries two of its own: the attempt timeout and the
        // resolution deadline. Both are five seconds here.
        let mut settings = service.settings();
        settings.forwarding.resolution = Resolution::new(
            resolver::UpstreamClient::new().with_timeout(Duration::from_secs(5)),
            resolver::RetryPolicy {
                deadline: Duration::from_secs(5),
                ..resolver::RetryPolicy::default()
            },
        );
        let service = service.built_with(settings);
        let query = query_for(b"\x04away\x07example\x04test\x00", RecordType::A);

        let started = std::time::Instant::now();
        let message = answer_from(&service, &query).await;
        let spent = started.elapsed();

        assert_eq!(
            message.rcode(),
            Rcode::SERVFAIL,
            "nobody answered the target"
        );
        assert!(asked.load(Ordering::Relaxed) > 0, "the chase did go out");
        assert!(
            spent >= deadline,
            "the chase spent {spent:?}, so it did not wait for the target at all"
        );
        assert!(
            spent < deadline * 3,
            "the chase spent {spent:?} against a {deadline:?} deadline"
        );
    }

    /// A transfer is refused, inside a local zone, outside every one of them, and at a name this
    /// server answers from a table.
    ///
    /// This build serves no transfer, and [RFC 5936](https://datatracker.ietf.org/doc/html/rfc5936)
    /// section 6.1 tells a server in that position to say REFUSED. All three names are here
    /// because each had its own wrong answer while the test moved up the pipeline. Inside a zone,
    /// `AXFR` found no record of that type and answered NOERROR with the zone's SOA, which reads
    /// as an empty zone. Outside every zone it went to the forwarder, which is a transfer request
    /// sent to a server that did not ask for one. The canary answered NXDOMAIN, because the
    /// built-in answers sit inside the blocking test and ran first. The upstream counts what it is
    /// asked, so a forwarded transfer fails this test.
    #[tokio::test]
    async fn a_transfer_is_refused_wherever_the_name_is() {
        let (upstream, asked) = counting_upstream([203, 0, 113, 7]).await;
        let service = serving(zoned(), vec![upstream]);

        for name in [
            b"\x07example\x04test\x00".as_slice(),
            b"\x07example\x03com\x00".as_slice(),
            // Mozilla's canary domain, which the blocking test answers from a table.
            b"\x13use-application-dns\x03net\x00".as_slice(),
        ] {
            for qtype in [RecordType::AXFR, RecordType::IXFR] {
                let query = query_for(name, qtype);

                let message = answer_from(&service, &query).await;

                assert_eq!(message.rcode(), Rcode::REFUSED, "{qtype:?}");
                assert!(message.answers.is_empty(), "{qtype:?} answers nothing");
                assert!(
                    message.authorities.is_empty(),
                    "{qtype:?} carries no SOA either, because it is not a denial"
                );
            }
        }
        assert_eq!(asked.load(Ordering::Relaxed), 0, "nothing went upstream");
    }

    /// A chain that ends in a second local zone carries that zone's SOA, not the first one's.
    ///
    /// The walk started in `example.test` and the name that does not exist is in
    /// `iot.example.test`. A resolver caches the denial against the SOA it is given, so the
    /// wrong SOA makes it remember the denial under the wrong zone. The two minimums differ
    /// here, so the lifetime alone says which zone answered.
    #[tokio::test]
    async fn a_chain_into_a_second_zone_carries_that_zones_soa() {
        let zones = zones_from(&[
            (
                "example-test",
                "example.test.",
                "$TTL 300\n\
                 @    IN SOA ns.example.test. admin.example.test. ( 1 3600 600 604800 300 )\n\
                 @    IN NS  ns.example.test.\n\
                 lamp IN CNAME bulb.iot.example.test.\n",
            ),
            (
                "iot-example-test",
                "iot.example.test.",
                "$TTL 300\n\
                 @   IN SOA ns.iot.example.test. admin.example.test. ( 1 3600 600 604800 45 )\n\
                 @   IN NS  ns.example.test.\n\
                 hub IN A   10.0.0.3\n",
            ),
        ]);
        let service = serving(zones, Vec::new());
        let query = query_for(b"\x04lamp\x07example\x04test\x00", RecordType::A);

        let message = answer_from(&service, &query).await;

        assert_eq!(message.rcode(), Rcode::NXDOMAIN);
        assert_eq!(message.answers.len(), 1, "the alias the walk collected");
        assert_eq!(message.authorities.len(), 1);
        let soa = &message.authorities[0];
        assert_eq!(soa.name.to_string(), "iot.example.test.", "the inner zone");
        assert_eq!(soa.ttl.seconds(), 45, "and its own negative lifetime");
    }

    /// A chain that ends at a name the zone does not hold is NXDOMAIN, with the aliases kept.
    ///
    /// [RFC 1034](https://datatracker.ietf.org/doc/html/rfc1034) section 4.3.2 keeps what the
    /// walk collected: the client learns the alias, and the code says the target is not there.
    #[tokio::test]
    async fn a_chain_that_ends_at_a_missing_name_is_nxdomain_with_the_aliases() {
        let zones = zones_from(&[(
            "example-test",
            "example.test.",
            "$TTL 300\n\
             @    IN SOA ns.example.test. admin.example.test. ( 1 3600 600 604800 300 )\n\
             @    IN NS  ns.example.test.\n\
             gone IN CNAME nowhere\n",
        )]);
        let service = serving(zones, Vec::new());
        let query = query_for(b"\x04gone\x07example\x04test\x00", RecordType::A);

        let message = answer_from(&service, &query).await;

        assert_eq!(message.rcode(), Rcode::NXDOMAIN);
        assert_eq!(message.answers.len(), 1, "the alias the walk collected");
        assert_eq!(message.answers[0].record_type(), RecordType::CNAME);
        assert_eq!(message.authorities.len(), 1, "and the SOA that denied it");
    }

    /// Two zones, one under the other, and the longer apex answers.
    ///
    /// An operator who carves `iot.example.test` out of `example.test` means the carved zone to
    /// own its names. The shorter apex answering would make the inner zone unreachable.
    ///
    /// Both orders of the list are asked, because a lookup that took the first covering zone it
    /// met would pass one order and fail the other. Nothing promises which order a directory
    /// walk gives a revision.
    #[tokio::test]
    async fn the_longest_apex_answers() {
        const OUTER: (&str, &str, &str) = (
            "example-test",
            "example.test.",
            "$TTL 300\n\
             @      IN SOA ns.example.test. admin.example.test. ( 1 3600 600 604800 300 )\n\
             @      IN NS  ns.example.test.\n\
             lamp.iot IN A 10.0.0.1\n",
        );
        const INNER: (&str, &str, &str) = (
            "iot-example-test",
            "iot.example.test.",
            "$TTL 300\n\
             @    IN SOA ns.example.test. admin.example.test. ( 1 3600 600 604800 300 )\n\
             @    IN NS  ns.example.test.\n\
             lamp IN A 10.0.0.2\n",
        );

        for (label, each) in [
            ("outer first", [OUTER, INNER]),
            ("inner first", [INNER, OUTER]),
        ] {
            let service = serving(zones_from(&each), Vec::new());
            let query = query_for(b"\x04lamp\x03iot\x07example\x04test\x00", RecordType::A);

            let message = answer_from(&service, &query).await;

            assert_eq!(message.answers.len(), 1, "{label}");
            assert!(
                matches!(
                    message.answers[0].rdata,
                    RData::A(address) if address == std::net::Ipv4Addr::new(10, 0, 0, 2)
                ),
                "{label}: the inner zone answered, not the outer one"
            );
        }
    }

    /// The apex of the four names that resolve nowhere answers NXDOMAIN, and nothing goes upstream.
    ///
    /// `test`, `invalid`, `local` and `onion` all answer that the name is not there, and that includes
    /// the name itself. [RFC 6761](https://datatracker.ietf.org/doc/html/rfc6761) asks for an immediate
    /// negative answer for the first two, [RFC 6762](https://datatracker.ietf.org/doc/html/rfc6762)
    /// section 22.1 item 4 asks a unicast server for NXDOMAIN under `local`, and
    /// [RFC 7686](https://datatracker.ietf.org/doc/html/rfc7686) section 2 item 4 requires it for
    /// `onion`.
    ///
    /// The answer still carries the zone's SOA, so a resolver knows how long the absence holds (RFC
    /// 2308 section 2.1). A counting upstream proves the built-in zone answered rather than a
    /// forwarder: a query that left the machine for one of these names is the failure this prevents.
    #[tokio::test]
    async fn the_apex_of_a_name_that_resolves_nowhere_answers_nxdomain() {
        let (upstream, asked) = counting_upstream([203, 0, 113, 9]).await;
        let service = serving(served_zones_from(&[]), vec![upstream]);

        for (wire, text) in [
            (b"\x04test\x00".as_slice(), "test."),
            (b"\x07invalid\x00".as_slice(), "invalid."),
            (b"\x05local\x00".as_slice(), "local."),
            (b"\x05onion\x00".as_slice(), "onion."),
        ] {
            // Every type, the SOA included. The zone holds one for the authority section, and a
            // question for it is still a question about a name that is not there.
            for qtype in [
                RecordType::A,
                RecordType::AAAA,
                RecordType::SOA,
                RecordType::NS,
                RecordType::MX,
                RecordType::ANY,
            ] {
                let message = answer_from(&service, &query_for(wire, qtype)).await;
                assert_eq!(message.rcode(), Rcode::NXDOMAIN, "{text} {qtype:?}");
                assert!(message.answers.is_empty(), "{text} {qtype:?} holds nothing");
                assert!(message.flags.authoritative(), "{text} is our own answer");
                assert_eq!(
                    message.authorities.len(),
                    1,
                    "{text} {qtype:?} carries one record"
                );
                assert_eq!(
                    message.authorities[0].record_type(),
                    RecordType::SOA,
                    "{text} {qtype:?} carries a SOA"
                );
            }

            // A DS question with the DNSSEC OK bit set is answered here as well. That pair leaves
            // the machine for `home.arpa` alone, where the proof of no DS record lives in `arpa`,
            // and none of these four names is in that list.
            let message = answer_from(&service, &query_with_dnssec_ok(wire, RecordType::DS)).await;
            assert_eq!(message.rcode(), Rcode::NXDOMAIN, "{text} DS with DO");
            assert!(message.flags.authoritative(), "{text} DS is our own answer");

            // And a name under the apex answers the same way, which it did before this rule.
            let mut under = b"\x04deep".to_vec();
            under.extend_from_slice(wire);
            let message = answer_from(&service, &query_for(&under, RecordType::A)).await;
            assert_eq!(message.rcode(), Rcode::NXDOMAIN, "deep.{text}");
        }

        assert_eq!(
            asked.load(Ordering::Relaxed),
            0,
            "a query for a name that resolves nowhere left the machine"
        );
    }

    /// The apex of `home.arpa` answers its own records, because an operator takes that name over.
    ///
    /// It is the one name of the six a home network writes a zone for. The built-in zone is a
    /// placeholder until then, and a placeholder that says the name is absent is the wrong
    /// placeholder. RFC 8375 reserves the name for this and asks for no negative answer.
    #[tokio::test]
    async fn the_apex_of_home_arpa_answers_its_own_records() {
        let (upstream, asked) = counting_upstream([203, 0, 113, 9]).await;
        let service = serving(served_zones_from(&[]), vec![upstream]);
        let wire = b"\x04home\x04arpa\x00".as_slice();

        let message = answer_from(&service, &query_for(wire, RecordType::SOA)).await;
        assert_eq!(message.rcode(), Rcode::NOERROR, "home.arpa SOA");
        assert_eq!(message.answers.len(), 1, "home.arpa answers its own SOA");
        assert_eq!(message.answers[0].record_type(), RecordType::SOA);

        let message = answer_from(&service, &query_for(wire, RecordType::A)).await;
        assert_eq!(message.rcode(), Rcode::NOERROR, "home.arpa A is NODATA");
        assert!(message.answers.is_empty(), "home.arpa holds no address");

        let message = answer_from(
            &service,
            &query_for(b"\x03nas\x04home\x04arpa\x00", RecordType::A),
        )
        .await;
        assert_eq!(message.rcode(), Rcode::NXDOMAIN, "nas.home.arpa");

        assert_eq!(asked.load(Ordering::Relaxed), 0, "a query left the machine");
    }

    /// `localhost` and every name under it answer loopback, and nothing goes upstream.
    ///
    /// [RFC 6761](https://datatracker.ietf.org/doc/html/rfc6761) section 6.3 gives the whole
    /// subtree the same answer, so `db.localhost` is a loopback name as much as `localhost` is.
    /// The owner of the answer is the name that was asked for, because a client that got
    /// `localhost. A 127.0.0.1` back from a query for `db.localhost` has an answer for another
    /// name. A counting upstream proves the built-in zone answered rather than a forwarder.
    #[tokio::test]
    async fn localhost_and_a_name_under_it_answer_loopback() {
        let (upstream, asked) = counting_upstream([203, 0, 113, 9]).await;
        let service = serving(served_zones_from(&[]), vec![upstream]);

        for (name, text) in [
            (b"\x09localhost\x00".as_slice(), "localhost."),
            (b"\x02db\x09localhost\x00".as_slice(), "db.localhost."),
        ] {
            for (qtype, expected) in [
                (RecordType::A, std::net::IpAddr::from([127, 0, 0, 1])),
                (
                    RecordType::AAAA,
                    std::net::IpAddr::from(std::net::Ipv6Addr::LOCALHOST),
                ),
            ] {
                let message = answer_from(&service, &query_for(name, qtype)).await;

                assert_eq!(message.rcode(), Rcode::NOERROR, "{text} {qtype:?}");
                assert!(message.flags.authoritative(), "{text} is our own answer");
                assert_eq!(message.answers.len(), 1, "{text} {qtype:?}");
                let record = &message.answers[0];
                assert_eq!(record.name.to_string(), text, "the name that was asked for");
                assert_eq!(record.record_type(), qtype, "{text}");
                let held = match record.rdata {
                    RData::A(address) => std::net::IpAddr::from(address),
                    RData::Aaaa(address) => std::net::IpAddr::from(address),
                    ref other => panic!("{text} {qtype:?} answered {other:?}"),
                };
                assert_eq!(held, expected, "{text} {qtype:?}");
            }

            // NODATA is a positive answer with no records, and it carries the zone's SOA so a
            // resolver knows how long the absence holds (RFC 2308 section 2.2).
            let message = answer_from(&service, &query_for(name, RecordType::MX)).await;
            assert_eq!(message.rcode(), Rcode::NOERROR, "{text} MX is NODATA");
            assert!(message.answers.is_empty(), "{text} holds no MX");
            assert!(message.flags.authoritative(), "{text} MX is our own answer");
            assert_eq!(message.authorities.len(), 1, "{text} MX carries one record");
            let soa = &message.authorities[0];
            assert_eq!(soa.record_type(), RecordType::SOA, "{text} MX");
            assert_eq!(soa.name.to_string(), "localhost.", "the zone's own apex");
        }
        assert_eq!(asked.load(Ordering::Relaxed), 0, "nothing went upstream");
    }

    /// `test` is NXDOMAIN from the built-in zone, the apex included, and never goes out.
    ///
    /// [RFC 6761](https://datatracker.ietf.org/doc/html/rfc6761) section 6.2 reserves `test` for
    /// exactly this, so a query for it is a mistake or a test rather than a name to resolve. The apex
    /// answered NODATA until the shape of these zones was settled against the server this project
    /// follows, which answers NXDOMAIN for the name itself as well.
    #[tokio::test]
    async fn a_name_under_test_is_nxdomain_without_going_upstream() {
        let (upstream, asked) = counting_upstream([203, 0, 113, 9]).await;
        let service = serving(served_zones_from(&[]), vec![upstream]);

        for (name, label) in [
            (b"\x09something\x04test\x00".as_slice(), "a name under test"),
            (b"\x04test\x00".as_slice(), "the apex itself"),
        ] {
            let message = answer_from(&service, &query_for(name, RecordType::A)).await;

            assert_eq!(message.rcode(), Rcode::NXDOMAIN, "{label}");
            assert!(message.answers.is_empty(), "{label} answers with nothing");
            assert_eq!(message.authorities.len(), 1, "{label} carries the SOA");
            assert_eq!(message.authorities[0].name.to_string(), "test.", "{label}");
        }
        assert_eq!(asked.load(Ordering::Relaxed), 0, "nothing went upstream");
    }

    /// `local_zones = false` sends a private reverse query to the forwarder.
    ///
    /// The setting decides whether the reverse zones are in the set at all, so the pipeline sees
    /// the difference as a set that covers `168.192.in-addr.arpa` or a set that does not. Both
    /// directions are asked here, because a test of one alone passes on a pipeline that ignores
    /// the setting. `localhost`, `test` and `invalid` are in the set either way, and
    /// `localhost_and_a_name_under_it_answer_loopback` covers them.
    #[tokio::test]
    async fn the_setting_decides_whether_a_private_reverse_query_goes_out() {
        let name = b"\x0210\x011\x03168\x03192\x07in-addr\x04arpa\x00".as_slice();

        for (label, zones, rcode, out) in [
            ("on", served_zones_from(&[]), Rcode::NXDOMAIN, 0),
            ("off", zones_from(&[]), Rcode::NOERROR, 1),
        ] {
            let (upstream, asked) = counting_upstream([203, 0, 113, 9]).await;
            let service = serving(zones, vec![upstream]);

            let message = answer_from(&service, &query_for(name, RecordType::PTR)).await;

            assert_eq!(message.rcode(), rcode, "local_zones {label}");
            assert_eq!(asked.load(Ordering::Relaxed), out, "local_zones {label}");
        }
    }

    /// One set of rules, from the names it blocks and the names it allows.
    ///
    /// Every rule is a subtree rule, which is what a line of a published list compiles to.
    /// One function for a source, for the baseline entries and for a group's own, because all
    /// three are a `Rules` (`06-client-groups.md`).
    fn rules_of(block: &[&str], allow: &[&str]) -> (blocklist::Rules, blocklist::Counts) {
        let mut compiler = blocklist::Compiler::new(blocklist::Reading::default());
        for name in block {
            compiler
                .add(blocklist::Line::Block {
                    name: blocklist::Name::new(name.as_bytes()).expect("a name"),
                    subtree: true,
                })
                .expect("room for it");
        }
        for name in allow {
            compiler
                .add(blocklist::Line::Allow {
                    name: blocklist::Name::new(name.as_bytes()).expect("a name"),
                    subtree: true,
                })
                .expect("room for it");
        }
        compiler.finish()
    }

    /// A service whose blocklists hold these names, as one source and the operator's own
    /// entries, with these addresses and subnets bypassing every rule.
    fn blocking(
        source: &[&str],
        own_block: &[&str],
        own_allow: &[&str],
        bypass: &[&str],
    ) -> DnsService {
        // The operator's own entries, block and allow together in one set.
        let (entries, _) = rules_of(own_block, own_allow);

        let id = blocklist::SourceId::new("ours").expect("an id");
        let inputs = blocklist::Checksum::new([7u8; 32]);
        let (rules, counts) = rules_of(source, &[]);
        let compiled = blocklist::Compiled {
            id: id.clone(),
            rules,
            scope: blocklist::Exceptions::Source,
            counts,
            inputs,
        };
        let held = Arc::new(ArcSwap::from_pointee(
            blocklist::Sources::empty().with(Arc::new(compiled)),
        ));

        let service = service().with_sources(held);
        service.reload(
            1,
            Settings {
                blocking: Blocking {
                    ttl: BLOCKED_TTL,
                    report: true,
                    bypass: bypass
                        .iter()
                        .map(|text| ariadne_core::IpNet::parse(text).expect("a valid fixture"))
                        .collect(),
                    entries: Arc::new(entries),
                },
                // The default group, holding the one source. Named only when there are rules
                // to hold: an empty `source` list means the fast path with no source and no
                // entry at all, which a test needs reachable rather than standing in for a
                // source with nothing compiled.
                groups: Arc::new(Groups::new(
                    Group {
                        sources: match source.is_empty() {
                            true => Vec::new(),
                            false => vec![blocklist::SourceKey::new(id, inputs)],
                        },
                        ..Group::default()
                    },
                    Vec::new(),
                )),
                // The same zone every other test answers from, so a test can put a name this
                // server holds against a rule that blocks it (`10-local-zone-lite.md`).
                zones: zoned(),
                ..settings()
            },
        );
        service
    }

    /// One group name, for a test that writes several of them.
    fn group(name: &str) -> ariadne_core::GroupName {
        ariadne_core::GroupName::new(name).expect("a name this test wrote")
    }

    /// A service whose groups this test writes, over one source called `strict`.
    ///
    /// The clients are `192.0.2.10` upwards, one per group in the order `groups` returns them:
    /// `192.0.2.10` is in the first group of the list, which is group id one. Every other
    /// address is in the `default` group, which names no source here. Each client is named
    /// after its group, so a row says which group answered twice over.
    ///
    /// The closure takes the source key, because a group names its sources by key and only the
    /// caller knows which group wants that source (`06-client-groups.md`).
    fn grouped(
        source: &[&str],
        baseline_block: &[&str],
        groups: impl FnOnce(blocklist::SourceKey) -> Vec<Group>,
    ) -> DnsService {
        grouped_over(
            source,
            &[],
            blocklist::Exceptions::Source,
            baseline_block,
            groups,
        )
    }

    /// The same, with the source's own allow rules and the scope they carry.
    ///
    /// A second function rather than two more arguments on [`grouped`], because most tests are
    /// about a block list and say nothing about an exception.
    fn grouped_over(
        source: &[&str],
        source_allow: &[&str],
        scope: blocklist::Exceptions,
        baseline_block: &[&str],
        groups: impl FnOnce(blocklist::SourceKey) -> Vec<Group>,
    ) -> DnsService {
        let id = blocklist::SourceId::new("strict").expect("an id");
        let inputs = blocklist::Checksum::new([11u8; 32]);
        let (rules, counts) = rules_of(source, source_allow);
        let held = Arc::new(ArcSwap::from_pointee(blocklist::Sources::empty().with(
            Arc::new(blocklist::Compiled {
                id: id.clone(),
                rules,
                scope,
                counts,
                inputs,
            }),
        )));
        let written = groups(blocklist::SourceKey::new(id, inputs));

        let mut clients = ariadne_core::Clients::default();
        for (index, group) in written.iter().enumerate() {
            let at = ariadne_core::GroupId::at(index + 1).expect("a small group list");
            let client = clients
                .add(
                    ClientName::new(group.name.as_str()).expect("a group name is a client name"),
                    at,
                )
                .expect("a small table");
            let address = std::net::IpAddr::from([
                192,
                0,
                2,
                10 + u8::try_from(index).expect("a small group list"),
            ]);
            clients
                .claim_address(address, client)
                .expect("one address once");
        }

        let (entries, _) = rules_of(baseline_block, &[]);
        let service = service().with_sources(held);
        service.reload(
            1,
            Settings {
                blocking: Blocking {
                    entries: Arc::new(entries),
                    ..Blocking::default()
                },
                clients: Arc::new(clients),
                groups: Arc::new(Groups::new(Group::default(), written)),
                zones: zoned(),
                ..settings()
            },
        );
        service
    }

    /// The pattern rules of one group, compiled from rules this test wrote.
    ///
    /// Both halves from one list, the way `config::patterns` builds them: one program out of every
    /// rule, and each half then takes the rules that carry the action it is for
    /// (`07-regex-rules.md`).
    fn patterns_of(
        rules: &[blocklist::RegexRule],
        name: &ariadne_core::GroupName,
    ) -> blocklist::GroupPatterns {
        let held: Vec<Arc<blocklist::RegexRule>> = rules.iter().cloned().map(Arc::new).collect();
        let programs = Arc::new(
            blocklist::Programs::compile(held.iter().map(|rule| rule.pattern.as_str()))
                .expect("a pattern this test wrote"),
        );
        let half = |action| {
            Arc::new(
                blocklist::Patterns::of(held.iter().map(Arc::clone), action, name, &programs)
                    .expect("a rule this test wrote"),
            )
        };
        blocklist::GroupPatterns::new(
            Arc::clone(&programs),
            half(blocklist::Action::Allow),
            half(blocklist::Action::Block),
        )
        .expect("the program holds every pattern of these rules")
    }

    /// One rule of this action, for every type and every group.
    fn rule(pattern: &str, action: blocklist::Action) -> blocklist::RegexRule {
        blocklist::RegexRule::new(0, pattern.to_owned(), action)
    }

    /// One answer from a service, with the bytes it wrote.
    async fn answer_from(service: &DnsService, query: &[u8]) -> Message<'static> {
        let mut out = Vec::new();
        let outcome = service
            .handle(query, context(Transport::Udp), &mut out)
            .await;
        assert_eq!(outcome, Response::Answered, "it answered nothing");
        Message::parse(&out)
            .expect("a response this server wrote")
            .into_owned()
    }

    /// The same, from a client at this address rather than the default one.
    async fn answer_as(service: &DnsService, query: &[u8], client: &str) -> Message<'static> {
        let mut out = Vec::new();
        // Built from the parsed address rather than a formatted string, so a v6 address does
        // not turn into a socket address text cannot tell from a v4 one with extra colons.
        let ip: std::net::IpAddr = client.parse().expect("a valid address");
        let ctx = QueryContext {
            client: SocketAddr::new(ip, 53535),
            ..context(Transport::Udp)
        };
        let outcome = service.handle(query, ctx, &mut out).await;
        assert_eq!(outcome, Response::Answered, "it answered nothing");
        Message::parse(&out)
            .expect("a response this server wrote")
            .into_owned()
    }

    /// What a service is running, for a test that reloads with one field changed.
    ///
    /// The whole value rather than the blocking half of it. Which names are tested lives in
    /// two fields now, the baseline entries and the group's own
    /// (`06-client-groups.md`), and a test that carried one of them across a reload lost the
    /// other one quietly.
    fn settings_of(service: &DnsService) -> Settings {
        service.policy.load().settings.clone()
    }

    /// A name a source blocks answers with the null address, and so does a name under it.
    #[tokio::test]
    async fn a_blocked_name_answers_the_null_address() {
        let service = blocking(&["ads.example.com"], &[], &[], &[]);

        let message = answer_from(
            &service,
            &query_for(b"\x03ads\x07example\x03com\x00", RecordType::A),
        )
        .await;
        assert_eq!(message.rcode(), Rcode::NOERROR);
        assert_eq!(message.answers.len(), 1);
        assert_eq!(
            message.answers[0].rdata,
            RData::A(std::net::Ipv4Addr::UNSPECIFIED)
        );
        assert_eq!(
            message.answers[0].ttl.seconds(),
            2,
            "a blocked answer lives two seconds, so unblocking is not slow. The literal is the \
             point: comparing against the constant passes whatever the constant says"
        );
        assert!(
            !message.flags.authoritative(),
            "this server holds no zone for a blocked name"
        );
        assert!(
            message.authorities.is_empty(),
            "a SOA is what lets a client cache a block"
        );
        assert_eq!(
            message.questions,
            Message::parse(&query_for(b"\x03ads\x07example\x03com\x00", RecordType::A))
                .unwrap()
                .questions,
            "a client matches an answer on the question it asked"
        );

        // The same for an answer with no records, which is where a SOA would be the thing a
        // client caches. Asserting it only on a positive answer proved less than it looked.
        let empty = answer_from(
            &service,
            &query_for(b"\x03ads\x07example\x03com\x00", RecordType::MX),
        )
        .await;
        assert!(empty.answers.is_empty());
        assert!(
            empty.authorities.is_empty(),
            "a negative blocked answer carries no SOA either, so nothing caches it"
        );

        // The subtree rule, which is what a plain name in a published list means.
        let under = answer_from(
            &service,
            &query_for(b"\x03img\x03ads\x07example\x03com\x00", RecordType::A),
        )
        .await;
        assert_eq!(under.answers.len(), 1);
    }

    /// The name that a prefix test would block wrongly. Its reversed form has the rule as a
    /// byte prefix, and only the label boundary keeps it out.
    #[tokio::test]
    async fn a_name_beside_a_blocked_one_is_not_blocked() {
        let service = blocking(&["ads.example.com"], &[], &[], &[]);
        let message = answer_from(
            &service,
            &query_for(b"\x06adsnot\x07example\x03com\x00", RecordType::A),
        )
        .await;
        assert_eq!(
            message.rcode(),
            Rcode::NXDOMAIN,
            "with no forwarder it is NXDOMAIN, which is what an unblocked name gets here"
        );
        assert!(message.answers.is_empty());
    }

    /// Every type a blocked name is asked for, and what each one answers.
    #[tokio::test]
    async fn a_blocked_name_answers_by_type() {
        let service = blocking(&["ads.example.com"], &[], &[], &[]);
        let name = b"\x03ads\x07example\x03com\x00";

        let aaaa = answer_from(&service, &query_for(name, RecordType::AAAA)).await;
        assert_eq!(
            aaaa.answers[0].rdata,
            RData::Aaaa(std::net::Ipv6Addr::UNSPECIFIED)
        );

        let any = answer_from(&service, &query_for(name, RecordType::ANY)).await;
        assert_eq!(any.answers.len(), 2, "ANY gets both addresses");

        // Every other type is an empty answer, except the one TXT carves out below: NOERROR
        // with no records, which RFC 2308 section 2.2 calls NODATA. A blocked MX answering an
        // address is a mail server that is not one.
        let mx = answer_from(&service, &query_for(name, RecordType::MX)).await;
        assert_eq!(mx.rcode(), Rcode::NOERROR);
        assert!(mx.answers.is_empty());

        // TXT explains the block instead, through the whole pipeline and back off the wire,
        // and it lives the same configured lifetime the address records do.
        let txt = answer_from(&service, &query_for(name, RecordType::TXT)).await;
        assert_eq!(txt.rcode(), Rcode::NOERROR);
        assert_eq!(txt.answers.len(), 1);
        assert_eq!(txt.answers[0].ttl.seconds(), 2);
        let RData::Txt(report) = &txt.answers[0].rdata else {
            panic!("TXT rdata that is not TXT");
        };
        assert_eq!(
            report.strings().next().expect("one string"),
            b"blocked by ariadne: list ours, rule *.ads.example.com"
        );

        // A zone transfer is refused. This server holds no zone for the name.
        let axfr = answer_from(&service, &query_for(name, RecordType::AXFR)).await;
        assert_eq!(axfr.rcode(), Rcode::REFUSED);
        assert!(axfr.answers.is_empty());

        let ixfr = answer_from(&service, &query_for(name, RecordType::IXFR)).await;
        assert_eq!(
            ixfr.rcode(),
            Rcode::REFUSED,
            "the incremental transfer is refused on the same ground as the full one"
        );
    }

    /// A client in `bypass` is answered as though no rule matched it, by address and by
    /// subnet, of either family.
    ///
    /// The name blocked is the local test zone itself, so a bypassed client's answer is the
    /// real, positive, authoritative one: a proof a broken bypass that merely fell through to
    /// some fixed answer of its own could not produce by accident.
    #[tokio::test]
    async fn a_bypassed_client_is_never_blocked() {
        let service = blocking(
            &[],
            &["example.test"],
            &[],
            &["192.0.2.1", "203.0.113.0/24", "2001:db8:20::1"],
        );
        let query = query_for(b"\x07example\x04test\x00", RecordType::A);

        // A client in none of the bypass entries is blocked.
        let blocked = answer_as(&service, &query, "198.51.100.1").await;
        assert_eq!(blocked.rcode(), Rcode::NOERROR);
        assert_eq!(
            blocked.answers[0].rdata,
            RData::A(std::net::Ipv4Addr::UNSPECIFIED)
        );

        // By its own bare address, inside a bypassed subnet, and by a v6 address: all three
        // reach the real zone.
        for client in ["192.0.2.1", "203.0.113.5", "2001:db8:20::1"] {
            let reached = answer_as(&service, &query, client).await;
            assert_eq!(reached.rcode(), Rcode::NOERROR, "{client}");
            assert_eq!(
                reached.answers[0].rdata,
                RData::A(std::net::Ipv4Addr::new(192, 168, 1, 1)),
                "{client}"
            );
        }
    }

    /// A bypassed client's query is still logged, with no block columns: the same row a name
    /// nobody blocked gets.
    #[tokio::test]
    async fn a_bypassed_clients_row_carries_no_block_columns() {
        let dir = tempfile::tempdir().unwrap();
        let telemetry = query_log(dir.path());
        let service = blocking(&[], &["example.test"], &[], &["192.0.2.1"])
            .with_query_log(telemetry.log.clone());

        answer_as(
            &service,
            &query_for(b"\x07example\x04test\x00", RecordType::A),
            "192.0.2.1",
        )
        .await;

        let rows = wait_for_rows(&telemetry.store, 1);
        assert_eq!(rows[0].source, state::telemetry::Source::Local);
        assert_eq!(rows[0].block_list, None);
        assert_eq!(rows[0].block_rule, None);
        assert_eq!(rows[0].policy, state::telemetry::Policy::Bypassed);
    }

    /// A bypassed client reads `bypassed` even where the file names no source and no entry at
    /// all, which is the fast path the bypass check must not be skipped ahead of. Found by
    /// review, which caught the two checks in the order that let this happen.
    #[tokio::test]
    async fn a_bypassed_clients_row_reads_bypassed_with_nothing_else_configured() {
        let dir = tempfile::tempdir().unwrap();
        let telemetry = query_log(dir.path());
        let service = blocking(&[], &[], &[], &["192.0.2.1"]).with_query_log(telemetry.log.clone());

        answer_from(
            &service,
            &query_for(b"\x07example\x03com\x00", RecordType::A),
        )
        .await;

        let rows = wait_for_rows(&telemetry.store, 1);
        assert_eq!(rows[0].policy, state::telemetry::Policy::Bypassed);
    }

    /// The decision that a client is bypassed is made before anything is awaited, so a
    /// resolution that spends the whole deadline cannot lose it: the row still reads
    /// `bypassed`, even though the answer itself became SERVFAIL. Found by review.
    #[tokio::test]
    async fn a_bypassed_clients_policy_survives_a_timeout() {
        let dir = tempfile::tempdir().unwrap();
        let telemetry = query_log(dir.path());
        // A bound socket that never replies, so resolving spends the whole deadline.
        let socket = tokio::net::UdpSocket::bind(("127.0.0.1", 0)).await.unwrap();
        let dead = Upstream::udp([socket.local_addr().unwrap()]);
        let service = blocking(&[], &[], &[], &["192.0.2.1"])
            .with_upstreams(vec![dead])
            .with_deadline(Duration::from_millis(300))
            .with_query_log(telemetry.log.clone());

        let query = query_for(b"\x07example\x03com\x00", RecordType::A);
        let mut out = Vec::new();
        let outcome = service
            .handle(&query, context(Transport::Udp), &mut out)
            .await;
        assert_eq!(outcome, Response::Answered);
        assert_eq!(Message::parse(&out).unwrap().rcode(), Rcode::SERVFAIL);

        let rows = wait_for_rows(&telemetry.store, 1);
        assert_eq!(rows[0].policy, state::telemetry::Policy::Bypassed);
    }

    /// `policy` describes the client, not the answer, so it survives a serialization failure
    /// that replaces the answer with a local SERVFAIL. Found by review.
    #[tokio::test]
    async fn a_bypassed_clients_policy_survives_a_serialization_failure() {
        let dir = tempfile::tempdir().unwrap();
        let telemetry = query_log(dir.path());
        let upstream = fake_upstream_with_code(Rcode::BADVERS).await;
        let service = blocking(&[], &[], &[], &["192.0.2.1"])
            .with_upstreams(vec![upstream])
            .with_query_log(telemetry.log.clone());

        // No OPT record in the query, so there is none in the response either, which is what
        // makes the extended code unwritable and forces the replacement.
        let query = query_for(b"\x07example\x03com\x00", RecordType::A);
        let mut out = Vec::new();
        let outcome = service
            .handle(&query, context(Transport::Udp), &mut out)
            .await;
        assert_eq!(outcome, Response::Answered);
        assert_eq!(Message::parse(&out).unwrap().rcode(), Rcode::SERVFAIL);

        let rows = wait_for_rows(&telemetry.store, 1);
        assert_eq!(rows[0].policy, state::telemetry::Policy::Bypassed);
    }

    /// The switch off answers a name a list otherwise blocks as though nothing was configured at
    /// all, and the row says `disabled` rather than leaving the block columns empty for no
    /// stated reason.
    ///
    /// Both positions of the switch, in one test and against one service. Only the `off` half
    /// used to be here, which a build that never blocked anything passed. Found by review.
    #[tokio::test]
    async fn while_the_switch_is_off_a_blocked_name_answers_normally() {
        let dir = tempfile::tempdir().unwrap();
        let telemetry = query_log(dir.path());
        let switch = Arc::new(ArcSwap::from_pointee(ariadne_core::Switch::OffUntilRestart));
        let service = blocking(&["ads.example.com"], &[], &[], &[])
            .with_switch(Arc::clone(&switch))
            .with_query_log(telemetry.log.clone());
        let query = query_for(b"\x03ads\x07example\x03com\x00", RecordType::A);

        let message = answer_from(&service, &query).await;
        // No upstream is configured, so a name this build does not block resolves to the
        // ordinary answer for one nothing serves, rather than to the blocked address.
        assert_eq!(message.rcode(), Rcode::NXDOMAIN);

        // The control: the same service and the same name, with the switch on. Without this the
        // NXDOMAIN above proves only that something answered.
        switch.store(Arc::new(ariadne_core::Switch::On));
        let blocked = answer_from(&service, &query).await;
        assert_eq!(
            blocked.answers[0].rdata,
            RData::A([0, 0, 0, 0].into()),
            "the switch on blocks the same name the switch off let through"
        );

        // Newest first, so the second query's row comes back before the first's.
        let rows = wait_for_rows(&telemetry.store, 2);
        assert_eq!(rows[0].policy, state::telemetry::Policy::Applied);
        assert_eq!(rows[0].block_list.as_deref(), Some("ours"));
        // The rule as this server spells it, which is not the line the source held: a domain
        // rule covers the name and everything under it, so the row reads `*.ads.example.com`.
        assert_eq!(rows[0].block_rule.as_deref(), Some("*.ads.example.com"));
        assert_eq!(rows[1].policy, state::telemetry::Policy::Disabled);
        assert_eq!(rows[1].block_list, None);
        assert_eq!(rows[1].block_rule, None);
    }

    /// A timed disable expires by being read: the first query inside the deadline is not
    /// blocked, and the next one after it passes is blocked again with no further command and
    /// no timer anywhere.
    #[tokio::test]
    async fn a_timed_disable_expires_on_its_own() {
        let dir = tempfile::tempdir().unwrap();
        let telemetry = query_log(dir.path());
        let switch = Arc::new(ArcSwap::from_pointee(ariadne_core::Switch::OffUntil(
            std::time::Instant::now() + Duration::from_millis(300),
        )));
        let service = blocking(&["ads.example.com"], &[], &[], &[])
            .with_switch(Arc::clone(&switch))
            .with_query_log(telemetry.log.clone());
        let query = query_for(b"\x03ads\x07example\x03com\x00", RecordType::A);

        let before = answer_from(&service, &query).await;
        assert_eq!(before.rcode(), Rcode::NXDOMAIN, "still inside the deadline");
        // A read inside the deadline leaves the pointer alone, so the deadline is still there to
        // pass. Without this a switch that normalized eagerly would pass the rest of the test.
        assert!(matches!(**switch.load(), ariadne_core::Switch::OffUntil(_)));

        tokio::time::sleep(Duration::from_millis(400)).await;
        let after = answer_from(&service, &query).await;
        assert_eq!(
            after.answers[0].rdata,
            RData::A([0, 0, 0, 0].into()),
            "the deadline passed, so the block is back"
        );
        // The read past the deadline wrote the pointer back, which is the swap in
        // `switch_is_off`. Deleting that swap left this test passing on the answer alone, because
        // `is_off` computes the same result every time without it. Found by review.
        assert_eq!(
            **switch.load(),
            ariadne_core::Switch::On,
            "the expiring read normalized the pointer, so nothing re-derives the deadline"
        );

        // Newest first, so the second query's row comes back before the first's.
        let rows = wait_for_rows(&telemetry.store, 2);
        assert_eq!(rows[0].policy, state::telemetry::Policy::Applied);
        assert_eq!(rows[1].policy, state::telemetry::Policy::Disabled);
    }

    /// The switch is read once per query, before anything is awaited, the same guarantee
    /// `a_bypassed_clients_policy_survives_a_timeout` proves for bypass: a resolution that
    /// spends the whole deadline cannot lose the decision that blocking was off for this query.
    #[tokio::test]
    async fn the_switchs_decision_survives_a_timeout() {
        let dir = tempfile::tempdir().unwrap();
        let telemetry = query_log(dir.path());
        let socket = tokio::net::UdpSocket::bind(("127.0.0.1", 0)).await.unwrap();
        let dead = Upstream::udp([socket.local_addr().unwrap()]);
        let service = blocking(&["ads.example.com"], &[], &[], &[])
            .with_switch(Arc::new(ArcSwap::from_pointee(
                ariadne_core::Switch::OffUntilRestart,
            )))
            .with_upstreams(vec![dead])
            .with_deadline(Duration::from_millis(300))
            .with_query_log(telemetry.log.clone());

        let query = query_for(b"\x03ads\x07example\x03com\x00", RecordType::A);
        let mut out = Vec::new();
        let started = std::time::Instant::now();
        let outcome = service
            .handle(&query, context(Transport::Udp), &mut out)
            .await;
        let took = started.elapsed();
        assert_eq!(outcome, Response::Answered);
        assert_eq!(Message::parse(&out).unwrap().rcode(), Rcode::SERVFAIL);
        // The SERVFAIL came from the deadline rather than from anything answering, which is the
        // whole point: a SERVFAIL this query reached at once would prove nothing about a decision
        // surviving a timeout. Found by review.
        assert!(
            took >= Duration::from_millis(300),
            "the query returned in {took:?}, so nothing timed out"
        );

        let rows = wait_for_rows(&telemetry.store, 1);
        assert_eq!(rows[0].policy, state::telemetry::Policy::Disabled);
    }

    /// The canary domain and the two Private Relay names, in the wire form a query carries them.
    const CANARY: &[u8] = b"\x13use-application-dns\x03net\x00";
    const MASK: &[u8] = b"\x04mask\x06icloud\x03com\x00";
    const MASK_H2: &[u8] = b"\x07mask-h2\x06icloud\x03com\x00";

    /// How long a query that reaches the silent upstream waits before it fails.
    const DEAF: Duration = Duration::from_millis(300);

    /// A service with an upstream that reads every query and answers none, and [`DEAF`] to wait.
    ///
    /// It is what tells a built-in answer from an ordinary name. Without a forwarder every name
    /// this server does not hold is NXDOMAIN, which is the answer the canary gets too, so a test
    /// with no upstream proves nothing about which path answered. Here a name that goes upstream
    /// is SERVFAIL after the deadline, and a built-in answer is NXDOMAIN at once.
    ///
    /// A task owns the socket and reads into a bucket forever, which is the part Codex review
    /// fixed. The first version bound the port and dropped it on the way out. A send to a closed
    /// local port is refused at once, so every test passed without a query ever leaving and
    /// without the deadline ever elapsing, and the same port could be handed to something else.
    async fn with_dead_upstream(service: DnsService) -> DnsService {
        let socket = tokio::net::UdpSocket::bind(("127.0.0.1", 0)).await.unwrap();
        let address = socket.local_addr().unwrap();
        tokio::spawn(async move {
            let mut bucket = [0u8; 1232];
            while socket.recv_from(&mut bucket).await.is_ok() {}
        });
        service
            .with_upstreams(vec![Upstream::udp([address])])
            .with_deadline(DEAF)
    }

    /// The canary answers NXDOMAIN for every type, with nothing in it and no SOA.
    ///
    /// No SOA, so no resolver in between holds the refusal after the operator turns `canary` off
    /// (`09-bypass-prevention.md`). The lists hold an unrelated name, so the answer comes from the
    /// built-in table rather than from anything compiled.
    #[tokio::test]
    async fn the_canary_answers_nxdomain_for_every_type() {
        let service = with_dead_upstream(blocking(&["ads.example.com"], &[], &[], &[])).await;

        // `ANY` among them, because a client that sends it gets the same answer as one that asks
        // for a type. Codex review asked for it.
        for qtype in [
            RecordType::A,
            RecordType::AAAA,
            RecordType::TXT,
            RecordType::MX,
            RecordType::ANY,
        ] {
            let message = answer_from(&service, &query_for(CANARY, qtype)).await;
            assert_eq!(message.rcode(), Rcode::NXDOMAIN, "{qtype}");
            assert!(message.answers.is_empty(), "{qtype}");
            assert!(
                message.authorities.is_empty(),
                "a SOA would let a resolver hold the refusal: {qtype}"
            );
            assert!(
                !message.flags.authoritative(),
                "this server holds no zone for the canary: {qtype}"
            );
        }

        // The control, so the NXDOMAIN above is the table rather than the shape of every answer
        // here. An ordinary name spends the deadline on the upstream that never answers.
        let ordinary = answer_from(
            &service,
            &query_for(b"\x07example\x03com\x00", RecordType::A),
        )
        .await;
        assert_eq!(
            ordinary.rcode(),
            Rcode::SERVFAIL,
            "an ordinary name goes upstream, and this upstream never answers"
        );
    }

    /// The silent upstream is reached, and the deadline is what fails the query.
    ///
    /// The control every test below leans on, so it is proved once here rather than assumed. An
    /// ordinary name is SERVFAIL and it takes the deadline to get there, which is a query that
    /// left the process. The canary is NXDOMAIN and it takes almost none, which is a query that
    /// did not. Codex review asked for this: with the socket dropped, both answers were fast
    /// failures and every assertion below held for the wrong reason.
    #[tokio::test]
    async fn an_ordinary_name_spends_the_deadline_and_the_canary_does_not() {
        let service = with_dead_upstream(blocking(&[], &[], &[], &[])).await;

        let started = std::time::Instant::now();
        let ordinary = answer_from(
            &service,
            &query_for(b"\x07example\x03com\x00", RecordType::A),
        )
        .await;
        let upstream_took = started.elapsed();
        assert_eq!(ordinary.rcode(), Rcode::SERVFAIL);
        assert!(
            upstream_took >= DEAF,
            "the query failed in {upstream_took:?}, so it never waited on the upstream"
        );

        let started = std::time::Instant::now();
        let canary = answer_from(&service, &query_for(CANARY, RecordType::A)).await;
        let built_in_took = started.elapsed();
        assert_eq!(canary.rcode(), Rcode::NXDOMAIN);
        assert!(
            built_in_took < DEAF,
            "the canary took {built_in_took:?}, so it went upstream rather than to the table"
        );
    }

    /// An allow entry does not turn the canary off.
    ///
    /// The hole review found in the first draft. An allow entry is a rule about advertising, and
    /// this answer is about which resolver a browser uses, so a broad entry written for one must
    /// not decide the other (`09-bypass-prevention.md`).
    #[tokio::test]
    async fn an_allow_entry_does_not_reach_past_the_canary() {
        let service =
            with_dead_upstream(blocking(&[], &[], &["use-application-dns.net"], &[])).await;

        assert_eq!(
            answer_from(&service, &query_for(CANARY, RecordType::A))
                .await
                .rcode(),
            Rcode::NXDOMAIN,
            "an allow entry beat the canary"
        );
        // The control: the same entry list answers an ordinary name from upstream.
        assert_eq!(
            answer_from(
                &service,
                &query_for(b"\x07example\x03com\x00", RecordType::A)
            )
            .await
            .rcode(),
            Rcode::SERVFAIL
        );
    }

    /// Everything that stops filtering stops the canary too.
    ///
    /// Three ways for an operator to say "do not filter this", each its own service: the disable
    /// switch, a bypassed client, and a group with `blocking = false`. A server that filters
    /// nothing must not tell Firefox that it filters, and an operator running `ariadne blocking
    /// disable` to find out whether this server is the cause has to get a straight answer. Codex
    /// review found the first draft, which answered the canary through all three
    /// (`09-bypass-prevention.md`).
    #[tokio::test]
    async fn what_stops_filtering_stops_the_canary() {
        let query = query_for(CANARY, RecordType::A);

        let disabled = with_dead_upstream(blocking(&[], &[], &[], &[]).with_switch(Arc::new(
            ArcSwap::from_pointee(ariadne_core::Switch::OffUntilRestart),
        )))
        .await;
        assert_eq!(
            answer_from(&disabled, &query).await.rcode(),
            Rcode::SERVFAIL,
            "the disable switch left the canary answered"
        );

        let bypassed = with_dead_upstream(blocking(&[], &[], &[], &["192.0.2.1"])).await;
        assert_eq!(
            answer_as(&bypassed, &query, "192.0.2.1").await.rcode(),
            Rcode::SERVFAIL,
            "a bypassed client still got the canary answered"
        );
        // And the bypass is a subnet rather than the whole world: a client outside it still does.
        assert_eq!(
            answer_as(&bypassed, &query, "192.0.2.9").await.rcode(),
            Rcode::NXDOMAIN,
            "a client outside the bypass list lost the canary"
        );

        let open = with_dead_upstream(grouped(&[], &[], |_| {
            vec![Group {
                name: group("open"),
                blocking: false,
                ..Group::default()
            }]
        }))
        .await;
        assert_eq!(
            answer_as(&open, &query, "192.0.2.10").await.rcode(),
            Rcode::SERVFAIL,
            "a group with blocking off still got the canary answered"
        );
    }

    /// The row of a query the switch turned off says `disabled`, canary or not.
    ///
    /// The half of the reorder a rcode cannot show. A built-in answer ahead of the switch wrote
    /// `applied` while blocking was off, which is a log an operator cannot read. Found by Codex
    /// review, with ADR-032: the switch is the narrow form of a bypass of everything, and both
    /// have to mean the same thing.
    #[tokio::test]
    async fn the_switch_writes_disabled_for_the_canary_too() {
        let dir = tempfile::tempdir().unwrap();
        let telemetry = query_log(dir.path());
        let service = with_dead_upstream(
            blocking(&[], &[], &[], &[])
                .with_switch(Arc::new(ArcSwap::from_pointee(
                    ariadne_core::Switch::OffUntilRestart,
                )))
                .with_query_log(telemetry.log.clone()),
        )
        .await;

        answer_from(&service, &query_for(CANARY, RecordType::A)).await;

        let rows = wait_for_rows(&telemetry.store, 1);
        let row = rows.first().expect("one row");
        assert_eq!(row.policy, state::telemetry::Policy::Disabled);
        assert_eq!(row.block_origin, None, "nothing blocked this query");
    }

    /// `canary = false` on a group turns it off for that group and for no other.
    #[tokio::test]
    async fn a_group_can_turn_the_canary_off() {
        let service = with_dead_upstream(grouped(&[], &[], |_| {
            vec![
                Group {
                    name: group("firefox"),
                    canary: false,
                    ..Group::default()
                },
                Group {
                    name: group("strict"),
                    ..Group::default()
                },
            ]
        }))
        .await;
        let query = query_for(CANARY, RecordType::A);

        // `192.0.2.10` is in the first group of the list, and `192.0.2.11` in the second.
        assert_eq!(
            answer_as(&service, &query, "192.0.2.10").await.rcode(),
            Rcode::SERVFAIL,
            "the group turned the canary off, so the name goes upstream"
        );
        assert_eq!(
            answer_as(&service, &query, "192.0.2.11").await.rcode(),
            Rcode::NXDOMAIN,
            "one group's setting reached another group"
        );
        assert_eq!(
            answer_as(&service, &query, "198.51.100.1").await.rcode(),
            Rcode::NXDOMAIN,
            "a client in no group takes the default group's answer, which is on"
        );
    }

    /// Private Relay resolves until the operator asks for it to stop, and then both names stop.
    #[tokio::test]
    async fn private_relay_answers_only_where_the_operator_asked() {
        let allowed = with_dead_upstream(blocking(&[], &[], &[], &[])).await;
        for name in [MASK, MASK_H2] {
            assert_eq!(
                answer_from(&allowed, &query_for(name, RecordType::A))
                    .await
                    .rcode(),
                Rcode::SERVFAIL,
                "the default is allow, so the name goes upstream"
            );
        }

        let blocked = with_dead_upstream(grouped(&[], &[], |_| {
            vec![Group {
                name: group("strict"),
                private_relay_blocked: true,
                ..Group::default()
            }]
        }))
        .await;
        for name in [MASK, MASK_H2] {
            for qtype in [RecordType::A, RecordType::AAAA, RecordType::TXT] {
                let message = answer_as(&blocked, &query_for(name, qtype), "192.0.2.10").await;
                assert_eq!(message.rcode(), Rcode::NXDOMAIN, "{qtype}");
                assert!(message.answers.is_empty(), "{qtype}");
                assert!(message.authorities.is_empty(), "{qtype}");
            }
        }

        // The group that asked for it, and no other. The default group here left the setting alone.
        assert_eq!(
            answer_as(&blocked, &query_for(MASK, RecordType::A), "198.51.100.1")
                .await
                .rcode(),
            Rcode::SERVFAIL,
            "one group's private_relay reached a client in another group"
        );
    }

    /// The three names this server deliberately leaves alone, which is a test that nobody added a
    /// rule for them later (`09-bypass-prevention.md`).
    #[tokio::test]
    async fn the_names_this_server_leaves_alone() {
        let service = with_dead_upstream(blocking(&[], &[], &[], &[])).await;
        for name in [
            b"\x08resolver\x04arpa\x00".as_slice(),
            b"\x04_dns\x08resolver\x04arpa\x00".as_slice(),
            b"\x05_esni\x07example\x03com\x00".as_slice(),
        ] {
            let message = answer_from(&service, &query_for(name, RecordType::TXT)).await;
            assert_eq!(
                message.rcode(),
                Rcode::SERVFAIL,
                "the name went somewhere other than upstream"
            );
        }
    }

    /// A built-in row names the kind of answer and nothing else.
    ///
    /// No list, because no list holds the name. No rule, because nobody wrote one. That is what
    /// tells this row from a blocked one, and it is how "why did Firefox stop using DNS over
    /// HTTPS" has an answer in the log.
    #[tokio::test]
    async fn a_built_in_row_names_the_origin_and_no_rule() {
        let dir = tempfile::tempdir().unwrap();
        let telemetry = query_log(dir.path());
        let service = grouped(&[], &[], |_| {
            vec![Group {
                name: group("strict"),
                private_relay_blocked: true,
                ..Group::default()
            }]
        })
        .with_query_log(telemetry.log.clone());

        for name in [CANARY, MASK] {
            answer_as(&service, &query_for(name, RecordType::A), "192.0.2.10").await;
        }

        let rows = wait_for_rows(&telemetry.store, 2);
        // By the name asked for rather than by the origin, so a row that carried the other
        // origin fails here. Found by Codex review: the first version looked a row up by its
        // origin, which held with the two origins swapped.
        let found = |asked: &str| {
            rows.iter()
                .find(|row| row.name.as_deref() == Some(asked))
                .unwrap_or_else(|| panic!("no row for {asked}"))
        };
        for (asked, origin) in [
            ("use-application-dns.net.", state::telemetry::Origin::Canary),
            ("mask.icloud.com.", state::telemetry::Origin::PrivateRelay),
        ] {
            let row = found(asked);
            assert_eq!(row.block_origin, Some(origin), "{asked}");
            assert_eq!(row.source, state::telemetry::Source::Blocked, "{asked}");
            assert_eq!(row.block_list, None, "no list holds {asked}");
            assert_eq!(row.block_rule, None, "nobody wrote a rule for {asked}");
            assert_eq!(
                row.block_name, None,
                "the name asked for is the name matched: {asked}"
            );
            assert_eq!(row.chain, None, "no alias chain led here: {asked}");
            assert_eq!(
                row.policy,
                state::telemetry::Policy::Applied,
                "nothing bypassed or disabled this query: {asked}"
            );
        }
    }

    /// The counter labels of the two built-in answers cannot collide with a source id.
    ///
    /// The brackets are what keeps them apart, the same as `blocklist::telemetry::OWN_ENTRIES`. A
    /// source called `canary` would otherwise count under the canary's own label.
    #[test]
    fn a_built_in_label_is_not_a_source_id() {
        for kind in [BuiltIn::Canary, BuiltIn::PrivateRelay] {
            assert!(
                blocklist::SourceId::new(kind.label()).is_err(),
                "{} is a source id somebody can write",
                kind.label()
            );
        }
        // And apart from each other and from the other two bracketed labels, so no two kinds of
        // block share one line of the counter. Found by Codex review, which pointed out that the
        // refusal above holds even where both labels read the same.
        let labels = [
            BuiltIn::Canary.label(),
            BuiltIn::PrivateRelay.label(),
            blocklist::telemetry::OWN_ENTRIES,
            blocklist::telemetry::OWN_PATTERNS,
        ];
        for (at, label) in labels.iter().enumerate() {
            assert!(
                !labels[at + 1..].contains(label),
                "{label} labels two kinds of block"
            );
        }
    }

    /// Every built-in name parses, and it parses to the name it is meant to be.
    ///
    /// `built_in` compares a parsed const against the question, and a const that does not parse
    /// matches nothing at all. So a wrong length byte turns the feature off in silence rather
    /// than failing anywhere. That already happened once in this file, and Codex review asked
    /// for the test that catches it.
    #[test]
    fn every_built_in_name_parses_to_what_it_says() {
        for (wire, text) in [
            (CANARY, "use-application-dns.net."),
            (MASK, "mask.icloud.com."),
            (MASK_H2, "mask-h2.icloud.com."),
        ] {
            let (name, read) = Name::parse(wire, 0).expect("a built-in name that does not parse");
            assert_eq!(name.to_string(), text);
            assert_eq!(read, wire.len(), "a built-in name with bytes left over");
        }
    }

    /// A name in any mixture of cases is the same built-in name.
    ///
    /// `Name` folds ASCII case in its comparison, and this is the test that holds it to that for
    /// the path where it matters. A client that asks in capitals gets the same answer.
    #[tokio::test]
    async fn the_canary_in_capitals_is_the_canary() {
        let service = with_dead_upstream(blocking(&[], &[], &[], &[])).await;

        for wire in [
            b"\x13USE-APPLICATION-DNS\x03NET\x00".as_slice(),
            b"\x13Use-Application-Dns\x03Net\x00".as_slice(),
        ] {
            assert_eq!(
                answer_from(&service, &query_for(wire, RecordType::A))
                    .await
                    .rcode(),
                Rcode::NXDOMAIN,
                "a canary in capitals went upstream"
            );
        }
    }

    /// A malformed query never reaches the blocking test, and its row still reads `applied`:
    /// the value says nothing bypassed or disabled it, not that the test specifically ran.
    #[tokio::test]
    async fn a_malformed_querys_row_reads_applied() {
        let dir = tempfile::tempdir().unwrap();
        let telemetry = query_log(dir.path());
        let service = blocking(&[], &[], &[], &[]).with_query_log(telemetry.log.clone());

        // Say there are two questions, and append the same one again.
        let mut query = query_for(b"\x07example\x03com\x00", RecordType::A);
        query[4] = 0;
        query[5] = 2;
        let question = query[12..].to_vec();
        query.extend_from_slice(&question);

        let message = answer_from(&service, &query).await;
        assert_eq!(message.rcode(), Rcode::FORMERR);

        let rows = wait_for_rows(&telemetry.store, 1);
        assert_eq!(rows[0].policy, state::telemetry::Policy::Applied);
    }

    /// A query the policy ran for, and that no rule matched, has empty block columns for the
    /// same reason a bypassed one does, and `policy` is what tells the two apart.
    #[tokio::test]
    async fn an_unblocked_querys_row_reads_applied() {
        let dir = tempfile::tempdir().unwrap();
        let telemetry = query_log(dir.path());
        let service =
            blocking(&["ads.example.com"], &[], &[], &[]).with_query_log(telemetry.log.clone());

        answer_from(
            &service,
            &query_for(b"\x07example\x04test\x00", RecordType::A),
        )
        .await;

        let rows = wait_for_rows(&telemetry.store, 1);
        assert_eq!(rows[0].block_list, None);
        assert_eq!(rows[0].policy, state::telemetry::Policy::Applied);
    }

    /// Each of the four modes answers the way `04-blocking-responses.md` says.
    ///
    /// `Answer::blocked` is a pure function of its arguments, so this holds it to the per-type
    /// table directly rather than through the whole pipeline. A transfer is not in the table,
    /// because the policy step refuses one before the blocking test reads a list. The report
    /// is off throughout, because `the_txt_report_explains_the_block` is where that is tested,
    /// and this table is what a TXT question falls through to where it is.
    #[test]
    fn each_mode_answers_the_way_the_design_says() {
        let matched = Hit::Name(blocklist::Matched {
            origin: blocklist::Origin::Baseline,
            name: b"\x03ads\x07example\x03com",
            subtree: true,
        });
        let name = b"\x03ads\x07example\x03com\x00";

        // One answer, from one mode, for one type.
        let query_of =
            |name: &[u8], qtype: RecordType, mode: ariadne_core::Blocked| -> Answer<'static> {
                let query = query_for(name, qtype);
                let message = Message::parse(&query).expect("a query").into_owned();
                Answer::blocked(
                    &message.questions[0],
                    &matched,
                    false,
                    false,
                    mode,
                    BLOCKED_TTL,
                    Report {
                        on: false,
                        option: false,
                    },
                )
            };

        // Two types with no special case, standing in for "anything else".
        const OTHER_TYPES: [RecordType; 2] = [RecordType::MX, RecordType::TXT];

        // zero: the null address for A and AAAA, both for ANY, empty for anything else.
        let a = query_of(name, RecordType::A, ariadne_core::Blocked::Zero);
        assert_eq!(a.rcode, Rcode::NOERROR);
        assert_eq!(
            a.records[0].rdata,
            RData::A(std::net::Ipv4Addr::UNSPECIFIED)
        );
        let aaaa = query_of(name, RecordType::AAAA, ariadne_core::Blocked::Zero);
        assert_eq!(
            aaaa.records[0].rdata,
            RData::Aaaa(std::net::Ipv6Addr::UNSPECIFIED)
        );
        let any = query_of(name, RecordType::ANY, ariadne_core::Blocked::Zero);
        assert_eq!(
            any.records.iter().map(|r| &r.rdata).collect::<Vec<_>>(),
            vec![
                &RData::A(std::net::Ipv4Addr::UNSPECIFIED),
                &RData::Aaaa(std::net::Ipv6Addr::UNSPECIFIED)
            ],
            "ANY gets both null addresses"
        );
        for qtype in OTHER_TYPES {
            let answer = query_of(name, qtype, ariadne_core::Blocked::Zero);
            assert_eq!(answer.rcode, Rcode::NOERROR, "{qtype:?}");
            assert!(answer.records.is_empty(), "{qtype:?}");
        }

        // nodata: empty for every type, addresses included.
        for qtype in [RecordType::A, RecordType::AAAA, RecordType::ANY]
            .into_iter()
            .chain(OTHER_TYPES)
        {
            let answer = query_of(name, qtype, ariadne_core::Blocked::NoData);
            assert_eq!(answer.rcode, Rcode::NOERROR, "{qtype:?}");
            assert!(
                answer.records.is_empty(),
                "{qtype:?}: nodata answers nothing"
            );
        }

        // nxdomain: that response code for every type.
        for qtype in [RecordType::A, RecordType::AAAA, RecordType::ANY]
            .into_iter()
            .chain(OTHER_TYPES)
        {
            let answer = query_of(name, qtype, ariadne_core::Blocked::NxDomain);
            assert_eq!(answer.rcode, Rcode::NXDOMAIN, "{qtype:?}");
            assert!(answer.records.is_empty());
        }

        // address, v4 only: the other family gets an empty answer rather than a guess.
        let four = std::net::Ipv4Addr::new(10, 0, 0, 1);
        let a = query_of(name, RecordType::A, ariadne_core::Blocked::V4(four));
        assert_eq!(a.records[0].rdata, RData::A(four));
        let aaaa = query_of(name, RecordType::AAAA, ariadne_core::Blocked::V4(four));
        assert!(aaaa.records.is_empty(), "no AAAA address was configured");
        let any = query_of(name, RecordType::ANY, ariadne_core::Blocked::V4(four));
        assert_eq!(any.records.len(), 1, "only the configured family answers");
        assert_eq!(any.records[0].rdata, RData::A(four));

        // address, v6 only: the other family gets an empty answer rather than a guess.
        let six = std::net::Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 1);
        let a = query_of(name, RecordType::A, ariadne_core::Blocked::V6(six));
        assert!(a.records.is_empty(), "no A address was configured");
        let aaaa = query_of(name, RecordType::AAAA, ariadne_core::Blocked::V6(six));
        assert_eq!(aaaa.records[0].rdata, RData::Aaaa(six));
        let any = query_of(name, RecordType::ANY, ariadne_core::Blocked::V6(six));
        assert_eq!(any.records.len(), 1, "only the configured family answers");
        assert_eq!(any.records[0].rdata, RData::Aaaa(six));

        // address, both families.
        let both = ariadne_core::Blocked::Both(four, six);
        let a = query_of(name, RecordType::A, both);
        assert_eq!(a.records[0].rdata, RData::A(four));
        let aaaa = query_of(name, RecordType::AAAA, both);
        assert_eq!(aaaa.records[0].rdata, RData::Aaaa(six));
        let any = query_of(name, RecordType::ANY, both);
        assert_eq!(
            any.records.iter().map(|r| &r.rdata).collect::<Vec<_>>(),
            vec![&RData::A(four), &RData::Aaaa(six)]
        );
    }

    /// The TXT report explains a block, and it does so ahead of the mode below it.
    #[test]
    fn the_txt_report_explains_the_block() {
        let name = b"\x03ads\x07example\x03com\x00";
        let query_of = |matched: blocklist::Matched<'_>,
                        mode: ariadne_core::Blocked,
                        report: bool|
         -> Answer<'static> {
            let query = query_for(name, RecordType::TXT);
            let message = Message::parse(&query).expect("a query").into_owned();
            Answer::blocked(
                &message.questions[0],
                &Hit::Name(matched),
                false,
                false,
                mode,
                BLOCKED_TTL,
                Report {
                    on: report,
                    option: false,
                },
            )
        };
        let text_of = |answer: &Answer<'_>| -> String {
            let RData::Txt(txt) = &answer.records[0].rdata else {
                panic!("a TXT answer that is not TXT rdata");
            };
            let string = txt.strings().next().expect("one string");
            assert!(txt.strings().nth(1).is_none(), "a second string");
            String::from_utf8(string.to_vec()).expect("ascii")
        };

        let id = blocklist::SourceId::new("hagezi-pro").expect("an id");
        let matched = blocklist::Matched {
            origin: blocklist::Origin::Source(&id),
            name: b"\x03com\x07example\x03ads",
            subtree: false,
        };

        // On, the report explains the block for every mode, including the one that would
        // otherwise answer NXDOMAIN for every other type.
        for mode in [
            ariadne_core::Blocked::Zero,
            ariadne_core::Blocked::NoData,
            ariadne_core::Blocked::NxDomain,
            ariadne_core::Blocked::V4(std::net::Ipv4Addr::new(10, 0, 0, 1)),
        ] {
            let answer = query_of(matched, mode, true);
            assert_eq!(answer.rcode, Rcode::NOERROR, "{mode:?}");
            assert_eq!(
                text_of(&answer),
                "blocked by ariadne: list hagezi-pro, rule ads.example.com"
            );
        }

        // Off, a TXT question gets whatever the mode says for any other type: an empty answer
        // for `zero`, and NXDOMAIN for `nxdomain`.
        let off = query_of(matched, ariadne_core::Blocked::Zero, false);
        assert_eq!(off.rcode, Rcode::NOERROR);
        assert!(off.records.is_empty());
        let off = query_of(matched, ariadne_core::Blocked::NxDomain, false);
        assert_eq!(off.rcode, Rcode::NXDOMAIN);

        // The operator's own entries belong to no list, so the report says so rather than
        // naming one.
        let own = blocklist::Matched {
            origin: blocklist::Origin::Baseline,
            name: b"\x03net\x07example\x04mine",
            subtree: true,
        };
        let answer = query_of(own, ariadne_core::Blocked::Zero, true);
        assert_eq!(
            text_of(&answer),
            "blocked by ariadne: list (entries), rule *.mine.example.net"
        );

        // A rule too long for one 255 octet string is cut, and the string ends `...`. The name
        // is at the real wire limit: four labels summing to 254 bytes, one below what RFC 1035
        // section 3.1 allows once the root is added. The report is never split into a second
        // string, which `text_of` above already checked.
        let mut long = Vec::new();
        for len in [63u8, 63, 63, 61] {
            long.push(len);
            long.extend(std::iter::repeat_n(b'a', usize::from(len)));
        }
        let long_matched = blocklist::Matched {
            origin: blocklist::Origin::Source(&id),
            name: &long,
            subtree: false,
        };
        let answer = query_of(long_matched, ariadne_core::Blocked::Zero, true);
        let text = text_of(&answer);
        assert_eq!(text.len(), 255, "cut to the octet limit exactly");
        assert!(text.ends_with("..."), "{text}");

        // A label that is not valid UTF-8 decodes to one three byte replacement character per
        // byte (`String::from_utf8_lossy`). The cut has to land inside one of those rather than
        // between two, so the fixture is not safe by luck: the assertion below fails loudly if
        // it ever stops landing there.
        let short_id = blocklist::SourceId::new("hz").expect("an id");
        let mut invalid = Vec::new();
        for _ in 0..2 {
            invalid.push(63u8);
            invalid.extend(std::iter::repeat_n(0xFFu8, 63));
        }
        let invalid_matched = blocklist::Matched {
            origin: blocklist::Origin::Source(&short_id),
            name: &invalid,
            subtree: false,
        };
        let full = format!(
            "blocked by ariadne: list {}, rule {}",
            short_id.as_str(),
            invalid_matched.rule()
        );
        assert!(
            !full.is_char_boundary(255 - 3),
            "the fixture needs to land the cut inside a replacement character"
        );
        let answer = query_of(invalid_matched, ariadne_core::Blocked::Zero, true);
        let text = text_of(&answer);
        assert!(text.len() <= 255, "{}", text.len());
        assert!(text.ends_with("..."), "{text}");
    }

    /// The operator's own entries beat every list, in both directions.
    #[tokio::test]
    async fn the_operators_own_entries_win() {
        let service = blocking(
            &["ads.example.com"],
            &["mine.example.net"],
            &["good.ads.example.com"],
            &[],
        );

        // A name the operator blocked, which no list holds.
        let mine = answer_from(
            &service,
            &query_for(b"\x04mine\x07example\x03net\x00", RecordType::A),
        )
        .await;
        assert_eq!(mine.answers.len(), 1);
        assert_eq!(
            mine.answers[0].rdata,
            RData::A(std::net::Ipv4Addr::UNSPECIFIED)
        );

        // A name the operator allowed, under one a list blocks. It is not blocked, so it takes
        // the path any other name takes.
        let good = answer_from(
            &service,
            &query_for(b"\x04good\x03ads\x07example\x03com\x00", RecordType::A),
        )
        .await;
        assert_eq!(good.rcode(), Rcode::NXDOMAIN);
        assert!(good.answers.is_empty());
    }

    /// A set compiled under settings this revision does not name is not read. Without that, a
    /// request between a revision and the next pass answers by a policy nobody is running.
    #[tokio::test]
    async fn a_set_compiled_under_other_settings_is_not_read() {
        let service = blocking(&["ads.example.com"], &[], &[], &[]);
        // The same source id, and a fingerprint the revision does not name.
        let id = blocklist::SourceId::new("ours").expect("an id");
        service.reload(
            2,
            Settings {
                blocking: Blocking {
                    ttl: BLOCKED_TTL,
                    report: true,
                    bypass: Vec::new(),
                    entries: Arc::new(blocklist::Rules::empty()),
                },
                groups: Arc::new(Groups::new(
                    Group {
                        sources: vec![blocklist::SourceKey::new(
                            id,
                            blocklist::Checksum::new([9u8; 32]),
                        )],
                        ..Group::default()
                    },
                    Vec::new(),
                )),
                ..settings()
            },
        );

        let message = answer_from(
            &service,
            &query_for(b"\x03ads\x07example\x03com\x00", RecordType::A),
        )
        .await;
        assert_eq!(
            message.rcode(),
            Rcode::NXDOMAIN,
            "a set built for other settings answered a request"
        );
    }

    /// Two groups answer one name in two ways, in the same second, out of one revision.
    ///
    /// This is the exit criterion of phase 04 (`06-client-groups.md`): the group of the client
    /// that asked decides, and nothing else changed between the two queries.
    #[tokio::test]
    async fn two_groups_answer_one_name_differently() {
        let service = grouped(&["example.test"], &[], |key| {
            vec![
                Group {
                    name: group("kids"),
                    sources: vec![key],
                    ..Group::default()
                },
                // The same revision, and this group names no list.
                Group {
                    name: group("trusted"),
                    ..Group::default()
                },
            ]
        });
        let query = query_for(b"\x07example\x04test\x00", RecordType::A);

        let kids = answer_as(&service, &query, "192.0.2.10").await;
        assert_eq!(
            kids.answers[0].rdata,
            RData::A(std::net::Ipv4Addr::UNSPECIFIED),
            "the group that names the source was not blocked"
        );

        let trusted = answer_as(&service, &query, "192.0.2.11").await;
        assert_eq!(
            trusted.answers[0].rdata,
            RData::A(std::net::Ipv4Addr::new(192, 168, 1, 1)),
            "a group that names no source was blocked by another group's source"
        );
    }

    /// A group with `blocking = false` tests nothing: not its own entries, not the baseline
    /// entries, and not the source it names. The row reads `group-off` rather than `applied`,
    /// so a query log cannot look like a name nobody listed.
    #[tokio::test]
    async fn a_group_with_blocking_off_tests_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let telemetry = query_log(dir.path());
        let service = grouped(&["example.test"], &["example.test"], |key| {
            vec![Group {
                name: group("off"),
                sources: vec![key],
                blocking: false,
                entries: Arc::new(rules_of(&["example.test"], &[]).0),
                ..Group::default()
            }]
        })
        .with_query_log(telemetry.log.clone());

        let message = answer_as(
            &service,
            &query_for(b"\x07example\x04test\x00", RecordType::A),
            "192.0.2.10",
        )
        .await;
        assert_eq!(
            message.answers[0].rdata,
            RData::A(std::net::Ipv4Addr::new(192, 168, 1, 1)),
            "three rules blocked a name for a group that tests nothing"
        );

        let rows = wait_for_rows(&telemetry.store, 1);
        assert_eq!(rows[0].policy, state::telemetry::Policy::GroupOff);
        assert_eq!(
            rows[0].block_group, None,
            "nothing blocked the name, so no group owns the answer"
        );
    }

    /// A group's own allow entry cancels a baseline block entry, and the baseline still blocks
    /// a name the group says nothing about. The whole path, rather than `blocklist::decide`
    /// alone: the two tiers have to arrive in the right order.
    #[tokio::test]
    async fn a_groups_allow_entry_beats_a_baseline_block() {
        let service = grouped(&[], &["example.test", "ads.example.com"], |_| {
            vec![Group {
                name: group("trusted"),
                entries: Arc::new(rules_of(&[], &["example.test"]).0),
                ..Group::default()
            }]
        });

        let allowed = answer_as(
            &service,
            &query_for(b"\x07example\x04test\x00", RecordType::A),
            "192.0.2.10",
        )
        .await;
        assert_eq!(
            allowed.answers[0].rdata,
            RData::A(std::net::Ipv4Addr::new(192, 168, 1, 1)),
            "a baseline block beat the group's allow entry"
        );

        let blocked = answer_as(
            &service,
            &query_for(b"\x03ads\x07example\x03com\x00", RecordType::A),
            "192.0.2.10",
        )
        .await;
        assert_eq!(
            blocked.answers[0].rdata,
            RData::A(std::net::Ipv4Addr::UNSPECIFIED),
            "one allow entry turned the whole baseline tier off"
        );
    }

    /// Each group answers a blocked name with what that group asked for, rather than with the
    /// `blocking.toml` answer.
    #[tokio::test]
    async fn each_group_answers_a_block_its_own_way() {
        let service = grouped(&["example.test"], &[], |key| {
            vec![
                Group {
                    name: group("kids"),
                    sources: vec![key.clone()],
                    blocked: ariadne_core::Blocked::V4(std::net::Ipv4Addr::new(10, 0, 0, 1)),
                    ..Group::default()
                },
                Group {
                    name: group("guests"),
                    sources: vec![key],
                    blocked: ariadne_core::Blocked::NxDomain,
                    ..Group::default()
                },
            ]
        });
        let query = query_for(b"\x07example\x04test\x00", RecordType::A);

        let kids = answer_as(&service, &query, "192.0.2.10").await;
        assert_eq!(
            kids.answers[0].rdata,
            RData::A(std::net::Ipv4Addr::new(10, 0, 0, 1))
        );

        let guests = answer_as(&service, &query, "192.0.2.11").await;
        assert_eq!(guests.rcode(), Rcode::NXDOMAIN);
        assert!(guests.answers.is_empty());
    }

    /// A blocked row names the group that blocked, and names nothing once the operator turns
    /// client storage off. A group of one machine is that machine's name
    /// (`12-privacy-levels.md`).
    #[tokio::test]
    async fn a_blocked_row_names_the_group_until_clients_go_off() {
        let dir = tempfile::tempdir().unwrap();
        let telemetry = query_log(dir.path());
        let service = grouped(&["example.test"], &[], |key| {
            vec![Group {
                name: group("kids"),
                sources: vec![key],
                ..Group::default()
            }]
        })
        .with_query_log(telemetry.log.clone());
        let query = query_for(b"\x07example\x04test\x00", RecordType::A);

        answer_as(&service, &query, "192.0.2.10").await;
        let rows = wait_for_rows(&telemetry.store, 1);
        assert_eq!(rows[0].block_group.as_deref(), Some("kids"));

        // One field changed, so the group list and the client table are the ones that answered
        // the first query.
        service.reload(
            2,
            Settings {
                store_clients: false,
                ..settings_of(&service)
            },
        );
        answer_as(&service, &query, "192.0.2.10").await;

        // Counted rather than indexed, because the reader returns the newest row first.
        let rows = wait_for_rows(&telemetry.store, 2);
        assert!(
            rows.iter()
                .all(|row| row.source == state::telemetry::Source::Blocked),
            "the second query was not blocked"
        );
        assert_eq!(
            rows.iter().filter(|row| row.block_group.is_some()).count(),
            1,
            "the group names the machine the operator asked not to store"
        );
    }

    /// A pattern blocks a name no list holds, and the row says a pattern did it.
    #[tokio::test]
    async fn a_pattern_blocks_a_name_no_list_holds() {
        let dir = tempfile::tempdir().unwrap();
        let telemetry = query_log(dir.path());
        let kids = group("kids");
        let service = grouped(&[], &[], |_| {
            vec![Group {
                name: kids.clone(),
                patterns: patterns_of(&[rule(r"^ad[sv]\.", blocklist::Action::Block)], &kids),
                ..Group::default()
            }]
        })
        .with_query_log(telemetry.log.clone());

        let message = answer_as(
            &service,
            &query_for(b"\x03ads\x07example\x03com\x00", RecordType::A),
            "192.0.2.10",
        )
        .await;
        assert_eq!(
            message.answers[0].rdata,
            RData::A(std::net::Ipv4Addr::UNSPECIFIED),
            "the pattern did not block"
        );

        let rows = wait_for_rows(&telemetry.store, 1);
        assert_eq!(
            rows[0].block_origin,
            Some(state::telemetry::Origin::Regex),
            "the row does not say a pattern blocked it"
        );
        assert_eq!(rows[0].block_list, None, "a pattern belongs to no list");
        assert_eq!(
            rows[0].block_rule.as_deref(),
            Some(r"^ad[sv]\."),
            "the row carries the pattern as it was written"
        );
        assert_eq!(rows[0].block_group.as_deref(), Some("kids"));

        // Names off takes the pattern out and leaves the origin, the same as a name rule
        // (`12-privacy-levels.md`).
        service.reload(
            2,
            Settings {
                store_names: false,
                ..settings_of(&service)
            },
        );
        answer_as(
            &service,
            &query_for(b"\x03ads\x07example\x03com\x00", RecordType::A),
            "192.0.2.10",
        )
        .await;
        let rows = wait_for_rows(&telemetry.store, 2);
        assert_eq!(
            rows.iter().filter(|row| row.block_rule.is_some()).count(),
            1,
            "the pattern was stored for a query that asked not to store names"
        );
        assert!(
            rows.iter()
                .all(|row| row.block_origin == Some(state::telemetry::Origin::Regex)),
            "the origin is not a name, so it stays"
        );
    }

    /// An allow pattern cancels a block a list already found, because it is the last step of the
    /// allow half rather than of the block half (`07-regex-rules.md`).
    #[tokio::test]
    async fn an_allow_pattern_cancels_a_block_from_a_list() {
        let kids = group("kids");
        let service = grouped(&["example.test", "ads.example.com"], &[], |key| {
            vec![Group {
                name: kids.clone(),
                sources: vec![key],
                patterns: patterns_of(&[rule(r"^example\.test$", blocklist::Action::Allow)], &kids),
                ..Group::default()
            }]
        });

        let allowed = answer_as(
            &service,
            &query_for(b"\x07example\x04test\x00", RecordType::A),
            "192.0.2.10",
        )
        .await;
        assert_eq!(
            allowed.answers[0].rdata,
            RData::A(std::net::Ipv4Addr::new(192, 168, 1, 1)),
            "the list block beat the allow pattern"
        );

        // And the allow pattern is about one name, so the rest of the list still blocks.
        let blocked = answer_as(
            &service,
            &query_for(b"\x03ads\x07example\x03com\x00", RecordType::A),
            "192.0.2.10",
        )
        .await;
        assert_eq!(
            blocked.answers[0].rdata,
            RData::A(std::net::Ipv4Addr::UNSPECIFIED),
            "one allow pattern turned the source off"
        );
    }

    /// A rule that names query types is about those types and no others, `ANY` included.
    #[tokio::test]
    async fn a_pattern_that_names_types_leaves_another_type_alone() {
        let kids = group("kids");
        let service = grouped(&[], &[], |_| {
            let mut only = rule(r"^example\.test$", blocklist::Action::Block);
            only.qtype = Some(vec![RecordType::AAAA]);
            vec![Group {
                name: kids.clone(),
                patterns: patterns_of(&[only], &kids),
                ..Group::default()
            }]
        });
        // The name this server answers itself, so a query nothing blocks has an answer to read
        // rather than the NXDOMAIN of a server with no forwarder.
        let name = b"\x07example\x04test\x00";

        let six = answer_as(&service, &query_for(name, RecordType::AAAA), "192.0.2.10").await;
        assert_eq!(
            six.answers[0].rdata,
            RData::Aaaa(std::net::Ipv6Addr::UNSPECIFIED),
            "the type the rule names was not blocked"
        );

        let four = answer_as(&service, &query_for(name, RecordType::A), "192.0.2.10").await;
        assert_eq!(
            four.answers[0].rdata,
            RData::A(std::net::Ipv4Addr::new(192, 168, 1, 1)),
            "a rule for AAAA blocked an A query"
        );
    }

    /// An inverted rule blocks every name the pattern does not match, which is the walled garden
    /// `07-regex-rules.md` describes.
    #[tokio::test]
    async fn an_inverted_pattern_blocks_what_it_does_not_match() {
        let kids = group("kids");
        let service = grouped(&[], &[], |_| {
            let mut only = rule(r"^example\.test$", blocklist::Action::Block);
            only.invert = true;
            vec![Group {
                name: kids.clone(),
                patterns: patterns_of(&[only], &kids),
                ..Group::default()
            }]
        });

        // The garden holds the one name this server answers itself.
        let inside = answer_as(
            &service,
            &query_for(b"\x07example\x04test\x00", RecordType::A),
            "192.0.2.10",
        )
        .await;
        assert_eq!(
            inside.answers[0].rdata,
            RData::A(std::net::Ipv4Addr::new(192, 168, 1, 1)),
            "the one name the garden allows was blocked"
        );

        let outside = answer_as(
            &service,
            &query_for(b"\x03ads\x07example\x03com\x00", RecordType::A),
            "192.0.2.10",
        )
        .await;
        assert_eq!(
            outside.answers[0].rdata,
            RData::A(std::net::Ipv4Addr::UNSPECIFIED),
            "everything outside the garden is blocked"
        );
    }

    /// A rule with its own `mode` answers its way, and the group's answer is what a rule without
    /// one gets.
    #[tokio::test]
    async fn a_patterns_own_mode_beats_the_groups() {
        let kids = group("kids");
        let service = grouped(&[], &[], |_| {
            let mut own = rule(r"^ads\.", blocklist::Action::Block);
            own.mode = Some(ariadne_core::Blocked::NxDomain);
            vec![Group {
                name: kids.clone(),
                blocked: ariadne_core::Blocked::V4(std::net::Ipv4Addr::new(10, 0, 0, 1)),
                patterns: patterns_of(&[own, rule(r"^tracker\.", blocklist::Action::Block)], &kids),
                ..Group::default()
            }]
        });

        let own = answer_as(
            &service,
            &query_for(b"\x03ads\x07example\x03com\x00", RecordType::A),
            "192.0.2.10",
        )
        .await;
        assert_eq!(own.rcode(), Rcode::NXDOMAIN, "the rule's own mode was lost");
        assert!(own.answers.is_empty());

        let shared = answer_as(
            &service,
            &query_for(b"\x07tracker\x04test\x00", RecordType::A),
            "192.0.2.10",
        )
        .await;
        assert_eq!(
            shared.answers[0].rdata,
            RData::A(std::net::Ipv4Addr::new(10, 0, 0, 1)),
            "a rule with no mode of its own takes the group's"
        );
    }

    /// A dot inside a label is escaped, so a pattern that spells a dot cannot match across two
    /// labels.
    ///
    /// One label can hold a dot, and a name written without the escape reads as two labels.
    /// Without the escape, `ads.example` as one label and `ads` plus `example` as two produce one
    /// text, and one pattern then answers for both. The escape is `%2e`, because a pattern
    /// engine walks characters and can start a match after a backslash
    /// (`blocklist::escaped_text_of`, `07-regex-rules.md`).
    #[tokio::test]
    async fn a_dot_inside_a_label_does_not_match_across_labels() {
        let kids = group("kids");
        let service = grouped(&[], &[], |_| {
            vec![Group {
                name: kids.clone(),
                patterns: patterns_of(
                    &[rule(r"^ads\.example\.com$", blocklist::Action::Block)],
                    &kids,
                ),
                ..Group::default()
            }]
        });

        // Three labels, which is what the pattern is about.
        let three = answer_as(
            &service,
            &query_for(b"\x03ads\x07example\x03com\x00", RecordType::A),
            "192.0.2.10",
        )
        .await;
        assert_eq!(
            three.answers[0].rdata,
            RData::A(std::net::Ipv4Addr::UNSPECIFIED),
            "the name the pattern is about was not blocked"
        );

        // Two labels, the first holding a dot. A different name, so the pattern says nothing
        // about it, and this server holds no record for it either.
        let two = answer_as(
            &service,
            &query_for(b"\x0bads.example\x03com\x00", RecordType::A),
            "192.0.2.10",
        )
        .await;
        assert_eq!(
            two.rcode(),
            Rcode::NXDOMAIN,
            "a dot inside a label matched a pattern about a dot between labels"
        );
        assert!(two.answers.is_empty());
    }

    /// An allow pattern cancels a block the operator wrote in `blocking.toml`, the same as it
    /// cancels one a list holds.
    ///
    /// The baseline tier is the operator's own entries, and it is read before every source. An
    /// allow pattern is still the last step of the allow half, so it beats this too
    /// (`07-regex-rules.md`).
    #[tokio::test]
    async fn an_allow_pattern_cancels_a_baseline_block() {
        let kids = group("kids");
        let service = grouped(&[], &["example.test"], |_| {
            vec![Group {
                name: kids.clone(),
                patterns: patterns_of(&[rule(r"^example\.test$", blocklist::Action::Allow)], &kids),
                ..Group::default()
            }]
        });

        let allowed = answer_as(
            &service,
            &query_for(b"\x07example\x04test\x00", RecordType::A),
            "192.0.2.10",
        )
        .await;
        assert_eq!(
            allowed.answers[0].rdata,
            RData::A(std::net::Ipv4Addr::new(192, 168, 1, 1)),
            "the baseline block beat the allow pattern"
        );
    }

    /// A name rule that blocked keeps its own rule in the row, even where a block pattern
    /// matches the same name.
    ///
    /// The block patterns are the end of the block half, so they run only where nothing else
    /// blocked. A row that named the pattern would send an operator to `blocking.toml` for a
    /// block a list did (`07-regex-rules.md`).
    #[tokio::test]
    async fn a_name_rule_that_blocked_keeps_its_rule_over_a_pattern() {
        let dir = tempfile::tempdir().unwrap();
        let telemetry = query_log(dir.path());
        let kids = group("kids");
        let service = grouped(&["ads.example.com"], &[], |key| {
            vec![Group {
                name: kids.clone(),
                sources: vec![key],
                patterns: patterns_of(&[rule(r"^ads\.", blocklist::Action::Block)], &kids),
                ..Group::default()
            }]
        })
        .with_query_log(telemetry.log.clone());

        let message = answer_as(
            &service,
            &query_for(b"\x03ads\x07example\x03com\x00", RecordType::A),
            "192.0.2.10",
        )
        .await;
        assert_eq!(
            message.answers[0].rdata,
            RData::A(std::net::Ipv4Addr::UNSPECIFIED)
        );

        let rows = wait_for_rows(&telemetry.store, 1);
        assert_eq!(
            rows[0].block_origin,
            Some(state::telemetry::Origin::Source),
            "the pattern took a block the list made"
        );
        assert_eq!(rows[0].block_list.as_deref(), Some("strict"));
        assert_eq!(
            rows[0].block_rule.as_deref(),
            Some("*.ads.example.com"),
            "the row carries the pattern rather than the list rule"
        );
    }

    /// A source with global exceptions stops a block pattern, and a source whose exceptions are
    /// its own does not.
    ///
    /// The scope is what the difference is about. A global exception is an allow rule of the
    /// whole allow half, so it answers before any pattern runs. An exception scoped to its own
    /// source cancels a block of that source and says nothing about the operator's patterns
    /// (`06-client-groups.md`, `07-regex-rules.md`).
    #[tokio::test]
    async fn a_global_exception_stops_a_block_pattern_and_a_scoped_one_does_not() {
        let kids = group("kids");
        let of = |scope| {
            let kids = kids.clone();
            grouped_over(&[], &["example.test"], scope, &[], move |key| {
                vec![Group {
                    name: kids.clone(),
                    sources: vec![key],
                    patterns: patterns_of(
                        &[rule(r"^example\.test$", blocklist::Action::Block)],
                        &kids,
                    ),
                    ..Group::default()
                }]
            })
        };
        let query = query_for(b"\x07example\x04test\x00", RecordType::A);

        let global = answer_as(&of(blocklist::Exceptions::Global), &query, "192.0.2.10").await;
        assert_eq!(
            global.answers[0].rdata,
            RData::A(std::net::Ipv4Addr::new(192, 168, 1, 1)),
            "a global exception did not stop the pattern"
        );

        let scoped = answer_as(&of(blocklist::Exceptions::Source), &query, "192.0.2.10").await;
        assert_eq!(
            scoped.answers[0].rdata,
            RData::A(std::net::Ipv4Addr::UNSPECIFIED),
            "an exception of one source cancelled a rule the operator wrote"
        );
    }

    /// A pattern belongs to no list, so both places that name a source name the patterns
    /// instead: the counter's `source` label and the TXT report.
    #[tokio::test]
    async fn a_pattern_names_the_patterns_where_a_list_would_be_named() {
        let matched = rule(r"^ads\.", blocklist::Action::Block);
        let hit = Hit::Pattern(&matched);
        assert_eq!(hit.held_by(), blocklist::telemetry::OWN_PATTERNS);
        assert_eq!(hit.held_by(), "(regex)");
        assert_eq!(hit.list(), None, "a pattern named a list");
        assert_eq!(
            report_of(&hit),
            r"blocked by ariadne: list (regex), rule ^ads\."
        );

        // And off the wire, which is what a device reads.
        let kids = group("kids");
        let service = grouped(&[], &[], |_| {
            vec![Group {
                name: kids.clone(),
                patterns: patterns_of(std::slice::from_ref(&matched), &kids),
                ..Group::default()
            }]
        });
        let txt = answer_as(
            &service,
            &query_for(b"\x03ads\x07example\x03com\x00", RecordType::TXT),
            "192.0.2.10",
        )
        .await;
        let RData::Txt(report) = &txt.answers[0].rdata else {
            panic!("TXT rdata that is not TXT");
        };
        assert_eq!(
            report.strings().next().expect("one string"),
            br"blocked by ariadne: list (regex), rule ^ads\."
        );
    }

    /// A reload can add a pattern, move it to another group and take it away, and each query
    /// after it reads the revision that is running.
    ///
    /// The sets travel inside the group, so moving one is moving a field of a group. A test for
    /// it is a test that nothing outside the group list caches them (`07-regex-rules.md`).
    #[tokio::test]
    async fn a_reload_adds_moves_and_removes_a_pattern() {
        let kids = group("kids");
        let guests = group("guests");
        // Two groups and no rules at all, so the first pair of answers is the unblocked one.
        let service = grouped(&[], &[], |_| {
            vec![
                Group {
                    name: kids.clone(),
                    ..Group::default()
                },
                Group {
                    name: guests.clone(),
                    ..Group::default()
                },
            ]
        });
        let query = query_for(b"\x03ads\x07example\x03com\x00", RecordType::A);
        let blocked = |message: &Message<'_>| {
            message
                .answers
                .first()
                .is_some_and(|answer| answer.rdata == RData::A(std::net::Ipv4Addr::UNSPECIFIED))
        };

        // A pattern for one group at a time, in three revisions: nobody, then `kids`, then
        // `guests`, then nobody again.
        let revisions = [
            (1, None),
            (2, Some(&kids)),
            (3, Some(&guests)),
            (4, None::<&ariadne_core::GroupName>),
        ];
        for (revision, holder) in revisions {
            let running = settings_of(&service);
            let rest = [&kids, &guests]
                .map(|name| Group {
                    name: name.clone(),
                    patterns: match holder == Some(name) {
                        true => patterns_of(&[rule(r"^ads\.", blocklist::Action::Block)], name),
                        false => blocklist::GroupPatterns::default(),
                    },
                    ..Group::default()
                })
                .to_vec();
            service.reload(
                revision,
                Settings {
                    groups: Arc::new(Groups::new(Group::default(), rest)),
                    ..running
                },
            );

            let for_kids = answer_as(&service, &query, "192.0.2.10").await;
            let for_guests = answer_as(&service, &query, "192.0.2.11").await;
            assert_eq!(
                blocked(&for_kids),
                holder == Some(&kids),
                "revision {revision} answered kids wrongly"
            );
            assert_eq!(
                blocked(&for_guests),
                holder == Some(&guests),
                "revision {revision} answered guests wrongly"
            );
        }
    }

    /// A bypassed client and a group with blocking off reach no pattern, the same as they reach
    /// no list.
    #[tokio::test]
    async fn a_pattern_is_not_tested_for_a_bypass_or_a_group_that_is_off() {
        let dir = tempfile::tempdir().unwrap();
        let telemetry = query_log(dir.path());
        let kids = group("kids");
        let service = grouped(&[], &[], |_| {
            vec![Group {
                name: kids.clone(),
                blocking: false,
                patterns: patterns_of(&[rule(r"^example\.test$", blocklist::Action::Block)], &kids),
                ..Group::default()
            }]
        })
        .with_query_log(telemetry.log.clone());
        // The name this server answers itself, so a query the pattern never reached has an
        // answer to read.
        let query = query_for(b"\x07example\x04test\x00", RecordType::A);

        let off = answer_as(&service, &query, "192.0.2.10").await;
        assert_eq!(
            off.answers[0].rdata,
            RData::A(std::net::Ipv4Addr::new(192, 168, 1, 1)),
            "a group that tests nothing tested a pattern"
        );
        let rows = wait_for_rows(&telemetry.store, 1);
        assert_eq!(rows[0].policy, state::telemetry::Policy::GroupOff);

        // The same group with blocking on, and the client in `bypass` instead.
        let running = settings_of(&service);
        let groups = Groups::new(
            Group::default(),
            vec![Group {
                blocking: true,
                ..running
                    .groups
                    .at(ariadne_core::GroupId::at(1).unwrap())
                    .clone()
            }],
        );
        service.reload(
            2,
            Settings {
                blocking: Blocking {
                    bypass: vec![ariadne_core::IpNet::parse("192.0.2.10/32").expect("a subnet")],
                    ..running.blocking.clone()
                },
                groups: Arc::new(groups),
                ..running
            },
        );

        let bypassed = answer_as(&service, &query, "192.0.2.10").await;
        assert_eq!(
            bypassed.answers[0].rdata,
            RData::A(std::net::Ipv4Addr::new(192, 168, 1, 1)),
            "a bypassed client was blocked by a pattern"
        );
        let rows = wait_for_rows(&telemetry.store, 2);
        assert_eq!(
            rows.iter()
                .filter(|row| row.policy == state::telemetry::Policy::Bypassed)
                .count(),
            1
        );
    }

    /// A two-question message is a format error, and a blocked name in it changes nothing. A
    /// blocked answer to a message this server cannot answer is a protocol error dressed as
    /// policy.
    #[tokio::test]
    async fn a_two_question_message_is_still_a_format_error() {
        let service = blocking(&["ads.example.com"], &[], &[], &[]);
        let mut query = query_for(b"\x03ads\x07example\x03com\x00", RecordType::A);
        // Say there are two questions, and append the same one again.
        query[4] = 0;
        query[5] = 2;
        let question = query[12..].to_vec();
        query.extend_from_slice(&question);

        let message = answer_from(&service, &query).await;
        assert_eq!(message.rcode(), Rcode::FORMERR);
        assert!(message.answers.is_empty());
    }

    /// A blocked name never reaches an upstream, which is the privacy half of blocking: with the
    /// test after the cache, the first query for every blocked name still tells a stranger's
    /// resolver what somebody's television asks for.
    ///
    /// The upstream counts what it was asked, because a test that only reads the answer passes
    /// against a server that asks upstream and then throws the answer away. Found by review.
    #[tokio::test]
    async fn a_blocked_name_never_reaches_an_upstream() {
        let (upstream, asked) = counting_upstream([203, 0, 113, 9]).await;
        let service = blocking(&["ads.example.com"], &[], &[], &[]);
        service.reload(
            1,
            Settings {
                forwarding: Forwarding::to(vec![upstream]),
                ..settings_of(&service)
            },
        );

        let blocked = answer_from(
            &service,
            &query_for(b"\x03ads\x07example\x03com\x00", RecordType::A),
        )
        .await;
        assert_eq!(
            blocked.answers[0].rdata,
            RData::A(std::net::Ipv4Addr::UNSPECIFIED)
        );
        assert_eq!(
            asked.load(Ordering::Relaxed),
            0,
            "a blocked name was asked upstream"
        );

        // Every type, not the A question alone. An empty answer and a refusal are answers
        // this server made up too, so neither can be a question somebody else saw.
        for qtype in [
            RecordType::AAAA,
            RecordType::ANY,
            RecordType::MX,
            RecordType::AXFR,
            RecordType::IXFR,
        ] {
            answer_from(
                &service,
                &query_for(b"\x03ads\x07example\x03com\x00", qtype),
            )
            .await;
        }
        assert_eq!(
            asked.load(Ordering::Relaxed),
            0,
            "some type of question about a blocked name reached an upstream"
        );

        // And a name nobody blocked does reach it, so the counter is counting.
        answer_from(
            &service,
            &query_for(b"\x07example\x03com\x00", RecordType::A),
        )
        .await;
        assert_eq!(asked.load(Ordering::Relaxed), 1);
    }

    /// A name this server holds a record for is blocked before the record is read.
    ///
    /// The local zone is tested after blocking, so a rule wins over an answer this server
    /// owns. The test the placement needs is this one: with the order reversed, the local
    /// answer goes out and no rule is ever consulted. Found by review.
    #[tokio::test]
    async fn a_blocked_name_beats_this_server_own_zone() {
        // `example.test` is the name this build answers itself.
        let service = blocking(&["example.test"], &[], &[], &[]);
        let message = answer_from(
            &service,
            &query_for(b"\x07example\x04test\x00", RecordType::A),
        )
        .await;
        assert_eq!(
            message.answers[0].rdata,
            RData::A(std::net::Ipv4Addr::UNSPECIFIED),
            "the local zone answered a name a rule blocks"
        );
        assert!(
            !message.flags.authoritative(),
            "a blocked answer claims no zone, and the local answer does"
        );
    }

    /// A name already in the cache is blocked before the cache is read.
    ///
    /// The reverse of `the_cache_does_not_learn_a_block`: that one proves a block never
    /// enters the cache, and this one proves a cached answer never leaves it for a name a
    /// rule now blocks. With the test after the cache lookup, adding a list does nothing for
    /// every name the house asked for in the last hour. Found by review.
    #[tokio::test]
    async fn a_cached_answer_does_not_beat_a_rule() {
        let (upstream, asked) = counting_upstream([203, 0, 113, 9]).await;
        let service = blocking(&["ads.example.com"], &[], &[], &[]);
        let running = settings_of(&service);

        // First with nothing blocked, so the real answer lands in the cache.
        service.reload(
            1,
            Settings {
                forwarding: Forwarding::to(vec![upstream.clone()]),
                ..settings()
            },
        );
        let query = query_for(b"\x03ads\x07example\x03com\x00", RecordType::A);
        let real = answer_from(&service, &query).await;
        assert_eq!(real.answers[0].rdata, RData::A([203, 0, 113, 9].into()));
        assert_eq!(asked.load(Ordering::Relaxed), 1);

        // Then with the list, which is what an operator adding a source looks like.
        service.reload(
            2,
            Settings {
                forwarding: Forwarding::to(vec![upstream]),
                ..running
            },
        );
        let after = answer_from(&service, &query).await;
        assert_eq!(
            after.answers[0].rdata,
            RData::A(std::net::Ipv4Addr::UNSPECIFIED),
            "the cache answered a name a rule blocks"
        );
        assert_eq!(
            asked.load(Ordering::Relaxed),
            1,
            "the blocked query went out to an upstream"
        );
    }

    /// The cache learns nothing from a blocked answer, which is what keeps it policy-neutral
    /// (ADR-004). Asking as a blocked server and then as one with no lists must give the real
    /// answer rather than the block again.
    #[tokio::test]
    async fn the_cache_does_not_learn_a_block() {
        let upstream = fake_upstream([203, 0, 113, 9]).await;
        let service = blocking(&["ads.example.com"], &[], &[], &[]);
        service.reload(
            1,
            Settings {
                forwarding: Forwarding::to(vec![upstream.clone()]),
                ..settings_of(&service)
            },
        );

        let query = query_for(b"\x03ads\x07example\x03com\x00", RecordType::A);
        let blocked = answer_from(&service, &query).await;
        assert_eq!(
            blocked.answers[0].rdata,
            RData::A(std::net::Ipv4Addr::UNSPECIFIED),
            "the first answer was not the block"
        );

        // The same service with the lists taken away, which is what an allow entry or a
        // removed source looks like to the query path.
        service.reload(
            2,
            Settings {
                forwarding: Forwarding::to(vec![upstream]),
                ..settings()
            },
        );
        let after = answer_from(&service, &query).await;
        assert_eq!(
            after.answers[0].rdata,
            RData::A([203, 0, 113, 9].into()),
            "the cache answered with a block it had learned"
        );
    }

    /// The wire form of a name, which is what a query and [`Name::parse`] both take.
    ///
    /// The tests below write a chain of names, and a chain written as wire bytes is a chain
    /// nobody can read. A label with a dot inside it is not a fixture this file writes.
    fn wire_of(text: &str) -> Vec<u8> {
        let mut wire = Vec::new();
        for label in text.split('.').filter(|label| !label.is_empty()) {
            wire.push(u8::try_from(label.len()).expect("a short label"));
            wire.extend_from_slice(label.as_bytes());
        }
        wire.push(0);
        wire
    }

    /// A name from its text form.
    fn name_of(text: &str) -> Name<'static> {
        Name::parse(&wire_of(text), 0)
            .expect("a name this test wrote")
            .0
            .into_owned()
    }

    /// One alias record of an answer a test writes.
    fn alias(owner: &str, target: &str) -> Record<'static> {
        Record {
            name: name_of(owner),
            class: Class::IN,
            ttl: Ttl::new(300).expect("a lifetime this test wrote"),
            rdata: RData::Cname(name_of(target)),
        }
    }

    /// One address record of an answer a test writes.
    fn address_of(owner: &str, address: [u8; 4]) -> Record<'static> {
        Record {
            name: name_of(owner),
            class: Class::IN,
            ttl: Ttl::new(300).expect("a lifetime this test wrote"),
            rdata: RData::A(address.into()),
        }
    }

    /// A name of three full labels whose every byte prints as an escape, so its presentation form
    /// is near a thousand characters. `hop` makes each one different.
    fn escaping_name(hop: usize) -> Name<'static> {
        let mut wire = Vec::new();
        for label in 0..3u8 {
            wire.push(63);
            wire.push(u8::try_from(hop).unwrap_or(0));
            wire.extend(std::iter::repeat_n(label, 62));
        }
        wire.push(0);
        Name::parse(&wire, 0)
            .expect("a name this test wrote")
            .0
            .into_owned()
    }

    /// One DNAME record, whose payload this build reads as opaque bytes (RFC 3597). `dns_proto`
    /// carries the type number and no type of its own for the payload.
    fn dname_record(owner: &str, target: &str) -> Record<'static> {
        let wire = wire_of(target);
        Record {
            name: name_of(owner),
            class: Class::IN,
            ttl: Ttl::new(300).expect("a lifetime this test wrote"),
            rdata: RData::Unknown(
                dns_proto::UnknownRdata::new(RecordType::DNAME, &wire)
                    .expect("a payload this test wrote")
                    .into_owned(),
            ),
        }
    }

    /// A signature over the records of `covered` at `owner`. The scrub reads the covered type
    /// alone, so the other fields hold any value.
    fn signature_over(owner: &str, covered: RecordType) -> Record<'static> {
        let signature = dns_proto::Rrsig::new(
            covered,
            dns_proto::Algorithm::ECDSAP256SHA256,
            2,
            300,
            2,
            1,
            7,
            name_of(owner),
            vec![0xAA; 64],
        );
        Record {
            name: name_of(owner),
            class: Class::IN,
            ttl: Ttl::new(300).expect("a lifetime this test wrote"),
            rdata: RData::Rrsig(signature),
        }
    }

    /// A TXT record at `owner`, holding `text`.
    fn text_at(owner: &str, text: &str) -> Record<'static> {
        Record {
            name: name_of(owner),
            class: Class::IN,
            ttl: Ttl::new(300).expect("a lifetime this test wrote"),
            rdata: RData::Txt(
                TxtData::new(
                    &[
                        [u8::try_from(text.len()).expect("a short string")].as_slice(),
                        text.as_bytes(),
                    ]
                    .concat(),
                )
                .expect("a payload this test wrote")
                .into_owned(),
            ),
        }
    }

    /// A chain of `hops` aliases from `h0.example.com`, with an address at the end of it.
    fn long_chain(hops: usize) -> Vec<Record<'static>> {
        let mut records: Vec<Record<'static>> = (0..hops)
            .map(|hop| {
                alias(
                    &format!("h{hop}.example.com"),
                    &format!("h{}.example.com", hop + 1),
                )
            })
            .collect();
        records.push(address_of(
            &format!("h{hops}.example.com"),
            [203, 0, 113, 5],
        ));
        records
    }

    /// An upstream that answers every query with these records, and counts the asking.
    ///
    /// The records are given in the order they go into the answer section, so a test can
    /// shuffle a chain or put a record in one that no hop of the chain reaches.
    async fn answering_upstream(records: Vec<Record<'static>>) -> (Upstream, Arc<AtomicUsize>) {
        answering_upstream_after(Duration::ZERO, records).await
    }

    /// The same, holding each answer back for `delay`.
    ///
    /// The counter rises when the query arrives rather than when the answer goes out, so a test
    /// can wait for the query to be in flight and then change what the server holds.
    async fn answering_upstream_after(
        delay: Duration,
        records: Vec<Record<'static>>,
    ) -> (Upstream, Arc<AtomicUsize>) {
        let socket = tokio::net::UdpSocket::bind(("127.0.0.1", 0)).await.unwrap();
        let local = socket.local_addr().unwrap();
        let asked = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&asked);
        tokio::spawn(async move {
            let socket = Arc::new(socket);
            let mut buffer = vec![0u8; 4096];
            while let Ok((len, from)) = socket.recv_from(&mut buffer).await {
                counter.fetch_add(1, Ordering::Relaxed);
                let query = Message::parse(&buffer[..len]).unwrap().into_owned();
                let records = records.clone();
                let socket = Arc::clone(&socket);
                tokio::spawn(async move {
                    tokio::time::sleep(delay).await;
                    let mut reply = Message::response_to(&query, 4096).into_owned();
                    reply.answers = records;
                    let mut out = Vec::new();
                    reply.write(&mut out).unwrap();
                    let _ = socket.send_to(&out, from).await;
                });
            }
        });
        (Upstream::udp([local]), asked)
    }

    /// The one source key the cloaking tests use, so a swapped set answers the group's key.
    fn cloaking_key() -> blocklist::SourceKey {
        blocklist::SourceKey::new(
            blocklist::SourceId::new("ours").expect("an id"),
            blocklist::Checksum::new([19u8; 32]),
        )
    }

    /// That source, holding these names.
    fn cloaking_sources(block: &[&str], allow: &[&str]) -> Arc<blocklist::Sources> {
        let key = cloaking_key();
        let (rules, counts) = rules_of(block, allow);
        Arc::new(
            blocklist::Sources::empty().with(Arc::new(blocklist::Compiled {
                id: key.id,
                rules,
                scope: blocklist::Exceptions::Source,
                counts,
                inputs: key.inputs,
            })),
        )
    }

    /// The chain the design's own example uses, and the address it ends at.
    fn cloaked_chain() -> Vec<Record<'static>> {
        vec![
            alias("metrics.example.com", "cdn.example.net"),
            alias("cdn.example.net", "tracker.adtech.test"),
            address_of("tracker.adtech.test", [203, 0, 113, 5]),
        ]
    }

    /// A service that forwards to `upstream` and tests these names, with the second test on.
    ///
    /// One source holding `block` and `allow`, named by the default group, so every client is
    /// under it. A test that wants a setting changed reloads with one field of
    /// [`settings_of`] replaced (`08-cname-cloaking.md`).
    fn cloaking(block: &[&str], allow: &[&str], upstream: Upstream) -> DnsService {
        let held = Arc::new(ArcSwap::new(cloaking_sources(block, allow)));
        let service = service().with_sources(held);
        service.reload(
            1,
            Settings {
                forwarding: Forwarding::to(vec![upstream]),
                groups: Arc::new(Groups::new(
                    Group {
                        sources: vec![cloaking_key()],
                        ..Group::default()
                    },
                    Vec::new(),
                )),
                // The same zone every other test answers from, so a test can put a name this
                // server holds against a rule that blocks it (`10-local-zone-lite.md`).
                zones: zoned(),
                ..settings()
            },
        );
        service
    }

    /// A query for the name the design's example starts at.
    fn cloaked_query() -> Vec<u8> {
        query_for(&wire_of("metrics.example.com"), RecordType::A)
    }

    /// The name the client asked for is on no list, and the name its answer ends at is. The
    /// client gets the blocked answer, and the row names the target and the whole chain.
    #[tokio::test]
    async fn a_cloaked_name_is_blocked() {
        let dir = tempfile::tempdir().unwrap();
        let telemetry = query_log(dir.path());
        let (upstream, _) = answering_upstream(cloaked_chain()).await;
        let service =
            cloaking(&["tracker.adtech.test"], &[], upstream).with_query_log(telemetry.log.clone());

        let message = answer_from(&service, &cloaked_query()).await;

        assert_eq!(message.rcode(), Rcode::NOERROR);
        assert_eq!(
            message.answers[0].rdata,
            RData::A(std::net::Ipv4Addr::UNSPECIFIED),
            "the tracker behind the alias answered for itself"
        );
        let rows = wait_for_rows(&telemetry.store, 1);
        assert_eq!(rows[0].source, state::telemetry::Source::Blocked);
        assert_eq!(
            rows[0].block_name.as_deref(),
            Some("tracker.adtech.test."),
            "the row did not say which name in the chain matched"
        );
        assert_eq!(
            rows[0].chain.as_deref(),
            Some(r#"["metrics.example.com.","cdn.example.net.","tracker.adtech.test."]"#),
            "the chain is the walk, question's name first"
        );
    }

    /// A blocked name in an answer that no hop of the chain reaches is not tested. This is the
    /// case that reading the answer section in order gets wrong.
    #[tokio::test]
    async fn an_unrelated_record_in_the_answer_is_not_tested() {
        let (upstream, _) = answering_upstream(vec![
            alias("metrics.example.com", "cdn.example.net"),
            address_of("cdn.example.net", [203, 0, 113, 5]),
            // A record about a name the chain never reaches. An upstream sends what it likes.
            address_of("tracker.adtech.test", [203, 0, 113, 9]),
            // And a second chain, of a name nothing in this answer points at. Review asked for
            // this record: an alias of a blocked name reads like a hop, and it is not one.
            alias("other.example.com", "tracker.adtech.test"),
        ])
        .await;
        let service = cloaking(&["tracker.adtech.test"], &[], upstream);

        let message = answer_from(&service, &cloaked_query()).await;

        assert_eq!(message.rcode(), Rcode::NOERROR);
        assert_eq!(
            message.answers[0].rdata,
            RData::Cname(name_of("cdn.example.net")),
            "an answer was blocked for a name its chain does not reach"
        );
    }

    /// The walk follows CNAME owners, so the order of the records changes nothing.
    #[tokio::test]
    async fn the_walk_follows_owners_rather_than_the_answer_order() {
        let mut shuffled = cloaked_chain();
        shuffled.reverse();
        let (upstream, _) = answering_upstream(shuffled).await;
        let service = cloaking(&["tracker.adtech.test"], &[], upstream);

        let message = answer_from(&service, &cloaked_query()).await;

        assert_eq!(
            message.answers[0].rdata,
            RData::A(std::net::Ipv4Addr::UNSPECIFIED),
            "a chain written backwards was not walked"
        );
    }

    /// A hop whose case differs is the same hop. An upstream that wrote a target in capitals
    /// does not hide the rest of the chain, because a name comparison folds case (RFC 4343).
    #[tokio::test]
    async fn a_hop_written_in_capitals_is_still_walked() {
        let (upstream, _) = answering_upstream(vec![
            alias("metrics.example.com", "CDN.EXAMPLE.NET"),
            alias("cdn.example.net", "tracker.adtech.test"),
            address_of("tracker.adtech.test", [203, 0, 113, 5]),
        ])
        .await;
        let service = cloaking(&["tracker.adtech.test"], &[], upstream);

        let message = answer_from(&service, &cloaked_query()).await;

        assert_eq!(
            message.answers[0].rdata,
            RData::A(std::net::Ipv4Addr::UNSPECIFIED),
            "a capital letter in a target ended the walk"
        );
    }

    /// A name the first test blocks reports no chain, and its query never reaches an upstream.
    /// The empty chain column is how a reader tells the two tests apart.
    ///
    /// It does not count the reads of the name. Review was right that the first version of this
    /// comment claimed that, and a test at this level cannot see them.
    #[tokio::test]
    async fn a_name_the_first_test_blocks_reports_no_chain() {
        let dir = tempfile::tempdir().unwrap();
        let telemetry = query_log(dir.path());
        let (upstream, asked) = answering_upstream(cloaked_chain()).await;
        let service =
            cloaking(&["metrics.example.com"], &[], upstream).with_query_log(telemetry.log.clone());

        let message = answer_from(&service, &cloaked_query()).await;

        assert_eq!(
            message.answers[0].rdata,
            RData::A(std::net::Ipv4Addr::UNSPECIFIED)
        );
        assert_eq!(
            asked.load(Ordering::Relaxed),
            0,
            "a name the first test blocks never reaches an upstream"
        );
        let rows = wait_for_rows(&telemetry.store, 1);
        assert_eq!(rows[0].block_name, None, "the first test reported a target");
        assert_eq!(rows[0].chain, None, "the first test reported a chain");
    }

    /// Two blocked names in one chain, and the first one in chain order is the one reported.
    #[tokio::test]
    async fn the_first_blocked_target_is_the_one_reported() {
        let dir = tempfile::tempdir().unwrap();
        let telemetry = query_log(dir.path());
        let (upstream, _) = answering_upstream(cloaked_chain()).await;
        let service = cloaking(&["cdn.example.net", "tracker.adtech.test"], &[], upstream)
            .with_query_log(telemetry.log.clone());

        answer_from(&service, &cloaked_query()).await;

        let rows = wait_for_rows(&telemetry.store, 1);
        assert_eq!(
            rows[0].block_name.as_deref(),
            Some("cdn.example.net."),
            "the walk reported a later hop than the one that stopped it"
        );

        // The same two blocked names with the records written backwards. Chain order is the
        // walk's, so the answer is the same one. Review asked for the two halves together: a
        // shuffled answer with one blocked name cannot tell chain order from section order.
        let dir = tempfile::tempdir().unwrap();
        let telemetry = query_log(dir.path());
        let mut shuffled = cloaked_chain();
        shuffled.reverse();
        let (upstream, _) = answering_upstream(shuffled).await;
        let service = cloaking(&["cdn.example.net", "tracker.adtech.test"], &[], upstream)
            .with_query_log(telemetry.log.clone());

        answer_from(&service, &cloaked_query()).await;

        let rows = wait_for_rows(&telemetry.store, 1);
        assert_eq!(
            rows[0].block_name.as_deref(),
            Some("cdn.example.net."),
            "the order of the answer section decided which blocked name was reported"
        );
        assert_eq!(
            rows[0].chain.as_deref(),
            Some(r#"["metrics.example.com.","cdn.example.net.","tracker.adtech.test."]"#),
            "the chain is the whole walk, in the order the walk read it"
        );
    }

    /// An allow entry exempts the name it is about and nothing else. So an allowed name in the
    /// middle of a chain does not clear a blocked name after it, which is the laundering this
    /// refuses.
    #[tokio::test]
    async fn an_allowed_name_in_the_middle_does_not_clear_a_later_block() {
        let (upstream, _) = answering_upstream(cloaked_chain()).await;
        let service = cloaking(&["tracker.adtech.test"], &["cdn.example.net"], upstream);

        let message = answer_from(&service, &cloaked_query()).await;

        assert_eq!(
            message.answers[0].rdata,
            RData::A(std::net::Ipv4Addr::UNSPECIFIED),
            "an allowed hop carried the tracker behind it"
        );
    }

    /// An allow entry for the name that matched answers the query, because that is the name the
    /// entry is about.
    #[tokio::test]
    async fn an_allow_entry_for_the_final_target_answers_the_query() {
        let (upstream, _) = answering_upstream(cloaked_chain()).await;
        let service = cloaking(&["tracker.adtech.test"], &["tracker.adtech.test"], upstream);

        let message = answer_from(&service, &cloaked_query()).await;

        assert_eq!(message.rcode(), Rcode::NOERROR);
        assert_eq!(
            message.answers[0].rdata,
            RData::Cname(name_of("cdn.example.net")),
            "the allowed chain was blocked anyway"
        );
    }

    /// A chain of one hop past the bound is refused rather than walked further. The part past
    /// the bound is where a tracker hides from this test, so the answer fails closed.
    #[tokio::test]
    async fn a_chain_past_the_bound_is_refused() {
        // Hops zero to seventeen, so the walk takes sixteen targets and a seventeenth is there.
        let long = long_chain(17);
        let (upstream, _) = answering_upstream(long.clone()).await;
        let service = cloaking(&["nothing.example.com"], &[], upstream);
        let query = query_for(&wire_of("h0.example.com"), RecordType::A);

        let message = answer_from(&service, &query).await;

        assert_eq!(
            message.rcode(),
            Rcode::SERVFAIL,
            "a chain longer than the walk was sent with a name nobody tested in it"
        );

        // The bound itself is answered: sixteen targets and no seventeenth hop.
        let mut inside = long;
        inside.truncate(16);
        inside.push(address_of("h16.example.com", [203, 0, 113, 5]));
        let (upstream, _) = answering_upstream(inside).await;
        let service = cloaking(&["nothing.example.com"], &[], upstream);

        let message = answer_from(&service, &query).await;

        assert_eq!(
            message.rcode(),
            Rcode::NOERROR,
            "a chain the walk covers whole was refused"
        );
    }

    /// An answer with no alias in it is sent as it is, which is nearly every answer. The walk
    /// ends at the first hop.
    ///
    /// What it costs is not measured here. The claim that the walk allocates nothing belongs to
    /// the code and to `benchmarks.md`, and review was right that this test cannot see an
    /// allocation.
    #[tokio::test]
    async fn an_answer_with_no_alias_is_sent_as_it_is() {
        let (upstream, _) =
            answering_upstream(vec![address_of("metrics.example.com", [203, 0, 113, 5])]).await;
        let service = cloaking(&["tracker.adtech.test"], &[], upstream);

        let message = answer_from(&service, &cloaked_query()).await;

        assert_eq!(message.answers.len(), 1);
        assert_eq!(message.answers[0].rdata, RData::A([203, 0, 113, 5].into()));
    }

    /// The cache holds the real answer, not the decision (ADR-004). A group with no source
    /// reads the chain the upstream sent, and the upstream is asked once.
    #[tokio::test]
    async fn the_cache_holds_the_real_answer_behind_a_block() {
        let (upstream, asked) = answering_upstream(cloaked_chain()).await;
        let service = cloaking(&["tracker.adtech.test"], &[], upstream.clone());

        let blocked = answer_from(&service, &cloaked_query()).await;
        assert_eq!(
            blocked.answers[0].rdata,
            RData::A(std::net::Ipv4Addr::UNSPECIFIED),
            "the first answer was not the block"
        );

        // The same service with no list at all, which is what another group looks like to the
        // query path.
        service.reload(
            2,
            Settings {
                forwarding: Forwarding::to(vec![upstream]),
                ..settings()
            },
        );
        let after = answer_from(&service, &cloaked_query()).await;

        assert_eq!(
            after.answers[0].rdata,
            RData::Cname(name_of("cdn.example.net")),
            "the cache answered with a block it had learned"
        );
        assert_eq!(
            asked.load(Ordering::Relaxed),
            1,
            "the second query went out to an upstream"
        );
    }

    /// `cname_blocking = false` sends the answer through, and a policy change takes effect on
    /// the next query rather than at the next expiry.
    #[tokio::test]
    async fn turning_the_second_test_on_takes_effect_on_the_next_query() {
        let dir = tempfile::tempdir().unwrap();
        let telemetry = query_log(dir.path());
        let (upstream, asked) = answering_upstream(cloaked_chain()).await;
        let service =
            cloaking(&["tracker.adtech.test"], &[], upstream).with_query_log(telemetry.log.clone());
        let running = settings_of(&service);
        service.reload(
            1,
            Settings {
                groups: Arc::new(Groups::new(
                    Group {
                        cname_blocking: false,
                        ..running.groups.at(ariadne_core::GroupId::DEFAULT).clone()
                    },
                    Vec::new(),
                )),
                ..running.clone()
            },
        );

        let through = answer_from(&service, &cloaked_query()).await;
        assert_eq!(
            through.answers[0].rdata,
            RData::Cname(name_of("cdn.example.net")),
            "the second test ran with the setting off"
        );
        let rows = wait_for_rows(&telemetry.store, 1);
        assert_eq!(
            rows[0].source,
            state::telemetry::Source::Forwarded,
            "a row said blocked with the setting off"
        );

        // One field changed, and the answer the cache holds is the same one.
        service.reload(2, running);
        let after = answer_from(&service, &cloaked_query()).await;

        assert_eq!(
            after.answers[0].rdata,
            RData::A(std::net::Ipv4Addr::UNSPECIFIED),
            "the setting took effect at the next expiry rather than the next query"
        );
        assert_eq!(
            asked.load(Ordering::Relaxed),
            1,
            "the second query went out to an upstream"
        );
    }

    /// A DNAME with no CNAME beside it is refused. It is a permitted answer (RFC 6672 section
    /// 5.3.1), a client that knows the type follows it, and this build reads the payload as
    /// opaque bytes. So the name it leads to is a name no rule was read against.
    ///
    /// Review corrected this twice. The first version called a tracker behind a DNAME invisible
    /// here. The second sent the answer through, on the claim that a bare DNAME leads a client
    /// nowhere, which is not true.
    #[tokio::test]
    async fn a_dname_with_no_alias_beside_it_is_refused() {
        // The DNAME and nothing else, which is the answer this is about. The first version added
        // an address for the rewritten name, which no server sends and which made the test a
        // test of another answer. Found by review.
        let (upstream, _) =
            answering_upstream(vec![dname_record("example.com", "tracker.adtech.test")]).await;
        let service = cloaking(&["tracker.adtech.test"], &[], upstream);

        let message = answer_from(&service, &cloaked_query()).await;

        assert_eq!(
            message.rcode(),
            Rcode::SERVFAIL,
            "an answer rewritten by a DNAME this server cannot follow was sent"
        );
    }

    /// A DNAME of a name the question is not under changes nothing. Only a rewrite of the name
    /// the walk stopped at leaves a target untested, and a DNAME never rewrites its own owner
    /// (RFC 6672 section 2.3).
    #[tokio::test]
    async fn a_dname_that_does_not_cover_the_question_is_answered() {
        let (upstream, _) = answering_upstream(vec![
            dname_record("other.example", "adtech.test"),
            dname_record("metrics.example.com", "adtech.test"),
            address_of("metrics.example.com", [203, 0, 113, 5]),
        ])
        .await;
        let service = cloaking(&["tracker.adtech.test"], &[], upstream);

        let message = answer_from(&service, &cloaked_query()).await;

        assert_eq!(
            message.rcode(),
            Rcode::NOERROR,
            "an answer was refused for a DNAME that rewrites no name in it"
        );
    }

    /// A server that answers from a DNAME sends the CNAME it synthesized beside it (RFC 6672
    /// section 3.1). That CNAME is a hop like any other, so the target behind the DNAME is tested.
    #[tokio::test]
    async fn the_alias_a_dname_answer_carries_is_walked() {
        let (upstream, _) = answering_upstream(vec![
            dname_record("example.com", "adtech.test"),
            // What a conforming server puts beside the DNAME, and what the client follows.
            alias("metrics.example.com", "metrics.adtech.test"),
            address_of("metrics.adtech.test", [203, 0, 113, 5]),
        ])
        .await;
        let service = cloaking(&["metrics.adtech.test"], &[], upstream);

        let message = answer_from(&service, &cloaked_query()).await;

        assert_eq!(
            message.answers[0].rdata,
            RData::A(std::net::Ipv4Addr::UNSPECIFIED),
            "the target of the synthesized alias was not tested"
        );
    }

    /// The same conforming answer with nothing blocked reaches the client.
    ///
    /// The test above blocks its target, so it returns before the DNAME test runs and passes even
    /// where a conforming answer is refused. The walk follows the synthesized CNAME and stops at a
    /// name the DNAME owner does not cover, so there is nothing left to refuse. Found by review.
    #[tokio::test]
    async fn a_dname_with_the_alias_beside_it_is_answered() {
        let (upstream, _) = answering_upstream(vec![
            dname_record("example.com", "adtech.test"),
            alias("metrics.example.com", "metrics.adtech.test"),
            address_of("metrics.adtech.test", [203, 0, 113, 5]),
        ])
        .await;
        let service = cloaking(&["tracker.adtech.test"], &[], upstream);

        let message = answer_from(&service, &cloaked_query()).await;

        assert_eq!(
            message.rcode(),
            Rcode::NOERROR,
            "a DNAME answer carrying the alias it synthesized was refused"
        );
        // The DNAME stays with the alias it synthesized, because `without_volunteered` reads its
        // payload and finds that this answer carries the rewrite the DNAME implies.
        assert_eq!(
            message.answers.len(),
            3,
            "the answer reached the client with a record missing"
        );
    }

    /// Two aliases of one name are refused. Which one a client follows depends on the order of
    /// the answer section, so a harmless target above a blocked one would carry the blocked one
    /// past this test.
    #[tokio::test]
    async fn two_aliases_of_one_name_are_refused() {
        let (upstream, _) = answering_upstream(vec![
            alias("metrics.example.com", "safe.example.net"),
            alias("metrics.example.com", "tracker.adtech.test"),
            address_of("safe.example.net", [203, 0, 113, 5]),
            address_of("tracker.adtech.test", [203, 0, 113, 9]),
        ])
        .await;
        let service = cloaking(&["tracker.adtech.test"], &[], upstream);

        let message = answer_from(&service, &cloaked_query()).await;

        assert_eq!(
            message.rcode(),
            Rcode::SERVFAIL,
            "an answer with two chains was sent, and the order decided which one"
        );

        // The same answer with one of the two aliases taken out, which the upstream and this
        // server both answer. Without it a SERVFAIL from anything else would pass this test.
        // Found by review.
        let (upstream, _) = answering_upstream(vec![
            alias("metrics.example.com", "safe.example.net"),
            address_of("safe.example.net", [203, 0, 113, 5]),
        ])
        .await;
        let service = cloaking(&["tracker.adtech.test"], &[], upstream);

        let one = answer_from(&service, &cloaked_query()).await;

        assert_eq!(
            one.rcode(),
            Rcode::NOERROR,
            "one alias was refused too, so the test above proves nothing"
        );
    }

    /// The same alias written twice is one alias. It has one next hop, so the walk goes on rather
    /// than refusing the answer.
    #[tokio::test]
    async fn the_same_alias_written_twice_is_walked() {
        let mut twice = cloaked_chain();
        twice.insert(0, alias("metrics.example.com", "cdn.example.net"));
        let (upstream, _) = answering_upstream(twice).await;
        let service = cloaking(&["tracker.adtech.test"], &[], upstream);

        let message = answer_from(&service, &cloaked_query()).await;

        assert_eq!(
            message.answers[0].rdata,
            RData::A(std::net::Ipv4Addr::UNSPECIFIED),
            "a duplicated alias was read as two chains"
        );
    }

    /// A group with no rule that can block refuses nothing, whatever shape an answer arrives in.
    /// A fresh install blocks nothing, and a long chain has to reach the client. Found by review.
    #[tokio::test]
    async fn a_long_chain_is_not_refused_where_the_group_blocks_nothing() {
        let (upstream, _) = answering_upstream(long_chain(17)).await;
        let service = cloaking(&[], &[], upstream.clone());
        // Every way to hold a rule empty, which is what a fresh install looks like. The group of
        // `cloaking` names a source, and a source with no rule in it is still a source.
        service.reload(
            2,
            Settings {
                forwarding: Forwarding::to(vec![upstream]),
                ..settings()
            },
        );
        let query = query_for(&wire_of("h0.example.com"), RecordType::A);

        let message = answer_from(&service, &query).await;

        assert_eq!(
            message.rcode(),
            Rcode::NOERROR,
            "a server that blocks nothing refused an answer for hiding something"
        );
    }

    /// A query for a CNAME is answered rather than chased. Such a query asks for the alias record
    /// itself, so RFC 1034 section 4.3.2 forbids following the chain it starts. `resolver::assemble`
    /// reads the same rule, and review found this test breaking it.
    #[tokio::test]
    async fn a_cname_query_is_answered_rather_than_chased() {
        let (upstream, _) = answering_upstream(cloaked_chain()).await;
        let service = cloaking(&["tracker.adtech.test"], &[], upstream);
        let query = query_for(&wire_of("metrics.example.com"), RecordType::CNAME);

        let message = answer_from(&service, &query).await;

        assert_eq!(
            message.answers[0].rdata,
            RData::Cname(name_of("cdn.example.net")),
            "a query for the alias was answered with a block from behind it"
        );
    }

    /// The longest name there is fits the query log column that holds one name.
    ///
    /// `state` cannot read `dns_proto`, so the crate that reads both holds the two numbers
    /// together, the same as the pattern bound does above. A cut name is a row that names another
    /// name, and a cut inside an escape names a third one (`08-cname-cloaking.md`). Found by
    /// review, which found the bound held against a name five characters short of the longest.
    #[test]
    fn the_longest_name_fits_the_column_that_holds_one() {
        // Four labels of 63, 63, 63 and 61 zero bytes. With a length byte each and the root, that
        // is the 255 bytes a name gets. A zero byte writes as four characters, so the text is
        // 250 times four, plus the dot after each label.
        let mut wire = Vec::new();
        for label in [63usize, 63, 63, 61] {
            wire.push(u8::try_from(label).expect("a short label"));
            wire.resize(wire.len() + label, 0);
        }
        wire.push(0);
        assert_eq!(wire.len(), 255, "the longest a name is on the wire");

        let text = Name::parse(&wire, 0)
            .expect("a name this test wrote")
            .0
            .to_string();

        assert_eq!(text.len(), 1004, "the longest a name prints");
        assert!(
            text.len() <= state::telemetry::MAX_NAME_TEXT,
            "the query log cuts the longest name"
        );
    }

    /// A rule that cannot block is not a reason to refuse. Each shape here holds rules, and none
    /// of them can block this query, so an answer no rule would test is sent as it arrived.
    ///
    /// Review found the first version of the test, which read whether a container was empty.
    /// Allow-only rules, a named source the server does not hold, a held source of exceptions only
    /// and a block pattern for another query type are all full containers that block nothing. The
    /// second round found the third shape named in the design and missing from here.
    #[tokio::test]
    async fn a_rule_that_cannot_block_leaves_an_answer_alone() {
        // Two aliases of one name, which a group that can block refuses.
        let (upstream, _) = answering_upstream(vec![
            alias("metrics.example.com", "safe.example.net"),
            alias("metrics.example.com", "tracker.adtech.test"),
            address_of("safe.example.net", [203, 0, 113, 5]),
        ])
        .await;
        let name = Group::default().name;
        let mut other_type = rule(r"^tracker\.adtech\.test$", blocklist::Action::Block);
        other_type.qtype = Some(vec![RecordType::AAAA]);
        let shapes = [
            (
                "a group whose own entries hold an exception and no block",
                Group {
                    entries: Arc::new(rules_of(&[], &["safe.example.net"]).0),
                    ..Group::default()
                },
                Blocking::default(),
                Arc::new(blocklist::Sources::empty()),
            ),
            (
                "a group naming a source this server does not hold",
                Group {
                    sources: vec![cloaking_key()],
                    ..Group::default()
                },
                Blocking::default(),
                Arc::new(blocklist::Sources::empty()),
            ),
            (
                // A list of exceptions, which is a compiled set this server holds and reads and
                // which blocks nothing. The design names this shape, and the first version of
                // this test left it out. Found by review.
                "a held source whose compiled set holds exceptions only",
                Group {
                    sources: vec![cloaking_key()],
                    ..Group::default()
                },
                Blocking::default(),
                cloaking_sources(&[], &["safe.example.net"]),
            ),
            (
                "a block pattern for a query type this query is not",
                Group {
                    patterns: patterns_of(&[other_type], &name),
                    ..Group::default()
                },
                Blocking::default(),
                Arc::new(blocklist::Sources::empty()),
            ),
            (
                "baseline entries that hold an exception and no block",
                Group::default(),
                Blocking {
                    entries: Arc::new(rules_of(&[], &["safe.example.net"]).0),
                    ..Blocking::default()
                },
                Arc::new(blocklist::Sources::empty()),
            ),
        ];

        for (shape, group, blocking, sources) in shapes {
            // The sets this shape holds, which is nothing for every shape but the one about a
            // source. A shape naming a key an empty map does not hold is a source no query reads.
            let service = service().with_sources(Arc::new(ArcSwap::new(sources)));
            service.reload(
                1,
                Settings {
                    forwarding: Forwarding::to(vec![upstream.clone()]),
                    blocking,
                    groups: Arc::new(Groups::new(group, Vec::new())),
                    ..settings()
                },
            );

            let message = answer_from(&service, &cloaked_query()).await;

            assert_eq!(
                message.rcode(),
                Rcode::NOERROR,
                "{shape} refused an answer it would never have blocked"
            );
        }

        // The same answer to a group that can block, which is the refusal the shapes above skip.
        let service = cloaking(&["tracker.adtech.test"], &[], upstream);

        let refused = answer_from(&service, &cloaked_query()).await;

        assert_eq!(
            refused.rcode(),
            Rcode::SERVFAIL,
            "nothing refuses this answer, so the shapes above prove nothing"
        );
    }

    /// Two groups over one cached answer. The group with the second test on gets the block, and
    /// the group with it off gets what the upstream sent, out of the same cache entry. The cache
    /// holds the answer rather than the decision (ADR-004), so the setting is free to be per
    /// group (`08-cname-cloaking.md`).
    #[tokio::test]
    async fn one_cached_answer_serves_a_group_with_the_test_off_and_one_with_it_on() {
        let (upstream, asked) = answering_upstream(cloaked_chain()).await;
        let service = cloaking(&["tracker.adtech.test"], &[], upstream);
        let running = settings_of(&service);
        let strict = running.groups.at(ariadne_core::GroupId::DEFAULT).clone();

        // One named client in a second group, which holds the same source with the test off.
        let mut clients = ariadne_core::Clients::default();
        let client = clients
            .add(
                ClientName::new("loose").expect("a name this test wrote"),
                ariadne_core::GroupId::at(1).expect("a group list of one"),
            )
            .expect("a small table");
        clients
            .claim_address(std::net::IpAddr::from([192, 0, 2, 11]), client)
            .expect("one address once");
        service.reload(
            2,
            Settings {
                clients: Arc::new(clients),
                groups: Arc::new(Groups::new(
                    strict.clone(),
                    vec![Group {
                        name: group("loose"),
                        cname_blocking: false,
                        ..strict
                    }],
                )),
                ..running
            },
        );

        let blocked = answer_as(&service, &cloaked_query(), "192.0.2.9").await;
        let through = answer_as(&service, &cloaked_query(), "192.0.2.11").await;

        assert_eq!(
            blocked.answers[0].rdata,
            RData::A(std::net::Ipv4Addr::UNSPECIFIED),
            "the group with the test on was not given the block"
        );
        assert_eq!(
            through.answers[0].rdata,
            RData::Cname(name_of("cdn.example.net")),
            "the group with the test off was given the block of another group"
        );
        assert_eq!(
            asked.load(Ordering::Relaxed),
            1,
            "the second group went out to an upstream of its own"
        );
    }

    /// A query tests the lists the server held when it arrived. A refresh that commits while the
    /// query waits on an upstream does not change its answer, because the query reads the sources
    /// once (`02-atomic-list-compilation.md`). Found by review.
    #[tokio::test]
    async fn a_list_that_commits_while_a_query_waits_is_not_read_by_it() {
        let (upstream, asked) =
            answering_upstream_after(Duration::from_millis(200), cloaked_chain()).await;
        let service = cloaking(&[], &[], upstream);
        let waiting = {
            let service = service.clone();
            tokio::spawn(async move { answer_from(&service, &cloaked_query()).await })
        };

        // Wait for the query to reach the upstream, so the swap lands after the query read the
        // sources rather than before. A sleep on its own would race a loaded machine.
        while asked.load(Ordering::Relaxed) == 0 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        service
            .sources
            .store(cloaking_sources(&["tracker.adtech.test"], &[]));

        let message = waiting.await.expect("the query answered");

        assert_eq!(
            message.answers[0].rdata,
            RData::Cname(name_of("cdn.example.net")),
            "a list that arrived mid-query blocked it"
        );

        // The next query reads the set that committed. Without this the test would pass on a
        // set that blocks nothing. The name is the second hop of the same chain, so the walk from
        // it reaches the blocked target.
        let after = answer_from(
            &service,
            &query_for(&wire_of("cdn.example.net"), RecordType::A),
        )
        .await;

        assert_eq!(
            after.answers[0].rdata,
            RData::A(std::net::Ipv4Addr::UNSPECIFIED),
            "the committed set blocked nothing, so the test above proves nothing"
        );
    }

    /// A hop past the bound that goes back into the chain is not an untested name, so the answer
    /// is sent. Only a name no rule was read against is worth a refusal. Found by review.
    #[tokio::test]
    async fn a_hop_past_the_bound_that_loops_back_is_answered() {
        // Sixteen hops, and the sixteenth points back at the first. Every name went through a
        // rule, and the walk still stopped at the bound.
        let mut looping: Vec<Record<'static>> = (0..16)
            .map(|hop| {
                alias(
                    &format!("h{hop}.example.com"),
                    &format!("h{}.example.com", hop + 1),
                )
            })
            .collect();
        looping.push(alias("h16.example.com", "h1.example.com"));
        let (upstream, _) = answering_upstream(looping).await;
        let service = cloaking(&["nothing.example.com"], &[], upstream);
        let query = query_for(&wire_of("h0.example.com"), RecordType::A);

        let message = answer_from(&service, &query).await;

        assert_eq!(
            message.rcode(),
            Rcode::NOERROR,
            "a chain that came back to a name already tested was refused"
        );
    }

    /// A failure is not turned into a block. An upstream that fails and sends a CNAME with its
    /// failure would otherwise answer one query with a block and the next from the cached
    /// failure. Found by review.
    #[tokio::test]
    async fn a_failure_carrying_an_alias_is_not_blocked() {
        let (upstream, _) = answering_upstream(cloaked_chain()).await;
        let service = cloaking(&["tracker.adtech.test"], &[], upstream);
        let policy = service.policy.load_full();
        let held = service.sources.load_full();
        let group = policy.settings.group_of(ariadne_core::ClientId::default());
        let wire = cloaked_query();
        let request = Message::parse(&wire).expect("a query this test wrote");
        let question = &request.questions[0];

        // The same records under two response codes, which is the whole difference.
        let failed = service.cloaked(
            question,
            Answer {
                arrived: None,
                records: cloaked_chain(),
                ..Answer::code(Rcode::SERVFAIL)
            },
            group,
            &policy,
            &held,
            false,
        );
        let succeeded = service.cloaked(
            question,
            Answer {
                arrived: None,
                records: cloaked_chain(),
                ..Answer::code(Rcode::NOERROR)
            },
            group,
            &policy,
            &held,
            false,
        );

        assert_eq!(failed.rcode, Rcode::SERVFAIL);
        assert_eq!(
            failed.records,
            cloaked_chain(),
            "a failure was answered with a block"
        );
        assert_eq!(
            succeeded.records[0].rdata,
            RData::A(std::net::Ipv4Addr::UNSPECIFIED),
            "the same chain under NOERROR was not blocked, so this test proves nothing"
        );
    }

    /// A chain too long for the column is left out whole. The queue cuts a long column to its
    /// bound, and half a JSON array is a column nothing can read. Found by review.
    #[test]
    fn a_chain_too_long_for_the_column_is_left_out() {
        // Three labels of bytes that print as an escape each, so one name is near a thousand
        // characters. Sixteen plain names cannot pass the bound, and a name of any byte can
        // (RFC 1035 section 5.1).
        let long: Vec<Name<'static>> = (0..MAX_CHAIN).map(escaping_name).collect();
        let chain = Chain {
            targets: long.iter().collect(),
            stop: Cut::Ended,
        };
        let wire = cloaked_query();
        let request = Message::parse(&wire).expect("a query this test wrote");

        let text = chain_json(&request.questions[0], &chain);

        assert!(
            text.is_none(),
            "a chain longer than the column was written, and the queue cuts it into broken JSON"
        );
        // One hop of the same size fits, so the bound rather than the shape is what left it out.
        let one = Chain {
            targets: vec![&long[0]],
            stop: Cut::Ended,
        };
        assert!(chain_json(&request.questions[0], &one).is_some());
    }

    /// `store_names = false` clears both name columns and leaves the row saying what kind of
    /// rule matched, because a chain is a list of names.
    #[tokio::test]
    async fn store_names_off_clears_the_chain() {
        let dir = tempfile::tempdir().unwrap();
        let telemetry = query_log(dir.path());
        let (upstream, _) = answering_upstream(cloaked_chain()).await;
        let service =
            cloaking(&["tracker.adtech.test"], &[], upstream).with_query_log(telemetry.log.clone());
        service.reload(
            2,
            Settings {
                store_names: false,
                ..settings_of(&service)
            },
        );

        answer_from(&service, &cloaked_query()).await;

        let rows = wait_for_rows(&telemetry.store, 1);
        assert_eq!(rows[0].source, state::telemetry::Source::Blocked);
        assert_eq!(rows[0].block_name, None, "a matched name was written");
        assert_eq!(rows[0].chain, None, "a chain of names was written");
        assert_eq!(
            rows[0].block_origin,
            Some(state::telemetry::Origin::Source),
            "the column under neither switch went with them"
        );
    }

    /// A fake upstream in the test process, so forwarding can be tested
    /// without the network.
    /// An upstream that answers with one response code and no records.
    async fn fake_upstream_with_code(rcode: Rcode) -> Upstream {
        let socket = tokio::net::UdpSocket::bind(("127.0.0.1", 0)).await.unwrap();
        let local = socket.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buffer = vec![0u8; 4096];
            while let Ok((len, from)) = socket.recv_from(&mut buffer).await {
                let query = Message::parse(&buffer[..len]).unwrap();
                let mut reply = Message::response_to(&query, 1232).into_owned();
                reply.set_rcode(rcode);
                let mut out = Vec::new();
                reply.write(&mut out).unwrap();
                let _ = socket.send_to(&out, from).await;
            }
        });
        Upstream::udp([local])
    }

    /// An upstream that answers every query with an alias and the address at
    /// its target, and counts what it was asked.
    async fn aliasing_upstream(target: &[u8], address: [u8; 4]) -> (Upstream, Arc<AtomicUsize>) {
        let socket = tokio::net::UdpSocket::bind(("127.0.0.1", 0)).await.unwrap();
        let local = socket.local_addr().unwrap();
        let asked = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&asked);
        let target = Name::parse(target, 0).unwrap().0.into_owned();
        tokio::spawn(async move {
            let mut buffer = vec![0u8; 4096];
            while let Ok((len, from)) = socket.recv_from(&mut buffer).await {
                counter.fetch_add(1, Ordering::Relaxed);
                let query = Message::parse(&buffer[..len]).unwrap();
                let asked_for = query.questions[0].name.clone().into_owned();
                let mut reply = Message::response_to(&query, 1232).into_owned();
                reply.answers.push(Record {
                    name: asked_for,
                    class: Class::IN,
                    ttl: Ttl::new(300).unwrap(),
                    rdata: RData::Cname(target.clone()),
                });
                reply.answers.push(Record {
                    name: target.clone(),
                    class: Class::IN,
                    ttl: Ttl::new(300).unwrap(),
                    rdata: RData::A(address.into()),
                });
                let mut out = Vec::new();
                reply.write(&mut out).unwrap();
                let _ = socket.send_to(&out, from).await;
            }
        });
        (Upstream::udp([local]), asked)
    }

    /// An upstream that answers slowly, so a test can hold several queries in
    /// flight at once, and counts what it was asked.
    async fn slow_upstream(delay: Duration, address: [u8; 4]) -> (Upstream, Arc<AtomicUsize>) {
        let socket = tokio::net::UdpSocket::bind(("127.0.0.1", 0)).await.unwrap();
        let local = socket.local_addr().unwrap();
        let asked = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&asked);
        tokio::spawn(async move {
            let socket = Arc::new(socket);
            let mut buffer = vec![0u8; 4096];
            while let Ok((len, from)) = socket.recv_from(&mut buffer).await {
                counter.fetch_add(1, Ordering::Relaxed);
                let query = Message::parse(&buffer[..len]).unwrap().into_owned();
                let socket = Arc::clone(&socket);
                tokio::spawn(async move {
                    tokio::time::sleep(delay).await;
                    let mut reply = Message::response_to(&query, 1232).into_owned();
                    reply.answers.push(Record {
                        name: query.questions[0].name.clone().into_owned(),
                        class: Class::IN,
                        ttl: Ttl::new(300).unwrap(),
                        rdata: RData::A(address.into()),
                    });
                    let mut out = Vec::new();
                    reply.write(&mut out).unwrap();
                    let _ = socket.send_to(&out, from).await;
                });
            }
        });
        (Upstream::udp([local]), asked)
    }

    /// An upstream that denies every name it is asked about, and counts the
    /// asking. `rcode` chooses which denial: NXDOMAIN, or NOERROR for a NODATA.
    async fn denying_upstream(rcode: Rcode) -> (Upstream, Arc<AtomicUsize>) {
        let socket = tokio::net::UdpSocket::bind(("127.0.0.1", 0)).await.unwrap();
        let local = socket.local_addr().unwrap();
        let asked = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&asked);
        tokio::spawn(async move {
            let mut buffer = vec![0u8; 4096];
            while let Ok((len, from)) = socket.recv_from(&mut buffer).await {
                counter.fetch_add(1, Ordering::Relaxed);
                let query = Message::parse(&buffer[..len]).unwrap();
                let mut reply = Message::response_to(&query, 1232).into_owned();
                reply.set_rcode(rcode);
                // The zone above the name, which is where a real denial's SOA comes from. An
                // NXDOMAIN carrying the queried name's own SOA says that name is a zone apex,
                // and an apex exists, so `resolver::cacheable` refuses such an answer. This
                // fixture sent it until review asked for the rule.
                let zone = query.questions[0]
                    .name
                    .parent()
                    .unwrap_or_else(|| query.questions[0].name.clone())
                    .into_owned();
                reply.authorities.push(Record {
                    name: zone,
                    class: Class::IN,
                    ttl: Ttl::new(3_600).unwrap(),
                    rdata: RData::Soa(dns_proto::Soa {
                        mname: Name::parse(b"\x03ns1\x03com\x00", 0)
                            .unwrap()
                            .0
                            .into_owned(),
                        rname: Name::parse(b"\x04root\x03com\x00", 0)
                            .unwrap()
                            .0
                            .into_owned(),
                        serial: 1,
                        refresh: 7_200,
                        retry: 3_600,
                        expire: 604_800,
                        minimum: 300,
                    }),
                });
                let mut out = Vec::new();
                reply.write(&mut out).unwrap();
                let _ = socket.send_to(&out, from).await;
            }
        });
        (Upstream::udp([local]), asked)
    }

    /// An upstream that answers with `address` and counts what it was asked.
    async fn counting_upstream(address: [u8; 4]) -> (Upstream, Arc<AtomicUsize>) {
        let socket = tokio::net::UdpSocket::bind(("127.0.0.1", 0)).await.unwrap();
        let local = socket.local_addr().unwrap();
        let asked = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&asked);
        tokio::spawn(async move {
            let mut buffer = vec![0u8; 4096];
            while let Ok((len, from)) = socket.recv_from(&mut buffer).await {
                counter.fetch_add(1, Ordering::Relaxed);
                let query = Message::parse(&buffer[..len]).unwrap();
                let mut reply = Message::response_to(&query, 1232).into_owned();
                reply.answers.push(Record {
                    name: query.questions[0].name.clone().into_owned(),
                    class: Class::IN,
                    ttl: Ttl::new(300).unwrap(),
                    rdata: RData::A(address.into()),
                });
                let mut out = Vec::new();
                reply.write(&mut out).unwrap();
                let _ = socket.send_to(&out, from).await;
            }
        });
        (Upstream::udp([local]), asked)
    }

    /// Answer twice through one service, so the second query meets the cache.
    ///
    /// Holding the test zone, because the tests here divide into names this server owns and
    /// names it forwards, and a helper without the zone can only test the second kind.
    async fn answer_twice(query: &[u8], upstreams: Vec<Upstream>) -> (Vec<u8>, Vec<u8>) {
        let service = serving(zoned(), upstreams);
        let mut first = Vec::new();
        service
            .handle(query, context(Transport::Udp), &mut first)
            .await;
        let mut second = Vec::new();
        service
            .handle(query, context(Transport::Udp), &mut second)
            .await;
        (first, second)
    }

    async fn fake_upstream(address: [u8; 4]) -> Upstream {
        let socket = tokio::net::UdpSocket::bind(("127.0.0.1", 0)).await.unwrap();
        let local = socket.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buffer = vec![0u8; 4096];
            while let Ok((len, from)) = socket.recv_from(&mut buffer).await {
                let query = Message::parse(&buffer[..len]).unwrap();
                let mut reply = Message::response_to(&query, 1232).into_owned();
                reply.answers.push(Record {
                    name: query.questions[0].name.clone().into_owned(),
                    class: Class::IN,
                    ttl: Ttl::new(300).unwrap(),
                    rdata: RData::A(address.into()),
                });
                let mut out = Vec::new();
                reply.write(&mut out).unwrap();
                let _ = socket.send_to(&out, from).await;
            }
        });
        Upstream::udp([local])
    }

    /// One answer from a server that holds the test zone and forwards the rest.
    async fn answer_forwarding(query: &[u8], upstreams: Vec<Upstream>) -> (Response, Vec<u8>) {
        let mut out = Vec::new();
        let response = serving(zoned(), upstreams)
            .handle(query, context(Transport::Udp), &mut out)
            .await;
        (response, out)
    }

    /// A fake upstream, with the address a `[[forward]]` names it by.
    ///
    /// The same server `fake_upstream` makes, answering with a fixed address, and the socket it
    /// listens on. A forward names a destination rather than an `Upstream`, so a test that points
    /// one at this server needs the address.
    async fn fake_router(address: [u8; 4]) -> (std::net::SocketAddr, Upstream) {
        let upstream = fake_upstream(address).await;
        let socket = upstream.addresses[0].socket;
        (socket, upstream)
    }

    /// A fake router that answers every question with `address`, and the DO and CD bits of each
    /// query it received, in order.
    async fn bits_router(
        address: [u8; 4],
    ) -> (std::net::SocketAddr, Arc<Mutex<Vec<(bool, bool)>>>) {
        let socket = tokio::net::UdpSocket::bind(("127.0.0.1", 0)).await.unwrap();
        let local = socket.local_addr().unwrap();
        let bits: Arc<Mutex<Vec<(bool, bool)>>> = Arc::default();
        let log = Arc::clone(&bits);
        tokio::spawn(async move {
            let mut buffer = vec![0u8; 4096];
            while let Ok((len, from)) = socket.recv_from(&mut buffer).await {
                let query = Message::parse(&buffer[..len]).unwrap();
                let dnssec_ok = query.edns.as_ref().is_some_and(|edns| edns.dnssec_ok);
                log.lock()
                    .unwrap()
                    .push((dnssec_ok, query.flags.checking_disabled()));
                let mut reply = Message::response_to(&query, 1232).into_owned();
                reply.answers.push(Record {
                    name: query.questions[0].name.clone().into_owned(),
                    class: Class::IN,
                    ttl: Ttl::new(300).unwrap(),
                    rdata: RData::A(address.into()),
                });
                let mut out = Vec::new();
                reply.write(&mut out).unwrap();
                let _ = socket.send_to(&out, from).await;
            }
        });
        (local, bits)
    }

    /// An upstream on loopback that answers each question from `table`, by lower-case name and
    /// type, with AA clear as a resolver answers. Anything else is NXDOMAIN.
    async fn scripted_upstream(
        table: std::collections::HashMap<(String, RecordType), Vec<Record<'static>>>,
    ) -> (Upstream, Arc<Mutex<Vec<(String, RecordType)>>>) {
        let (local, asked) = scripted_denying(table, Vec::new()).await;
        (Upstream::udp([local]), asked)
    }

    /// [`scripted_upstream`], whose NXDOMAIN carries `denial` in the authority section, at the
    /// address it gives back.
    async fn scripted_denying(
        table: std::collections::HashMap<(String, RecordType), Vec<Record<'static>>>,
        denial: Vec<Record<'static>>,
    ) -> (std::net::SocketAddr, Arc<Mutex<Vec<(String, RecordType)>>>) {
        let socket = tokio::net::UdpSocket::bind(("127.0.0.1", 0)).await.unwrap();
        let local = socket.local_addr().unwrap();
        let asked: Arc<Mutex<Vec<(String, RecordType)>>> = Arc::default();
        let log = Arc::clone(&asked);
        tokio::spawn(async move {
            let mut buffer = vec![0u8; 4096];
            while let Ok((len, from)) = socket.recv_from(&mut buffer).await {
                let query = Message::parse(&buffer[..len]).unwrap();
                let question = &query.questions[0];
                let key = (question.name.to_string().to_lowercase(), question.qtype);
                log.lock().unwrap().push(key.clone());
                let mut reply = Message::response_to(&query, 1232).into_owned();
                match table.get(&key) {
                    // An NSEC or NSEC3 record, and a signature over one, go in the authority
                    // section, where a proof travels.
                    Some(records) => {
                        let (authorities, answers) = records.iter().cloned().partition(|record| {
                            let rtype = match &record.rdata {
                                RData::Rrsig(rrsig) => rrsig.type_covered(),
                                _ => record.record_type(),
                            };
                            matches!(rtype, RecordType::NSEC | RecordType::NSEC3)
                        });
                        reply.answers = answers;
                        reply.authorities = authorities;
                    }
                    None => {
                        reply.set_rcode(Rcode::NXDOMAIN);
                        reply.authorities = denial.clone();
                    }
                }
                let mut out = Vec::new();
                reply.write(&mut out).unwrap();
                let _ = socket.send_to(&out, from).await;
            }
        });
        (local, asked)
    }

    /// What a route validates with: `anchor` as the root's trust point, a clock a time client
    /// set, and an empty chain store.
    fn validating(anchor: resolver::TrustAnchors) -> Arc<resolver::Validator> {
        let clock =
            ariadne_core::ClockGate::new(std::time::UNIX_EPOCH, Instant::now(), Duration::ZERO);
        clock.witness();
        Arc::new(resolver::Validator {
            anchors: Arc::new(resolver::Anchors::new(anchor)),
            chain: Arc::new(resolver::Chain::default()),
            clock: Arc::new(clock),
            grace_names: Vec::new(),
            negative: Arc::default(),
            support: resolver::Support::default(),
            failure_ttl: Duration::from_secs(60),
        })
    }

    /// A signed root and a signed `example` behind one upstream, with `www.example` as the
    /// records `www` gives, and a service that forwards there and validates.
    async fn signed_forwarding(
        www: impl FnOnce(&resolver::testing::Signed) -> Vec<Record<'static>>,
    ) -> (DnsService, Arc<Mutex<Vec<(String, RecordType)>>>) {
        let root = resolver::testing::Signed::around_now(".");
        let example = resolver::testing::Signed::around_now("example");
        let mut table = std::collections::HashMap::new();
        table.insert((".".to_string(), RecordType::DNSKEY), root.key_set());
        table.insert(
            ("example.".to_string(), RecordType::DS),
            root.sign(vec![example.ds()]),
        );
        table.insert(
            ("example.".to_string(), RecordType::DNSKEY),
            example.key_set(),
        );
        table.insert(("www.example.".to_string(), RecordType::A), www(&example));
        let (upstream, asked) = scripted_upstream(table).await;
        let settings = Settings {
            forwarding: Forwarding::to(vec![upstream]),
            dnssec: Some(validating(root.anchor())),
            ..settings()
        };
        (DnsService::new().built_with(settings), asked)
    }

    fn a_record(owner: &str) -> Record<'static> {
        Record {
            name: Name::from_text(owner).unwrap(),
            class: Class::IN,
            ttl: Ttl::new(300).unwrap(),
            rdata: RData::A([192, 0, 2, 7].into()),
        }
    }

    /// The forwarding driver judges a forwarded answer: the root's keys by the anchor, the DS set
    /// of `example` by them, and the keys of `example` by it. A record the signature does not
    /// cover is Bogus.
    #[tokio::test]
    async fn a_forwarded_answer_is_judged() {
        let request = Request::new(Question {
            name: Name::from_text("www.example").unwrap(),
            qtype: RecordType::A,
            qclass: Class::IN,
        });
        let (service, asked) =
            signed_forwarding(|example| example.sign(vec![a_record("www.example")])).await;
        let policy = service.policy.load_full();
        let forwarder = policy.forwarder.clone().unwrap();
        let before = Instant::now();
        let answer = forwarder.forward(&request, &policy, None).await;
        assert_eq!(answer.validation(), ariadne_core::Validation::Secure);
        // Taken when the reply came, before the chase asked its three questions.
        assert!(answer.arrived.is_some_and(|arrived| arrived >= before));
        let chain: Vec<(String, RecordType)> = asked.lock().unwrap().clone();
        assert_eq!(
            chain.len(),
            4,
            "the answer and three chain questions: {chain:?}"
        );

        let (service, _) = signed_forwarding(|example| {
            let mut signed = example.sign(vec![a_record("www.example")]);
            signed[0] = Record {
                rdata: RData::A([192, 0, 2, 99].into()),
                ..signed[0].clone()
            };
            signed
        })
        .await;
        let policy = service.policy.load_full();
        let forwarder = policy.forwarder.clone().unwrap();
        let answer = forwarder.forward(&request, &policy, None).await;
        assert_eq!(
            answer.validation(),
            ariadne_core::Validation::Bogus(ariadne_core::Fault::Signature)
        );
    }

    /// A Secure NXDOMAIN keeps the spans of its proof, on the route that brought it. The ordinary
    /// route fills `Via::Upstream`, and a `[[forward]]` fills its own suffix. A span proven on one
    /// route answers nothing on another.
    #[tokio::test]
    async fn a_forwarded_denial_keeps_its_spans_on_its_route() {
        let root = resolver::testing::Signed::around_now(".");
        let example = resolver::testing::Signed::around_now("example");
        let mut table = std::collections::HashMap::new();
        table.insert((".".to_string(), RecordType::DNSKEY), root.key_set());
        table.insert(
            ("example.".to_string(), RecordType::DS),
            root.sign(vec![example.ds()]),
        );
        table.insert(
            ("example.".to_string(), RecordType::DNSKEY),
            example.key_set(),
        );
        let soa = Record::new(
            name_of("example"),
            Class::IN,
            Ttl::new(300).unwrap(),
            RData::Soa(dns_proto::Soa {
                mname: name_of("ns.example"),
                rname: name_of("admin.example"),
                serial: 1,
                refresh: 1,
                retry: 1,
                expire: 1,
                minimum: 300,
            }),
        );
        let nsec = Record::new(
            name_of("example"),
            Class::IN,
            Ttl::new(300).unwrap(),
            RData::Nsec(dns_proto::Nsec {
                next_domain_name: name_of("www.example"),
                type_bit_maps: dns_proto::TypeBitmap::from_types(&[
                    RecordType::SOA,
                    RecordType::NS,
                    RecordType::DNSKEY,
                ]),
            }),
        );
        let mut denial = example.sign(vec![soa]);
        denial.extend(example.sign(vec![nsec]));
        let (local, _) = scripted_denying(table, denial).await;
        let spanned = |service: &DnsService, via: &ariadne_core::Via| {
            let wall = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap();
            let wall = u32::try_from(wall.as_secs()).unwrap();
            service.cache.read_spans(
                &name_of("example"),
                via,
                service.cache_generation(),
                Instant::now(),
                wall,
                |spans| spans.nsec_at_or_before(&name_of("nx.example")).is_some(),
            )
        };
        let asked = query_for(b"\x02nx\x07example\x00", RecordType::A);

        let ordinary = DnsService::new().built_with(Settings {
            forwarding: Forwarding::to(vec![Upstream::udp([local])]),
            dnssec: Some(validating(root.anchor())),
            ..settings()
        });
        let message = answer_from(&ordinary, &asked).await;
        assert_eq!(message.rcode(), Rcode::NXDOMAIN);
        assert_eq!(spanned(&ordinary, &ariadne_core::Via::Upstream), Some(true));
        let forward = ariadne_core::Via::Forward(name_of("example"));
        assert_eq!(spanned(&ordinary, &forward), None, "another route");

        // The keys of the root and the DS set of `example` sit above the suffix, so the chain
        // questions go by the ordinary route.
        let forwarded = DnsService::new().built_with(Settings {
            forwarding: Forwarding::to(vec![Upstream::udp([local])]),
            forwards: ariadne_core::Forwards::of(vec![forward_to("example", local)]),
            dnssec: Some(validating(root.anchor())),
            ..settings()
        });
        let message = answer_from(&forwarded, &asked).await;
        assert_eq!(message.rcode(), Rcode::NXDOMAIN);
        assert_eq!(spanned(&forwarded, &forward), Some(true));
        assert_eq!(
            spanned(&forwarded, &ariadne_core::Via::Upstream),
            None,
            "the ordinary route"
        );
    }

    /// The probe names the route whose `. DNSKEY` answer carries no signature, and reports nothing
    /// at all where no route validates.
    #[tokio::test]
    async fn the_probe_names_a_route_that_strips_the_signatures() {
        let root = resolver::testing::Signed::around_now(".");
        let found = ariadne_core::Signatures::default();

        let service = probed_route(Some(root.key_set()), Some(validating(root.anchor()))).await;
        service.probe_signatures(&found).await;
        assert_eq!(
            found.report(),
            Some(ariadne_core::Report::default()),
            "the keys came back with their signature"
        );

        // The same answer with the signatures taken out, which is what a home router does.
        let service = probed_route(Some(bare(&root)), Some(validating(root.anchor()))).await;
        service.probe_signatures(&found).await;
        assert_eq!(
            found.report(),
            Some(ariadne_core::Report {
                stripping: vec![String::from("upstreams")],
                no_answer: Vec::new(),
            }),
            "the ordinary route strips them"
        );

        // Validation off, so nothing probes and there is nothing to report.
        let service = probed_route(Some(bare(&root)), None).await;
        service.probe_signatures(&found).await;
        assert_eq!(found.report(), None, "no route validates");
    }

    /// The fetch of the anchor task gives the root's keys with their signature, as the route gave
    /// them. It fails where the route brings no key back, and it asks nothing while validation is
    /// off or while background work has no place.
    #[tokio::test]
    async fn the_root_keys_come_back_with_their_signature() {
        let root = resolver::testing::Signed::around_now(".");
        let service = probed_route(Some(root.key_set()), Some(validating(root.anchor()))).await;
        let RootKeys::Fetched(set) = service.root_keys().await else {
            panic!("the keys")
        };
        assert!(set.name().is_root());
        assert_eq!(set.rtype(), RecordType::DNSKEY);
        assert_eq!(set.signatures().len(), 1);

        // Unsigned is still a set: the tracker, not the fetch, decides what it proves.
        let service = probed_route(Some(bare(&root)), Some(validating(root.anchor()))).await;
        let RootKeys::Fetched(set) = service.root_keys().await else {
            panic!("the keys")
        };
        assert!(set.signatures().is_empty());

        let service = probed_route(None, Some(validating(root.anchor()))).await;
        assert_eq!(service.root_keys().await, RootKeys::Failed);

        let service = probed_route(Some(root.key_set()), None).await;
        assert_eq!(
            service.root_keys().await,
            RootKeys::Skipped,
            "validation is off"
        );

        let service = probed_route(Some(root.key_set()), Some(validating(root.anchor()))).await;
        let half = service.policy.load().settings.max_resolutions / 2;
        let _held: Vec<_> = (0..half)
            .map(|_| service.capacity.start(usize::MAX).unwrap())
            .collect();
        assert_eq!(
            service.root_keys().await,
            RootKeys::Skipped,
            "half is in use"
        );
    }

    /// A route that brings no key back is named apart, and it is not a route that passed. A router
    /// that drops the probe would otherwise read as a route that keeps the signatures.
    #[tokio::test]
    async fn a_route_that_brings_no_key_back_is_named_apart() {
        let root = resolver::testing::Signed::around_now(".");
        let found = ariadne_core::Signatures::default();
        let silent = ariadne_core::Report {
            stripping: Vec::new(),
            no_answer: vec![String::from("upstreams")],
        };

        // The upstream holds no keys, so it answers NXDOMAIN.
        let service = probed_route(None, Some(validating(root.anchor()))).await;
        service.probe_signatures(&found).await;
        assert_eq!(found.report(), Some(silent.clone()));
        assert!(!silent.ok(), "silence is not a pass");
    }

    /// A signature over something else does not count. An upstream that strips the keys' signature
    /// and leaves another one in the answer is still an upstream that strips it.
    #[tokio::test]
    async fn a_signature_over_another_type_does_not_count() {
        let root = resolver::testing::Signed::around_now(".");
        // The keys with their own signature taken out, and a signed SOA of the root put in.
        let mut answer = bare(&root);
        answer.extend(root.sign(vec![Record {
            name: Name::root(),
            class: Class::IN,
            ttl: Ttl::new(300).expect("a time to live"),
            rdata: RData::A([192, 0, 2, 1].into()),
        }]));
        let service = probed_route(Some(answer), Some(validating(root.anchor()))).await;
        let found = ariadne_core::Signatures::default();
        service.probe_signatures(&found).await;
        assert_eq!(
            found.report(),
            Some(ariadne_core::Report {
                stripping: vec![String::from("upstreams")],
                no_answer: Vec::new(),
            }),
            "the RRSIG covers A rather than DNSKEY"
        );
    }

    /// A `[[forward]]` that strips the signatures is named by its suffix, which is the name the
    /// operator wrote in the file.
    #[tokio::test]
    async fn a_forward_that_strips_them_is_named_by_its_suffix() {
        let root = resolver::testing::Signed::around_now(".");
        // The router answers the root's keys with the signatures taken out.
        let mut table = std::collections::HashMap::new();
        table.insert((".".to_string(), RecordType::DNSKEY), bare(&root));
        let (stripping_router, _asked) = scripted_upstream(table).await;
        let router = stripping_router.addresses[0].socket;
        let service = forwarding_suffixes(
            zoned(),
            vec![ariadne_core::Forward::new(
                Name::from_text("corp.example").expect("a name"),
                router,
                Vec::new(),
                ariadne_core::Dnssec::Validate,
                true,
            )],
            Vec::new(),
        );
        service.reload(
            2,
            Settings {
                dnssec: Some(validating(root.anchor())),
                ..service.policy.load().settings.clone()
            },
        );
        let found = ariadne_core::Signatures::default();
        service.probe_signatures(&found).await;
        assert_eq!(
            found.report(),
            Some(ariadne_core::Report {
                stripping: vec![String::from("corp.example.")],
                no_answer: Vec::new(),
            }),
            "the suffix names the route"
        );
    }

    /// The recursive route is not asked at all, and it still counts as a route that validates. It
    /// talks to the authoritative servers themselves, so there is no middle box to strip anything.
    #[tokio::test]
    async fn the_recursive_route_is_not_probed() {
        let root = resolver::testing::Signed::around_now(".");
        let (upstream, asked) = scripted_upstream(std::collections::HashMap::new()).await;
        let hint = std::net::IpAddr::V4(std::net::Ipv4Addr::new(192, 0, 2, 1));
        let walk = resolver::Iteration::new(
            resolver::UpstreamClient::new().with_timeout(Duration::from_millis(200)),
            Arc::new(resolver::Delegations::default()),
            resolver::Limits::default(),
        )
        .with_hints(vec![hint])
        .with_route(hint, upstream.addresses[0].socket);
        let service = DnsService::new().built_with(Settings {
            recurse: Some(walk),
            dnssec: Some(validating(root.anchor())),
            ..settings()
        });

        let found = ariadne_core::Signatures::default();
        service.probe_signatures(&found).await;
        assert_eq!(
            found.report(),
            Some(ariadne_core::Report::default()),
            "validation is on, and no route strips the signatures"
        );
        assert!(
            asked.lock().unwrap().is_empty(),
            "the walk was asked nothing"
        );
    }

    /// The root's key set with every signature taken out.
    fn bare(root: &resolver::testing::Signed) -> Vec<Record<'static>> {
        root.key_set()
            .into_iter()
            .filter(|record| record.record_type() != RecordType::RRSIG)
            .collect()
    }

    /// A service forwarding to one upstream, validating where a validator is given.
    ///
    /// The upstream answers `. DNSKEY` with `keys`, and answers NXDOMAIN where `keys` is `None`,
    /// which is a route that brings no key back.
    async fn probed_route(
        keys: Option<Vec<Record<'static>>>,
        validator: Option<Arc<resolver::Validator>>,
    ) -> DnsService {
        let mut table = std::collections::HashMap::new();
        if let Some(keys) = keys {
            table.insert((".".to_string(), RecordType::DNSKEY), keys);
        }
        let (upstream, _asked) = scripted_upstream(table).await;
        let settings = Settings {
            forwarding: Forwarding::to(vec![upstream]),
            dnssec: validator,
            ..settings()
        };
        DnsService::new().built_with(settings)
    }

    /// A forwarded answer goes to the cache with its state and its signatures, and a Bogus one
    /// goes to its failure entry whole.
    #[tokio::test]
    async fn a_judged_answer_is_stored_with_its_state() {
        let key = |service: &DnsService| {
            ariadne_core::CacheKey::new(
                Name::from_text("www.example").unwrap(),
                Class::IN,
                service.cache_generation(),
            )
        };
        let query = query_for(b"\x03www\x07example\x00", RecordType::A);

        let (service, _) =
            signed_forwarding(|example| example.sign(vec![a_record("www.example")])).await;
        answer_from(&service, &query).await;
        let hit = service
            .cache
            .get(&key(&service), RecordType::A, Instant::now())
            .expect("the answer is stored");
        assert_eq!(hit.validation, ariadne_core::Validation::Secure);
        let ariadne_core::Value::Positive(set) = hit.value else {
            panic!("a set")
        };
        assert_eq!(set.signatures().len(), 1, "with its signature");

        let (service, _) = signed_forwarding(|example| {
            let mut signed = example.sign(vec![a_record("www.example")]);
            signed[0] = Record {
                rdata: RData::A([192, 0, 2, 99].into()),
                ..signed[0].clone()
            };
            signed
        })
        .await;
        answer_from(&service, &query).await;
        // Held whole as the failure of its question, which a client with CD set reads.
        let held = service
            .cache
            .get(&key(&service), RecordType::A, Instant::now())
            .expect("the failure entry");
        assert_eq!(
            held.validation,
            ariadne_core::Validation::Bogus(ariadne_core::Fault::Signature)
        );
        let ariadne_core::Value::Bogus(bad) = held.value else {
            panic!("the answer, held")
        };
        // The scrub keeps the signatures whoever led, so a CD client with DO set gets them.
        assert_eq!(bad.answers.len(), 2, "the record and its signature");
    }

    /// With validation on, a query with DO or CD reads and writes the cache, and every
    /// combination of the two shares one resolution. The upstream is asked once.
    #[tokio::test]
    async fn a_dnssec_query_shares_the_cache_and_the_flight() {
        let wire = b"\x03www\x07example\x00";
        let (service, asked) =
            signed_forwarding(|example| example.sign(vec![a_record("www.example")])).await;
        let with_flag = |bit: u8| {
            let mut query = query_for(wire, RecordType::A);
            query[3] |= bit;
            query
        };
        let plain = answer_from(&service, &query_with_dnssec_ok(wire, RecordType::A)).await;
        assert_eq!(plain.rcode(), Rcode::NOERROR);
        let after = asked.lock().unwrap().len();
        for query in [
            query_for(wire, RecordType::A),
            with_flag(0x10),
            query_with_dnssec_ok(wire, RecordType::A),
        ] {
            let message = answer_from(&service, &query).await;
            assert_eq!(message.rcode(), Rcode::NOERROR);
            assert!(!message.answers.is_empty());
        }
        assert_eq!(
            asked.lock().unwrap().len(),
            after,
            "every combination read the cache"
        );
    }

    /// The NSEC record that proves no `www.example` exists, so a wildcard made its answer.
    fn wildcard_proof() -> Record<'static> {
        Record {
            name: Name::from_text("w.example").unwrap(),
            class: Class::IN,
            ttl: Ttl::new(300).unwrap(),
            rdata: RData::Nsec(dns_proto::Nsec {
                next_domain_name: Name::from_text("x.example").unwrap(),
                type_bit_maps: dns_proto::TypeBitmap::from_types(&[
                    RecordType::A,
                    RecordType::NSEC,
                    RecordType::RRSIG,
                ]),
            }),
        }
    }

    /// A wildcard answer keeps its proof for a client with DO, fresh and from the cache: the NSEC
    /// set in the authority section with its signature, and AD set. A client with DO clear gets
    /// no authority record, and AD for the AD it asked with (RFC 4035 section 3.1.3.3).
    #[tokio::test]
    async fn a_wildcard_answer_keeps_its_proof() {
        let wire = b"\x03www\x07example\x00";
        let (service, asked) = signed_forwarding(|example| {
            let mut records: Vec<Record<'static>> = example
                .sign(vec![a_record("*.example")])
                .into_iter()
                .map(|record| Record {
                    name: Name::from_text("www.example").unwrap(),
                    ..record
                })
                .collect();
            records.extend(example.sign(vec![wildcard_proof()]));
            records
        })
        .await;
        let proof = |message: &Message<'_>| -> Vec<(String, RecordType)> {
            message
                .authorities
                .iter()
                .map(|record| (record.name.to_string(), record.record_type()))
                .collect()
        };
        let expected = [
            ("w.example.".to_owned(), RecordType::NSEC),
            ("w.example.".to_owned(), RecordType::RRSIG),
        ];
        let fresh = answer_from(&service, &query_with_dnssec_ok(wire, RecordType::A)).await;
        assert_eq!(fresh.rcode(), Rcode::NOERROR);
        assert!(
            fresh.flags.authentic_data(),
            "a fresh Secure wildcard answer"
        );
        assert_eq!(proof(&fresh), expected, "fresh");
        let after = asked.lock().unwrap().len();

        let cached = answer_from(&service, &query_with_dnssec_ok(wire, RecordType::A)).await;
        assert_eq!(
            asked.lock().unwrap().len(),
            after,
            "the second read is the cache"
        );
        assert!(cached.flags.authentic_data(), "from the cache");
        assert_eq!(proof(&cached), expected, "from the cache");

        let mut plain = query_for(wire, RecordType::A);
        plain[3] |= 0x20;
        let plain = answer_from(&service, &plain).await;
        assert!(plain.flags.authentic_data(), "AD asked, DO clear");
        assert!(plain.authorities.is_empty(), "no proof without DO");
    }

    /// The query log's `dnssec` column holds the state in one word, and an answer this server
    /// wrote itself leaves it empty.
    #[tokio::test]
    async fn the_query_log_records_the_state() {
        use ariadne_core::{Fault, Undecided, Unsigned, Validation};
        for (state, word) in [
            (Validation::Secure, "secure"),
            (Validation::Insecure(Unsigned::Proved), "insecure"),
            (Validation::Bogus(Fault::Signature), "bogus"),
            (Validation::Indeterminate(Undecided::Clock), "indeterminate"),
            (Validation::Unchecked, "unchecked"),
        ] {
            assert_eq!(state.word(), word);
        }
        let wire = b"\x03www\x07example\x00";
        let (service, _) =
            signed_forwarding(|example| example.sign(vec![a_record("www.example")])).await;
        let dir = tempfile::tempdir().unwrap();
        let telemetry = query_log(dir.path());
        let service = service.with_query_log(telemetry.log.clone());
        answer_from(&service, &query_for(wire, RecordType::A)).await;
        let rows = wait_for_rows(&telemetry.store, 1);
        assert_eq!(rows[0].dnssec.as_deref(), Some("secure"));

        // An answer this server wrote itself was judged by nobody.
        let zone = serving(zoned(), Vec::new()).with_query_log(telemetry.log.clone());
        answer_from(
            &zone,
            &query_for(b"\x03nas\x07example\x04test\x00", RecordType::A),
        )
        .await;
        let rows = wait_for_rows(&telemetry.store, 2);
        assert_eq!(rows[0].dnssec, None, "the newest row first");

        // An answer from elsewhere with the switch off reads `unchecked`: nobody looked, and that
        // is not the same as an answer this server wrote.
        let upstream = fake_upstream([192, 0, 2, 9]).await;
        let off = serving(zoned(), vec![upstream]).with_query_log(telemetry.log.clone());
        answer_from(&off, &query_for(b"\x03www\x07example\x00", RecordType::A)).await;
        let rows = wait_for_rows(&telemetry.store, 3);
        assert_eq!(rows[0].dnssec.as_deref(), Some("unchecked"));
    }

    /// A service that forwards to a signed root and `example`, whose clock no time client set yet.
    /// `www.example` and the grace name `time.example` both answer with a signature that ended, so
    /// the state of each is a failure on the times alone.
    async fn unconfirmed_clock() -> (DnsService, Arc<resolver::Validator>) {
        clock_with_window(Duration::from_secs(600)).await
    }

    /// The service of `unconfirmed_clock`, with a grace window of `window`. A window of zero has
    /// ended at the start, so the clock is `assumed` from the first query.
    async fn clock_with_window(window: Duration) -> (DnsService, Arc<resolver::Validator>) {
        let root = resolver::testing::Signed::around_now(".");
        let mut table = std::collections::HashMap::new();
        table.insert((".".to_string(), RecordType::DNSKEY), root.key_set());
        // A signature that ended, so the state is a failure on the times alone.
        let example = resolver::testing::Signed::around_now("example");
        table.insert(
            ("example.".to_string(), RecordType::DS),
            root.sign(vec![example.ds()]),
        );
        table.insert(
            ("example.".to_string(), RecordType::DNSKEY),
            example.key_set(),
        );
        let ended = {
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_secs() as u32;
            example.sign_within(vec![a_record("www.example")], (now - 7_200, now - 3_600))
        };
        table.insert(("www.example.".to_string(), RecordType::A), ended);
        let ended = {
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_secs() as u32;
            example.sign_within(vec![a_record("time.example")], (now - 7_200, now - 3_600))
        };
        table.insert(("time.example.".to_string(), RecordType::A), ended);
        let (upstream, _) = scripted_upstream(table).await;
        // A gate with no witness, so the window decides between unconfirmed and assumed.
        let clock = ariadne_core::ClockGate::new(std::time::UNIX_EPOCH, Instant::now(), window);
        let validator = Arc::new(resolver::Validator {
            clock: Arc::new(clock),
            grace_names: vec![Name::from_text("time.example").unwrap()],
            ..resolver::Validator::clone(&validating(root.anchor()))
        });
        let service = DnsService::new().built_with(Settings {
            forwarding: Forwarding::to(vec![upstream]),
            dnssec: Some(Arc::clone(&validator)),
            ..settings()
        });
        (service, validator)
    }

    /// A clock this server does not trust answers a grace name with the data, and any other name
    /// with SERVFAIL (`07-dnssec-validation/05-clock-sanity-gate.md`). A client with CD set asked
    /// for the data, so it gets it either way.
    #[tokio::test]
    async fn the_clock_gate_answers_a_grace_name_and_refuses_the_rest() {
        let (service, validator) = unconfirmed_clock().await;
        let wire = b"\x03www\x07example\x00";
        let refused = answer_from(&service, &query_for(wire, RecordType::A)).await;
        assert_eq!(refused.rcode(), Rcode::SERVFAIL, "not a grace name");
        let mut cd = query_for(wire, RecordType::A);
        cd[3] |= 0x10;
        let with_cd = answer_from(&service, &cd).await;
        assert_eq!(with_cd.rcode(), Rcode::NOERROR, "CD asked for the data");
        assert!(!with_cd.flags.authentic_data());

        // A grace name gets the data, and it is the one answer the gate counts as graced. A CD
        // query is not validated, so the gate counts nothing for it.
        let grace = b"\x04time\x07example\x00";
        answer_from(&service, &query_for(grace, RecordType::A)).await;
        let report = validator
            .clock
            .report(std::time::SystemTime::now(), Instant::now());
        assert_eq!((report.graced, report.refused), (1, 1));
    }

    /// Under `assumed` the gate judges nothing, so a signature that ended is a Bogus answer and a
    /// SERVFAIL, grace name or not. Each counts as refused, because a wrong clock makes that
    /// failure. A client with CD set gets the data, and the gate counts nothing for it.
    #[tokio::test]
    async fn an_assumed_clock_counts_a_failure_on_the_times_as_refused() {
        let (service, validator) = clock_with_window(Duration::ZERO).await;
        let at = || (std::time::SystemTime::now(), Instant::now());
        let (wall, now) = at();
        assert_eq!(
            validator.clock.clock(wall, now),
            ariadne_core::Clock::Assumed
        );
        let wire = b"\x03www\x07example\x00";
        let refused = answer_from(&service, &query_for(wire, RecordType::A)).await;
        assert_eq!(refused.rcode(), Rcode::SERVFAIL);
        let grace = b"\x04time\x07example\x00";
        let grace = answer_from(&service, &query_for(grace, RecordType::A)).await;
        assert_eq!(grace.rcode(), Rcode::SERVFAIL, "no grace under assumed");
        let mut cd = query_for(wire, RecordType::A);
        cd[3] |= 0x10;
        assert_eq!(answer_from(&service, &cd).await.rcode(), Rcode::NOERROR);
        let (wall, now) = at();
        let report = validator.clock.report(wall, now);
        assert_eq!((report.graced, report.refused), (0, 2));

        // A clock a time client set is trusted, so a failure on the times says nothing of it.
        validator.clock.witness();
        answer_from(&service, &query_for(wire, RecordType::A)).await;
        let (wall, now) = at();
        assert_eq!(validator.clock.report(wall, now).refused, 2);
    }

    /// An entry the clock gate made is a hit while the gate holds the clock, and a miss once it
    /// trusts it. So the first query after a time client sets the clock validates again.
    #[test]
    fn an_entry_the_clock_gate_made_is_a_miss_once_it_trusts_the_clock() {
        use ariadne_core::{Undecided, Validation};
        let clock = ariadne_core::ClockGate::new(
            std::time::UNIX_EPOCH,
            Instant::now(),
            Duration::from_secs(600),
        );
        let validator = Arc::new(resolver::Validator {
            clock: Arc::new(clock),
            ..resolver::Validator::clone(&validating(resolver::TrustAnchors::built_in(
                std::time::SystemTime::now(),
            )))
        });
        let service = DnsService::new().built_with(Settings {
            dnssec: Some(Arc::clone(&validator)),
            ..settings()
        });
        let policy = service.policy.load_full();
        let undecided = Validation::Indeterminate(Undecided::Clock);
        // The same entry in the store of tailored answers, which reads the same rule.
        let name = Name::from_text("www.example").unwrap();
        let addresses = RecordSet::new(vec![Record::new(
            name.clone(),
            Class::IN,
            Ttl::new(30).unwrap(),
            RData::A([192, 0, 2, 1].into()),
        )])
        .unwrap();
        service.scoped.insert(
            &name,
            RecordType::A,
            Class::IN,
            policy.cache_generation,
            ariadne_core::IpNet::parse("198.51.100.0/24").unwrap(),
            scoped::Match::Inside,
            vec![addresses],
            undecided,
            Instant::now(),
        );
        let request = Request::new(Question {
            name: name.clone(),
            qtype: RecordType::A,
            qclass: Class::IN,
        });
        let asker = || {
            Some(scoped::Asker {
                address: std::net::IpAddr::from([198, 51, 100, 7]),
                source: None,
            })
        };
        assert!(service.decided(undecided, &policy), "inside the window");
        assert!(service.decided(Validation::Secure, &policy));
        assert!(
            service.tailored(&request, &policy, asker(), None).is_some(),
            "a tailored hit inside the window"
        );
        // A time client set the clock, so every entry the gate made is a miss.
        validator.clock.witness();
        assert!(!service.decided(undecided, &policy));
        assert!(
            service.decided(Validation::Secure, &policy),
            "and nothing else is"
        );
        assert!(
            service.tailored(&request, &policy, asker(), None).is_none(),
            "and a tailored miss after it"
        );

        // With validation off, nothing made such an entry, and a stored one still answers.
        let plain = DnsService::new().built_with(settings());
        assert!(plain.decided(undecided, &plain.policy.load_full()));
    }

    /// The writer's table: a Secure answer sets AD for a client that set DO or AD, and for no
    /// other. A Bogus answer is SERVFAIL with CD clear, and the data with AD clear with CD set.
    #[tokio::test]
    async fn the_writer_reads_the_state_and_the_clients_bits() {
        let wire = b"\x03www\x07example\x00";
        let with_flag = |bit: u8| {
            let mut query = query_for(wire, RecordType::A);
            query[3] |= bit;
            query
        };
        let (service, _) =
            signed_forwarding(|example| example.sign(vec![a_record("www.example")])).await;
        let plain = answer_from(&service, &query_for(wire, RecordType::A)).await;
        assert_eq!(plain.rcode(), Rcode::NOERROR);
        assert!(!plain.flags.authentic_data(), "no DO and no AD");
        let dnssec = answer_from(&service, &query_with_dnssec_ok(wire, RecordType::A)).await;
        assert!(dnssec.flags.authentic_data(), "DO");
        let signatures = |message: &Message<'_>| {
            message
                .answers
                .iter()
                .filter(|record| record.record_type() == RecordType::RRSIG)
                .count()
        };
        assert_eq!(signatures(&dnssec), 1, "DO gets the signature");
        assert_eq!(signatures(&plain), 0, "no DO gets none");
        let ad = answer_from(&service, &with_flag(0x20)).await;
        assert!(ad.flags.authentic_data(), "AD in the query, from the cache");

        let (service, _) = signed_forwarding(|example| {
            let mut signed = example.sign(vec![a_record("www.example")]);
            signed[0] = Record {
                rdata: RData::A([192, 0, 2, 99].into()),
                ..signed[0].clone()
            };
            signed
        })
        .await;
        let refused = answer_from(&service, &query_for(wire, RecordType::A)).await;
        assert_eq!(refused.rcode(), Rcode::SERVFAIL);
        assert!(refused.answers.is_empty());
        let checking_disabled = answer_from(&service, &with_flag(0x10)).await;
        assert_eq!(checking_disabled.rcode(), Rcode::NOERROR);
        assert!(
            !checking_disabled.answers.is_empty(),
            "the data, with CD set"
        );
        assert!(!checking_disabled.flags.authentic_data());
        // From the cache, which holds the answer as the failure of its question.
        let from_cache = answer_from(&service, &with_flag(0x10)).await;
        assert_eq!(from_cache.rcode(), Rcode::NOERROR);
        assert!(!from_cache.answers.is_empty(), "the held answer");
        let refused_again = answer_from(&service, &query_for(wire, RecordType::A)).await;
        assert_eq!(
            refused_again.rcode(),
            Rcode::SERVFAIL,
            "and SERVFAIL beside it"
        );
    }

    /// A DS question for the apex of a `[[forward]]` goes to the ordinary route, because DS is data
    /// of the parent. Every other chain question at or below the apex goes to the forward's
    /// destination. Each route has a chain store of its own, and an insecure forward has none.
    #[tokio::test]
    async fn a_chain_question_follows_the_route_of_its_answer() {
        let (router, _) = fake_router([10, 0, 0, 1]).await;
        let upstream = fake_upstream([192, 0, 2, 1]).await;
        let settings = Settings {
            forwarding: Forwarding::to(vec![upstream]),
            forwards: ariadne_core::Forwards::of(vec![
                forward_to("corp.example", router),
                ariadne_core::Forward::new(
                    Name::from_text("lab.example").unwrap(),
                    router,
                    Vec::new(),
                    ariadne_core::Dnssec::Insecure { note: None },
                    true,
                ),
            ]),
            dnssec: Some(validating(resolver::TrustAnchors::built_in(
                std::time::SystemTime::now(),
            ))),
            ..settings()
        };
        let service = DnsService::new().built_with(settings.clone());
        let policy = service.policy.load_full();
        let question = |name: &str, qtype| Question {
            name: Name::from_text(name).unwrap(),
            qtype,
            qclass: Class::IN,
        };
        let ordinary = policy.forwarder.clone().unwrap();
        let forward = Arc::clone(&policy.by_suffix[0].1);
        let route =
            |name: &str, qtype| policy.chain_route(&question(name, qtype)).cloned().unwrap();
        assert!(Arc::ptr_eq(
            &route("corp.example", RecordType::DS),
            &ordinary
        ));
        assert!(Arc::ptr_eq(
            &route("corp.example", RecordType::DNSKEY),
            &forward
        ));
        assert!(Arc::ptr_eq(
            &route("x.corp.example", RecordType::DS),
            &forward
        ));
        assert!(Arc::ptr_eq(
            &route("example", RecordType::DNSKEY),
            &ordinary
        ));
        // Each route proves its own links.
        let store =
            |forwarder: &Forwarder| Arc::clone(&forwarder.validator.as_ref().unwrap().chain);
        assert!(!Arc::ptr_eq(&store(&forward), &store(&ordinary)));
        // A forward the operator wrote `dnssec = "insecure"` for validates nothing, and sends
        // no DO of its own.
        let insecure = &policy.by_suffix[1].1;
        assert!(insecure.validator.is_none());

        // And one inside an insecure forward does not validate either: its chain runs through a
        // name the operator took out of validation.
        let nested = ariadne_core::Forwards::of(vec![
            ariadne_core::Forward::new(
                Name::from_text("lab.example").unwrap(),
                router,
                Vec::new(),
                ariadne_core::Dnssec::Insecure { note: None },
                true,
            ),
            forward_to("inner.lab.example", router),
        ]);
        let service = DnsService::new().built_with(Settings {
            forwards: nested,
            ..settings.clone()
        });
        let policy = service.policy.load_full();
        assert!(
            policy.by_suffix[1].1.validator.is_none(),
            "a validating forward inside an insecure one"
        );

        // The same at any depth: a validating forward between the two does not start a chain.
        // Found by review.
        let deeper = ariadne_core::Forwards::of(vec![
            ariadne_core::Forward::new(
                Name::from_text("lab.example").unwrap(),
                router,
                Vec::new(),
                ariadne_core::Dnssec::Insecure { note: None },
                true,
            ),
            forward_to("inner.lab.example", router),
            forward_to("deep.inner.lab.example", router),
        ]);
        let service = DnsService::new().built_with(Settings {
            forwards: deeper,
            ..settings.clone()
        });
        let policy = service.policy.load_full();
        let deep = policy
            .by_suffix
            .iter()
            .find(|(forward, _)| {
                *forward.suffix() == Name::from_text("deep.inner.lab.example").unwrap()
            })
            .expect("the deepest forward");
        assert!(
            deep.1.validator.is_none(),
            "a forward two levels inside an insecure one"
        );
    }

    /// With validation on for the server, an insecure `[[forward]]` sends the client's DO and CD
    /// and sets neither of its own. A client with CD set is not cached there, because the cache
    /// holds no state for an answer that route did not check.
    #[tokio::test]
    async fn an_insecure_forward_sends_the_clients_bits() {
        let (router, bits) = bits_router([10, 0, 0, 7]).await;
        let upstream = fake_upstream([192, 0, 2, 1]).await;
        let service = DnsService::new().built_with(Settings {
            forwarding: Forwarding::to(vec![upstream]),
            forwards: ariadne_core::Forwards::of(vec![ariadne_core::Forward::new(
                Name::from_text("lab.example").unwrap(),
                router,
                Vec::new(),
                ariadne_core::Dnssec::Insecure { note: None },
                false,
            )]),
            dnssec: Some(validating(resolver::TrustAnchors::built_in(
                std::time::SystemTime::now(),
            ))),
            ..settings()
        });
        let plain = answer_from(
            &service,
            &query_for(b"\x01a\x03lab\x07example\x00", RecordType::A),
        )
        .await;
        assert_eq!(plain.rcode(), Rcode::NOERROR);
        assert_eq!(
            bits.lock().unwrap().clone(),
            [(false, false)],
            "no bit of its own"
        );

        let mut checking_disabled = query_for(b"\x01b\x03lab\x07example\x00", RecordType::A);
        checking_disabled[3] |= 0x10;
        for _ in 0..2 {
            let answer = answer_from(&service, &checking_disabled).await;
            assert_eq!(answer.rcode(), Rcode::NOERROR);
        }
        assert_eq!(
            bits.lock().unwrap()[1..],
            [(false, true), (false, true)],
            "the client's CD, and each one asked again"
        );
    }

    /// One `[[forward]]`, as `config` would have checked it, with the rebinding check on.
    fn forward_to(suffix: &str, to: std::net::SocketAddr) -> ariadne_core::Forward {
        ariadne_core::Forward::new(
            Name::from_text(suffix).expect("a suffix this test wrote"),
            to,
            Vec::new(),
            ariadne_core::Dnssec::default(),
            true,
        )
    }

    /// The same, with the rebinding check off, which is what a forward to a router carries.
    fn forward_to_router(suffix: &str, to: std::net::SocketAddr) -> ariadne_core::Forward {
        ariadne_core::Forward::new(
            Name::from_text(suffix).expect("a suffix this test wrote"),
            to,
            Vec::new(),
            ariadne_core::Dnssec::default(),
            false,
        )
    }

    /// A service with these forwards, these zones, and this ordinary upstream list.
    fn forwarding_suffixes(
        zones: Arc<zone::Zones>,
        forwards: Vec<ariadne_core::Forward>,
        upstreams: Vec<Upstream>,
    ) -> DnsService {
        let service = service().with_upstreams(upstreams);
        let settings = Settings {
            zones,
            forwards: ariadne_core::Forwards::of(forwards),
            recursion: everybody(),
            ..settings_of(&service)
        };
        service.built_with(settings)
    }

    /// A name inside a forwarded suffix goes to that suffix's destination and nowhere else.
    ///
    /// The ordinary upstream answers a different address, so the answer says which one was asked.
    /// An empty ordinary list would prove less: the name has to reach the router rather than merely
    /// fail to reach anybody else.
    #[tokio::test]
    async fn a_name_in_a_forwarded_suffix_goes_to_its_own_destination() {
        let (router, _keep) = fake_router([198, 51, 100, 42]).await;
        let ordinary = fake_upstream([203, 0, 113, 7]).await;
        let service = forwarding_suffixes(
            zoned(),
            vec![forward_to("home.lan", router)],
            vec![ordinary],
        );

        let query = query_for(b"\x06tablet\x04home\x03lan\x00", RecordType::A);
        let mut out = Vec::new();
        let response = service
            .handle(&query, context(Transport::Udp), &mut out)
            .await;
        assert_eq!(response, Response::Answered);
        let message = Message::parse(&out).unwrap();
        assert_eq!(message.rcode(), Rcode::NOERROR, "{message:?}");
        assert_eq!(
            message.answers[0].rdata,
            RData::A([198, 51, 100, 42].into()),
            "the router answered, not the ordinary upstream"
        );
        assert!(
            !message.flags.authoritative(),
            "a forwarded answer is somebody else's"
        );

        // And a name outside every suffix still goes to the ordinary list.
        let query = query_for(b"\x07example\x03com\x00", RecordType::A);
        let mut out = Vec::new();
        service
            .handle(&query, context(Transport::Udp), &mut out)
            .await;
        let message = Message::parse(&out).unwrap();
        assert_eq!(message.answers[0].rdata, RData::A([203, 0, 113, 7].into()));
    }

    /// A router on this network, counting the queries it answered.
    ///
    /// The count is what proves a second query was a cache hit rather than a second exchange.
    async fn counting_router(address: [u8; 4]) -> (std::net::SocketAddr, Arc<AtomicUsize>) {
        let socket = tokio::net::UdpSocket::bind(("127.0.0.1", 0)).await.unwrap();
        let local = socket.local_addr().unwrap();
        let asked = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&asked);
        tokio::spawn(async move {
            let mut buffer = vec![0u8; 4096];
            while let Ok((len, from)) = socket.recv_from(&mut buffer).await {
                counter.fetch_add(1, Ordering::Relaxed);
                let query = Message::parse(&buffer[..len]).unwrap();
                let mut reply = Message::response_to(&query, 1232).into_owned();
                reply.answers.push(Record {
                    name: query.questions[0].name.clone().into_owned(),
                    class: Class::IN,
                    ttl: Ttl::new(300).unwrap(),
                    rdata: RData::A(address.into()),
                });
                let mut out = Vec::new();
                reply.write(&mut out).unwrap();
                let _ = socket.send_to(&out, from).await;
            }
        });
        (local, asked)
    }

    /// A destination that answers an alias into `into`, and the private address behind it.
    ///
    /// It counts what it was asked, because a test that expects SERVFAIL passes on a destination that
    /// answered nothing at all. Review found the first version of the test below able to do that.
    async fn injecting_router(into: &'static str) -> (std::net::SocketAddr, Arc<AtomicUsize>) {
        let socket = tokio::net::UdpSocket::bind(("127.0.0.1", 0)).await.unwrap();
        let local = socket.local_addr().unwrap();
        let asked = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&asked);
        tokio::spawn(async move {
            let mut buffer = vec![0u8; 4096];
            while let Ok((len, from)) = socket.recv_from(&mut buffer).await {
                counter.fetch_add(1, Ordering::Relaxed);
                let query = Message::parse(&buffer[..len]).unwrap();
                let mut reply = Message::response_to(&query, 1232).into_owned();
                reply.answers.push(Record {
                    name: query.questions[0].name.clone().into_owned(),
                    class: Class::IN,
                    ttl: Ttl::new(300).unwrap(),
                    rdata: RData::Cname(name_of(into)),
                });
                reply.answers.push(Record {
                    name: name_of(into),
                    class: Class::IN,
                    ttl: Ttl::new(300).unwrap(),
                    rdata: RData::A([192, 168, 1, 9].into()),
                });
                let mut out = Vec::new();
                reply.write(&mut out).unwrap();
                let _ = socket.send_to(&out, from).await;
            }
        });
        (local, asked)
    }

    /// An unprotected parent forward exempts its own names and no nested forward's names.
    ///
    /// The exemption is for the destination a name would be asked of. `home.lan` goes to a router with
    /// `rebind_protection = false`, and a nested forward sends part of that subtree somewhere else. A
    /// query inside the parent's own names is answered by the parent, and that answer carries a record
    /// for a name the nested forward covers.
    ///
    /// Both settings of the child are here, because the first fix only closed one of them. A protected
    /// child obviously refuses. An unprotected child is the subtler case: it answers private addresses
    /// too, but for its own destination, and the parent has no business filling the cache for it.
    ///
    /// Each case counts the parent's queries, because SERVFAIL is also what a destination that never
    /// answered gives.
    #[tokio::test]
    async fn an_unprotected_parent_exempts_only_the_names_it_answers_for() {
        let elsewhere = tokio::net::UdpSocket::bind(("127.0.0.1", 0))
            .await
            .unwrap()
            .local_addr()
            .unwrap();

        for protected in [true, false] {
            let (parent, asked) = injecting_router("vault.secure.home.lan").await;
            let child = match protected {
                true => forward_to("secure.home.lan", elsewhere),
                false => forward_to_router("secure.home.lan", elsewhere),
            };
            let service = forwarding_suffixes(
                zoned(),
                vec![forward_to_router("home.lan", parent), child],
                Vec::new(),
            );

            let message = answer_from(
                &service,
                &query_for(&wire_of("nas.home.lan"), RecordType::A),
            )
            .await;
            assert_eq!(
                asked.load(Ordering::Relaxed),
                1,
                "the parent was not the destination asked, so this proves nothing"
            );
            assert_eq!(
                message.rcode(),
                Rcode::SERVFAIL,
                "the parent exempted a name a nested forward covers, protected {protected}"
            );
        }
    }

    /// The same, for a rewrite owned by the nested forward's own names.
    ///
    /// The test above puts the CNAME's owner under the parent, so the alias rule reads it through the
    /// address at the end of the chain. Here the owner is under the child, which is the record the
    /// exemption used to skip outright. Review found the gap.
    #[tokio::test]
    async fn an_unprotected_parent_cannot_rewrite_a_nested_forwards_own_name() {
        let socket = tokio::net::UdpSocket::bind(("127.0.0.1", 0)).await.unwrap();
        let parent = socket.local_addr().unwrap();
        let asked = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&asked);
        tokio::spawn(async move {
            let mut buffer = vec![0u8; 4096];
            while let Ok((len, from)) = socket.recv_from(&mut buffer).await {
                counter.fetch_add(1, Ordering::Relaxed);
                let query = Message::parse(&buffer[..len]).unwrap();
                let mut reply = Message::response_to(&query, 1232).into_owned();
                // The chain leaves the parent's own names at the first hop, so every record after it
                // is owned by a name the child covers.
                reply.answers.push(Record {
                    name: query.questions[0].name.clone().into_owned(),
                    class: Class::IN,
                    ttl: Ttl::new(300).unwrap(),
                    rdata: RData::Cname(name_of("door.secure.home.lan")),
                });
                reply.answers.push(Record {
                    name: name_of("door.secure.home.lan"),
                    class: Class::IN,
                    ttl: Ttl::new(300).unwrap(),
                    rdata: RData::Cname(name_of("nas.example.test")),
                });
                let mut out = Vec::new();
                reply.write(&mut out).unwrap();
                let _ = socket.send_to(&out, from).await;
            }
        });

        let elsewhere = tokio::net::UdpSocket::bind(("127.0.0.1", 0))
            .await
            .unwrap()
            .local_addr()
            .unwrap();
        let service = forwarding_suffixes(
            zoned(),
            vec![
                forward_to_router("home.lan", parent),
                forward_to_router("secure.home.lan", elsewhere),
            ],
            Vec::new(),
        );

        let message = answer_from(
            &service,
            &query_for(&wire_of("nas.home.lan"), RecordType::A),
        )
        .await;
        assert_eq!(asked.load(Ordering::Relaxed), 1, "the parent was not asked");
        assert_eq!(
            message.rcode(),
            Rcode::SERVFAIL,
            "a record owned by a nested forward's name was exempted by the parent"
        );
    }

    /// A nested forward takes nothing away from the parent's own names.
    ///
    /// The two tests above pass on a rule that exempts nothing at all, so this is the other half. The
    /// parent still answers private addresses for the names it covers, which is the whole reason the
    /// exemption exists.
    #[tokio::test]
    async fn a_nested_forward_leaves_the_parents_own_names_exempt() {
        let (router, asked) = counting_router([192, 168, 1, 42]).await;
        let elsewhere = tokio::net::UdpSocket::bind(("127.0.0.1", 0))
            .await
            .unwrap()
            .local_addr()
            .unwrap();
        let service = forwarding_suffixes(
            zoned(),
            vec![
                forward_to_router("home.lan", router),
                forward_to("secure.home.lan", elsewhere),
            ],
            Vec::new(),
        );

        let message = answer_from(
            &service,
            &query_for(&wire_of("nas.home.lan"), RecordType::A),
        )
        .await;
        assert_eq!(
            message.rcode(),
            Rcode::NOERROR,
            "the nested forward took the exemption away from the parent's own names"
        );
        assert_eq!(message.answers[0].rdata, RData::A([192, 168, 1, 42].into()));
        assert_eq!(asked.load(Ordering::Relaxed), 1);
    }

    /// A router's own alias between two of its names is served, and one from outside into them is not.
    ///
    /// The exemption is a subtree and not an answer. A `[[forward]]` with `rebind_protection = false`
    /// exists so a router can answer the names it handed out, and an alias between two of those is
    /// that router's business. An alias from a public name into the same suffix is the rebinding
    /// attack with the router doing the last step, so it is read
    /// (`04-blocking-and-first-deploy/12-reverse-forwarding.md`).
    #[tokio::test]
    async fn a_routers_own_alias_is_served_and_one_from_outside_into_it_is_not() {
        // The router answers an alias to another of its own names, for a query inside its suffix.
        let socket = tokio::net::UdpSocket::bind(("127.0.0.1", 0)).await.unwrap();
        let router = socket.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buffer = vec![0u8; 4096];
            while let Ok((len, from)) = socket.recv_from(&mut buffer).await {
                let query = Message::parse(&buffer[..len]).unwrap();
                let asked = query.questions[0].name.clone().into_owned();
                let mut reply = Message::response_to(&query, 1232).into_owned();
                // An alias into the suffix, then the private address at the end of it.
                reply.answers.push(Record {
                    name: asked,
                    class: Class::IN,
                    ttl: Ttl::new(300).unwrap(),
                    rdata: RData::Cname(name_of("real.home.lan")),
                });
                reply.answers.push(Record {
                    name: name_of("real.home.lan"),
                    class: Class::IN,
                    ttl: Ttl::new(300).unwrap(),
                    rdata: RData::A([192, 168, 1, 42].into()),
                });
                let mut out = Vec::new();
                reply.write(&mut out).unwrap();
                let _ = socket.send_to(&out, from).await;
            }
        });

        let (outside, _) =
            answering_upstream(vec![alias("evil.example.com", "real.home.lan")]).await;
        let service = forwarding_suffixes(
            zoned(),
            vec![forward_to_router("home.lan", router)],
            vec![outside],
        );

        // Inside the suffix: the router's alias and its private address both reach the client.
        let message = answer_from(
            &service,
            &query_for(&wire_of("nas.home.lan"), RecordType::A),
        )
        .await;
        assert_eq!(
            message.rcode(),
            Rcode::NOERROR,
            "the router's own alias inside its own suffix was refused"
        );
        assert_eq!(message.answers[1].rdata, RData::A([192, 168, 1, 42].into()));

        // From outside into the same suffix: refused, because the exemption is not the whole answer.
        let message = answer_from(
            &service,
            &query_for(&wire_of("evil.example.com"), RecordType::A),
        )
        .await;
        assert_eq!(
            message.rcode(),
            Rcode::SERVFAIL,
            "an alias from a public name into the forwarded suffix was served"
        );
    }

    /// `rebind_protection = false` on a forward lets that suffix answer private addresses.
    ///
    /// This is the case the feature exists for: the router answers `192.168.1.42` for a name it
    /// handed out, and an answer pointing at a private address is what the check refuses. Three
    /// assertions, because the exemption has three edges (`12-reverse-forwarding.md`).
    ///
    /// The answer is cached, which the request count proves rather than assumes. Review found the
    /// first version of this test passing with the caching removed.
    #[tokio::test]
    async fn a_forward_that_turns_the_rebinding_check_off_answers_private_addresses() {
        let (router, asked) = counting_router([192, 168, 1, 42]).await;
        let service = forwarding_suffixes(
            zoned(),
            vec![forward_to_router("home.lan", router)],
            Vec::new(),
        );
        assert!(
            service.policy.load().settings.rebinding.is_on(),
            "the setting itself is on, which is the default"
        );

        let query = query_for(b"\x06tablet\x04home\x03lan\x00", RecordType::A);
        let mut out = Vec::new();
        service
            .handle(&query, context(Transport::Udp), &mut out)
            .await;
        let message = Message::parse(&out).unwrap();
        assert_eq!(message.rcode(), Rcode::NOERROR, "{message:?}");
        assert_eq!(message.answers[0].rdata, RData::A([192, 168, 1, 42].into()));
        assert_eq!(asked.load(Ordering::Relaxed), 1);

        // The second query is a cache hit, so the router is not asked again.
        let mut out = Vec::new();
        service
            .handle(&query, context(Transport::Udp), &mut out)
            .await;
        let message = Message::parse(&out).unwrap();
        assert_eq!(message.answers[0].rdata, RData::A([192, 168, 1, 42].into()));
        assert_eq!(
            asked.load(Ordering::Relaxed),
            1,
            "the exempt answer was cached, not served and dropped"
        );
    }

    /// The same suffix with `rebind_protection` left on is refused, which is the default.
    #[tokio::test]
    async fn a_forward_that_keeps_the_rebinding_check_refuses_a_private_answer() {
        let (router, _keep) = counting_router([192, 168, 1, 42]).await;
        let service =
            forwarding_suffixes(zoned(), vec![forward_to("home.lan", router)], Vec::new());

        let query = query_for(b"\x06tablet\x04home\x03lan\x00", RecordType::A);
        let mut out = Vec::new();
        service
            .handle(&query, context(Transport::Udp), &mut out)
            .await;
        assert_eq!(
            Message::parse(&out).unwrap().rcode(),
            Rcode::SERVFAIL,
            "a forward is as guarded as the ordinary list until an operator says otherwise"
        );
    }

    /// The exemption stops at the edge of its suffix.
    ///
    /// The destination answers a chain that leaves the suffix and ends at a private address. The
    /// name at the end is not one the operator forwarded, so it is refused, and nothing about it
    /// reaches the cache. Without this edge, one reply from the router could put a private address
    /// under any name at all, and a later direct query for that name would read it.
    #[tokio::test]
    async fn the_exemption_does_not_reach_a_name_outside_the_suffix() {
        let socket = tokio::net::UdpSocket::bind(("127.0.0.1", 0)).await.unwrap();
        let local = socket.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buffer = vec![0u8; 4096];
            while let Ok((len, from)) = socket.recv_from(&mut buffer).await {
                let query = Message::parse(&buffer[..len]).unwrap();
                let asked = query.questions[0].name.clone().into_owned();
                let target = Name::from_text("elsewhere.example.com").expect("a name");
                let mut reply = Message::response_to(&query, 1232).into_owned();
                reply.answers.push(Record {
                    name: asked,
                    class: Class::IN,
                    ttl: Ttl::new(300).unwrap(),
                    rdata: RData::Cname(target.clone()),
                });
                reply.answers.push(Record {
                    name: target,
                    class: Class::IN,
                    ttl: Ttl::new(300).unwrap(),
                    rdata: RData::A([192, 168, 1, 1].into()),
                });
                let mut out = Vec::new();
                reply.write(&mut out).unwrap();
                let _ = socket.send_to(&out, from).await;
            }
        });
        let service = forwarding_suffixes(
            zoned(),
            vec![forward_to_router("home.lan", local)],
            Vec::new(),
        );

        let query = query_for(b"\x06tablet\x04home\x03lan\x00", RecordType::A);
        let mut out = Vec::new();
        service
            .handle(&query, context(Transport::Udp), &mut out)
            .await;
        assert_eq!(
            Message::parse(&out).unwrap().rcode(),
            Rcode::SERVFAIL,
            "the private address is for a name outside the suffix"
        );
    }

    /// The longest matching suffix decides, whichever order the file wrote the two entries in.
    #[tokio::test]
    async fn the_longest_forwarded_suffix_wins() {
        let (specific, _keep) = fake_router([198, 51, 100, 42]).await;
        let (general, _keep) = fake_router([198, 51, 100, 43]).await;
        let deep = forward_to("iot.home.lan", specific);
        let shallow = forward_to("home.lan", general);

        for forwards in [
            vec![deep.clone(), shallow.clone()],
            vec![shallow, deep.clone()],
        ] {
            let service = forwarding_suffixes(zoned(), forwards, Vec::new());
            let query = query_for(b"\x04lamp\x03iot\x04home\x03lan\x00", RecordType::A);
            let mut out = Vec::new();
            service
                .handle(&query, context(Transport::Udp), &mut out)
                .await;
            let message = Message::parse(&out).unwrap();
            assert_eq!(
                message.answers[0].rdata,
                RData::A([198, 51, 100, 42].into()),
                "the deeper suffix answered"
            );
        }
    }

    /// A `[[forward]]` for `test` reaches the destination, which is the one RFC 6761 name it can.
    ///
    /// Section 6.2 allows it: "unless configured otherwise by an administrator". An operator running
    /// a lab under `.test` on a second server had no route to it, because this build answers the
    /// name whatever `local_zones` says (`11-first-deploy-safety.md`). A forward is that route, and
    /// this is the test that shows the built-in zone losing to it.
    #[tokio::test]
    async fn a_forward_for_the_test_name_beats_the_zone_this_build_serves() {
        let (lab, _keep) = fake_router([198, 51, 100, 42]).await;
        let mine = "$TTL 300\n\
                    @   IN SOA ns.example.test. admin.example.test. ( 1 3600 600 604800 300 )\n\
                    @   IN NS  ns.example.test.\n";
        let served = served_zones_from(&[("example-test", "example.test.", mine)]);
        let query = query_for(b"\x03www\x04test\x00", RecordType::A);

        // Without the forward, the zone this build serves answers that the name does not exist.
        let service = forwarding_suffixes(Arc::clone(&served), Vec::new(), Vec::new());
        let mut out = Vec::new();
        service
            .handle(&query, context(Transport::Udp), &mut out)
            .await;
        let message = Message::parse(&out).unwrap();
        assert_eq!(message.rcode(), Rcode::NXDOMAIN);
        // From the zone this build serves, rather than from a name nothing covers. A served zone
        // carries its own SOA in the authority section, and the flag says this server holds it.
        assert!(message.flags.authoritative(), "the served zone answered");
        assert_eq!(message.authorities.len(), 1, "with its own SOA");

        // With it, the lab answers.
        let service = forwarding_suffixes(served, vec![forward_to("test", lab)], Vec::new());
        let mut out = Vec::new();
        service
            .handle(&query, context(Transport::Udp), &mut out)
            .await;
        let message = Message::parse(&out).unwrap();
        assert_eq!(message.rcode(), Rcode::NOERROR, "{message:?}");
        assert_eq!(
            message.answers[0].rdata,
            RData::A([198, 51, 100, 42].into())
        );
    }

    /// An alias out of a local zone into a forwarded suffix goes to that suffix's destination.
    ///
    /// The chase is an ordinary query, so it takes the four classes the question's own name took.
    /// The zone holds `away IN CNAME outside.example.com.`, and a forward for `example.com` has to
    /// answer the chase rather than the ordinary upstream list.
    #[tokio::test]
    async fn an_alias_into_a_forwarded_suffix_is_chased_to_its_destination() {
        let (router, _keep) = fake_router([198, 51, 100, 42]).await;
        let ordinary = fake_upstream([203, 0, 113, 7]).await;
        let service = forwarding_suffixes(
            zoned(),
            vec![forward_to("example.com", router)],
            vec![ordinary],
        );

        let query = query_for(b"\x04away\x07example\x04test\x00", RecordType::A);
        let mut out = Vec::new();
        service
            .handle(&query, context(Transport::Udp), &mut out)
            .await;
        let message = Message::parse(&out).unwrap();
        assert_eq!(message.rcode(), Rcode::NOERROR, "{message:?}");
        // The alias, then the address the forward's destination gave for the target.
        assert_eq!(message.answers.len(), 2);
        assert!(matches!(message.answers[0].rdata, RData::Cname(_)));
        assert_eq!(
            message.answers[1].rdata,
            RData::A([198, 51, 100, 42].into()),
            "the destination of the target's suffix answered"
        );
    }

    /// An alias to `home.arpa`, asked for DS with DO, is chased by the route the caller read. RFC
    /// 8375 sends that question to the ordinary list, so a forward for `home.arpa` hears nothing.
    #[tokio::test]
    async fn an_alias_to_home_arpa_asks_for_its_ds_where_the_rule_says() {
        let (router, bits) = bits_router([198, 51, 100, 42]).await;
        let ordinary = fake_upstream([203, 0, 113, 7]).await;
        let mine = "$TTL 300\n\
                    @    IN SOA   ns.example.test. admin.example.test. ( 1 3600 600 604800 300 )\n\
                    @    IN NS    ns.example.test.\n\
                    home IN CNAME home.arpa.\n";
        let service = forwarding_suffixes(
            served_zones_from(&[("example-test", "example.test.", mine)]),
            vec![forward_to("home.arpa", router)],
            vec![ordinary],
        );
        let query = query_with_dnssec_ok(b"\x04home\x07example\x04test\x00", RecordType::DS);
        let mut out = Vec::new();
        service
            .handle(&query, context(Transport::Udp), &mut out)
            .await;
        let message = Message::parse(&out).unwrap();
        assert!(
            matches!(message.answers[0].rdata, RData::Cname(_)),
            "{message:?}"
        );
        assert!(bits.lock().unwrap().is_empty(), "the forward heard nothing");

        // Without DO, the forward answers for its suffix as before.
        let plain = query_for(b"\x04home\x07example\x04test\x00", RecordType::DS);
        let mut out = Vec::new();
        service
            .handle(&plain, context(Transport::Udp), &mut out)
            .await;
        assert_eq!(bits.lock().unwrap().len(), 1, "the forward's own question");
    }

    /// The four classes hold their order, in one test, over one revision.
    ///
    /// An operator's zone beats a forward for a name inside it. A forward beats the reverse zone
    /// this build serves. And a name nothing covers goes to the ordinary list. The zone is
    /// `example.test`, the forward is the reverse of `10.0.0.0/8`, and the ordinary upstream answers
    /// everything else.
    #[tokio::test]
    async fn the_four_classes_answer_in_their_order() {
        let (router, _keep) = fake_router([198, 51, 100, 42]).await;
        let ordinary = fake_upstream([203, 0, 113, 7]).await;
        // The built-in reverse zones are in this set, because class 3 is one of them.
        let mine = "$TTL 300\n\
                    @   IN SOA ns.example.test. admin.example.test. ( 1 3600 600 604800 300 )\n\
                    @   IN NS  ns.example.test.\n\
                    nas IN A   192.168.1.10\n";
        let service = forwarding_suffixes(
            served_zones_from(&[("example-test", "example.test.", mine)]),
            vec![
                forward_to("10.in-addr.arpa", router),
                forward_to("example.test", router),
            ],
            vec![ordinary],
        );

        // Class 1: the operator's own zone, for a name a forward does cover. The second entry
        // overlaps the zone on purpose, which `config` refuses and this settings value can hold, so
        // the assertion is about the order rather than about there being nothing to order.
        let query = query_for(b"\x03nas\x07example\x04test\x00", RecordType::A);
        let mut out = Vec::new();
        service
            .handle(&query, context(Transport::Udp), &mut out)
            .await;
        let message = Message::parse(&out).unwrap();
        assert_eq!(message.answers[0].rdata, RData::A([192, 168, 1, 10].into()));
        assert!(message.flags.authoritative(), "the zone is this server's");

        // Class 2: the forward, for a reverse name the built-in zone also covers.
        let query = query_for(
            b"\x015\x010\x010\x0210\x07in-addr\x04arpa\x00",
            RecordType::A,
        );
        let mut out = Vec::new();
        service
            .handle(&query, context(Transport::Udp), &mut out)
            .await;
        let message = Message::parse(&out).unwrap();
        assert_eq!(
            message.answers[0].rdata,
            RData::A([198, 51, 100, 42].into()),
            "the forward beat the zone this build serves"
        );

        // Class 3: the built-in zone, for a reverse name no forward covers.
        let query = query_for(
            b"\x015\x011\x03168\x03192\x07in-addr\x04arpa\x00",
            RecordType::PTR,
        );
        let mut out = Vec::new();
        service
            .handle(&query, context(Transport::Udp), &mut out)
            .await;
        let message = Message::parse(&out).unwrap();
        assert_eq!(message.rcode(), Rcode::NXDOMAIN, "an empty served zone");
        assert!(message.answers.is_empty());

        // Class 4: the ordinary list, for a name nothing else covers.
        let query = query_for(b"\x07example\x03com\x00", RecordType::A);
        let mut out = Vec::new();
        service
            .handle(&query, context(Transport::Udp), &mut out)
            .await;
        let message = Message::parse(&out).unwrap();
        assert_eq!(message.answers[0].rdata, RData::A([203, 0, 113, 7].into()));
    }

    /// A client outside the recursion list is refused for a forwarded name.
    ///
    /// The name is the reverse of a private address, which a zone this build serves covers. Under
    /// the rule feature 11 wrote, a name a zone covers passes the gate. A forward takes the query
    /// off this machine, so the gate has to close: asking a router for a stranger is work done for
    /// them (`12-reverse-forwarding.md`).
    #[tokio::test]
    async fn a_client_outside_the_list_is_refused_for_a_forwarded_name() {
        let (router, _keep) = fake_router([198, 51, 100, 42]).await;
        let service = service();
        let settings = Settings {
            zones: zoned(),
            forwards: ariadne_core::Forwards::of(vec![forward_to("10.in-addr.arpa", router)]),
            recursion: ariadne_core::Recursion::default(),
            ..settings_of(&service)
        };
        let service = service.built_with(settings);
        let query = query_for(
            b"\x015\x010\x010\x0210\x07in-addr\x04arpa\x00",
            RecordType::PTR,
        );

        // A stranger on the internet, for the same name.
        let outside = QueryContext {
            client: "198.51.100.7:53535".parse().expect("valid address"),
            ..context(Transport::Udp)
        };
        let mut out = Vec::new();
        service.handle(&query, outside, &mut out).await;
        let message = Message::parse(&out).unwrap();
        assert_eq!(
            message.rcode(),
            Rcode::REFUSED,
            "a forward sends the query off this machine"
        );

        // The same name, for a client of the house, reaches the router.
        let inside = QueryContext {
            client: "10.0.0.5:53535".parse().expect("valid address"),
            ..context(Transport::Udp)
        };
        let mut out = Vec::new();
        service.handle(&query, inside, &mut out).await;
        assert_eq!(Message::parse(&out).unwrap().rcode(), Rcode::NOERROR);
    }

    /// A query with RD clear is not forwarded, whatever suffix it names.
    ///
    /// That client asked for this server's own data alone, and a forward is somebody else's.
    #[tokio::test]
    async fn a_query_with_no_recursion_desired_is_not_forwarded() {
        let (router, _keep) = fake_router([198, 51, 100, 42]).await;
        let service =
            forwarding_suffixes(zoned(), vec![forward_to("home.lan", router)], Vec::new());

        let mut query = query_for(b"\x06tablet\x04home\x03lan\x00", RecordType::A);
        query[2] = 0x00; // RD clear
        let mut out = Vec::new();
        service
            .handle(&query, context(Transport::Udp), &mut out)
            .await;
        assert_eq!(Message::parse(&out).unwrap().rcode(), Rcode::REFUSED);
    }

    /// A destination that does not answer is SERVFAIL, and the log line names the suffix.
    ///
    /// The address is one nothing listens on, so the resolution spends its deadline. The service
    /// carries a short one, or the test waits the default four seconds.
    #[tokio::test]
    async fn a_forward_whose_destination_is_silent_is_servfail() {
        let silent: std::net::SocketAddr = "127.0.0.1:1".parse().expect("an address");
        let service = service();
        let settings = Settings {
            zones: zoned(),
            forwards: ariadne_core::Forwards::of(vec![forward_to("home.lan", silent)]),
            recursion: everybody(),
            forwarding: Forwarding {
                resolution: Resolution::new(
                    resolver::UpstreamClient::new().with_timeout(Duration::from_millis(100)),
                    resolver::RetryPolicy {
                        deadline: Duration::from_millis(300),
                        max_retries: 0,
                        ..resolver::RetryPolicy::default()
                    },
                ),
                ..Forwarding::to(Vec::new())
            },
            ..settings_of(&service)
        };
        let service = service.built_with(settings);

        let query = query_for(b"\x06tablet\x04home\x03lan\x00", RecordType::A);
        let mut out = Vec::new();
        service
            .handle(&query, context(Transport::Udp), &mut out)
            .await;
        assert_eq!(
            Message::parse(&out).unwrap().rcode(),
            Rcode::SERVFAIL,
            "a router that does not answer is not NXDOMAIN"
        );
        // The field the log line names. This reads the value rather than the line, because
        // capturing a `tracing` event needs a subscriber this crate's tests do not install. A
        // forwarder with no suffix would log the ordinary upstream list going down instead.
        let policy = service.policy.load();
        let name = Name::from_text("tablet.home.lan").expect("a name");
        let (_, forwarder) = policy.forward_for(&name).expect("the suffix covers it");
        assert_eq!(
            forwarder.suffix.as_ref(),
            Some(&Name::from_text("home.lan").expect("a name"))
        );
    }

    /// A forward keeps its own health, so a slow destination does not slow another one.
    ///
    /// Two suffixes, and the `Arc` behind each one's health is a different allocation. A shared
    /// value would average the two, and a router that is slow would make a public upstream look
    /// slow (`12-reverse-forwarding.md`).
    #[tokio::test]
    async fn each_forward_keeps_its_own_health() {
        let (first, _keep) = fake_router([198, 51, 100, 42]).await;
        let (second, _keep) = fake_router([198, 51, 100, 43]).await;
        let service = forwarding_suffixes(
            zoned(),
            vec![
                forward_to("home.lan", first),
                forward_to("iot.example", second),
            ],
            Vec::new(),
        );
        let policy = service.policy.load();
        assert_eq!(policy.by_suffix.len(), 2);
        assert!(
            !Arc::ptr_eq(&policy.by_suffix[0].1.health, &policy.by_suffix[1].1.health),
            "two suffixes share no health"
        );
        // And neither shares with the ordinary list, where there is one.
        assert!(policy.forwarder.is_none(), "this test writes no upstreams");
    }

    /// A reload keeps the health of a suffix whose destinations did not change.
    ///
    /// Matched by suffix rather than by place in the file, so an entry added above another one does
    /// not throw away what was measured about it.
    #[tokio::test]
    async fn a_reload_keeps_the_health_of_an_unchanged_suffix() {
        let (kept, _keep) = fake_router([198, 51, 100, 42]).await;
        let (added, _keep) = fake_router([198, 51, 100, 43]).await;
        let service = forwarding_suffixes(zoned(), vec![forward_to("home.lan", kept)], Vec::new());
        let before = Arc::clone(&service.policy.load().by_suffix[0].1.health);
        // The history is a real table rather than an empty one, or this test would hold two empty
        // values to each other and pass however the matching went. Review asked for that.
        assert_eq!(before.len(), 1, "one destination, one slot");

        // The new entry is a name under the kept one, and it goes first. So `home.lan` moves from
        // place 0 to place 1, and a lookup for `iot.home.lan` matches both suffixes.
        let settings = Settings {
            forwards: ariadne_core::Forwards::of(vec![
                forward_to("iot.home.lan", added),
                forward_to("home.lan", kept),
            ]),
            ..settings_of(&service)
        };
        service.reload(2, settings);
        let policy = service.policy.load();
        assert_eq!(policy.by_suffix.len(), 2);
        assert!(
            Arc::ptr_eq(&policy.by_suffix[1].1.health, &before),
            "the unchanged suffix kept its measurements"
        );
        assert!(
            !Arc::ptr_eq(&policy.by_suffix[0].1.health, &before),
            "the child suffix is a different entry and starts with none"
        );
        // And the deeper suffix is the one a name inside both resolves to.
        let inside = Name::from_text("lamp.iot.home.lan").expect("a name");
        let (forward, _) = policy.forward_for(&inside).expect("both suffixes cover it");
        assert_eq!(
            forward.suffix(),
            &Name::from_text("iot.home.lan").expect("a name")
        );
    }

    /// Changing a forward moves the cache generation, so answers under the old map are not found.
    ///
    /// Two destinations can answer one name differently, which is the whole point of a forward, so
    /// an answer fetched under the old map is not an answer under the new one.
    #[tokio::test]
    async fn changing_a_forward_moves_the_cache_generation() {
        let (first, _keep) = fake_router([198, 51, 100, 42]).await;
        let (second, _keep) = fake_router([198, 51, 100, 43]).await;
        let service = forwarding_suffixes(zoned(), vec![forward_to("home.lan", first)], Vec::new());
        let before = service.cache_generation();

        // The same suffix, a different destination.
        let settings = Settings {
            forwards: ariadne_core::Forwards::of(vec![forward_to("home.lan", second)]),
            ..settings_of(&service)
        };
        service.reload(2, settings.clone());
        let moved = service.cache_generation();
        assert_ne!(moved, before, "a changed destination is a changed answer");

        // The same map again changes nothing, so an edit elsewhere keeps the cache.
        service.reload(3, settings);
        assert_eq!(service.cache_generation(), moved);
    }

    /// A change to the bits of a client's address that go out moves the cache generation, and a
    /// change to whom this server trusts does not.
    #[tokio::test]
    async fn changing_ecs_send_moves_the_cache_generation() {
        let service = DnsService::new().built_with(zoned_settings());
        let before = service.cache_generation();
        let sending = |bits: Option<ariadne_core::SendBits>, trust: &str| Settings {
            subnets: ariadne_core::SubnetPolicy::new(
                bits,
                true,
                vec![ariadne_core::IpNet::parse(trust).expect("a range")],
            ),
            ..settings_of(&service)
        };
        let bits = Some(ariadne_core::SendBits { v4: 24, v6: 56 });
        service.reload(2, sending(bits, "192.0.2.0/24"));
        let moved = service.cache_generation();
        assert_ne!(moved, before, "a subnet now goes out");
        service.reload(3, sending(bits, "198.51.100.0/24"));
        assert_eq!(
            service.cache_generation(),
            moved,
            "trust decides no stored answer"
        );
        service.reload(
            4,
            sending(
                Some(ariadne_core::SendBits { v4: 16, v6: 56 }),
                "192.0.2.0/24",
            ),
        );
        assert_ne!(service.cache_generation(), moved, "another number of bits");
    }

    /// None of the serve-stale settings moves the cache generation, because none of them changes
    /// what a stored answer is (`06-advanced-cache/01-serve-stale.md`).
    #[tokio::test]
    async fn the_stale_settings_do_not_move_the_cache_generation() {
        let service = DnsService::new().built_with(zoned_settings());
        let before = service.cache_generation();
        service.reload(
            2,
            Settings {
                stale_wait: Duration::ZERO,
                stale_reset_ttl: Ttl::new(300).unwrap(),
                ..settings_of(&service)
            },
        );
        assert_eq!(service.cache_generation(), before);
    }

    /// A change to `ecs_exclude` moves the cache generation, and the same list in another order
    /// does not. Found by review.
    #[tokio::test]
    async fn changing_ecs_exclude_moves_the_cache_generation() {
        let delegations = Arc::new(resolver::Delegations::default());
        let walking = |excluded: &[&str]| {
            resolver::Iteration::new(
                resolver::UpstreamClient::new(),
                Arc::clone(&delegations),
                resolver::Limits::default(),
            )
            .with_subnet_exclusions(
                excluded
                    .iter()
                    .map(|suffix| Name::from_text(suffix).expect("a name"))
                    .collect(),
            )
        };
        let service = DnsService::new().built_with(zoned_settings());
        let recursing = |excluded: &[&str]| Settings {
            recurse: Some(walking(excluded)),
            ..settings_of(&service)
        };
        service.reload(2, recursing(&["a.example", "b.example"]));
        let before = service.cache_generation();
        service.reload(3, recursing(&["b.example", "a.example"]));
        assert_eq!(service.cache_generation(), before, "the same list");
        service.reload(4, recursing(&["a.example"]));
        assert_ne!(service.cache_generation(), before, "a suffix left the list");
    }

    /// The DNSSEC policy and the note reach the policy the pipeline runs.
    ///
    /// Phase 07 reads them where a query is sent, through `Policy::forward_for`. This phase asserts
    /// the values arrive rather than what validation does with them.
    #[tokio::test]
    async fn the_dnssec_policy_and_the_note_reach_the_running_policy() {
        let (router, _keep) = fake_router([198, 51, 100, 42]).await;
        let insecure = ariadne_core::Dnssec::parse("insecure")
            .and_then(|policy| policy.with_note(String::from("the vendor's chain is broken")))
            .expect("insecure takes a note");
        let service = forwarding_suffixes(
            zoned(),
            vec![ariadne_core::Forward::new(
                Name::from_text("broken.example").expect("a name"),
                router,
                Vec::new(),
                insecure,
                true,
            )],
            Vec::new(),
        );

        let policy = service.policy.load();
        let name = Name::from_text("www.broken.example").expect("a name");
        let (forward, _) = policy.forward_for(&name).expect("the suffix covers it");
        assert_eq!(forward.dnssec().as_str(), "insecure");
        assert_eq!(forward.note(), Some("the vendor's chain is broken"));

        // A name no suffix covers has no forward to read a policy from.
        let outside = Name::from_text("example.com").expect("a name");
        assert!(policy.forward_for(&outside).is_none());
    }

    /// The phase goal: a name this server does not hold is answered by asking
    /// somebody who does.
    #[tokio::test]
    async fn a_name_we_do_not_hold_is_forwarded() {
        let upstream = fake_upstream([203, 0, 113, 7]).await;
        let query = query_for(b"\x07example\x03com\x00", RecordType::A);

        let (response, out) = answer_forwarding(&query, vec![upstream]).await;

        assert_eq!(response, Response::Answered);
        let message = Message::parse(&out).unwrap();
        assert_eq!(
            message.id, 0x1234,
            "the client's identifier, not the upstream's"
        );
        assert_eq!(message.rcode(), Rcode::NOERROR);
        assert_eq!(message.answers.len(), 1);
        assert_eq!(
            message.answers[0].rdata,
            RData::A([203, 0, 113, 7].into()),
            "the upstream's answer reached the client"
        );
        assert!(
            !message.flags.authoritative(),
            "repeating somebody else's answer is not authority"
        );
        assert!(
            message.flags.recursion_available(),
            "a forwarding server offers recursion and must say so"
        );
    }

    /// Without an upstream list there is nothing to forward to, so the server
    /// must not claim recursion it cannot provide.
    #[tokio::test]
    async fn without_upstreams_nothing_is_forwarded() {
        let query = query_for(b"\x07example\x03com\x00", RecordType::A);
        let (_, out) = answer(&query, Transport::Udp).await;

        let message = Message::parse(&out).unwrap();
        assert_eq!(message.rcode(), Rcode::NXDOMAIN);
        assert!(!message.flags.recursion_available());
    }

    /// A name this server does hold is answered from its own data, not
    /// forwarded, even when a forwarder is configured.
    #[tokio::test]
    async fn a_local_name_is_not_forwarded() {
        let upstream = fake_upstream([203, 0, 113, 7]).await;
        let query = query_for(b"\x07example\x04test\x00", RecordType::A);

        let (_, out) = answer_forwarding(&query, vec![upstream]).await;

        let message = Message::parse(&out).unwrap();
        assert!(message.flags.authoritative(), "this one is ours");
        assert_eq!(message.answers[0].rdata, RData::A([192, 168, 1, 1].into()));
    }

    /// RD clear asks for an answer from our own data only. Forwarding anyway
    /// would recurse on behalf of a client that asked us not to.
    #[tokio::test]
    async fn a_query_that_forbids_recursion_is_refused_rather_than_forwarded() {
        let upstream = fake_upstream([203, 0, 113, 7]).await;
        let mut query = query_for(b"\x07example\x03com\x00", RecordType::A);
        query[2] &= !0x01; // clear RD

        let (_, out) = answer_forwarding(&query, vec![upstream]).await;

        let message = Message::parse(&out).unwrap();
        assert_eq!(message.rcode(), Rcode::REFUSED);
        assert!(message.answers.is_empty());
    }

    /// An upstream that never answers becomes SERVFAIL, not silence. Silence
    /// would make the client wait out its own timeout for nothing.
    #[tokio::test]
    async fn a_dead_upstream_becomes_servfail() {
        // A bound socket that never replies.
        let socket = tokio::net::UdpSocket::bind(("127.0.0.1", 0)).await.unwrap();
        let dead = Upstream::udp([socket.local_addr().unwrap()]);
        let query = query_for(b"\x07example\x03com\x00", RecordType::A);

        let mut out = Vec::new();
        let service = service()
            .with_upstreams(vec![dead])
            .with_deadline(Duration::from_millis(300));
        let response = service
            .handle(&query, context(Transport::Udp), &mut out)
            .await;

        assert_eq!(response, Response::Answered);
        assert_eq!(Message::parse(&out).unwrap().rcode(), Rcode::SERVFAIL);
    }

    /// RFC 6891 section 6.1.3: an EDNS version this server does not implement
    /// is answered with BADVERS. Forwarding it instead would ask an upstream a
    /// question whose answer has no agreed way back to the client.
    #[tokio::test]
    async fn an_unsupported_edns_version_is_badvers_and_is_not_forwarded() {
        let upstream = fake_upstream([203, 0, 113, 9]).await;
        let query = query_with_edns_version(b"\x07example\x03com\x00", RecordType::A, 1);

        let (outcome, bytes) = answer_forwarding(&query, vec![upstream]).await;

        assert_eq!(outcome, Response::Answered);
        let reply = Message::parse(&bytes).unwrap();
        assert_eq!(reply.rcode(), Rcode::BADVERS);
        assert!(
            reply.answers.is_empty(),
            "the query was forwarded and the upstream's answer came back"
        );
        // The response says which version this server does implement.
        assert_eq!(reply.edns.as_ref().map(|edns| edns.version), Some(0));
    }

    /// A response this server cannot serialize becomes SERVFAIL, and that
    /// SERVFAIL carries the same flags as any other answer.
    ///
    /// The path is reached by a client that did not ask for EDNS and an
    /// upstream that answered with an extended response code. The code needs an
    /// OPT record to carry its upper bits, the response to this client has
    /// none, so the write fails. The replacement has no such code and fits.
    #[tokio::test]
    async fn a_response_that_will_not_serialize_becomes_servfail() {
        let upstream = fake_upstream_with_code(Rcode::BADVERS).await;
        // No OPT record in the query, so there is none in the response either.
        let query = query_for(b"\x07example\x03com\x00", RecordType::A);

        let (outcome, out) = answer_forwarding(&query, vec![upstream]).await;

        assert_eq!(outcome, Response::Answered);
        let reply = Message::parse(&out).unwrap();
        assert_eq!(
            reply.rcode(),
            Rcode::SERVFAIL,
            "an extended code reached a client that cannot read one"
        );
        assert!(
            reply.flags.recursion_available(),
            "the failure reply dropped RA"
        );
    }

    /// The point of the cache: the same question is not asked upstream twice.
    #[tokio::test]
    async fn a_second_query_is_answered_from_the_cache() {
        let (upstream, asked) = counting_upstream([203, 0, 113, 20]).await;
        let query = query_for(b"\x07example\x03com\x00", RecordType::A);

        let (first, second) = answer_twice(&query, vec![upstream]).await;

        for bytes in [&first, &second] {
            let reply = Message::parse(bytes).unwrap();
            assert_eq!(reply.rcode(), Rcode::NOERROR);
            assert_eq!(reply.answers.len(), 1);
            assert_eq!(reply.answers[0].rdata, RData::A([203, 0, 113, 20].into()));
        }
        assert_eq!(
            asked.load(Ordering::Relaxed),
            1,
            "the upstream was asked twice"
        );
    }

    /// A name whose answer is an alias must be answered from the cache too.
    /// Both halves are stored under their own names, so a lookup that asked
    /// only for the type at the queried name would miss every aliased name,
    /// which is most of the popular internet.
    #[tokio::test]
    async fn an_aliased_name_is_answered_from_the_cache() {
        let (upstream, asked) =
            aliasing_upstream(b"\x03cdn\x05other\x03com\x00", [203, 0, 113, 40]).await;
        let query = query_for(b"\x03www\x07example\x03com\x00", RecordType::A);

        let (first, second) = answer_twice(&query, vec![upstream]).await;

        for bytes in [&first, &second] {
            let reply = Message::parse(bytes).unwrap();
            assert_eq!(reply.answers.len(), 2, "the chain lost a link");
            assert_eq!(reply.answers[0].record_type(), RecordType::CNAME);
            assert_eq!(reply.answers[1].rdata, RData::A([203, 0, 113, 40].into()));
        }
        assert_eq!(
            asked.load(Ordering::Relaxed),
            1,
            "an aliased name was fetched twice"
        );
    }

    /// A name that does not exist is an answer, and asking again must not go
    /// back out on the wire. A network generates a surprising amount of traffic
    /// for names that do not exist.
    #[tokio::test]
    async fn an_nxdomain_is_answered_from_the_cache() {
        let (upstream, asked) = denying_upstream(Rcode::NXDOMAIN).await;
        let query = query_for(b"\x07missing\x03com\x00", RecordType::A);

        let (first, second) = answer_twice(&query, vec![upstream]).await;

        for bytes in [&first, &second] {
            let reply = Message::parse(bytes).unwrap();
            assert_eq!(reply.rcode(), Rcode::NXDOMAIN);
            assert_eq!(
                reply.authorities.len(),
                1,
                "RFC 2308 section 6 wants the SOA with a cached denial"
            );
        }
        assert_eq!(asked.load(Ordering::Relaxed), 1, "the denial was not kept");
    }

    /// An NXDOMAIN denies every type at the name, so a question about another
    /// type is answered from the same entry.
    #[tokio::test]
    async fn a_cached_nxdomain_answers_another_type() {
        let (upstream, asked) = denying_upstream(Rcode::NXDOMAIN).await;
        let service = service().with_upstreams(vec![upstream]);
        let mut out = Vec::new();

        let addresses = query_for(b"\x07missing\x03com\x00", RecordType::A);
        service
            .handle(&addresses, context(Transport::Udp), &mut out)
            .await;
        out.clear();
        let mail = query_for(b"\x07missing\x03com\x00", RecordType::MX);
        service
            .handle(&mail, context(Transport::Udp), &mut out)
            .await;

        let reply = Message::parse(&out).unwrap();
        assert_eq!(reply.rcode(), Rcode::NXDOMAIN);
        assert_eq!(asked.load(Ordering::Relaxed), 1, "one denial, every type");
    }

    /// A NODATA denies one type and says nothing about the others, so a
    /// question about another type still goes upstream.
    #[tokio::test]
    async fn a_cached_nodata_denies_one_type_only() {
        let (upstream, asked) = denying_upstream(Rcode::NOERROR).await;
        let service = service().with_upstreams(vec![upstream]);
        let mut out = Vec::new();

        let six = query_for(b"\x07example\x03com\x00", RecordType::AAAA);
        service
            .handle(&six, context(Transport::Udp), &mut out)
            .await;
        out.clear();
        service
            .handle(&six, context(Transport::Udp), &mut out)
            .await;
        let reply = Message::parse(&out).unwrap();
        assert_eq!(reply.rcode(), Rcode::NOERROR);
        assert!(reply.answers.is_empty());
        assert_eq!(asked.load(Ordering::Relaxed), 1, "the NODATA was not kept");

        out.clear();
        let four = query_for(b"\x07example\x03com\x00", RecordType::A);
        service
            .handle(&four, context(Transport::Udp), &mut out)
            .await;
        assert_eq!(
            asked.load(Ordering::Relaxed),
            2,
            "a NODATA for one type answered a question about another"
        );
    }

    /// RFC 9520 section 3.2: a resolver must cache a resolution failure and
    /// suppress the queries that would repeat it. Without that, an upstream
    /// outage is a flood this server aims at itself: every client retries,
    /// every retry is an upstream query with its own timeout, and the queue
    /// grows until the sockets run out.
    #[tokio::test]
    async fn a_resolution_failure_is_remembered() {
        // An upstream that refuses everything. No answer is obtained, which is
        // a resolution failure whether it arrives as a response code or as
        // silence, and this arrives quickly.
        let (upstream, asked) = denying_upstream(Rcode::SERVFAIL).await;
        let query = query_for(b"\x07example\x03com\x00", RecordType::A);

        let (first, second) = answer_twice(&query, vec![upstream]).await;

        for bytes in [&first, &second] {
            assert_eq!(Message::parse(bytes).unwrap().rcode(), Rcode::SERVFAIL);
        }
        // Three attempts for the first query, which is the retry policy, and
        // none at all for the second.
        assert!(
            asked.load(Ordering::Relaxed) <= 3,
            "the failure was asked again: {} attempts",
            asked.load(Ordering::Relaxed)
        );
    }

    /// The retry policy that came with the forwarding is the one spent.
    ///
    /// Counted against an upstream that refuses everything, so the number of
    /// attempts is the policy made visible. Reading the field back would pass
    /// if `with_forwarding` threw the policy away and used the default.
    #[tokio::test]
    async fn the_configured_retry_policy_is_the_one_spent() {
        use resolver::{RetryPolicy, UpstreamClient};

        let attempts = |max_retries| async move {
            let (upstream, asked) = denying_upstream(Rcode::SERVFAIL).await;
            let service = service().with_forwarding(Forwarding {
                upstreams: vec![upstream],
                resolution: Resolution::new(
                    UpstreamClient::new(),
                    RetryPolicy {
                        max_retries,
                        ..RetryPolicy::default()
                    },
                ),
                latency_alpha: 20,
            });
            let query = query_for(b"\x07example\x03com\x00", RecordType::A);
            let mut out = Vec::new();
            service
                .handle(&query, context(Transport::Udp), &mut out)
                .await;
            asked.load(Ordering::Relaxed)
        };

        // No retries is one attempt. The default policy allows two more.
        assert_eq!(attempts(0).await, 1, "a retry was spent that was refused");
        assert!(
            attempts(2).await > 1,
            "the configured retries were not spent"
        );
    }

    /// The configured lifetime is the lifetime a remembered failure gets.
    ///
    /// One second, then a wait past it, then the upstream is asked again. The
    /// default is sixty seconds, so this fails if the constant is still in use.
    /// It costs a real second, which is why there is one of these and not one
    /// per setting.
    #[tokio::test]
    async fn the_configured_failure_lifetime_is_the_one_used() {
        let (upstream, asked) = denying_upstream(Rcode::SERVFAIL).await;
        let query = query_for(b"\x07example\x03com\x00", RecordType::A);

        let one_second = Ttl::new(1).expect("1 is a TTL");
        let service = service()
            .with_upstreams(vec![upstream])
            .with_failure_ttl(one_second);

        let mut out = Vec::new();
        service
            .handle(&query, context(Transport::Udp), &mut out)
            .await;
        let after_first = asked.load(Ordering::Relaxed);

        // Inside the lifetime: remembered, so nothing is asked.
        let mut out = Vec::new();
        service
            .handle(&query, context(Transport::Udp), &mut out)
            .await;
        assert_eq!(
            asked.load(Ordering::Relaxed),
            after_first,
            "the failure was not remembered at all"
        );

        // Past it: forgotten, so the upstream is asked again. Sixty seconds,
        // the default, would leave this equal.
        tokio::time::sleep(Duration::from_millis(1100)).await;
        let mut out = Vec::new();
        service
            .handle(&query, context(Transport::Udp), &mut out)
            .await;
        assert!(
            asked.load(Ordering::Relaxed) > after_first,
            "the failure outlived the one second it was given"
        );
    }

    /// The cache the service answers from is the one it was given, so the
    /// binary can report the size of the cache that is actually serving.
    #[test]
    fn the_cache_given_is_the_cache_used() {
        let mine = Arc::new(Cache::new(
            TtlLimits::default(),
            cache::StaleLimits::OFF,
            1 << 20,
        ));
        let service = service().with_cache(mine.clone());
        assert!(
            Arc::ptr_eq(service.cache(), &mine),
            "the service built its own cache instead"
        );
    }

    /// A generation that changed the upstream list changes where the next query
    /// goes, without a restart.
    #[tokio::test]
    async fn a_reload_changes_where_the_next_query_goes() {
        let (first, asked_first) = counting_upstream([192, 0, 2, 1]).await;
        let (second, asked_second) = counting_upstream([192, 0, 2, 2]).await;

        let service = service().with_upstreams(vec![first]);
        let mut out = Vec::new();
        service
            .handle(
                &query_for(b"\x03one\x07example\x03com\x00", RecordType::A),
                context(Transport::Udp),
                &mut out,
            )
            .await;
        assert_eq!(asked_first.load(Ordering::Relaxed), 1);

        service.reload(
            2,
            Settings {
                forwarding: Forwarding::to(vec![second]),
                ..settings()
            },
        );

        // A different name, so the cache cannot answer it and the question has
        // to go somewhere.
        let mut out = Vec::new();
        service
            .handle(
                &query_for(b"\x03two\x07example\x03com\x00", RecordType::A),
                context(Transport::Udp),
                &mut out,
            )
            .await;

        assert_eq!(asked_second.load(Ordering::Relaxed), 1, "the new upstream");
        assert_eq!(
            asked_first.load(Ordering::Relaxed),
            1,
            "the old upstream was asked after it was replaced"
        );
        assert_eq!(service.revision(), 2);
    }

    /// The cache survives a reload, which is the whole point of hot reload.
    #[tokio::test]
    async fn the_cache_survives_a_reload() {
        let (upstream, asked) = counting_upstream([192, 0, 2, 1]).await;
        let service = service().with_upstreams(vec![upstream]);
        let question = query_for(b"\x04kept\x07example\x03com\x00", RecordType::A);

        let mut out = Vec::new();
        service
            .handle(&question, context(Transport::Udp), &mut out)
            .await;
        assert_eq!(asked.load(Ordering::Relaxed), 1);

        // A new generation that changes a setting the answer does not depend on.
        let mut settings = service.settings();
        settings.deadline = Duration::from_secs(3);
        service.reload(2, settings);

        let mut again = Vec::new();
        service
            .handle(&question, context(Transport::Udp), &mut again)
            .await;
        assert_eq!(
            asked.load(Ordering::Relaxed),
            1,
            "the reload emptied the cache, so the question went upstream again"
        );

        // The same answer, from the cache. Not the same bytes: a cached answer
        // is served with the time it has left rather than the time it arrived
        // with (RFC 2181 section 8), so the TTL is one second shorter or less.
        let first = Message::parse(&out).unwrap();
        let second = Message::parse(&again).unwrap();
        assert_eq!(second.answers[0].rdata, first.answers[0].rdata);
        assert!(second.answers[0].ttl <= first.answers[0].ttl);
    }

    /// A reload that leaves the upstreams alone keeps what has been measured
    /// about them.
    ///
    /// Latency is measured, not configured. Rebuilding it because a retry count
    /// changed would send the next queries to whichever upstream comes first in
    /// the list instead of to the one answering fastest.
    ///
    /// The upstream **timeout** is the exception, and it is why this test
    /// changes two things separately. A sample of an upstream that did not answer
    /// is the timeout itself, so averages taken under one timeout say something
    /// different from averages taken under another. Found by review.
    #[tokio::test]
    async fn a_reload_keeps_the_latency_history_unless_it_stops_being_comparable() {
        let (upstream, _) = counting_upstream([192, 0, 2, 1]).await;
        let service = service().with_upstreams(vec![upstream.clone()]);

        // A real sample, so what is kept or dropped is a measurement rather than
        // an empty table.
        let mut out = Vec::new();
        service
            .handle(
                &query_for(b"\x07sampled\x03com\x00", RecordType::A),
                context(Transport::Udp),
                &mut out,
            )
            .await;
        let before = service.policy.load().forwarder.clone().expect("forwarding");
        let measured = before
            .health
            .smoothed(0)
            .expect("a sample was taken, or this test proves nothing");

        // A retry count is not what latency was measured against.
        let mut settings = service.settings();
        settings.forwarding.resolution = Resolution::new(
            resolver::UpstreamClient::new().with_timeout(before.resolution.upstream_timeout()),
            resolver::RetryPolicy {
                max_retries: 7,
                ..resolver::RetryPolicy::default()
            },
        );
        service.reload(2, settings);
        let kept = service.policy.load().forwarder.clone().expect("forwarding");
        assert!(
            Arc::ptr_eq(&before.health, &kept.health),
            "a changed retry count threw away what had been measured"
        );
        assert_eq!(kept.health.smoothed(0), Some(measured));

        // The timeout is. A sample of a silent upstream is the timeout, so the
        // old averages stop being comparable with the new ones.
        let mut settings = service.settings();
        settings.forwarding.resolution = Resolution::new(
            resolver::UpstreamClient::new().with_timeout(Duration::from_secs(5)),
            resolver::RetryPolicy::default(),
        );
        service.reload(3, settings);
        let fresh = service.policy.load().forwarder.clone().expect("forwarding");
        assert!(
            !Arc::ptr_eq(&kept.health, &fresh.health),
            "measurements taken against another timeout were kept"
        );

        // A changed list is a different set of upstreams, so what was measured
        // about the old ones says nothing about the new ones.
        let (other, _) = counting_upstream([192, 0, 2, 2]).await;
        let mut settings = service.settings();
        settings.forwarding = Forwarding::to(vec![upstream, other]);
        service.reload(4, settings);
        let changed = service.policy.load().forwarder.clone().expect("forwarding");
        assert!(
            !Arc::ptr_eq(&fresh.health, &changed.health),
            "a new upstream inherited a history that was not about it"
        );
    }

    /// A query already in flight finishes under the configuration it started
    /// with, whatever is published while it waits.
    #[tokio::test]
    async fn a_query_in_flight_finishes_on_the_settings_it_started_with() {
        let (slow, asked_slow) = slow_upstream(Duration::from_millis(300), [192, 0, 2, 1]).await;
        let (fast, asked_fast) = counting_upstream([192, 0, 2, 2]).await;

        let service = service().with_upstreams(vec![slow]);
        let question = query_for(b"\x08inflight\x07example\x03com\x00", RecordType::A);

        let answering = {
            let service = service.clone();
            tokio::spawn(async move {
                let mut out = Vec::new();
                service
                    .handle(&question, context(Transport::Udp), &mut out)
                    .await;
                out
            })
        };

        // Long enough for the query to have reached the slow upstream, and well
        // short of its answer.
        tokio::time::sleep(Duration::from_millis(50)).await;
        service.reload(
            2,
            Settings {
                forwarding: Forwarding::to(vec![fast]),
                ..settings()
            },
        );

        let out = answering.await.unwrap();
        let answer = Message::parse(&out).unwrap();
        assert_eq!(answer.rcode(), Rcode::NOERROR);
        assert_eq!(
            asked_slow.load(Ordering::Relaxed),
            1,
            "the query did not reach the upstream it started against"
        );
        assert_eq!(
            asked_fast.load(Ordering::Relaxed),
            0,
            "a query in flight was moved onto the new upstream"
        );
    }

    /// Queries and reloads at the same time. Every answer is a whole answer.
    ///
    /// What this is looking for is a torn read: a query that took the deadline
    /// from one generation and the forwarder from another. The policy is one
    /// pointer for exactly that reason, and a test that only reloaded between
    /// queries could not tell the difference.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn queries_and_reloads_at_once_answer_completely() {
        let (upstream, _) = counting_upstream([192, 0, 2, 1]).await;
        let service = service().with_upstreams(vec![upstream.clone()]);

        // Both sides wait here, so the reloads certainly overlap the queries.
        // Without it the queries can all finish before the first reload, and the
        // test then proves that reloading an idle server is safe.
        let start = Arc::new(tokio::sync::Barrier::new(41));

        let reloading = {
            let service = service.clone();
            let upstream = upstream.clone();
            let start = Arc::clone(&start);
            tokio::spawn(async move {
                start.wait().await;
                for revision in 2..60 {
                    let mut settings = service.settings();
                    // Alternate between two lists, so the forwarder is rebuilt
                    // half the time and kept the other half.
                    settings.forwarding = if revision % 2 == 0 {
                        Forwarding::to(vec![upstream.clone()])
                    } else {
                        Forwarding::to(Vec::new())
                    };
                    settings.deadline = Duration::from_millis(500 + revision);
                    service.reload(revision, settings);
                    tokio::task::yield_now().await;
                }
            })
        };

        let mut asking = tokio::task::JoinSet::new();
        for n in 0..40u8 {
            let service = service.clone();
            let start = Arc::clone(&start);
            asking.spawn(async move {
                start.wait().await;
                // Built as wire bytes: one length byte per label. A distinct
                // name per task, so no two of them share a cache entry.
                let label = format!("load{n:03}");
                let mut wire = vec![u8::try_from(label.len()).unwrap()];
                wire.extend_from_slice(label.as_bytes());
                wire.extend_from_slice(b"\x07example\x03com\x00");
                let mut out = Vec::new();
                let response = service
                    .handle(
                        &query_for(&wire, RecordType::A),
                        context(Transport::Udp),
                        &mut out,
                    )
                    .await;
                (response, out)
            });
        }

        reloading.await.unwrap();
        while let Some(answered) = asking.join_next().await {
            let (response, out) = answered.unwrap();
            assert_eq!(response, Response::Answered, "a query was refused");
            let message = Message::parse(&out).expect("every answer is a whole message");
            assert_eq!(message.questions.len(), 1);
        }
    }

    /// An empty list is no forwarding, whatever policy came with it.
    #[test]
    fn forwarding_to_nowhere_is_not_forwarding() {
        let empty = Forwarding::to(Vec::new());
        let service = service().with_forwarding(empty);
        assert!(service.policy.load().forwarder.is_none());
    }

    /// The other way a resolution fails: the resolver itself reports an error
    /// rather than an upstream answering. An unsupported protocol gets there
    /// without waiting for a timeout.
    #[tokio::test]
    async fn a_resolver_error_is_remembered_too() {
        let unreachable = Upstream {
            protocol: resolver::UpstreamProtocol::Tls,
            addresses: vec![resolver::UpstreamAddress::plain(
                "127.0.0.1:853".parse().unwrap(),
            )],
        };
        let query = query_for(b"\x07example\x03com\x00", RecordType::A);
        let service = service().with_upstreams(vec![unreachable]);

        let mut out = Vec::new();
        service
            .handle(&query, context(Transport::Udp), &mut out)
            .await;
        assert_eq!(Message::parse(&out).unwrap().rcode(), Rcode::SERVFAIL);

        // The failure is remembered, so the second query is answered from the
        // cache. With no upstream that works there is no observable difference
        // in the reply, so the cache is asked directly.
        let key = ariadne_core::CacheKey::new(
            Name::parse(b"\x07example\x03com\x00", 0)
                .unwrap()
                .0
                .into_owned(),
            Class::IN,
            service.cache_generation(),
        );
        assert!(
            service
                .cache()
                .get(&key, RecordType::A, Instant::now())
                .is_some(),
            "a resolver error was not remembered"
        );
    }

    /// A failure is remembered for the question that failed, not for the name.
    /// Another type at that name is a different question, and nothing has been
    /// learned about it.
    #[tokio::test]
    async fn a_remembered_failure_covers_one_question_only() {
        let (upstream, asked) = denying_upstream(Rcode::SERVFAIL).await;
        let service = service().with_upstreams(vec![upstream]);

        let mut out = Vec::new();
        let addresses = query_for(b"\x07example\x03com\x00", RecordType::A);
        service
            .handle(&addresses, context(Transport::Udp), &mut out)
            .await;
        let after_first = asked.load(Ordering::Relaxed);

        out.clear();
        let mail = query_for(b"\x07example\x03com\x00", RecordType::MX);
        service
            .handle(&mail, context(Transport::Udp), &mut out)
            .await;

        assert!(
            asked.load(Ordering::Relaxed) > after_first,
            "a failure for one type answered a question about another"
        );
    }

    /// A remembered failure answers until it expires, and a new upstream list
    /// is not "until it expires".
    ///
    /// The suppression RFC 9520 asks for is about asking the same upstreams the
    /// same question again. An operator who changes the upstream list has
    /// changed what the question is asked of, so the failure recorded against
    /// the old list says nothing about the new one. It is left where it is and
    /// stops being found, because the list is part of the cache key.
    ///
    /// The first version of this test asserted the opposite, from a phase where
    /// the list could not change while the server ran. Review found that a
    /// failure cached against a dead upstream then suppressed every query after
    /// a working one replaced it.
    #[tokio::test]
    async fn a_new_upstream_list_is_not_covered_by_the_old_ones_failure() {
        let (refusing, _) = denying_upstream(Rcode::SERVFAIL).await;
        let query = query_for(b"\x07example\x03com\x00", RecordType::A);

        let service = service().with_upstreams(vec![refusing]);
        let mut out = Vec::new();
        service
            .handle(&query, context(Transport::Udp), &mut out)
            .await;
        assert_eq!(Message::parse(&out).unwrap().rcode(), Rcode::SERVFAIL);

        // The same cache, now with an upstream that answers.
        let (working, asked) = counting_upstream([203, 0, 113, 50]).await;
        let mut settings = service.settings();
        settings.forwarding = Forwarding::to(vec![working]);
        service.reload(2, settings);
        out.clear();
        service
            .handle(&query, context(Transport::Udp), &mut out)
            .await;

        assert_eq!(
            Message::parse(&out).unwrap().rcode(),
            Rcode::NOERROR,
            "the failure of the upstreams that were replaced was still served"
        );
        assert_eq!(
            asked.load(Ordering::Relaxed),
            1,
            "the new upstream was not asked"
        );
    }

    /// The saving this feature exists for. Fifty clients asking one question in
    /// one moment produce fifty cache misses, and without coalescing that is
    /// fifty upstream queries.
    #[tokio::test]
    async fn identical_questions_at_once_cost_one_upstream_query() {
        let (upstream, asked) = slow_upstream(Duration::from_millis(80), [203, 0, 113, 60]).await;
        let service = Arc::new(service().with_upstreams(vec![upstream]));
        let query = query_for(b"\x07example\x03com\x00", RecordType::A);

        let mut clients = tokio::task::JoinSet::new();
        for _ in 0..50 {
            let service = Arc::clone(&service);
            let query = query.clone();
            clients.spawn(async move {
                let mut out = Vec::new();
                service
                    .handle(&query, context(Transport::Udp), &mut out)
                    .await;
                out
            });
        }

        let mut answered = 0;
        while let Some(out) = clients.join_next().await {
            let out = out.unwrap();
            let reply = Message::parse(&out).unwrap();
            assert_eq!(reply.rcode(), Rcode::NOERROR);
            assert_eq!(reply.answers[0].rdata, RData::A([203, 0, 113, 60].into()));
            answered += 1;
        }

        assert_eq!(answered, 50, "every client must get an answer");
        assert_eq!(
            asked.load(Ordering::Relaxed),
            1,
            "fifty clients cost {} upstream queries",
            asked.load(Ordering::Relaxed)
        );
    }

    /// Fifty **different** questions are fifty queries. Without this, a bug
    /// that coalesces everything into one answer passes the test above.
    #[tokio::test]
    async fn different_questions_do_not_coalesce() {
        let (upstream, asked) = slow_upstream(Duration::from_millis(20), [203, 0, 113, 61]).await;
        let service = Arc::new(service().with_upstreams(vec![upstream]));

        let mut clients = tokio::task::JoinSet::new();
        for n in 0..50u8 {
            let service = Arc::clone(&service);
            clients.spawn(async move {
                let label = format!("host{n}");
                let mut wire = vec![u8::try_from(label.len()).unwrap()];
                wire.extend_from_slice(label.as_bytes());
                wire.extend_from_slice(b"\x03com\x00");
                let mut out = Vec::new();
                service
                    .handle(
                        &query_for(&wire, RecordType::A),
                        context(Transport::Udp),
                        &mut out,
                    )
                    .await;
                out
            });
        }
        while clients.join_next().await.is_some() {}

        assert_eq!(
            asked.load(Ordering::Relaxed),
            50,
            "fifty different questions became fewer queries"
        );
    }

    /// A failure is shared like an answer. The alternative is the herd retrying
    /// together the moment the leader gives up.
    #[tokio::test]
    async fn a_failure_is_shared_with_every_waiter() {
        let (upstream, asked) = denying_upstream(Rcode::SERVFAIL).await;
        let service = Arc::new(service().with_upstreams(vec![upstream]));
        let query = query_for(b"\x07example\x03com\x00", RecordType::A);

        let mut clients = tokio::task::JoinSet::new();
        for _ in 0..20 {
            let service = Arc::clone(&service);
            let query = query.clone();
            clients.spawn(async move {
                let mut out = Vec::new();
                service
                    .handle(&query, context(Transport::Udp), &mut out)
                    .await;
                out
            });
        }

        let mut refused = 0;
        while let Some(out) = clients.join_next().await {
            let out = out.unwrap();
            assert_eq!(Message::parse(&out).unwrap().rcode(), Rcode::SERVFAIL);
            refused += 1;
        }
        assert_eq!(refused, 20);
        // Three attempts is the retry policy for one resolution. Twenty clients
        // retrying together would be sixty.
        assert!(
            asked.load(Ordering::Relaxed) <= 3,
            "the herd retried together: {} attempts",
            asked.load(Ordering::Relaxed)
        );
    }

    /// A client that goes away does not cancel the query. The answer is worth
    /// having for the cache even when the client that asked has gone.
    #[tokio::test]
    async fn a_client_leaving_does_not_cancel_the_query() {
        let (upstream, asked) = slow_upstream(Duration::from_millis(60), [203, 0, 113, 62]).await;
        let service = Arc::new(service().with_upstreams(vec![upstream]));
        let query = query_for(b"\x07example\x03com\x00", RecordType::A);

        // One client asks and then gives up before the answer arrives.
        let leaving = {
            let service = Arc::clone(&service);
            let query = query.clone();
            tokio::spawn(async move {
                let mut out = Vec::new();
                service
                    .handle(&query, context(Transport::Udp), &mut out)
                    .await;
            })
        };
        tokio::time::sleep(Duration::from_millis(20)).await;
        leaving.abort();

        // The answer still reaches the cache, so a later client pays nothing.
        tokio::time::sleep(Duration::from_millis(120)).await;
        let mut out = Vec::new();
        service
            .handle(&query, context(Transport::Udp), &mut out)
            .await;
        let reply = Message::parse(&out).unwrap();
        assert_eq!(reply.answers[0].rdata, RData::A([203, 0, 113, 62].into()));
        assert_eq!(
            asked.load(Ordering::Relaxed),
            1,
            "the abandoned query was asked again"
        );
    }

    /// A cached answer is served even while a query for the same question is
    /// in flight. Joining the query instead would make a client wait for an
    /// upstream although the answer was already to hand.
    #[tokio::test]
    async fn a_cached_answer_beats_a_query_in_flight() {
        let (upstream, _) = slow_upstream(Duration::from_secs(2), [203, 0, 113, 63]).await;
        let service = Arc::new(service().with_upstreams(vec![upstream]));
        let query = query_for(b"\x07example\x03com\x00", RecordType::A);

        // One client asks, and its query is in flight for two seconds.
        let leading = {
            let service = Arc::clone(&service);
            let query = query.clone();
            tokio::spawn(async move {
                let mut out = Vec::new();
                service
                    .handle(&query, context(Transport::Udp), &mut out)
                    .await;
            })
        };
        tokio::time::sleep(Duration::from_millis(50)).await;

        // The answer arrives in the cache by another route, which is what the
        // leader itself does just before it sends.
        let owner = Name::parse(b"\x07example\x03com\x00", 0)
            .unwrap()
            .0
            .into_owned();
        let set = ariadne_core::RecordSet::new(vec![Record {
            name: owner,
            class: Class::IN,
            ttl: Ttl::new(300).unwrap(),
            rdata: RData::A([198, 51, 100, 7].into()),
        }])
        .unwrap();
        service.cache().insert(
            service.cache_generation(),
            set,
            ariadne_core::Kept::UNCHECKED,
            Instant::now(),
        );

        // A second client joins the question in flight and must not wait.
        let started = Instant::now();
        let mut out = Vec::new();
        service
            .handle(&query, context(Transport::Udp), &mut out)
            .await;

        assert!(
            started.elapsed() < Duration::from_millis(500),
            "the waiter waited {:?} for a query whose answer was cached",
            started.elapsed()
        );
        let reply = Message::parse(&out).unwrap();
        assert_eq!(reply.answers[0].rdata, RData::A([198, 51, 100, 7].into()));
        leading.abort();
    }

    /// A query that goes past the cache is still coalesced. What separates it
    /// is what it may store, not who may share it: two clients asking the same
    /// question with the same DNSSEC bits want the same answer.
    #[tokio::test]
    async fn queries_that_bypass_the_cache_are_still_coalesced() {
        let (upstream, asked) = slow_upstream(Duration::from_millis(80), [203, 0, 113, 64]).await;
        let service = Arc::new(service().with_upstreams(vec![upstream]));
        let query = query_with_dnssec(b"\x07example\x03com\x00", RecordType::A);

        let mut clients = tokio::task::JoinSet::new();
        for _ in 0..20 {
            let service = Arc::clone(&service);
            let query = query.clone();
            clients.spawn(async move {
                let mut out = Vec::new();
                service
                    .handle(&query, context(Transport::Udp), &mut out)
                    .await;
                out
            });
        }
        let mut answered = 0;
        while let Some(out) = clients.join_next().await {
            let out = out.unwrap();
            assert_eq!(Message::parse(&out).unwrap().rcode(), Rcode::NOERROR);
            answered += 1;
        }

        assert_eq!(answered, 20);
        assert_eq!(
            asked.load(Ordering::Relaxed),
            1,
            "twenty DNSSEC queries cost {} upstream queries",
            asked.load(Ordering::Relaxed)
        );
    }

    /// And such an answer is still not remembered. Sharing it with the clients
    /// who asked the same way is not the same as storing it for the clients who
    /// did not.
    #[tokio::test]
    async fn a_coalesced_bypass_answer_is_not_stored() {
        let (upstream, asked) = counting_upstream([203, 0, 113, 65]).await;
        let service = service().with_upstreams(vec![upstream]);
        let mut out = Vec::new();

        let signed = query_with_dnssec(b"\x07example\x03com\x00", RecordType::A);
        service
            .handle(&signed, context(Transport::Udp), &mut out)
            .await;

        out.clear();
        let plain = query_for(b"\x07example\x03com\x00", RecordType::A);
        service
            .handle(&plain, context(Transport::Udp), &mut out)
            .await;

        assert_eq!(
            asked.load(Ordering::Relaxed),
            2,
            "an answer fetched for a DNSSEC query was served to a plain one"
        );
    }

    /// A cached answer is never authoritative and always offers recursion. It
    /// is somebody else's answer, repeated.
    #[tokio::test]
    async fn a_cached_answer_carries_the_right_flags() {
        let (upstream, _) = counting_upstream([203, 0, 113, 21]).await;
        let query = query_for(b"\x07example\x03com\x00", RecordType::A);

        let (_, second) = answer_twice(&query, vec![upstream]).await;

        let reply = Message::parse(&second).unwrap();
        assert!(
            !reply.flags.authoritative(),
            "a repeated answer claimed the zone"
        );
        assert!(reply.flags.recursion_available());
    }

    /// A cache is per service and not per query, so two services do not share
    /// one. This is the test that fails if the cache is built inside `handle`.
    #[tokio::test]
    async fn each_service_has_its_own_cache() {
        let (upstream, asked) = counting_upstream([203, 0, 113, 22]).await;
        let query = query_for(b"\x07example\x03com\x00", RecordType::A);

        let mut out = Vec::new();
        service()
            .with_upstreams(vec![upstream.clone()])
            .handle(&query, context(Transport::Udp), &mut out)
            .await;
        service()
            .with_upstreams(vec![upstream])
            .handle(&query, context(Transport::Udp), &mut out)
            .await;

        assert_eq!(asked.load(Ordering::Relaxed), 2);
    }

    /// Clones share one cache, because every transport worker holds a clone and
    /// a cache per worker would divide the hit ratio by the number of workers.
    #[tokio::test]
    async fn clones_of_one_service_share_a_cache() {
        let (upstream, asked) = counting_upstream([203, 0, 113, 23]).await;
        let query = query_for(b"\x07example\x03com\x00", RecordType::A);
        let service = service().with_upstreams(vec![upstream]);

        let mut out = Vec::new();
        service
            .clone()
            .handle(&query, context(Transport::Udp), &mut out)
            .await;
        service
            .clone()
            .handle(&query, context(Transport::Udp), &mut out)
            .await;

        assert_eq!(
            asked.load(Ordering::Relaxed),
            1,
            "the clones cached separately"
        );
    }

    /// An ANY query is forwarded every time, and nothing from its response is
    /// stored: not the response, and not the records inside it. A cached ANY
    /// answer cannot say whether it held every type at the name, and an ANY
    /// response is not a statement that the absent types are absent.
    #[tokio::test]
    async fn an_any_query_is_never_answered_from_the_cache() {
        let (upstream, asked) = counting_upstream([203, 0, 113, 24]).await;
        let any = query_for(b"\x07example\x03com\x00", RecordType::ANY);

        let _ = answer_twice(&any, vec![upstream.clone()]).await;
        assert_eq!(asked.load(Ordering::Relaxed), 2, "an ANY answer was reused");

        // And the records inside it are not filed under their own types. The
        // fake upstream answers every question with an address, so an ANY
        // response holds an A record; a later A query must still be forwarded.
        let service = service().with_upstreams(vec![upstream]);
        let mut out = Vec::new();
        service
            .handle(&any, context(Transport::Udp), &mut out)
            .await;
        let addresses = query_for(b"\x07example\x03com\x00", RecordType::A);
        service
            .handle(&addresses, context(Transport::Udp), &mut out)
            .await;

        assert_eq!(
            asked.load(Ordering::Relaxed),
            4,
            "the records inside an ANY response were filed under their own type"
        );
    }

    /// A name this server holds itself is answered from its own data, so the
    /// cache never sees it and the answer stays authoritative.
    #[tokio::test]
    async fn a_local_name_does_not_go_through_the_cache() {
        let (upstream, asked) = counting_upstream([203, 0, 113, 25]).await;
        let query = query_for(b"\x07example\x04test\x00", RecordType::A);

        let (_, second) = answer_twice(&query, vec![upstream]).await;

        let reply = Message::parse(&second).unwrap();
        assert!(reply.flags.authoritative());
        assert_eq!(asked.load(Ordering::Relaxed), 0);
    }

    /// A query with checking disabled asks the upstream for data it would
    /// otherwise refuse, so its answer must not become everybody's answer, and
    /// it must not be answered from a cache that cannot say what was hidden.
    #[tokio::test]
    async fn a_checking_disabled_query_goes_past_the_cache() {
        let (upstream, asked) = counting_upstream([203, 0, 113, 30]).await;
        let mut query = query_for(b"\x07example\x03com\x00", RecordType::A);
        // The CD bit, in the second flags byte.
        query[3] |= 0b0001_0000;

        let _ = answer_twice(&query, vec![upstream.clone()]).await;
        assert_eq!(asked.load(Ordering::Relaxed), 2, "a CD answer was reused");

        // And the other direction: what a CD query fetched is not served to an
        // ordinary one.
        let plain = query_for(b"\x07example\x03com\x00", RecordType::A);
        let service = service().with_upstreams(vec![upstream]);
        let mut out = Vec::new();
        service
            .handle(&query, context(Transport::Udp), &mut out)
            .await;
        service
            .handle(&plain, context(Transport::Udp), &mut out)
            .await;
        assert_eq!(
            asked.load(Ordering::Relaxed),
            4,
            "an ordinary query was answered with what a CD query fetched"
        );
    }

    /// A query that wants DNSSEC records wants the signatures, and nothing here
    /// stores them. A cached answer would be an unsigned copy of a signed name,
    /// which a validating client has to treat as an attack.
    #[tokio::test]
    async fn a_dnssec_query_goes_past_the_cache() {
        let (upstream, asked) = counting_upstream([203, 0, 113, 31]).await;
        let query = query_with_dnssec(b"\x07example\x03com\x00", RecordType::A);

        let _ = answer_twice(&query, vec![upstream]).await;

        assert_eq!(asked.load(Ordering::Relaxed), 2, "a DO answer was reused");
    }

    #[tokio::test]
    async fn an_unknown_name_is_nxdomain() {
        let query = query_for(b"\x07unknown\x04test\x00", RecordType::A);
        let (response, out) = answer(&query, Transport::Udp).await;

        assert_eq!(response, Response::Answered);
        let message = Message::parse(&out).unwrap();
        assert_eq!(message.rcode(), Rcode::NXDOMAIN);
        assert!(message.answers.is_empty());
    }

    /// A name that exists without a record of the asked type is NOERROR with no
    /// answers, not NXDOMAIN. Conflating the two breaks negative caching.
    #[tokio::test]
    async fn a_known_name_without_the_type_is_noerror() {
        let query = query_for(b"\x07example\x04test\x00", RecordType::AAAA);
        let (response, out) = answer(&query, Transport::Udp).await;

        assert_eq!(response, Response::Answered);
        let message = Message::parse(&out).unwrap();
        assert_eq!(message.rcode(), Rcode::NOERROR);
        assert!(message.answers.is_empty());
    }

    #[tokio::test]
    async fn an_unreadable_packet_gets_silence() {
        for garbage in [
            b"".as_slice(),
            b"\x00",
            b"\xff\xff\xff",
            b"not a dns message",
        ] {
            let (response, out) = answer(garbage, Transport::Udp).await;
            assert_eq!(response, Response::Drop, "input {garbage:?}");
            assert!(out.is_empty(), "input {garbage:?}");
        }
    }

    /// Answering a response starts a loop between two servers.
    #[tokio::test]
    async fn a_response_gets_silence() {
        let mut query = query_for(b"\x07example\x04test\x00", RecordType::A);
        query[2] |= 0x80; // set QR

        let (response, out) = answer(&query, Transport::Udp).await;
        assert_eq!(response, Response::Drop);
        assert!(out.is_empty());
    }

    #[tokio::test]
    async fn an_unsupported_opcode_is_notimp() {
        let mut query = query_for(b"\x07example\x04test\x00", RecordType::A);
        query[2] |= 0x28; // opcode 5, UPDATE

        let (_, out) = answer(&query, Transport::Udp).await;
        assert_eq!(Message::parse(&out).unwrap().rcode(), Rcode::NOTIMP);
    }

    /// The response format answers one question. Zero or two both get FORMERR.
    ///
    /// One case does not reach this rule. A header that claims zero questions
    /// while the question bytes are still present is a malformed packet, because
    /// the parser accounts for every byte. That packet is dropped, not
    /// answered.
    #[tokio::test]
    async fn a_query_without_exactly_one_question_is_formerr() {
        // No questions at all: a bare header.
        let empty = vec![0x12, 0x34, 0x01, 0x00, 0, 0, 0, 0, 0, 0, 0, 0];
        let (response, out) = answer(&empty, Transport::Udp).await;
        assert_eq!(response, Response::Answered);
        assert_eq!(Message::parse(&out).unwrap().rcode(), Rcode::FORMERR);

        // Two questions, both present and counted.
        let mut two = query_for(b"\x07example\x04test\x00", RecordType::A);
        two[5] = 0x02;
        two.extend_from_slice(b"\x07example\x04test\x00");
        two.extend_from_slice(&RecordType::AAAA.value().to_be_bytes());
        two.extend_from_slice(&Class::IN.value().to_be_bytes());

        let (response, out) = answer(&two, Transport::Udp).await;
        assert_eq!(response, Response::Answered);
        assert_eq!(Message::parse(&out).unwrap().rcode(), Rcode::FORMERR);
    }

    /// A header that lies about its counts is malformed, so it gets silence.
    #[tokio::test]
    async fn a_lying_question_count_gets_silence() {
        let mut query = query_for(b"\x07example\x04test\x00", RecordType::A);
        query[5] = 0x00; // claims no questions, but the bytes are still there

        let (response, out) = answer(&query, Transport::Udp).await;
        assert_eq!(response, Response::Drop);
        assert!(out.is_empty());
    }

    /// The response must never reflect flags the client set. AA, RA, and AD are
    /// ours to decide.
    ///
    /// A name under `example.com`, which no zone here holds. `test` is a zone this server serves
    /// itself (RFC 6761), so a name under it would be an authoritative answer and AA would be
    /// ours and set.
    #[tokio::test]
    async fn the_response_does_not_reflect_client_flags() {
        let mut query = query_for(b"\x07unknown\x07example\x03com\x00", RecordType::A);
        query[2] |= 0x04; // AA
        query[3] |= 0xA0; // RA and AD

        let (_, out) = answer(&query, Transport::Udp).await;
        let message = Message::parse(&out).unwrap();
        assert!(
            !message.flags.authoritative(),
            "AA is ours, and this is NXDOMAIN"
        );
        assert!(!message.flags.recursion_available());
        assert!(!message.flags.authentic_data());
    }

    /// A stream transport is not held to the EDNS payload size, so the same
    /// query yields the same answer with a much larger budget.
    #[tokio::test]
    async fn a_stream_transport_uses_the_whole_message_limit() {
        let query = query_for(b"\x07example\x04test\x00", RecordType::A);
        let (response, out) = answer(&query, Transport::Tcp).await;

        assert_eq!(response, Response::Answered);
        assert_eq!(Message::parse(&out).unwrap().answers.len(), 1);
    }

    #[tokio::test]
    async fn every_prefix_of_a_valid_query_is_safe() {
        let query = query_for(b"\x07example\x04test\x00", RecordType::A);
        for len in 0..query.len() {
            let mut out = Vec::new();
            let _ = service()
                .handle(&query[..len], context(Transport::Udp), &mut out)
                .await;
        }
    }

    /// Every answered query becomes a row, and the row says what happened.
    #[tokio::test]
    async fn an_answered_query_becomes_a_row() {
        let dir = tempfile::tempdir().unwrap();
        let telemetry = query_log(dir.path());
        let service = serving(zoned(), Vec::new()).with_query_log(telemetry.log.clone());

        let query = query_for(b"\x07example\x04test\x00", RecordType::A);
        let mut out = Vec::new();
        let response = service
            .handle(&query, context(Transport::Udp), &mut out)
            .await;
        assert_eq!(response, Response::Answered);

        // The writer batches, so the row arrives within its wait rather than at
        // once. This is the same wait a dashboard would see.
        let rows = wait_for_rows(&telemetry.store, 1);
        assert_eq!(rows.len(), 1);
        let row = &rows[0];
        assert_eq!(row.name.as_deref(), Some("example.test."));
        assert_eq!(row.qtype, RecordType::A.value());
        assert_eq!(row.rcode, Rcode::NOERROR.value());
        assert_eq!(row.answers, 1);
        assert_eq!(row.source, state::telemetry::Source::Local);
        assert_eq!(
            row.client.map(|c| c.to_string()).as_deref(),
            Some("192.0.2.1")
        );
        assert!(row.at > 0, "the row has no time on it");
    }

    /// A packet this server will not answer produces no row. There is no client
    /// waiting to account for.
    #[tokio::test]
    async fn a_query_that_is_dropped_becomes_no_row() {
        let dir = tempfile::tempdir().unwrap();
        let telemetry = query_log(dir.path());
        let service = serving(zoned(), Vec::new()).with_query_log(telemetry.log.clone());

        let mut out = Vec::new();
        let response = service
            .handle(b"not a message", context(Transport::Udp), &mut out)
            .await;
        assert_eq!(response, Response::Drop);

        std::thread::sleep(std::time::Duration::from_millis(700));
        assert!(read_rows(&telemetry.store).is_empty());
    }

    /// With names off, the name is nowhere in the row, and the row is still there
    /// with its counts. The address is still there, because the two switches are
    /// separate decisions (`12-privacy-levels.md`).
    #[tokio::test]
    async fn with_names_off_the_client_is_still_there() {
        let dir = tempfile::tempdir().unwrap();
        let telemetry = query_log(dir.path());
        let service = service()
            .with_query_log(telemetry.log.clone())
            .built_with(Settings {
                store_names: false,
                ..zoned_settings()
            });

        let query = query_for(b"\x07example\x04test\x00", RecordType::A);
        let mut out = Vec::new();
        service
            .handle(&query, context(Transport::Udp), &mut out)
            .await;

        let rows = wait_for_rows(&telemetry.store, 1);
        assert_eq!(rows[0].name, None);
        assert_eq!(
            rows[0].client.map(|address| address.to_string()).as_deref(),
            Some("192.0.2.1")
        );
    }

    /// With clients off, the name is still there and the row still counts.
    #[tokio::test]
    async fn with_clients_off_the_name_is_still_there() {
        let dir = tempfile::tempdir().unwrap();
        let telemetry = query_log(dir.path());
        let service = service()
            .with_query_log(telemetry.log.clone())
            .built_with(Settings {
                store_clients: false,
                ..zoned_settings()
            });

        let query = query_for(b"\x07example\x04test\x00", RecordType::A);
        let mut out = Vec::new();
        service
            .handle(&query, context(Transport::Udp), &mut out)
            .await;

        let rows = wait_for_rows(&telemetry.store, 1);
        assert_eq!(rows[0].client, None);
        assert_eq!(rows[0].name.as_deref(), Some("example.test."));
        assert_eq!(rows[0].answers, 1);
    }

    /// The one thing this switch must not leave behind.
    ///
    /// An address gone and `kids-tablet` still in the row says which machine asked, which
    /// is the fact the operator turned off (`12-privacy-levels.md`).
    #[tokio::test]
    async fn with_clients_off_the_client_name_goes_too() {
        let dir = tempfile::tempdir().unwrap();
        let telemetry = query_log(dir.path());
        let service = service()
            .with_query_log(telemetry.log.clone())
            .built_with(Settings {
                store_clients: false,
                clients: Arc::new(named("kids-tablet", "192.0.2.1")),
                ..zoned_settings()
            });

        let query = query_for(b"\x07example\x04test\x00", RecordType::A);
        let mut out = Vec::new();
        service
            .handle(&query, context(Transport::Udp), &mut out)
            .await;

        let rows = wait_for_rows(&telemetry.store, 1);
        assert_eq!(rows[0].client, None);
        assert_eq!(rows[0].client_name, None);
    }

    /// A row carries the name the operator wrote, which is the point of the file.
    #[tokio::test]
    async fn a_row_carries_the_name_of_the_client_that_asked() {
        let dir = tempfile::tempdir().unwrap();
        let telemetry = query_log(dir.path());
        let service = service()
            .with_query_log(telemetry.log.clone())
            .built_with(Settings {
                clients: Arc::new(named("kids-tablet", "192.0.2.1")),
                ..zoned_settings()
            });

        let query = query_for(b"\x07example\x04test\x00", RecordType::A);
        let mut out = Vec::new();
        service
            .handle(&query, context(Transport::Udp), &mut out)
            .await;

        let rows = wait_for_rows(&telemetry.store, 1);
        assert_eq!(rows[0].client_name.as_deref(), Some("kids-tablet"));
    }

    /// A query no selector names is the default client, and the row says so rather than
    /// leaving the column empty. Empty is what an older build wrote.
    #[tokio::test]
    async fn a_client_nothing_names_is_the_default_client() {
        let dir = tempfile::tempdir().unwrap();
        let telemetry = query_log(dir.path());
        let service = service()
            .with_query_log(telemetry.log.clone())
            .built_with(Settings {
                clients: Arc::new(named("office", "198.51.100.7")),
                ..zoned_settings()
            });

        let query = query_for(b"\x07example\x04test\x00", RecordType::A);
        let mut out = Vec::new();
        service
            .handle(&query, context(Transport::Udp), &mut out)
            .await;

        let rows = wait_for_rows(&telemetry.store, 1);
        assert_eq!(rows[0].client_name.as_deref(), Some("default"));
    }

    /// A change to the switches applies to the next query, with no restart. That is
    /// what makes them settings rather than startup flags.
    #[tokio::test]
    async fn turning_a_switch_off_applies_to_the_next_query() {
        let dir = tempfile::tempdir().unwrap();
        let telemetry = query_log(dir.path());
        let service = serving(zoned(), Vec::new()).with_query_log(telemetry.log.clone());

        let query = query_for(b"\x07example\x04test\x00", RecordType::A);
        let mut out = Vec::new();
        service
            .handle(&query, context(Transport::Udp), &mut out)
            .await;
        assert_eq!(
            wait_for_rows(&telemetry.store, 1)[0].name.as_deref(),
            Some("example.test.")
        );

        service.reload(
            2,
            Settings {
                store_names: false,
                ..zoned_settings()
            },
        );
        out.clear();
        service
            .handle(&query, context(Transport::Udp), &mut out)
            .await;

        let rows = wait_for_rows(&telemetry.store, 2);
        // Newest first, so the row from after the change is the first one.
        assert_eq!(rows[0].name, None, "the change waited for a restart");
        assert_eq!(rows[1].name.as_deref(), Some("example.test."));
    }

    /// The row's moment is when the query arrived, not when the answer was
    /// finished. A slow query recorded at the end lands in the wrong minute.
    #[tokio::test]
    async fn the_row_says_when_the_query_arrived() {
        let dir = tempfile::tempdir().unwrap();
        let telemetry = query_log(dir.path());
        let service = serving(zoned(), Vec::new()).with_query_log(telemetry.log.clone());

        // A context that says the query arrived a second ago, which is what a slow
        // resolution looks like from here.
        let ctx = QueryContext {
            received_at: Instant::now() - Duration::from_secs(1),
            ..context(Transport::Udp)
        };
        let before = unix_millis();
        let query = query_for(b"\x07example\x04test\x00", RecordType::A);
        let mut out = Vec::new();
        service.handle(&query, ctx, &mut out).await;

        let rows = wait_for_rows(&telemetry.store, 1);
        let at = rows[0].at;
        assert!(
            at <= before - 900 && at >= before - 1100,
            "the row says {at} and the query arrived about {} ",
            before - 1000
        );
        assert!(rows[0].elapsed_us >= 1_000_000, "{}", rows[0].elapsed_us);
    }

    /// With both off, nothing of either is anywhere in the row
    /// (`12-privacy-levels.md`).
    #[tokio::test]
    async fn what_is_not_stored_is_not_in_the_row() {
        let dir = tempfile::tempdir().unwrap();
        let telemetry = query_log(dir.path());
        let service = service()
            .with_query_log(telemetry.log.clone())
            .built_with(Settings {
                store_names: false,
                store_clients: false,
                ..zoned_settings()
            });

        let query = query_for(b"\x07example\x04test\x00", RecordType::A);
        let mut out = Vec::new();
        service
            .handle(&query, context(Transport::Udp), &mut out)
            .await;

        let rows = wait_for_rows(&telemetry.store, 1);
        let row = &rows[0];
        assert_eq!(row.name, None);
        assert_eq!(row.client, None);
        // The whole row, not only the two columns: a redaction that leaves the
        // value in a third place is not a redaction.
        let whole = format!("{row:?}");
        assert!(!whole.contains("example"), "{whole}");
        assert!(!whole.contains("192.0.2.1"), "{whole}");
        // And what the row is for still works.
        assert_eq!(row.qtype, RecordType::A.value());
        assert_eq!(row.answers, 1);
    }

    /// A query log that may write everything, the way a running server's first
    /// commit leaves it. The store opens knowing nothing about the privacy switches,
    /// so a test that does not say what it allows records rows with the sensitive
    /// columns empty (`12-privacy-levels.md`).
    fn query_log(state_root: &std::path::Path) -> state::telemetry::Telemetry {
        let retention = state::telemetry::Retention::default();
        let telemetry = state::TelemetryStore::open(state_root, retention).expect("a query log");
        telemetry.store.reload(retention, true, true);
        telemetry
    }

    /// A blocked query becomes a row that names the list and the rule, all the way to the
    /// database.
    ///
    /// The unit test above reads the answer. This reads what an operator reads, which is a row
    /// the writer put on disk, so it covers the row builder and the privacy filter as well.
    ///
    /// A transfer request for the same blocked name is in it for the opposite reason. The refusal
    /// happens above the blocking test, for every name, so its row names no rule. A row that
    /// named one would say the lists refused the transfer, which is false.
    #[tokio::test]
    async fn a_blocked_query_becomes_a_row_naming_the_rule() {
        let dir = tempfile::tempdir().unwrap();
        let telemetry = query_log(dir.path());
        let service =
            blocking(&["ads.example.com"], &[], &[], &[]).with_query_log(telemetry.log.clone());
        let running = settings_of(&service);

        for qtype in [RecordType::A, RecordType::AXFR] {
            answer_from(
                &service,
                &query_for(b"\x03ads\x07example\x03com\x00", qtype),
            )
            .await;
        }

        let rows = wait_for_rows(&telemetry.store, 2);
        assert_eq!(rows.len(), 2);
        let blocked = rows
            .iter()
            .find(|row| row.qtype == RecordType::A.value())
            .expect("the blocked question wrote no row");
        assert_eq!(blocked.source, state::telemetry::Source::Blocked);
        assert_eq!(blocked.policy, state::telemetry::Policy::Applied);
        assert_eq!(blocked.block_group.as_deref(), Some("default"));
        assert_eq!(blocked.block_list.as_deref(), Some("ours"));
        assert_eq!(blocked.block_rule.as_deref(), Some("*.ads.example.com"));

        let refused = rows
            .iter()
            .find(|row| row.qtype == RecordType::AXFR.value())
            .expect("the refused transfer wrote no row");
        assert_eq!(refused.source, state::telemetry::Source::Local);
        assert_eq!(refused.block_group, None);
        assert_eq!(refused.block_list, None);
        assert_eq!(refused.block_rule, None);

        // With names off, the rule goes and the list and the group stay: neither is a name.
        telemetry
            .store
            .reload(state::telemetry::Retention::default(), false, true);
        service.reload(
            2,
            Settings {
                store_names: false,
                ..running
            },
        );
        answer_from(
            &service,
            &query_for(b"\x03ads\x07example\x03com\x00", RecordType::A),
        )
        .await;

        let rows = wait_for_rows(&telemetry.store, 3);
        let quiet = rows
            .iter()
            .find(|row| row.block_rule.is_none())
            .expect("a row written with names off");
        assert_eq!(quiet.name, None);
        assert_eq!(quiet.block_list.as_deref(), Some("ours"));
        assert_eq!(quiet.block_group.as_deref(), Some("default"));
    }

    /// A blocked row names the kind of rule that matched, beside the list that holds it.
    ///
    /// Three tiers answer here and each one names itself. A source reports `source` with its
    /// id, a top-level entry of `blocking.toml` reports `baseline` with no id, and the group's
    /// own entry reports `group`. A source id is any name an operator picks, so the word is its
    /// own column rather than a value in `block_list` (`06-client-groups.md`).
    #[tokio::test]
    async fn a_blocked_row_names_the_kind_of_rule_that_matched() {
        let dir = tempfile::tempdir().unwrap();
        let telemetry = query_log(dir.path());
        let service = grouped(
            &["ads.example.com"],
            &["tracker.example.net", "both.example.com"],
            |key| {
                vec![Group {
                    name: group("kids"),
                    sources: vec![key],
                    entries: Arc::new(rules_of(&["own.example.org", "both.example.com"], &[]).0),
                    ..Group::default()
                }]
            },
        )
        .with_query_log(telemetry.log.clone());

        for name in [
            b"\x03ads\x07example\x03com\x00".as_slice(),
            b"\x07tracker\x07example\x03net\x00".as_slice(),
            b"\x03own\x07example\x03org\x00".as_slice(),
            b"\x04both\x07example\x03com\x00".as_slice(),
        ] {
            answer_as(&service, &query_for(name, RecordType::A), "192.0.2.10").await;
        }

        // By the rule rather than by position: the four rows share a millisecond, and the
        // rule is what says which tier answered a question.
        let rows = wait_for_rows(&telemetry.store, 4);
        let found = |rule: &str| {
            let row = rows
                .iter()
                .find(|row| row.block_rule.as_deref() == Some(rule))
                .unwrap_or_else(|| panic!("no row carries {rule}"));
            (row.block_origin, row.block_list.clone())
        };

        assert_eq!(
            found("*.ads.example.com"),
            (
                Some(state::telemetry::Origin::Source),
                Some("strict".to_string())
            )
        );
        assert_eq!(
            found("*.tracker.example.net"),
            (Some(state::telemetry::Origin::Baseline), None),
            "the baseline entries are nobody's list"
        );
        assert_eq!(
            found("*.own.example.org"),
            (Some(state::telemetry::Origin::Group), None),
            "a group's own entry is not the source the group names"
        );
        // The caller states the order as well as the word, so a name in two tiers reports the
        // first of them. Without this, a swapped pair of tiers writes the wrong word and
        // nothing else notices. Found by review.
        assert_eq!(
            found("*.both.example.com"),
            (Some(state::telemetry::Origin::Group), None),
            "the group tier is asked before the baseline one"
        );
    }

    /// A blocked row keeps `block_origin` with both privacy switches off.
    ///
    /// The column names a kind of rule, and neither the machine that asked nor the name it
    /// asked for. So neither switch covers it, the same as `policy` and `block_list`
    /// (`12-privacy-levels.md`).
    #[tokio::test]
    async fn the_origin_survives_both_privacy_switches() {
        let dir = tempfile::tempdir().unwrap();
        let telemetry = query_log(dir.path());
        let service =
            blocking(&["ads.example.com"], &[], &[], &[]).with_query_log(telemetry.log.clone());
        let running = settings_of(&service);

        // The writer checks the switches as well as the pipeline, so both have to be told.
        telemetry
            .store
            .reload(state::telemetry::Retention::default(), false, false);
        service.reload(
            2,
            Settings {
                store_names: false,
                store_clients: false,
                ..running
            },
        );

        answer_from(
            &service,
            &query_for(b"\x03ads\x07example\x03com\x00", RecordType::A),
        )
        .await;

        let rows = wait_for_rows(&telemetry.store, 1);
        let row = &rows[0];
        assert_eq!(row.name, None);
        assert_eq!(row.client, None);
        assert_eq!(row.block_rule, None, "the rule is a name");
        assert_eq!(row.block_group, None, "a group of one machine is a client");
        assert_eq!(row.policy, state::telemetry::Policy::Applied);
        assert_eq!(row.block_list.as_deref(), Some("ours"));
        assert_eq!(
            row.block_origin,
            Some(state::telemetry::Origin::Source),
            "the column under neither switch went with them"
        );
    }

    /// A server that resolves for the house and nobody else, holding the test zone.
    ///
    /// The list is [`ariadne_core::Recursion::default`], which is what a first start runs with:
    /// loopback and the private ranges. So `10.0.0.5` is a client of the house and
    /// `198.51.100.7` is a stranger on the internet
    /// (`04-blocking-and-first-deploy/11-first-deploy-safety.md`).
    fn housebound(upstreams: Vec<Upstream>) -> DnsService {
        let service = service().with_upstreams(upstreams);
        let settings = Settings {
            recursion: ariadne_core::Recursion::default(),
            zones: zoned(),
            ..settings_of(&service)
        };
        service.built_with(settings)
    }

    /// A client in the list is resolved for, and a client outside it is refused.
    ///
    /// The refusal carries RA clear, because recursion is the thing this client is not offered.
    /// The upstream count is the other half: a refused query never becomes somebody else's
    /// traffic, which is what stops this server being used to amplify (RFC 5358).
    #[tokio::test]
    async fn a_client_in_the_list_is_resolved_for_and_one_outside_is_refused() {
        let (upstream, asked) = counting_upstream([203, 0, 113, 4]).await;
        let service = housebound(vec![upstream]);
        let query = query_for(b"\x07example\x03com\x00", RecordType::A);

        let inside = answer_as(&service, &query, "10.0.0.5").await;
        assert_eq!(inside.rcode(), Rcode::NOERROR);
        assert_eq!(
            inside.answers[0].rdata,
            RData::A(std::net::Ipv4Addr::new(203, 0, 113, 4))
        );
        assert!(
            inside.flags.recursion_available(),
            "a client we resolve for was told we do not"
        );
        assert_eq!(asked.load(Ordering::Relaxed), 1);

        let outside = answer_as(&service, &query, "198.51.100.7").await;
        assert_eq!(outside.rcode(), Rcode::REFUSED);
        assert!(
            !outside.flags.recursion_available(),
            "a refusal claimed recursion it then declined"
        );
        assert!(outside.answers.is_empty(), "a refusal carried an answer");
        assert_eq!(
            asked.load(Ordering::Relaxed),
            1,
            "a refused query reached the upstream"
        );
    }

    /// A cached answer needs the list as much as an upstream one does.
    ///
    /// The cache is work this server did for somebody else, with the cost already paid.
    /// Answering a stranger from it answers a question they had no right to ask, and it is the
    /// half of the rule a gate at the forwarder alone would miss.
    #[tokio::test]
    async fn a_cached_answer_needs_the_list_too() {
        let (upstream, asked) = counting_upstream([203, 0, 113, 4]).await;
        let service = housebound(vec![upstream]);
        let query = query_for(b"\x07example\x03com\x00", RecordType::A);

        let first = answer_as(&service, &query, "10.0.0.5").await;
        assert_eq!(first.rcode(), Rcode::NOERROR);
        // The same client twice, and one upstream query. That is what proves the cache holds
        // the name, so the refusal below is a refusal of a cached answer rather than of a name
        // this server never had. Without it the test passes on a cold cache. Found by review.
        let again = answer_as(&service, &query, "10.0.0.5").await;
        assert_eq!(
            again.answers[0].rdata,
            RData::A(std::net::Ipv4Addr::new(203, 0, 113, 4))
        );
        assert_eq!(
            asked.load(Ordering::Relaxed),
            1,
            "the second query went out, so the cache did not answer it"
        );

        let stranger = answer_as(&service, &query, "198.51.100.7").await;

        assert_eq!(stranger.rcode(), Rcode::REFUSED);
        assert!(stranger.answers.is_empty(), "a stranger read the cache");
        assert_eq!(
            asked.load(Ordering::Relaxed),
            1,
            "a refused query reached the upstream"
        );
    }

    /// A blocked name is refused for a client outside the list, rather than blocked.
    ///
    /// The blocking test answers from local data, ahead of any lookup, so the first draft's gate
    /// at the forwarder never saw it. A stranger got a blocked answer, and `block_report` makes
    /// that answer a TXT record larger than the query that asked for it. Review found it, and the
    /// gate moved above the blocking test.
    #[tokio::test]
    async fn a_stranger_asking_a_blocked_name_is_refused() {
        let service = blocking(&["ads.example.com"], &[], &[], &[]);
        let settings = Settings {
            recursion: ariadne_core::Recursion::default(),
            ..settings_of(&service)
        };
        let service = service.built_with(settings);
        let query = query_for(b"\x03ads\x07example\x03com\x00", RecordType::A);

        let stranger = answer_as(&service, &query, "198.51.100.7").await;
        assert_eq!(stranger.rcode(), Rcode::REFUSED);
        assert!(stranger.answers.is_empty(), "a refusal carried an answer");

        // The same name for a client of the house, which is the blocked answer. So the refusal
        // above is the list talking and not blocking having stopped working.
        let inside = answer_as(&service, &query, "10.0.0.5").await;
        assert_eq!(inside.rcode(), Rcode::NOERROR);
        assert_eq!(
            inside.answers[0].rdata,
            RData::A(std::net::Ipv4Addr::UNSPECIFIED)
        );
    }

    /// A name a local zone holds is answered from the zone for a stranger, with no blocking.
    ///
    /// The zone exception let the query past the gate, and the blocking test then sat between the
    /// gate and the zone lookup. So an operator whose zone covers a blocked name handed a stranger
    /// a `block_report` TXT answer, which is larger than the query. The second review found it, and
    /// a client outside the list now reaches the zone alone.
    #[tokio::test]
    async fn a_stranger_reads_the_zone_and_meets_no_blocking() {
        let service = blocking(&["nas.example.test"], &[], &[], &[]);
        let settings = Settings {
            recursion: ariadne_core::Recursion::default(),
            zones: zoned(),
            ..settings_of(&service)
        };
        let service = service.built_with(settings);
        let query = query_for(b"\x03nas\x07example\x04test\x00", RecordType::A);

        let stranger = answer_as(&service, &query, "198.51.100.7").await;
        assert_eq!(stranger.rcode(), Rcode::NOERROR);
        assert_eq!(
            stranger.answers[0].rdata,
            RData::A(std::net::Ipv4Addr::new(192, 168, 1, 10)),
            "the zone answered, and not the blocklist"
        );
        assert!(stranger.flags.authoritative(), "the zone holds the name");

        // The same name for a client of the house, which is blocked. A blocked name is blocked
        // whoever holds it, so this half proves the list is what changed the answer above.
        let inside = answer_as(&service, &query, "10.0.0.5").await;
        assert_eq!(
            inside.answers[0].rdata,
            RData::A(std::net::Ipv4Addr::UNSPECIFIED),
            "the house met the blocking test"
        );
    }

    /// A client outside the list gets the aliases of a local zone and no chase.
    ///
    /// `away.example.test` is an alias whose target no zone holds. The aliases are this server's
    /// own data, so they are answered. Following the target is work on somebody's behalf, so it
    /// does not happen. The upstream count is how the test tells the two apart.
    #[tokio::test]
    async fn a_chase_out_of_a_zone_needs_the_list() {
        let (upstream, asked) = counting_upstream([203, 0, 113, 4]).await;
        let service = housebound(vec![upstream]);
        let query = query_for(b"\x04away\x07example\x04test\x00", RecordType::A);

        let stranger = answer_as(&service, &query, "198.51.100.7").await;
        assert_eq!(stranger.rcode(), Rcode::NOERROR);
        assert_eq!(stranger.answers.len(), 1, "the alias, and nothing chased");
        assert!(
            matches!(stranger.answers[0].rdata, RData::Cname(_)),
            "the alias itself is the answer"
        );
        assert!(stranger.flags.authoritative(), "the zone holds the name");
        assert_eq!(
            asked.load(Ordering::Relaxed),
            0,
            "a stranger's chase went out"
        );

        // The same query from the house, which does chase.
        let inside = answer_as(&service, &query, "10.0.0.5").await;
        assert_eq!(inside.answers.len(), 2, "the alias and the address");
        assert_eq!(asked.load(Ordering::Relaxed), 1);
    }

    /// A local zone answers a client outside the list.
    ///
    /// This server holds the data, so answering costs it nothing and hides nothing. The answer
    /// is the real, authoritative one, which a gate in front of the whole pipeline would have
    /// turned into a refusal.
    #[tokio::test]
    async fn a_local_zone_answers_a_client_outside_the_list() {
        let service = housebound(Vec::new());
        let query = query_for(b"\x07example\x04test\x00", RecordType::A);

        let message = answer_as(&service, &query, "198.51.100.7").await;

        assert_eq!(message.rcode(), Rcode::NOERROR);
        assert_eq!(
            message.answers[0].rdata,
            RData::A(std::net::Ipv4Addr::new(192, 168, 1, 1))
        );
        assert!(message.flags.authoritative(), "the zone's own answer");
    }

    /// A refusal carries the question back and no records, so it cannot amplify.
    ///
    /// That is the property that makes REFUSED safe to send to an address that did not ask. An
    /// answer larger than its query is an amplifier, whoever the source address belongs to.
    ///
    /// This server holds no upstream here, and the answer is REFUSED rather than SERVFAIL. The
    /// gate reads the list before it reads the forwarder, so a stranger learns nothing about
    /// whether this server resolves at all.
    #[tokio::test]
    async fn a_refusal_is_not_larger_than_the_query() {
        let service = housebound(Vec::new());
        let query = query_for(b"\x07example\x03com\x00", RecordType::A);
        let mut out = Vec::new();
        let ctx = QueryContext {
            client: "198.51.100.7:53535".parse().expect("a valid address"),
            ..context(Transport::Udp)
        };

        service.handle(&query, ctx, &mut out).await;

        assert_eq!(
            Message::parse(&out).expect("a response").rcode(),
            Rcode::REFUSED
        );
        assert!(
            out.len() <= query.len(),
            "a refusal of {} octets answered a query of {}",
            out.len(),
            query.len()
        );
    }

    /// A question that arrived compressed grows when the refusal writes the name out.
    ///
    /// A query has nothing before its question to compress against except the header, so no client
    /// sends one. These two do, and they measure how far it goes. The first points at offset 0,
    /// where the two octets of the ID read as the one-label name `a.`: 18 octets in, 19 out. The
    /// second gives offset 0 a length of 15, so one label runs from the ID across the rest of the
    /// header and into the question's own bytes: 18 octets in, 33 out. Review built the second one
    /// after the first version of this test read the header as the limit of the reach, which it is
    /// not. A label starts inside the header and keeps going.
    ///
    /// So a refusal is not always smaller than its query, and both reviews were right to press the
    /// claim. What bounds it is the refusal carrying no records: the header, one question and
    /// nothing else. A name is 255 octets at the outside, so a refusal is 271 octets at the
    /// outside, whatever the query was. That is below the 512 octets every DNS client accepts, so
    /// the cap holds without a budget, and `write_within` could not enforce one here anyway: it
    /// writes the question before it counts, and a refusal without its question tells the client
    /// nothing.
    #[tokio::test]
    async fn a_compressed_question_expands_when_the_refusal_writes_it_out() {
        let service = housebound(Vec::new());
        let ctx = || QueryContext {
            client: "198.51.100.7:53535".parse().expect("a valid address"),
            ..context(Transport::Udp)
        };

        // Header: the ID reads as the name, no flags, one question. Then the question: a pointer
        // to offset 0, type A, class IN. RD is clear, which does not matter here, because the
        // list is read before RD is.
        let short: Vec<u8> = vec![
            0x01, 0x61, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xc0, 0x00,
            0x00, 0x01, 0x00, 0x01,
        ];
        let mut out = Vec::new();
        service.handle(&short, ctx(), &mut out).await;
        let refusal = Message::parse(&out).expect("a response");
        assert_eq!(refusal.rcode(), Rcode::REFUSED);
        assert_eq!(refusal.questions[0].name.to_string(), "a.");
        assert!(refusal.answers.is_empty(), "a refusal carried an answer");
        assert!(refusal.authorities.is_empty(), "and none in the authority");
        assert_eq!(short.len(), 18);
        assert_eq!(
            out.len(),
            19,
            "the header, the name written out, and the type and class"
        );

        // The same 18 octets, arranged for the longest name a query this size can point at. The
        // label is 15 octets, so it ends at offset 16, which is also the first octet of the class.
        let long: Vec<u8> = vec![
            0x0f, 0x61, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xc0, 0x00,
            0x00, 0x01, 0x00, 0x01,
        ];
        let mut out = Vec::new();
        service.handle(&long, ctx(), &mut out).await;
        let refusal = Message::parse(&out).expect("a response");
        assert_eq!(refusal.rcode(), Rcode::REFUSED);
        assert!(refusal.answers.is_empty(), "a refusal carried an answer");
        assert_eq!(long.len(), 18);
        assert_eq!(
            out.len(),
            33,
            "the header, one label of 15 octets written out, and the type and class"
        );
        assert!(
            out.len() <= 271,
            "a refusal is the header, one name and the type and class, and nothing more"
        );
    }

    /// A refusal moves `dns_refused_total{reason="recursion"}`.
    ///
    /// The counter is how an operator sees a scan. A resolver on a public address gets found,
    /// and without this the server looks busy for no reason a graph can name.
    ///
    /// A plain test rather than `#[tokio::test]`, because the recorder is installed for this
    /// thread and the runtime has to run inside it.
    #[test]
    fn a_refusal_moves_the_counter() {
        let recorder = CountOf::new(telemetry::REFUSED, telemetry::REFUSED_RECURSION);
        let count = recorder.count();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("a runtime");

        metrics::with_local_recorder(&recorder, || {
            runtime.block_on(async {
                let service = housebound(Vec::new());
                let query = query_for(b"\x07example\x03com\x00", RecordType::A);
                let refused = answer_as(&service, &query, "198.51.100.7").await;
                assert_eq!(refused.rcode(), Rcode::REFUSED);
            });
        });

        assert_eq!(count.load(Ordering::Relaxed), 1, "the counter did not move");
    }

    /// Counts one counter with one reason label, and ignores everything else.
    ///
    /// `metrics` drops every measurement where no recorder is installed, so a test that asserts
    /// a counter moved has to install one. This recorder is local to a closure rather than
    /// global, so a test running beside it counts nothing here.
    struct CountOf {
        name: &'static str,
        reason: &'static str,
        count: Arc<std::sync::atomic::AtomicU64>,
    }

    impl CountOf {
        fn new(name: &'static str, reason: &'static str) -> Self {
            Self {
                name,
                reason,
                count: Arc::new(std::sync::atomic::AtomicU64::new(0)),
            }
        }

        fn count(&self) -> Arc<std::sync::atomic::AtomicU64> {
            Arc::clone(&self.count)
        }
    }

    impl metrics::Recorder for CountOf {
        fn describe_counter(
            &self,
            _key: metrics::KeyName,
            _unit: Option<metrics::Unit>,
            _description: metrics::SharedString,
        ) {
        }

        fn describe_gauge(
            &self,
            _key: metrics::KeyName,
            _unit: Option<metrics::Unit>,
            _description: metrics::SharedString,
        ) {
        }

        fn describe_histogram(
            &self,
            _key: metrics::KeyName,
            _unit: Option<metrics::Unit>,
            _description: metrics::SharedString,
        ) {
        }

        fn register_counter(
            &self,
            key: &metrics::Key,
            _metadata: &metrics::Metadata<'_>,
        ) -> metrics::Counter {
            // Exactly one label, and it is the reason asked for. `any` alone counts a counter
            // that grew a second label, which is a label set a dashboard reads differently.
            // Found by review.
            let mut labels = key.labels();
            let wanted = key.name() == self.name
                && labels
                    .next()
                    .is_some_and(|label| label.key() == "reason" && label.value() == self.reason)
                && labels.next().is_none();
            if wanted {
                metrics::Counter::from_arc(Arc::clone(&self.count))
            } else {
                metrics::Counter::noop()
            }
        }

        fn register_gauge(
            &self,
            _key: &metrics::Key,
            _metadata: &metrics::Metadata<'_>,
        ) -> metrics::Gauge {
            metrics::Gauge::noop()
        }

        fn register_histogram(
            &self,
            _key: &metrics::Key,
            _metadata: &metrics::Metadata<'_>,
        ) -> metrics::Histogram {
            metrics::Histogram::noop()
        }
    }

    /// A service forwarding to `upstream`, with the rebinding check set as asked.
    ///
    /// The zones of every other test come with it, so a test can put a name this server holds
    /// against the rule (`04-blocking-and-first-deploy/11-first-deploy-safety.md`).
    fn housed(check: ariadne_core::Rebinding, upstream: Upstream) -> DnsService {
        let service = service();
        service.reload(
            1,
            Settings {
                forwarding: Forwarding::to(vec![upstream]),
                rebinding: check,
                zones: zoned(),
                ..settings()
            },
        );
        service
    }

    /// One IPv6 address record of an answer a test writes.
    fn address6_of(owner: &str, text: &str) -> Record<'static> {
        Record {
            name: name_of(owner),
            class: Class::IN,
            ttl: Ttl::new(300).expect("a lifetime this test wrote"),
            rdata: RData::Aaaa(text.parse().expect("an address this test wrote")),
        }
    }

    /// An upstream that answers `rcode` and carries `records` in the answer section anyway.
    ///
    /// A failure with records in it is what a broken or a hostile upstream sends. The rebinding
    /// check leaves it to the failure path (`04-blocking-and-first-deploy/11-first-deploy-safety.md`).
    async fn failing_upstream(
        rcode: Rcode,
        records: Vec<Record<'static>>,
    ) -> (Upstream, Arc<AtomicUsize>) {
        let socket = tokio::net::UdpSocket::bind(("127.0.0.1", 0)).await.unwrap();
        let local = socket.local_addr().unwrap();
        let asked = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&asked);
        tokio::spawn(async move {
            let mut buffer = vec![0u8; 4096];
            while let Ok((len, from)) = socket.recv_from(&mut buffer).await {
                counter.fetch_add(1, Ordering::Relaxed);
                let query = Message::parse(&buffer[..len]).unwrap();
                let mut reply = Message::response_to(&query, 4096).into_owned();
                reply.set_rcode(rcode);
                reply.answers = records.clone();
                let mut out = Vec::new();
                reply.write(&mut out).unwrap();
                let _ = socket.send_to(&out, from).await;
            }
        });
        (Upstream::udp([local]), asked)
    }

    /// An answer for a public name that points at a private address is refused.
    #[tokio::test]
    async fn a_private_address_for_a_public_name_is_refused() {
        let (upstream, asked) =
            answering_upstream(vec![address_of("tracker.example.com", [192, 168, 1, 1])]).await;
        let service = housed(ariadne_core::Rebinding::default(), upstream);

        let message = answer_from(
            &service,
            &query_for(&wire_of("tracker.example.com"), RecordType::A),
        )
        .await;

        assert_eq!(message.rcode(), Rcode::SERVFAIL);
        assert!(
            message.answers.is_empty(),
            "a refused answer carries none of the records that got it refused"
        );
        assert_eq!(asked.load(Ordering::Relaxed), 1);
    }

    /// A chain that ends inside the network is refused over its last hop.
    #[tokio::test]
    async fn a_chain_that_ends_inside_is_refused() {
        let (upstream, _) = answering_upstream(vec![
            alias("metrics.example.com", "cdn.example.net"),
            address_of("cdn.example.net", [10, 0, 0, 5]),
        ])
        .await;
        let service = housed(ariadne_core::Rebinding::default(), upstream);

        let message = answer_from(
            &service,
            &query_for(&wire_of("metrics.example.com"), RecordType::A),
        )
        .await;

        assert_eq!(message.rcode(), Rcode::SERVFAIL);
        assert!(
            message.answers.is_empty(),
            "the alias that led inside went with the refusal"
        );
    }

    /// A refused answer is remembered nowhere, so the next query asks again.
    ///
    /// This is what makes the rule recoverable. An operator who corrects the upstream or names
    /// the name in `rebind_allow` gets the answer on the next query rather than after a TTL.
    #[tokio::test]
    async fn a_refused_answer_never_reaches_the_cache() {
        let (upstream, asked) =
            answering_upstream(vec![address_of("tracker.example.com", [192, 168, 1, 1])]).await;
        let service = housed(ariadne_core::Rebinding::default(), upstream);
        let query = query_for(&wire_of("tracker.example.com"), RecordType::A);

        for _ in 0..2 {
            assert_eq!(answer_from(&service, &query).await.rcode(), Rcode::SERVFAIL);
        }

        assert_eq!(
            asked.load(Ordering::Relaxed),
            2,
            "the second query was answered from something the first one left behind"
        );
    }

    /// A private record about a name the chain never reaches does not refuse the answer.
    ///
    /// It does not reach the client either. The rebinding check reads the answer as it arrived, so
    /// this proves the two rules together: the record earns no refusal, and it is taken out of the
    /// answer section with every other record nobody asked for. Review found the client getting
    /// what the cache refused.
    #[tokio::test]
    async fn an_unrelated_private_record_is_served() {
        let (upstream, _) = answering_upstream(vec![
            address_of("www.example.com", [203, 0, 113, 5]),
            address_of("other.example.com", [10, 0, 0, 5]),
        ])
        .await;
        let service = housed(ariadne_core::Rebinding::default(), upstream);

        let message = answer_from(
            &service,
            &query_for(&wire_of("www.example.com"), RecordType::A),
        )
        .await;

        assert_eq!(message.rcode(), Rcode::NOERROR);
        assert_eq!(
            message.answers.len(),
            1,
            "the record nobody asked for travelled to the client"
        );
        assert_eq!(
            message.answers[0].name.to_string(),
            "www.example.com.",
            "the name the question reaches answered"
        );
        assert_eq!(
            message.answers[0].rdata,
            RData::A([203, 0, 113, 5].into()),
            "the name the question reaches answered"
        );
    }

    /// An ANY answer keeps every record it holds, because they are at the queried name.
    ///
    /// Nothing of an ANY answer is cached (`02-l1-cache.md`), so the scrub cannot take its shape
    /// from what the cache kept. It takes it from the names the chain reached, and the queried
    /// name is the first of those.
    #[tokio::test]
    async fn an_any_answer_keeps_what_it_holds() {
        let (upstream, _) = answering_upstream(vec![
            address_of("www.example.com", [203, 0, 113, 5]),
            address_of("www.example.com", [203, 0, 113, 6]),
        ])
        .await;
        let service = housed(ariadne_core::Rebinding::default(), upstream);

        let message = answer_from(
            &service,
            &query_for(&wire_of("www.example.com"), RecordType::ANY),
        )
        .await;

        assert_eq!(message.rcode(), Rcode::NOERROR);
        assert_eq!(message.answers.len(), 2, "an ANY answer lost a record");
    }

    /// An alias chain keeps every hop and the answer at the end of it.
    #[tokio::test]
    async fn a_chain_keeps_every_hop_it_reached() {
        let (upstream, _) = answering_upstream(vec![
            alias("www.example.com", "cdn.example.net"),
            address_of("cdn.example.net", [203, 0, 113, 9]),
            // And one nobody asked about, beside them.
            address_of("bank.example.com", [203, 0, 113, 10]),
        ])
        .await;
        let service = housed(ariadne_core::Rebinding::default(), upstream);

        let message = answer_from(
            &service,
            &query_for(&wire_of("www.example.com"), RecordType::A),
        )
        .await;

        assert_eq!(message.rcode(), Rcode::NOERROR);
        assert_eq!(message.answers.len(), 2, "the chain lost a record");
        assert_eq!(message.answers[0].record_type(), RecordType::CNAME);
        assert_eq!(message.answers[1].name.to_string(), "cdn.example.net.");
    }

    /// A question for an alias keeps the alias alone, and does not follow it.
    ///
    /// RFC 1034 section 4.3.2 says such a query is answered with the alias, and the chain it
    /// starts is not followed. So the cache keeps the alias alone, and following the chain here
    /// carried a record for the target to the client. Found by review.
    #[tokio::test]
    async fn a_cname_question_keeps_the_alias_alone() {
        let (upstream, _) = answering_upstream(vec![
            alias("www.example.com", "bank.example.com"),
            address_of("bank.example.com", [203, 0, 113, 11]),
        ])
        .await;
        let service = housed(ariadne_core::Rebinding::default(), upstream);

        let message = answer_from(
            &service,
            &query_for(&wire_of("www.example.com"), RecordType::CNAME),
        )
        .await;

        assert_eq!(message.rcode(), Rcode::NOERROR);
        assert_eq!(message.answers.len(), 1, "the target travelled as well");
        assert_eq!(message.answers[0].record_type(), RecordType::CNAME);
    }

    /// A DNAME beside a chain that answers without it does not travel to the client.
    ///
    /// The chain here ends cleanly, at a name the DNAME owner does not cover, so nothing refuses
    /// the answer. The DNAME rewrites every name under `example.com` for a client that reads it,
    /// and this server cannot read its payload to say into what. Found by review.
    #[tokio::test]
    async fn a_dname_beside_an_answer_does_not_travel() {
        let (upstream, _) = answering_upstream(vec![
            alias("metrics.example.com", "elsewhere.test"),
            address_of("elsewhere.test", [203, 0, 113, 12]),
            dname_record("example.com", "attacker.test"),
        ])
        .await;
        let service = housed(ariadne_core::Rebinding::default(), upstream);

        let message = answer_from(
            &service,
            &query_for(&wire_of("metrics.example.com"), RecordType::A),
        )
        .await;

        assert_eq!(message.rcode(), Rcode::NOERROR);
        assert_eq!(
            message.answers.len(),
            2,
            "a DNAME nobody can read travelled to the client"
        );
        assert!(
            !message
                .answers
                .iter()
                .any(|record| record.record_type() == RecordType::DNAME),
            "a DNAME nobody can read travelled to the client"
        );
    }

    /// The signature of a record that stays travels with it, and the scrub still runs.
    ///
    /// A client with the DO bit asked for the signatures, and an answer without them is one it
    /// cannot read. The DO bit is not a way past the scrub either, because it says the client
    /// accepts DNSSEC records rather than that it validates them. Found by review.
    #[tokio::test]
    async fn a_signature_travels_and_the_scrub_still_runs() {
        let (upstream, _) = answering_upstream(vec![
            address_of("www.example.com", [203, 0, 113, 5]),
            signature_over("www.example.com", RecordType::A),
            address_of("other.example.com", [203, 0, 113, 6]),
            signature_over("other.example.com", RecordType::A),
        ])
        .await;
        let service = housed(ariadne_core::Rebinding::default(), upstream);

        let message = answer_from(
            &service,
            &query_with_dnssec_ok(&wire_of("www.example.com"), RecordType::A),
        )
        .await;

        assert_eq!(message.rcode(), Rcode::NOERROR);
        assert_eq!(
            message.answers.len(),
            2,
            "the address and its signature did not both travel"
        );
        assert!(
            message
                .answers
                .iter()
                .all(|record| record.name.to_string() == "www.example.com."),
            "a record nobody asked about travelled with the DO bit set"
        );
    }

    /// An upstream that answers every query with `rcode` and these authority records.
    async fn denying_with(rcode: Rcode, authorities: Vec<Record<'static>>) -> Upstream {
        let socket = tokio::net::UdpSocket::bind(("127.0.0.1", 0)).await.unwrap();
        let local = socket.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buffer = vec![0u8; 4096];
            while let Ok((len, from)) = socket.recv_from(&mut buffer).await {
                let query = Message::parse(&buffer[..len]).unwrap().into_owned();
                let mut reply = Message::response_to(&query, 4096).into_owned();
                reply.set_rcode(rcode);
                reply.authorities = authorities.clone();
                let mut out = Vec::new();
                reply.write(&mut out).unwrap();
                let _ = socket.send_to(&out, from).await;
            }
        });
        Upstream::udp([local])
    }

    /// The proof of a denial reaches a client that set DO, and no other. RFC 4035 section 3.2.1
    /// sends DNSSEC records to a request with the DO bit alone, and an upstream can send them
    /// unasked in the authority section.
    #[tokio::test]
    async fn the_proof_of_a_denial_reaches_only_a_client_that_set_do() {
        let soa = Record::new(
            name_of("example.com"),
            Class::IN,
            Ttl::new(300).unwrap(),
            RData::Soa(dns_proto::Soa {
                mname: name_of("ns.example.com"),
                rname: name_of("admin.example.com"),
                serial: 1,
                refresh: 1,
                retry: 1,
                expire: 1,
                minimum: 300,
            }),
        );
        let nsec = Record::new(
            name_of("a.example.com"),
            Class::IN,
            Ttl::new(300).unwrap(),
            RData::Nsec(dns_proto::Nsec {
                next_domain_name: name_of("z.example.com"),
                type_bit_maps: dns_proto::TypeBitmap::from_types(&[RecordType::A]),
            }),
        );
        let authorities = vec![
            soa,
            signature_over("example.com", RecordType::SOA),
            nsec,
            signature_over("a.example.com", RecordType::NSEC),
        ];
        let types = |message: &Message<'_>| -> Vec<RecordType> {
            message
                .authorities
                .iter()
                .map(Record::record_type)
                .collect()
        };

        let plain = housed(
            ariadne_core::Rebinding::default(),
            denying_with(Rcode::NXDOMAIN, authorities.clone()).await,
        );
        let message = answer_from(
            &plain,
            &query_for(&wire_of("www.example.com"), RecordType::A),
        )
        .await;
        assert_eq!(message.rcode(), Rcode::NXDOMAIN);
        assert_eq!(
            types(&message),
            [RecordType::SOA],
            "no DNSSEC record without DO"
        );

        let signed = housed(
            ariadne_core::Rebinding::default(),
            denying_with(Rcode::NXDOMAIN, authorities).await,
        );
        let message = answer_from(
            &signed,
            &query_with_dnssec_ok(&wire_of("www.example.com"), RecordType::A),
        )
        .await;
        assert_eq!(
            types(&message),
            [
                RecordType::SOA,
                RecordType::RRSIG,
                RecordType::NSEC,
                RecordType::RRSIG
            ]
        );
    }

    /// A signature travels to nobody who did not ask for one.
    ///
    /// RFC 4035 section 3.2.1 sends the signatures to a request with the DO bit and to no other. An
    /// upstream that sends them anyway is answering a question nobody asked. Found by review.
    #[tokio::test]
    async fn a_signature_travels_to_nobody_who_did_not_ask() {
        let (upstream, _) = answering_upstream(vec![
            address_of("www.example.com", [203, 0, 113, 5]),
            signature_over("www.example.com", RecordType::A),
        ])
        .await;
        let service = housed(ariadne_core::Rebinding::default(), upstream);

        let message = answer_from(
            &service,
            &query_for(&wire_of("www.example.com"), RecordType::A),
        )
        .await;

        assert_eq!(message.rcode(), Rcode::NOERROR);
        assert_eq!(
            message.answers.len(),
            1,
            "a signature travelled to a request that asked for none"
        );
        assert_eq!(message.answers[0].record_type(), RecordType::A);
    }

    /// A signature over a record set this took out does not travel with what is left.
    ///
    /// The first field of the payload is the type it covers (RFC 4034 section 3.1), so a signature
    /// of the TXT record beside the address goes with that record. Review found the signature
    /// staying because nothing read that field.
    #[tokio::test]
    async fn a_signature_of_a_record_taken_out_does_not_travel() {
        let (upstream, _) = answering_upstream(vec![
            address_of("www.example.com", [203, 0, 113, 5]),
            signature_over("www.example.com", RecordType::A),
            text_at("www.example.com", "v=spf1 -all"),
            signature_over("www.example.com", RecordType::TXT),
            // A signature of a set the answer does not hold at all. It covers nothing here, so it
            // travels to nobody. Also found by review.
            signature_over("www.example.com", RecordType::AAAA),
        ])
        .await;
        let service = housed(ariadne_core::Rebinding::default(), upstream);

        let message = answer_from(
            &service,
            &query_with_dnssec_ok(&wire_of("www.example.com"), RecordType::A),
        )
        .await;

        assert_eq!(message.rcode(), Rcode::NOERROR);
        assert_eq!(
            message.answers.len(),
            2,
            "the answer holds something other than the address and its signature"
        );
        assert!(
            message
                .answers
                .iter()
                .all(|record| record.record_type() != RecordType::TXT),
            "the TXT record travelled"
        );
    }

    /// Two DNAME records at one owner, and only the one the answer explains travels.
    ///
    /// Each DNAME is read on its own payload. Reading the owner instead let the DNAME that explains
    /// the answer carry the one beside it, which is the rewrite of a subtree this cannot check.
    /// Found by review.
    #[tokio::test]
    async fn only_the_dname_the_answer_explains_travels() {
        let (upstream, _) = answering_upstream(vec![
            dname_record("example.com", "adtech.test"),
            dname_record("example.com", "attacker.test"),
            alias("metrics.example.com", "metrics.adtech.test"),
            address_of("metrics.adtech.test", [203, 0, 113, 5]),
        ])
        .await;
        let service = housed(ariadne_core::Rebinding::default(), upstream);

        let message = answer_from(
            &service,
            &query_for(&wire_of("metrics.example.com"), RecordType::A),
        )
        .await;

        assert_eq!(message.rcode(), Rcode::NOERROR);
        assert_eq!(
            message.answers.len(),
            3,
            "the second DNAME travelled, or the first one did not"
        );
        let dnames: Vec<&Record<'_>> = message
            .answers
            .iter()
            .filter(|record| record.record_type() == RecordType::DNAME)
            .collect();
        assert_eq!(dnames.len(), 1, "both DNAME records travelled");
        assert_eq!(
            dnames[0].rdata,
            dname_record("example.com", "adtech.test").rdata,
            "the DNAME that explains nothing travelled"
        );
    }

    /// A question for a DNAME is answered with the DNAME.
    ///
    /// The scrub keeps a DNAME beside the alias it implies, and a query for the record itself has no
    /// alias beside it. Testing the type asked for first is what keeps such an answer whole. Found by
    /// review, which read the rule in the wrong order and lost the answer.
    #[tokio::test]
    async fn a_dname_question_is_answered_with_the_dname() {
        let (upstream, _) =
            answering_upstream(vec![dname_record("example.com", "adtech.test")]).await;
        let service = housed(ariadne_core::Rebinding::default(), upstream);

        let message = answer_from(
            &service,
            &query_for(&wire_of("example.com"), RecordType::DNAME),
        )
        .await;

        assert_eq!(message.rcode(), Rcode::NOERROR);
        assert_eq!(
            message.answers.len(),
            1,
            "the record the question asked for did not travel"
        );
        assert_eq!(message.answers[0].record_type(), RecordType::DNAME);
    }

    /// A record of another type at the queried name does not travel either.
    ///
    /// `resolver::cacheable` keeps the type that was asked for and no other, so a TXT record beside
    /// the address is a record the cache drops and the client used to get. Found by review.
    #[tokio::test]
    async fn another_type_at_the_queried_name_does_not_travel() {
        let (upstream, _) = answering_upstream(vec![
            address_of("www.example.com", [203, 0, 113, 5]),
            text_at("www.example.com", "v=spf1 -all"),
        ])
        .await;
        let service = housed(ariadne_core::Rebinding::default(), upstream);

        let message = answer_from(
            &service,
            &query_for(&wire_of("www.example.com"), RecordType::A),
        )
        .await;

        assert_eq!(message.rcode(), Rcode::NOERROR);
        assert_eq!(
            message.answers.len(),
            1,
            "a record of another type travelled to the client"
        );
        assert_eq!(message.answers[0].record_type(), RecordType::A);
    }

    /// An upstream answering `0.0.0.0` is serving a blocked name rather than pointing inside.
    #[tokio::test]
    async fn an_upstream_answering_zero_is_served() {
        let (upstream, _) =
            answering_upstream(vec![address_of("ads.example.com", [0, 0, 0, 0])]).await;
        let service = housed(ariadne_core::Rebinding::default(), upstream);

        let message = answer_from(
            &service,
            &query_for(&wire_of("ads.example.com"), RecordType::A),
        )
        .await;

        assert_eq!(message.rcode(), Rcode::NOERROR);
        assert_eq!(
            message.answers[0].rdata,
            RData::A([0, 0, 0, 0].into()),
            "the record a filtering upstream sent reached the client"
        );
    }

    /// The rest of `0.0.0.0/8` is not the exception, and neither is a carrier range.
    ///
    /// The exception is the one address an upstream filter answers with. Review found the code let
    /// the whole range through while the design named one address.
    #[tokio::test]
    async fn a_range_beside_the_zero_exception_is_refused() {
        for inside in [
            [0, 0, 0, 1],
            [100, 64, 0, 1],
            [198, 18, 0, 1],
            [192, 0, 0, 1],
        ] {
            let (upstream, _) =
                answering_upstream(vec![address_of("tracker.example.com", inside)]).await;
            let service = housed(ariadne_core::Rebinding::default(), upstream);

            let message = answer_from(
                &service,
                &query_for(&wire_of("tracker.example.com"), RecordType::A),
            )
            .await;

            assert_eq!(message.rcode(), Rcode::SERVFAIL, "{inside:?} was served");
        }
    }

    /// An IPv4 address inside an IPv6 answer is caught, in both forms.
    #[tokio::test]
    async fn a_mapped_private_address_is_refused() {
        for text in ["::ffff:192.168.1.5", "::192.168.1.5"] {
            let (upstream, _) =
                answering_upstream(vec![address6_of("tracker.example.com", text)]).await;
            let service = housed(ariadne_core::Rebinding::default(), upstream);

            let message = answer_from(
                &service,
                &query_for(&wire_of("tracker.example.com"), RecordType::AAAA),
            )
            .await;

            assert_eq!(message.rcode(), Rcode::SERVFAIL, "{text} was served");
        }
    }

    /// An alias from outside into a zone this server holds is refused.
    ///
    /// The attack this closes. `evil.example.com CNAME nas.example.test` carries no address, so the
    /// check that reads addresses finds nothing. Without this rule the client takes the alias, asks
    /// this server for `nas.example.test`, and gets 192.168.1.10 from the zone with nothing reading
    /// that answer. The page it loaded is still `evil.example.com`, so its script has same-origin
    /// access to the machine at that address.
    #[tokio::test]
    async fn an_alias_from_outside_into_a_local_zone_is_refused() {
        let (upstream, asked) =
            answering_upstream(vec![alias("evil.example.com", "nas.example.test")]).await;
        let service = housed(ariadne_core::Rebinding::default(), upstream);

        let message = answer_from(
            &service,
            &query_for(&wire_of("evil.example.com"), RecordType::A),
        )
        .await;

        assert_eq!(message.rcode(), Rcode::SERVFAIL);
        assert!(
            message.answers.is_empty(),
            "the alias that led inside went with the refusal"
        );
        assert_eq!(asked.load(Ordering::Relaxed), 1);

        // And the refusal is remembered nowhere, so a corrected upstream is asked again. The
        // address case is held to this too, and an alias refused into the cache would answer every
        // later client from one bad answer.
        let message = answer_from(
            &service,
            &query_for(&wire_of("evil.example.com"), RecordType::A),
        )
        .await;
        assert_eq!(message.rcode(), Rcode::SERVFAIL);
        assert_eq!(
            asked.load(Ordering::Relaxed),
            2,
            "a refused answer was cached, so the next client never reaches a fixed upstream"
        );
    }

    /// A prefix an operator calls inside reaches both halves of the rule from one setting.
    ///
    /// `rebind_inside` exists for the IPv6 prefix a provider delegates to one house. Those are
    /// global addresses, so the built-in ranges cannot name them, and both halves of the rule have
    /// to read the setting. The address half refuses an answer that carries such an address. The
    /// alias half refuses an alias into a zone that answers with one. A setting that reached one
    /// half and missed the other is the drift `Rebinding::points_inside` exists to stop
    /// (`04-blocking-and-first-deploy/11-first-deploy-safety.md`).
    ///
    /// One prefix for both halves, and it is the size a provider delegates. The zone here answers
    /// inside that prefix, so the same `/56` decides both cases, and each case is asked again on a
    /// server that wrote no prefix. Review found the first version using two prefixes of different
    /// sizes, which proved less than it looked.
    #[tokio::test]
    async fn a_prefix_this_house_wrote_is_refused_as_an_address_and_as_an_alias() {
        const DELEGATED: &str = "2001:db8:1234::/56";
        let zones = zones_from(&[(
            "house-test",
            "house.test.",
            "$TTL 300\n\
             @   IN SOA ns.house.test. admin.house.test. ( 1 3600 600 604800 300 )\n\
             @   IN NS  ns.house.test.\n\
             nas IN AAAA 2001:db8:1234:5::10\n",
        )]);
        let housed_here = |check: ariadne_core::Rebinding, upstream: Upstream| {
            let service = service();
            service.reload(
                1,
                Settings {
                    forwarding: Forwarding::to(vec![upstream]),
                    rebinding: check,
                    zones: Arc::clone(&zones),
                    ..settings()
                },
            );
            service
        };
        let house = ariadne_core::Rebinding::new(
            true,
            Vec::new(),
            vec![ariadne_core::IpNet::parse(DELEGATED).expect("a prefix this test wrote")],
            Vec::new(),
        );

        // The address half. A global address inside the delegated prefix is refused.
        let answer = || vec![address6_of("tracker.example.com", "2001:db8:1234:5::10")];
        let query = query_for(&wire_of("tracker.example.com"), RecordType::AAAA);
        let (upstream, _) = answering_upstream(answer()).await;
        let service = housed_here(house.clone(), upstream);
        assert_eq!(answer_from(&service, &query).await.rcode(), Rcode::SERVFAIL);

        // The same answer with no setting is served, so the prefix is what refused it.
        let (upstream, _) = answering_upstream(answer()).await;
        let service = housed_here(ariadne_core::Rebinding::default(), upstream);
        let message = answer_from(&service, &query).await;
        assert_eq!(message.rcode(), Rcode::NOERROR);
        assert_eq!(message.answers.len(), 1);

        // The alias half. The zone answers `2001:db8:1234:5::10` for this name, so an alias into it
        // leads inside once the same prefix says that address is this house's.
        let alias_query = query_for(&wire_of("evil.example.com"), RecordType::AAAA);
        let aliased = || vec![alias("evil.example.com", "nas.house.test")];
        let (upstream, _) = answering_upstream(aliased()).await;
        let service = housed_here(house, upstream);
        assert_eq!(
            answer_from(&service, &alias_query).await.rcode(),
            Rcode::SERVFAIL,
            "the alias led to an address this house calls its own"
        );

        // And the same alias with no setting is served, because the zone's AAAA is a public address.
        let (upstream, _) = answering_upstream(aliased()).await;
        let service = housed_here(ariadne_core::Rebinding::default(), upstream);
        assert_eq!(
            answer_from(&service, &alias_query).await.rcode(),
            Rcode::NOERROR,
            "no setting, and the target's own address is public"
        );
    }

    /// A NAT64 answer is refused by what it carries, and served by what it carries.
    ///
    /// The pair that says the rule is right. Both answers come from the same prefix, and only the
    /// embedded address differs. `64:ff9b::192.168.1.5` carries a private address, and
    /// `64:ff9b::203.0.113.5` carries a global one the translator reaches for a client with no IPv4
    /// address of its own. A rule
    /// that called the whole prefix inside would refuse the second one, which is most of the reason
    /// a network runs NAT64 at all (`04-blocking-and-first-deploy/11-first-deploy-safety.md`).
    #[tokio::test]
    async fn a_nat64_answer_is_refused_by_the_address_it_carries() {
        let translated = || {
            ariadne_core::Rebinding::new(
                true,
                Vec::new(),
                Vec::new(),
                vec![ariadne_core::IpNet::parse("64:ff9b::/96").expect("a prefix")],
            )
        };
        let query = query_for(&wire_of("tracker.example.com"), RecordType::AAAA);

        for (text, rcode, why) in [
            (
                "64:ff9b::192.168.1.5",
                Rcode::SERVFAIL,
                "the translator reaches a machine on this network through this one",
            ),
            (
                "64:ff9b::203.0.113.5",
                Rcode::NOERROR,
                "the translator reaches a global address through this one",
            ),
        ] {
            let (upstream, _) =
                answering_upstream(vec![address6_of("tracker.example.com", text)]).await;
            let service = housed(translated(), upstream);
            assert_eq!(answer_from(&service, &query).await.rcode(), rcode, "{why}");
        }

        // And with no setting the answers are the same, because the well-known prefix is read
        // whether or not `rebind_nat64` names it. An address inside it carries an IPv4 address by
        // definition, and leaving it to the setting let the private one through on a network with
        // 464XLAT, where the client's own stack translates it. Found by review.
        for (text, rcode) in [
            ("64:ff9b::192.168.1.5", Rcode::SERVFAIL),
            ("64:ff9b::203.0.113.5", Rcode::NOERROR),
        ] {
            let (upstream, _) =
                answering_upstream(vec![address6_of("tracker.example.com", text)]).await;
            let service = housed(
                ariadne_core::Rebinding::new(true, Vec::new(), Vec::new(), Vec::new()),
                upstream,
            );
            assert_eq!(
                answer_from(&service, &query).await.rcode(),
                rcode,
                "{text} with no setting"
            );
        }
    }

    /// A prefix that arrives leaves the answers cached before it behind.
    ///
    /// The cache is read without reading the rule, so an answer stored while the setting was empty
    /// keeps answering past a setting that now refuses it. `cache_generation_after` moves the
    /// generation for the same reason it moves it when the check goes from off to on. Review found
    /// the first version keeping the cache, and an answer that outlived the fix by its whole time to
    /// live (`04-blocking-and-first-deploy/11-first-deploy-safety.md`).
    #[tokio::test]
    async fn a_prefix_that_arrives_leaves_the_cache_behind() {
        let (upstream, asked) = answering_upstream(vec![address6_of(
            "tracker.example.com",
            "2001:db8:1234:5::10",
        )])
        .await;
        let service = service();
        let empty = Settings {
            forwarding: Forwarding::to(vec![upstream]),
            ..settings()
        };
        service.reload(1, empty.clone());
        let query = query_for(&wire_of("tracker.example.com"), RecordType::AAAA);

        assert_eq!(answer_from(&service, &query).await.rcode(), Rcode::NOERROR);
        assert_eq!(answer_from(&service, &query).await.rcode(), Rcode::NOERROR);
        assert_eq!(
            asked.load(Ordering::Relaxed),
            1,
            "the second answer came from the cache"
        );

        service.reload(
            2,
            Settings {
                rebinding: ariadne_core::Rebinding::new(
                    true,
                    Vec::new(),
                    vec![
                        ariadne_core::IpNet::parse("2001:db8:1234::/56")
                            .expect("a prefix this test wrote"),
                    ],
                    Vec::new(),
                ),
                ..empty
            },
        );
        assert_eq!(
            answer_from(&service, &query).await.rcode(),
            Rcode::SERVFAIL,
            "the cache answered past the prefix that arrived"
        );
    }

    /// A NAT64 prefix that arrives leaves the answers cached before it behind, the same way.
    ///
    /// The setting moves answers in both directions, so the cache cannot keep either kind. A
    /// translated private address starts being refused, and a translated public one stops being
    /// refused where the prefix sits inside a range `rebind_inside` holds. Review found the first
    /// version comparing `rebind_inside` alone.
    #[tokio::test]
    async fn a_nat64_prefix_that_arrives_leaves_the_cache_behind() {
        // A prefix an operator writes rather than the well-known one, which is read whatever the
        // setting says: the answer has to be served under the first revision for this to be about
        // the cache. The address carries `10.0.0.1` under `2001:db8:122::/48`.
        let (upstream, asked) = answering_upstream(vec![address6_of(
            "tracker.example.com",
            "2001:db8:122:a00:0:100::",
        )])
        .await;
        let service = service();
        let empty = Settings {
            forwarding: Forwarding::to(vec![upstream]),
            ..settings()
        };
        service.reload(1, empty.clone());
        let query = query_for(&wire_of("tracker.example.com"), RecordType::AAAA);

        assert_eq!(answer_from(&service, &query).await.rcode(), Rcode::NOERROR);
        assert_eq!(answer_from(&service, &query).await.rcode(), Rcode::NOERROR);
        assert_eq!(
            asked.load(Ordering::Relaxed),
            1,
            "the second answer came from the cache"
        );

        service.reload(
            2,
            Settings {
                rebinding: ariadne_core::Rebinding::new(
                    true,
                    Vec::new(),
                    Vec::new(),
                    vec![
                        ariadne_core::IpNet::parse("2001:db8:122::/48")
                            .expect("a prefix this test wrote"),
                    ],
                ),
                ..empty
            },
        );
        assert_eq!(
            answer_from(&service, &query).await.rcode(),
            Rcode::SERVFAIL,
            "the cache answered past the NAT64 prefix that arrived"
        );
    }

    /// The same alias, one hop further along a chain.
    ///
    /// A chain is where the address check reads every record rather than the question alone, and the
    /// alias check has the same reason: the alias into this network can be the last hop.
    #[tokio::test]
    async fn an_alias_into_a_local_zone_deeper_in_a_chain_is_refused() {
        let (upstream, _) = answering_upstream(vec![
            alias("ads.example.com", "cdn.example.net"),
            alias("cdn.example.net", "nas.example.test"),
        ])
        .await;
        let service = housed(ariadne_core::Rebinding::default(), upstream);

        let message = answer_from(
            &service,
            &query_for(&wire_of("ads.example.com"), RecordType::A),
        )
        .await;
        assert_eq!(message.rcode(), Rcode::SERVFAIL);
    }

    /// An alias between two names nobody here holds is an ordinary answer.
    ///
    /// The rule is about a target this server answers itself. A public name aliased at another
    /// public name is how most of the internet is arranged, and refusing it would break the web
    /// rather than protect anything.
    #[tokio::test]
    async fn an_alias_between_two_outside_names_is_served() {
        let (upstream, _) = answering_upstream(vec![
            alias("www.example.com", "cdn.example.net"),
            address_of("cdn.example.net", [203, 0, 113, 9]),
        ])
        .await;
        let service = housed(ariadne_core::Rebinding::default(), upstream);

        let message = answer_from(
            &service,
            &query_for(&wire_of("www.example.com"), RecordType::A),
        )
        .await;
        assert_eq!(message.rcode(), Rcode::NOERROR);
        assert_eq!(message.answers.len(), 2, "the whole chain was served");
    }

    /// `rebind_allow` covers an alias as well as an address.
    ///
    /// Somebody who aliased a public name at their own machine on purpose writes that name here, and
    /// the same setting that excuses an address excuses the alias that leads to one.
    #[tokio::test]
    async fn rebind_allow_covers_an_alias_into_a_local_zone() {
        let allowed = ariadne_core::Rebinding::new(
            true,
            vec![name_of("mine.example.com")],
            Vec::new(),
            Vec::new(),
        );
        let (upstream, _) =
            answering_upstream(vec![alias("mine.example.com", "nas.example.test")]).await;
        let service = housed(allowed, upstream);

        let message = answer_from(
            &service,
            &query_for(&wire_of("mine.example.com"), RecordType::A),
        )
        .await;
        assert_eq!(message.rcode(), Rcode::NOERROR);
        assert_eq!(
            message.answers[0].rdata,
            RData::Cname(name_of("nas.example.test")),
            "the exception is worth nothing without the alias in the answer"
        );
    }

    /// The check off serves the alias, the same as it serves a private address.
    #[tokio::test]
    async fn the_check_off_serves_an_alias_into_a_local_zone() {
        let (upstream, _) =
            answering_upstream(vec![alias("evil.example.com", "nas.example.test")]).await;
        let service = housed(
            ariadne_core::Rebinding::new(false, Vec::new(), Vec::new(), Vec::new()),
            upstream,
        );

        let message = answer_from(
            &service,
            &query_for(&wire_of("evil.example.com"), RecordType::A),
        )
        .await;
        assert_eq!(message.rcode(), Rcode::NOERROR);
    }

    /// A query for the alias record itself is answered, because nothing connects to it.
    ///
    /// The address check returns early on a CNAME question for this reason (RFC 1034 section 4.3.2
    /// says the chain is not followed), and the alias check sits behind the same return. A client
    /// asking what the alias is gets told.
    #[tokio::test]
    async fn asking_for_the_alias_itself_is_answered() {
        let (upstream, _) =
            answering_upstream(vec![alias("evil.example.com", "nas.example.test")]).await;
        let service = housed(ariadne_core::Rebinding::default(), upstream);

        let message = answer_from(
            &service,
            &query_for(&wire_of("evil.example.com"), RecordType::CNAME),
        )
        .await;
        assert_eq!(message.rcode(), Rcode::NOERROR);
        assert_eq!(
            message.answers[0].rdata,
            RData::Cname(name_of("nas.example.test"))
        );
    }

    /// An alias into an unprotected forward is refused, even where a served zone holds the name.
    ///
    /// The order is the whole of this test. `Policy::route` asks an operator's zone, then a forward,
    /// then a zone this build serves, and this rule asks in the same order for the same reason. A
    /// first version asked the zones first, so an operator who sent `home.arpa` to their router had
    /// the empty built-in zone at that name answer the question, and the alias walked past the check.
    #[tokio::test]
    async fn an_alias_into_an_unprotected_forward_is_refused_behind_a_served_zone() {
        let (router, _) = counting_router([192, 168, 1, 42]).await;
        let (outside, _) =
            answering_upstream(vec![alias("evil.example.com", "nas.home.arpa")]).await;
        let service = forwarding_suffixes(
            served_zones_from(&[]),
            vec![forward_to_router("home.arpa", router)],
            vec![outside],
        );

        let message = answer_from(
            &service,
            &query_for(&wire_of("evil.example.com"), RecordType::A),
        )
        .await;
        assert_eq!(
            message.rcode(),
            Rcode::SERVFAIL,
            "the empty built-in zone answered for a name the operator forwards to a router"
        );
    }

    /// A bare DNAME that rewrites into a local zone is refused.
    ///
    /// A DNAME rewrites a subtree and a client synthesizes the alias itself (RFC 6672 section 5.3.1),
    /// so an answer carrying one and nothing else still leads a client inside. The only other rule
    /// that reads a DNAME is a blocking rule, which does nothing on a server that blocks nothing.
    #[tokio::test]
    async fn a_bare_dname_that_rewrites_into_a_local_zone_is_refused() {
        let (upstream, _) =
            answering_upstream(vec![dname_record("evil.example.com", "example.test")]).await;
        let service = housed(ariadne_core::Rebinding::default(), upstream);

        let message = answer_from(
            &service,
            &query_for(&wire_of("nas.evil.example.com"), RecordType::A),
        )
        .await;
        assert_eq!(
            message.rcode(),
            Rcode::SERVFAIL,
            "a bare DNAME rewrote a question into the local zone and was served"
        );
    }

    /// A DNAME that rewrites into an empty served zone is answered.
    ///
    /// The name a client ends up asking for is what decides it, rather than the subtree. A rewrite
    /// into `test` gives NXDOMAIN, so nothing leads inside and the answer is ordinary.
    #[tokio::test]
    async fn a_dname_that_rewrites_into_an_empty_zone_is_answered() {
        let (upstream, _) = answering_upstream(vec![
            dname_record("evil.example.com", "adtech.test"),
            address_of("nas.adtech.test", [203, 0, 113, 4]),
        ])
        .await;
        let service = housed(ariadne_core::Rebinding::default(), upstream);

        let message = answer_from(
            &service,
            &query_for(&wire_of("nas.evil.example.com"), RecordType::A),
        )
        .await;
        assert_eq!(message.rcode(), Rcode::NOERROR);
    }

    /// An alias at a local name that leads back out is answered.
    ///
    /// `away IN CNAME outside.example.com.` in the zone these tests share. An alias from outside at
    /// `away.example.test` leads through this server and out again, so nothing private is at the end
    /// of it. A first version of the rule called every local alias a way in, which refuses this.
    #[tokio::test]
    async fn an_alias_at_a_local_name_that_leads_out_is_answered() {
        let (upstream, _) =
            answering_upstream(vec![alias("evil.example.com", "away.example.test")]).await;
        let service = housed(ariadne_core::Rebinding::default(), upstream);

        let message = answer_from(
            &service,
            &query_for(&wire_of("evil.example.com"), RecordType::A),
        )
        .await;
        assert_eq!(
            message.rcode(),
            Rcode::NOERROR,
            "an alias at a local name whose own alias leads out was refused"
        );
    }

    /// An alias into a local zone is read for an address question and not for another type.
    ///
    /// The attack needs a client to connect to something. A question for TXT that gets an alias into
    /// a local zone leads to a TXT record there, and nothing connects to one.
    ///
    /// `AAAA` is here as a served case rather than a refused one, and the reason is the address the
    /// zone holds. `nas.example.test` answers `2001:db8::10`, which is the documentation prefix of
    /// RFC 3849 and not one of the ranges this rule calls inside. The rule reads the question's own
    /// type, so it refuses the A and serves the AAAA, which is what the addresses say. An earlier
    /// version of this test expected both to be refused and was wrong about the fixture.
    #[tokio::test]
    async fn the_alias_rule_reads_an_address_question_only() {
        for (qtype, refused) in [
            (RecordType::A, true),
            (RecordType::AAAA, false),
            (RecordType::TXT, false),
            (RecordType::MX, false),
        ] {
            let (upstream, _) =
                answering_upstream(vec![alias("evil.example.com", "nas.example.test")]).await;
            let service = housed(ariadne_core::Rebinding::default(), upstream);

            let message =
                answer_from(&service, &query_for(&wire_of("evil.example.com"), qtype)).await;
            match refused {
                true => assert_eq!(
                    message.rcode(),
                    Rcode::SERVFAIL,
                    "a {qtype} question was served an alias into the local zone"
                ),
                false => assert_eq!(
                    message.rcode(),
                    Rcode::NOERROR,
                    "a {qtype} question was refused, and nothing there points inside"
                ),
            }
        }
    }

    /// An alias into `localhost` is refused, and an alias into an empty served zone is not.
    ///
    /// `localhost` is the sharpest case of the rule. It answers 127.0.0.1 because RFC 6761 section
    /// 6.3 requires it, so `evil.example.com CNAME localhost` gives a page's script same-origin
    /// access to whatever the victim runs on their own machine.
    ///
    /// The other served zones are the opposite case, and they are why this rule reads what a zone
    /// holds rather than which zone covers a name. A name under `test` or under a private reverse
    /// zone answers NXDOMAIN, so an alias there leads nowhere and the answer is served.
    #[tokio::test]
    async fn an_alias_into_localhost_is_refused_and_one_into_an_empty_served_zone_is_not() {
        let zones = served_zones_from(&[]);

        for (target, refused) in [
            ("localhost", true),
            ("nothing.test", false),
            ("5.1.168.192.in-addr.arpa", false),
        ] {
            let (upstream, _) = answering_upstream(vec![alias("evil.example.com", target)]).await;
            let service = service();
            service.reload(
                1,
                Settings {
                    forwarding: Forwarding::to(vec![upstream]),
                    rebinding: ariadne_core::Rebinding::default(),
                    zones: Arc::clone(&zones),
                    ..settings()
                },
            );

            let message = answer_from(
                &service,
                &query_for(&wire_of("evil.example.com"), RecordType::A),
            )
            .await;
            match refused {
                true => assert_eq!(
                    message.rcode(),
                    Rcode::SERVFAIL,
                    "an alias into {target} was served"
                ),
                false => assert_eq!(
                    message.rcode(),
                    Rcode::NOERROR,
                    "an alias into {target} was refused, and that zone holds nothing"
                ),
            }
        }
    }

    /// `rebind_allow` lets a named exception through, and only that name.
    #[tokio::test]
    async fn rebind_allow_covers_one_name() {
        let allowed = ariadne_core::Rebinding::new(
            true,
            vec![name_of("nas.example.com")],
            Vec::new(),
            Vec::new(),
        );

        let (upstream, _) =
            answering_upstream(vec![address_of("nas.example.com", [192, 168, 1, 5])]).await;
        let service = housed(allowed.clone(), upstream);
        let message = answer_from(
            &service,
            &query_for(&wire_of("nas.example.com"), RecordType::A),
        )
        .await;
        assert_eq!(message.rcode(), Rcode::NOERROR);
        assert_eq!(
            message.answers[0].rdata,
            RData::A([192, 168, 1, 5].into()),
            "the exception is worth nothing without the address in the answer"
        );

        let (upstream, _) =
            answering_upstream(vec![address_of("other.nas.example.com", [192, 168, 1, 5])]).await;
        let service = housed(allowed, upstream);
        let message = answer_from(
            &service,
            &query_for(&wire_of("other.nas.example.com"), RecordType::A),
        )
        .await;
        assert_eq!(
            message.rcode(),
            Rcode::SERVFAIL,
            "a name under an exception is a different name"
        );
    }

    /// An allowed answer reaches the client that asked and reaches the cache for nobody.
    ///
    /// The cache is keyed by name and shared by every client, and the set at the end of a chain is
    /// stored under its own name. So a cached exception would hand the private address to a client
    /// asking the chain's target directly, which no exception names. Review found this open.
    #[tokio::test]
    async fn an_allowed_answer_is_cached_for_nobody() {
        let allowed = ariadne_core::Rebinding::new(
            true,
            vec![name_of("nas.example.com")],
            Vec::new(),
            Vec::new(),
        );
        let (upstream, asked) = answering_upstream(vec![
            alias("nas.example.com", "box.example.net"),
            address_of("box.example.net", [192, 168, 1, 5]),
        ])
        .await;
        let service = housed(allowed, upstream);

        let message = answer_from(
            &service,
            &query_for(&wire_of("nas.example.com"), RecordType::A),
        )
        .await;
        assert_eq!(message.rcode(), Rcode::NOERROR, "the exception was ignored");

        let message = answer_from(
            &service,
            &query_for(&wire_of("box.example.net"), RecordType::A),
        )
        .await;
        assert_eq!(
            message.rcode(),
            Rcode::SERVFAIL,
            "the chain's target answered from the cache, for a client with no exception"
        );
        assert_eq!(
            asked.load(Ordering::Relaxed),
            2,
            "the second question was answered out of what the first one stored"
        );
    }

    /// A local zone answers its own private addresses, whatever the check says.
    ///
    /// The zone answers before the resolver, so this answer never passes the check at all. The
    /// test is here because a private address is the whole point of a name like `nas.home.arpa`,
    /// and a refactor that moved the check would take it away without failing anything else.
    #[tokio::test]
    async fn a_local_zone_answers_a_private_address() {
        let (upstream, asked) = answering_upstream(Vec::new()).await;
        let service = housed(ariadne_core::Rebinding::default(), upstream);

        let message = answer_from(
            &service,
            &query_for(&wire_of("nas.example.test"), RecordType::A),
        )
        .await;

        assert_eq!(message.rcode(), Rcode::NOERROR);
        assert_eq!(message.answers[0].rdata, RData::A([192, 168, 1, 10].into()));
        assert_eq!(asked.load(Ordering::Relaxed), 0, "nobody was asked");
    }

    /// A chain this server cannot walk is refused, on a server that blocks nothing.
    ///
    /// Two aliases of one name leave the walk with no chain to follow, so the address can sit on a
    /// name no walk reached. The cloaking test refuses such an answer already, but only where a
    /// rule tests the question, and a fresh install has no rules. Review found this open.
    #[tokio::test]
    async fn a_chain_this_server_cannot_walk_is_refused() {
        let answer = vec![
            alias("evil.example.com", "one.example.net"),
            alias("evil.example.com", "two.example.net"),
            address_of("two.example.net", [10, 0, 0, 5]),
        ];

        let (upstream, _) = answering_upstream(answer.clone()).await;
        let service = housed(
            ariadne_core::Rebinding::new(false, Vec::new(), Vec::new(), Vec::new()),
            upstream,
        );
        let message = answer_from(
            &service,
            &query_for(&wire_of("evil.example.com"), RecordType::A),
        )
        .await;
        assert_eq!(
            message.rcode(),
            Rcode::NOERROR,
            "with the check off this answer is served, so the refusal below is this check's"
        );

        let (upstream, _) = answering_upstream(answer).await;
        let service = housed(ariadne_core::Rebinding::default(), upstream);
        let message = answer_from(
            &service,
            &query_for(&wire_of("evil.example.com"), RecordType::A),
        )
        .await;
        assert_eq!(message.rcode(), Rcode::SERVFAIL);
    }

    /// A failure that carries a private record stays the failure it was.
    ///
    /// The records of a SERVFAIL are whatever the upstream sent beside it. Refusing one of those
    /// would write a second failure that the failure cache never sees, so every client would ask
    /// again. Review found it.
    #[tokio::test]
    async fn a_failure_that_carries_a_private_record_stays_a_failure() {
        let (upstream, asked) = failing_upstream(
            Rcode::SERVFAIL,
            vec![address_of("tracker.example.com", [192, 168, 1, 1])],
        )
        .await;
        let service = housed(ariadne_core::Rebinding::default(), upstream);
        let query = query_for(&wire_of("tracker.example.com"), RecordType::A);

        for _ in 0..2 {
            assert_eq!(answer_from(&service, &query).await.rcode(), Rcode::SERVFAIL);
        }

        // Three attempts for the first query, which is the retry policy, and none for the second.
        // A refusal instead would be remembered nowhere, and the second query would spend three
        // more.
        assert!(
            asked.load(Ordering::Relaxed) <= 3,
            "the failure was refused instead of remembered: {} attempts",
            asked.load(Ordering::Relaxed)
        );
    }

    /// A question of another type is served, private address record and all.
    ///
    /// A name that publishes a private address for something else still answers a TXT question,
    /// and a query for the alias itself is answered with the alias. Neither answer carries an
    /// address a client connects to, and neither is stored under this question. Review found the
    /// first refused.
    #[tokio::test]
    async fn a_question_of_another_type_is_served() {
        for qtype in [RecordType::TXT, RecordType::CNAME] {
            let (upstream, _) = answering_upstream(vec![
                alias("nas.example.com", "box.example.net"),
                address_of("box.example.net", [192, 168, 1, 5]),
            ])
            .await;
            let service = housed(ariadne_core::Rebinding::default(), upstream);

            let message =
                answer_from(&service, &query_for(&wire_of("nas.example.com"), qtype)).await;

            assert_eq!(message.rcode(), Rcode::NOERROR, "{qtype} was refused");
        }
    }

    /// Turning the check on leaves behind what the cache took while it was off.
    ///
    /// A lookup reads the cache without reading the rule, so an entry the cache already holds
    /// would answer past the check forever. The cache generation is what moves.
    #[tokio::test]
    async fn turning_the_check_on_leaves_the_cache_behind() {
        let (upstream, asked) =
            answering_upstream(vec![address_of("tracker.example.com", [192, 168, 1, 1])]).await;
        let off = Settings {
            forwarding: Forwarding::to(vec![upstream]),
            rebinding: ariadne_core::Rebinding::new(false, Vec::new(), Vec::new(), Vec::new()),
            ..settings()
        };
        let service = service();
        service.reload(1, off.clone());
        let query = query_for(&wire_of("tracker.example.com"), RecordType::A);

        assert_eq!(answer_from(&service, &query).await.rcode(), Rcode::NOERROR);
        assert_eq!(answer_from(&service, &query).await.rcode(), Rcode::NOERROR);
        assert_eq!(
            asked.load(Ordering::Relaxed),
            1,
            "the second query did not come from the cache, so this proves nothing yet"
        );

        service.reload(
            2,
            Settings {
                rebinding: ariadne_core::Rebinding::default(),
                ..off
            },
        );

        assert_eq!(
            answer_from(&service, &query).await.rcode(),
            Rcode::SERVFAIL,
            "an entry the cache took while the check was off answered past it"
        );
    }

    /// An edit that reorders the allow list keeps the cache.
    ///
    /// While the check is on, nothing that points inside is stored, so a list that gains, loses or
    /// reorders a name has nothing in the cache to hide. Throwing the cache away for such an edit
    /// costs every client a slow answer for nothing. Review found the earlier rule did.
    #[tokio::test]
    async fn reordering_the_allow_list_keeps_the_cache() {
        let (upstream, asked) =
            answering_upstream(vec![address_of("www.example.com", [203, 0, 113, 5])]).await;
        let first = Settings {
            forwarding: Forwarding::to(vec![upstream]),
            rebinding: ariadne_core::Rebinding::new(
                true,
                vec![name_of("nas.example.com"), name_of("printer.example.com")],
                Vec::new(),
                Vec::new(),
            ),
            ..settings()
        };
        let service = service();
        service.reload(1, first.clone());
        let query = query_for(&wire_of("www.example.com"), RecordType::A);

        assert_eq!(answer_from(&service, &query).await.rcode(), Rcode::NOERROR);

        service.reload(
            2,
            Settings {
                rebinding: ariadne_core::Rebinding::new(
                    true,
                    vec![name_of("printer.example.com"), name_of("nas.example.com")],
                    Vec::new(),
                    Vec::new(),
                ),
                ..first
            },
        );

        assert_eq!(answer_from(&service, &query).await.rcode(), Rcode::NOERROR);
        assert_eq!(
            asked.load(Ordering::Relaxed),
            1,
            "the reordered list threw the cache away"
        );
    }

    /// A rebinding refusal moves `dns_refused_total{reason="rebinding"}`.
    ///
    /// A plain test rather than `#[tokio::test]`, because the recorder is installed for this
    /// thread and the runtime has to run inside it.
    #[test]
    fn a_rebinding_refusal_moves_the_counter() {
        let recorder = CountOf::new(telemetry::REFUSED, telemetry::REFUSED_REBINDING);
        let count = recorder.count();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("a runtime");

        metrics::with_local_recorder(&recorder, || {
            runtime.block_on(async {
                let (upstream, _) =
                    answering_upstream(vec![address_of("tracker.example.com", [192, 168, 1, 1])])
                        .await;
                let service = housed(ariadne_core::Rebinding::default(), upstream);
                let refused = answer_from(
                    &service,
                    &query_for(&wire_of("tracker.example.com"), RecordType::A),
                )
                .await;
                assert_eq!(refused.rcode(), Rcode::SERVFAIL);
            });
        });

        assert_eq!(count.load(Ordering::Relaxed), 1, "the counter did not move");
    }

    /// The rows the log holds, read the way the API reads them.
    fn read_rows(store: &state::TelemetryStore) -> Vec<state::QueryRow> {
        store
            .reader()
            .expect("a reader")
            .between(0, i64::MAX, None, 100)
            .expect("a range")
            .rows
    }

    /// Wait for the writer's batch, which is 500 milliseconds at the outside.
    fn wait_for_rows(store: &state::TelemetryStore, want: usize) -> Vec<state::QueryRow> {
        for _ in 0..40 {
            let rows = read_rows(store);
            if rows.len() >= want {
                return rows;
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        panic!("the query log never held {want} rows");
    }

    /// The inbound direction of EDNS Client Subnet (`05-recursive-resolver/08-ecs.md`).
    mod subnets {
        use super::*;

        /// A query for `nas.example.test` with an OPT record holding one option of code 8 with
        /// `value`, written byte by byte, so a malformed option can be sent too.
        fn carrying(value: &[u8]) -> Vec<u8> {
            let mut query = query_for(b"\x03nas\x07example\x04test\x00", RecordType::A);
            query[11] = 1; // ARCOUNT
            query.push(0); // root owner
            query.extend_from_slice(&41u16.to_be_bytes());
            query.extend_from_slice(&1232u16.to_be_bytes());
            query.extend_from_slice(&[0, 0, 0, 0]);
            let len = u16::try_from(value.len() + 4).unwrap();
            query.extend_from_slice(&len.to_be_bytes());
            query.extend_from_slice(&8u16.to_be_bytes());
            query.extend_from_slice(&u16::try_from(value.len()).unwrap().to_be_bytes());
            query.extend_from_slice(value);
            query
        }

        fn trusting(sender: &str) -> DnsService {
            DnsService::new().built_with(Settings {
                subnets: ariadne_core::SubnetPolicy::new(
                    None,
                    true,
                    vec![ariadne_core::IpNet::parse(sender).expect("a range")],
                ),
                ..zoned_settings()
            })
        }

        async fn answer(service: &DnsService, query: &[u8]) -> Message<'static> {
            let mut out = Vec::new();
            let response = service
                .handle(query, context(Transport::Udp), &mut out)
                .await;
            assert_eq!(response, Response::Answered);
            Message::parse(&out).expect("an answer").into_owned()
        }

        /// An option from an untrusted sender is read and not used: the query is answered, and
        /// the answer mirrors the option with SCOPE 0, which says it covers every client.
        #[tokio::test]
        async fn an_untrusted_option_is_answered_with_scope_zero() {
            let service = trusting("10.0.0.5");
            let reply = answer(&service, &carrying(&[0, 1, 24, 0, 198, 51, 100])).await;
            assert_eq!(reply.rcode(), Rcode::NOERROR);
            let mirrored = reply
                .edns
                .as_ref()
                .and_then(Edns::client_subnet)
                .expect("the answer mirrors the option")
                .unwrap();
            assert_eq!(
                mirrored.address(),
                "198.51.100.0".parse::<std::net::IpAddr>().unwrap()
            );
            assert_eq!((mirrored.source(), mirrored.scope()), (24, 0));
        }

        /// A trusted sender's option is answered the same way, because this server tailored
        /// nothing for it yet.
        #[tokio::test]
        async fn a_trusted_option_is_mirrored_too() {
            let service = trusting("192.0.2.1");
            let reply = answer(&service, &carrying(&[0, 1, 24, 0, 198, 51, 100])).await;
            let mirrored = reply.edns.as_ref().and_then(Edns::client_subnet);
            assert!(matches!(mirrored, Some(Ok(option)) if option.scope() == 0));
        }

        /// No option in means no option out.
        #[tokio::test]
        async fn no_option_in_means_none_out() {
            let service = trusting("192.0.2.1");
            let mut query = carrying(&[]);
            // An OPT record with no option at all: drop the option header just written.
            query.truncate(query.len() - 4);
            let rdlength = query.len() - 2;
            query[rdlength] = 0;
            query[rdlength + 1] = 0;
            let reply = answer(&service, &query).await;
            assert!(reply.edns.is_some());
            assert!(reply.edns.as_ref().and_then(Edns::client_subnet).is_none());
        }

        /// An option this server cannot read is FORMERR, and so is a query whose SCOPE is not
        /// zero (RFC 7871 section 6). SOURCE 0 is a legal query and is answered.
        #[tokio::test]
        async fn a_malformed_option_is_formerr() {
            let service = trusting("192.0.2.1");
            for value in [
                &[0, 1, 20, 0, 198, 51, 15][..],
                &[0, 1, 24, 0, 198, 51][..],
                &[0, 3, 0, 0][..],
                &[0, 1, 24, 16, 198, 51, 100][..],
            ] {
                let reply = answer(&service, &carrying(value)).await;
                assert_eq!(reply.rcode(), Rcode::FORMERR, "{value:?}");
            }
            let zero = answer(&service, &carrying(&[0, 1, 0, 0])).await;
            assert_eq!(zero.rcode(), Rcode::NOERROR, "SOURCE 0 is not refused");
        }
    }

    /// The query limit (`05-recursive-resolver/07-rate-limiting.md`).
    mod rating {
        use super::*;

        /// The test zone, with every client allowed to recurse and held to `limit` queries a
        /// minute.
        fn limited(limit: u32) -> DnsService {
            DnsService::new().built_with(Settings {
                rates: ariadne_core::RateLimits::new(limit, Vec::new()),
                ..zoned_settings()
            })
        }

        fn nas() -> Vec<u8> {
            query_for(b"\x03nas\x07example\x04test\x00", RecordType::A)
        }

        async fn ask(
            service: &DnsService,
            query: &[u8],
            transport: Transport,
        ) -> (Response, Vec<u8>) {
            let mut out = Vec::new();
            let response = service.handle(query, context(transport), &mut out).await;
            (response, out)
        }

        /// A client under its limit is answered, and the next query past it gets silence over
        /// UDP.
        #[tokio::test]
        async fn a_query_past_the_limit_gets_silence_over_udp() {
            let service = limited(3);
            for _ in 0..3 {
                let (response, _) = ask(&service, &nas(), Transport::Udp).await;
                assert_eq!(response, Response::Answered);
            }
            let (response, out) = ask(&service, &nas(), Transport::Udp).await;
            assert_eq!(response, Response::Drop);
            assert!(out.is_empty());
        }

        /// Over TCP the answer is a bare REFUSED, and the connection is to close after it.
        #[tokio::test]
        async fn a_query_past_the_limit_gets_refused_over_tcp() {
            let service = limited(1);
            ask(&service, &nas(), Transport::Tcp).await;
            let (response, out) = ask(&service, &nas(), Transport::Tcp).await;
            assert_eq!(response, Response::AnsweredThenClose);
            let reply = Message::parse(&out).expect("a header parses");
            assert_eq!(reply.rcode(), Rcode::REFUSED);
            assert_eq!(reply.id, 0x1234, "the query's identifier");
            assert!(reply.flags.recursion_desired(), "RD as the query had it");
            assert!(reply.questions.is_empty());
        }

        /// A malformed datagram spends the budget before it is parsed, so a flood of rubbish costs
        /// what a flood of queries costs.
        #[tokio::test]
        async fn a_malformed_datagram_spends_the_budget() {
            let service = limited(3);
            for _ in 0..3 {
                let (response, _) = ask(&service, b"rubbish", Transport::Udp).await;
                assert_eq!(response, Response::Drop);
            }
            let (response, _) = ask(&service, &nas(), Transport::Udp).await;
            assert_eq!(response, Response::Drop, "the budget went on rubbish");
        }

        /// A client outside the access list gets REFUSED rather than silence, whatever its rate.
        #[tokio::test]
        async fn a_client_outside_the_list_is_refused_rather_than_dropped() {
            let service = DnsService::new().built_with(Settings {
                rates: ariadne_core::RateLimits::new(1, Vec::new()),
                recursion: ariadne_core::Recursion::of(Vec::new()),
                ..zoned_settings()
            });
            let away = query_for(b"\x03www\x07example\x03com\x00", RecordType::A);
            for _ in 0..5 {
                let (response, out) = ask(&service, &away, Transport::Udp).await;
                assert_eq!(response, Response::Answered);
                assert_eq!(Message::parse(&out).unwrap().rcode(), Rcode::REFUSED);
            }
        }

        /// A bypassed client is never dropped, at ten times its limit.
        #[tokio::test]
        async fn a_bypassed_client_is_never_dropped() {
            let service = DnsService::new().built_with(Settings {
                rates: ariadne_core::RateLimits::new(
                    2,
                    vec![ariadne_core::IpNet::parse("192.0.2.0/24").expect("a range")],
                ),
                ..zoned_settings()
            });
            for _ in 0..20 {
                let (response, _) = ask(&service, &nas(), Transport::Udp).await;
                assert_eq!(response, Response::Answered);
            }
        }

        /// A service forwarding to `upstream`, held to `rates`.
        fn forwarding(upstream: Upstream, rates: ariadne_core::RateLimits) -> DnsService {
            let service = service().with_upstreams(vec![upstream]);
            let running = settings_of(&service);
            service.built_with(Settings { rates, ..running })
        }

        /// No query limit, and these resolution limits.
        fn resolutions(per_minute: u32, in_flight: u16) -> ariadne_core::RateLimits {
            ariadne_core::RateLimits::new(0, Vec::new()).with_resolutions(per_minute, in_flight)
        }

        fn named(text: &str) -> Vec<u8> {
            let mut wire = Vec::new();
            Name::from_text(text).expect("a name").write(&mut wire);
            query_for(&wire, RecordType::A)
        }

        fn from(client: &str) -> QueryContext {
            QueryContext {
                client: SocketAddr::new(client.parse().expect("an address"), 53535),
                ..context(Transport::Udp)
            }
        }

        /// Cached answers spend no resolution budget. With a budget of one, the one miss warms
        /// the cache, and two hundred answers from it follow.
        #[tokio::test]
        async fn cached_answers_spend_no_resolution_budget() {
            let (upstream, asked) = counting_upstream([203, 0, 113, 5]).await;
            let service = forwarding(upstream, resolutions(1, 10));
            for _ in 0..200 {
                let (response, out) =
                    ask(&service, &named("www.example.com"), Transport::Udp).await;
                assert_eq!(response, Response::Answered);
                assert_eq!(Message::parse(&out).unwrap().rcode(), Rcode::NOERROR);
            }
            assert_eq!(asked.load(Ordering::SeqCst), 1);
        }

        /// A waiter spends no resolution budget. Fifty queries for one cold name at once make one
        /// leader, and a budget of one answers all of them.
        #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
        async fn a_waiter_spends_no_resolution_budget() {
            let (upstream, asked) =
                slow_upstream(Duration::from_millis(100), [203, 0, 113, 5]).await;
            let service = forwarding(upstream, resolutions(1, 10));
            let mut asking = tokio::task::JoinSet::new();
            for _ in 0..50 {
                let service = service.clone();
                asking.spawn(async move {
                    ask(&service, &named("cold.example.com"), Transport::Udp).await
                });
            }
            while let Some(done) = asking.join_next().await {
                assert_eq!(done.unwrap().0, Response::Answered);
            }
            assert_eq!(asked.load(Ordering::SeqCst), 1);
        }

        /// Misses spend the resolution budget, and the next miss is dropped although the query
        /// limit is off. A name already in the cache is still answered.
        #[tokio::test]
        async fn a_client_past_its_resolution_budget_still_reads_the_cache() {
            let (upstream, asked) = counting_upstream([203, 0, 113, 5]).await;
            let service = forwarding(upstream, resolutions(3, 10));
            for name in ["a.example.com", "b.example.com", "c.example.com"] {
                let (response, _) = ask(&service, &named(name), Transport::Udp).await;
                assert_eq!(response, Response::Answered);
            }
            let (response, out) = ask(&service, &named("d.example.com"), Transport::Udp).await;
            assert_eq!(response, Response::Drop);
            assert!(out.is_empty());
            let (response, _) = ask(&service, &named("a.example.com"), Transport::Udp).await;
            assert_eq!(response, Response::Answered, "the cache still answers");
            assert_eq!(asked.load(Ordering::SeqCst), 3);
        }

        /// Three resolutions at once, with room for two, is two. The third is dropped although the
        /// rate has room, which is the burst the window misses.
        #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
        async fn resolutions_past_the_in_flight_limit_are_dropped() {
            let (upstream, _) = slow_upstream(Duration::from_millis(300), [203, 0, 113, 5]).await;
            let service = forwarding(upstream, resolutions(100, 2));
            let mut asking = tokio::task::JoinSet::new();
            for name in ["a.example.com", "b.example.com", "c.example.com"] {
                let service = service.clone();
                asking.spawn(async move { ask(&service, &named(name), Transport::Udp).await.0 });
            }
            let mut dropped = 0;
            while let Some(done) = asking.join_next().await {
                if done.unwrap() == Response::Drop {
                    dropped += 1;
                }
            }
            assert_eq!(dropped, 1);
            // Both slots came back when their resolutions ended.
            let (response, _) = ask(&service, &named("d.example.com"), Transport::Udp).await;
            assert_eq!(response, Response::Answered);
        }

        /// A leader the limit refuses opens no slot. A second client asking the same name then
        /// leads its own resolution rather than waiting on one that never asks.
        #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
        async fn a_denied_leader_collects_no_waiters() {
            let (upstream, _) = slow_upstream(Duration::from_millis(300), [203, 0, 113, 5]).await;
            let service = forwarding(upstream, resolutions(100, 1));
            let busy = service.clone();
            let running = tokio::spawn(async move {
                let mut out = Vec::new();
                busy.handle(&named("slow.example.com"), from("192.0.2.1"), &mut out)
                    .await
            });
            tokio::time::sleep(Duration::from_millis(50)).await;

            let mut out = Vec::new();
            let denied = service
                .handle(&named("shared.example.com"), from("192.0.2.1"), &mut out)
                .await;
            assert_eq!(denied, Response::Drop, "the first client is at its cap");
            let mut out = Vec::new();
            let other = service
                .handle(&named("shared.example.com"), from("198.51.100.2"), &mut out)
                .await;
            assert_eq!(other, Response::Answered);
            assert_eq!(Message::parse(&out).unwrap().rcode(), Rcode::NOERROR);
            assert_eq!(running.await.unwrap(), Response::Answered);
        }

        /// A service forwarding to `upstream` with this cap on resolutions at once, and no
        /// per-client limit.
        fn capped(upstream: Upstream, cap: usize) -> DnsService {
            let service = service().with_upstreams(vec![upstream]);
            let running = settings_of(&service);
            service.built_with(Settings {
                max_resolutions: cap,
                ..running
            })
        }

        /// The cap is exact. With one place, a second name at once is SERVFAIL, a cached answer
        /// and a waiter are served past the cap, and the place comes back when the first ends.
        #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
        async fn the_server_cap_is_exact_and_given_back() {
            let (upstream, _) = slow_upstream(Duration::from_millis(300), [203, 0, 113, 5]).await;
            let service = capped(upstream, 1);
            let (warm, _) = ask(&service, &named("warm.example.com"), Transport::Udp).await;
            assert_eq!(warm, Response::Answered);
            assert_eq!(service.capacity.running(), 0);

            let first = service.clone();
            let running = tokio::spawn(async move {
                ask(&first, &named("slow.example.com"), Transport::Udp).await
            });
            let waiter = service.clone();
            let waiting = tokio::spawn(async move {
                tokio::time::sleep(Duration::from_millis(50)).await;
                ask(&waiter, &named("slow.example.com"), Transport::Udp).await
            });
            tokio::time::sleep(Duration::from_millis(100)).await;
            assert_eq!(
                service.capacity.running(),
                1,
                "the gauge's count while it runs"
            );

            let (_, out) = ask(&service, &named("other.example.com"), Transport::Udp).await;
            assert_eq!(Message::parse(&out).unwrap().rcode(), Rcode::SERVFAIL);
            let (_, out) = ask(&service, &named("warm.example.com"), Transport::Udp).await;
            assert_eq!(
                Message::parse(&out).unwrap().rcode(),
                Rcode::NOERROR,
                "a cached answer starts no resolution"
            );

            let (_, out) = running.await.unwrap();
            assert_eq!(Message::parse(&out).unwrap().rcode(), Rcode::NOERROR);
            let (_, out) = waiting.await.unwrap();
            assert_eq!(
                Message::parse(&out).unwrap().rcode(),
                Rcode::NOERROR,
                "a waiter starts none either"
            );
            assert_eq!(service.capacity.running(), 0);
            let (_, out) = ask(&service, &named("next.example.com"), Transport::Udp).await;
            assert_eq!(Message::parse(&out).unwrap().rcode(), Rcode::NOERROR);
        }

        /// A client that goes away mid-resolution leaves the count where it was, because the
        /// leader's task holds the place until the resolution ends.
        #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
        async fn a_cancelled_query_gives_its_place_back() {
            let (upstream, _) = slow_upstream(Duration::from_millis(200), [203, 0, 113, 5]).await;
            let service = capped(upstream, 4);
            let asking = service.clone();
            let query = tokio::spawn(async move {
                ask(&asking, &named("slow.example.com"), Transport::Udp).await
            });
            tokio::time::sleep(Duration::from_millis(50)).await;
            query.abort();
            tokio::time::sleep(Duration::from_millis(400)).await;
            assert_eq!(service.capacity.running(), 0);
        }

        /// A reload keeps the count. A client over its limit stays over under a new generation.
        #[tokio::test]
        async fn a_reload_keeps_the_count() {
            let service = limited(2);
            for _ in 0..2 {
                ask(&service, &nas(), Transport::Udp).await;
            }
            let running = settings_of(&service);
            service.reload(7, running);
            let (response, _) = ask(&service, &nas(), Transport::Udp).await;
            assert_eq!(response, Response::Drop);
        }
    }

    mod recursing {
        use super::*;
        use std::sync::atomic::{AtomicUsize, Ordering};

        /// The documentation address the fake root is named by. The walk never asks loopback, so
        /// the test routes this address to the socket the root listens on.
        const ROOT: std::net::Ipv4Addr = std::net::Ipv4Addr::new(192, 0, 2, 1);

        fn name(text: &str) -> Name<'static> {
            Name::from_text(text).expect("a name this test wrote")
        }

        /// A root on loopback that holds every name: it primes with one server at [`ROOT`], answers
        /// an address for any A question, denies anything under `gone.test`, and fails anything
        /// under `broken.test`. It counts the questions that are not the priming one. Every reply
        /// to a query with an OPT record carries code 6, which no client may receive.
        pub(super) async fn fake_root() -> (SocketAddr, Arc<AtomicUsize>) {
            let (root, asked, _) = coding_root().await;
            (root, asked)
        }

        /// [`fake_root`], with a count of the replies that carried its code.
        pub(super) async fn coding_root() -> (SocketAddr, Arc<AtomicUsize>, Arc<AtomicUsize>) {
            let socket = tokio::net::UdpSocket::bind(("127.0.0.1", 0)).await.unwrap();
            let local = socket.local_addr().unwrap();
            let asked = Arc::new(AtomicUsize::new(0));
            let counted = Arc::clone(&asked);
            let coded = Arc::new(AtomicUsize::new(0));
            let coding = Arc::clone(&coded);
            tokio::spawn(async move {
                let mut buffer = vec![0u8; 4096];
                while let Ok((len, from)) = socket.recv_from(&mut buffer).await {
                    let query = Message::parse(&buffer[..len]).unwrap();
                    let question = query.questions[0].clone().into_owned();
                    let mut reply = Message::response_to(&query, 1232).into_owned();
                    reply.flags = reply.flags.with_authoritative(true);
                    let ttl = Ttl::new(300).unwrap();
                    if question.name.is_root() && question.qtype == RecordType::NS {
                        reply.answers.push(Record::new(
                            Name::root(),
                            Class::IN,
                            ttl,
                            RData::Ns(name("a.root-servers.net")),
                        ));
                        reply.additionals.push(Record::new(
                            name("a.root-servers.net"),
                            Class::IN,
                            ttl,
                            RData::A(ROOT),
                        ));
                    } else {
                        counted.fetch_add(1, Ordering::SeqCst);
                        if question.name.is_subdomain_of(&name("gone.test")) {
                            reply.set_rcode(Rcode::NXDOMAIN);
                            reply.authorities.push(Record::new(
                                Name::root(),
                                Class::IN,
                                ttl,
                                RData::Soa(dns_proto::Soa {
                                    mname: name("a.root-servers.net"),
                                    rname: name("nstld.example"),
                                    serial: 1,
                                    refresh: 1800,
                                    retry: 900,
                                    expire: 604_800,
                                    minimum: 300,
                                }),
                            ));
                        } else if question.name.is_subdomain_of(&name("broken.test")) {
                            reply.set_rcode(Rcode::SERVFAIL);
                        } else {
                            reply.answers.push(Record::new(
                                question.name.clone(),
                                Class::IN,
                                ttl,
                                RData::A(std::net::Ipv4Addr::new(203, 0, 113, 7)),
                            ));
                        }
                    }
                    // A code of the root's own, which no client of the walk may receive.
                    if let Some(edns) = reply.edns.take() {
                        coding.fetch_add(1, Ordering::SeqCst);
                        reply.edns =
                            Some(
                                edns.with_extended_errors(&[ExtendedError::new(
                                    InfoCode::DNSSEC_BOGUS,
                                )
                                .with_text("from the root")]),
                            );
                    }
                    let mut out = Vec::new();
                    reply.write(&mut out).unwrap();
                    let _ = socket.send_to(&out, from).await;
                }
            });
            (local, asked, coded)
        }

        /// A service in the recursive mode, whose walk primes from the fake root.
        pub(super) fn recursing(root: SocketAddr) -> DnsService {
            recursing_within(root, resolver::Limits::default())
        }

        /// The same, with the walk held to `limits`.
        fn recursing_within(root: SocketAddr, limits: resolver::Limits) -> DnsService {
            let walk = resolver::Iteration::new(
                resolver::UpstreamClient::new().with_timeout(Duration::from_millis(300)),
                Arc::new(resolver::Delegations::default()),
                limits,
            )
            .with_hints(vec![std::net::IpAddr::V4(ROOT)])
            .with_route(std::net::IpAddr::V4(ROOT), root);
            let service = DnsService::new();
            service.reload(
                1,
                Settings {
                    recurse: Some(walk),
                    ..settings()
                },
            );
            service
        }

        fn query(text: &str) -> Vec<u8> {
            let mut wire = Vec::new();
            name(text).write(&mut wire);
            query_for(&wire, RecordType::A)
        }

        /// The recursive mode walks to the answer, says it offers recursion, and records where
        /// the answer came from.
        #[tokio::test]
        async fn the_recursive_mode_walks_to_the_answer() {
            let (root, _) = fake_root().await;
            let service = recursing(root);

            let reply = answer_as(&service, &query("www.example.test"), "192.0.2.10").await;

            assert_eq!(reply.rcode(), Rcode::NOERROR);
            assert_eq!(
                reply.answers[0].rdata,
                RData::A(std::net::Ipv4Addr::new(203, 0, 113, 7))
            );
            assert!(
                reply.flags.recursion_available(),
                "RA says the server resolves"
            );
            assert!(
                !reply.flags.authoritative(),
                "this server does not hold the zone"
            );
        }

        /// A walked answer carries the time its reply arrived, and its records keep the time to
        /// live the root gave, because no whole second passed. Found by review.
        #[tokio::test]
        async fn a_walked_answer_carries_the_time_it_arrived() {
            let (root, _) = fake_root().await;
            let service = recursing(root);
            let policy = service.policy.load_full();
            let forwarder = policy
                .forwarder
                .clone()
                .expect("the recursive mode forwards");
            let request = Request::new(Question {
                name: name("www.example.test"),
                qtype: RecordType::A,
                qclass: Class::IN,
            });

            let before = Instant::now();
            let answer = forwarder.forward(&request, &policy, None).await;
            let ended = Instant::now();

            assert!(
                answer
                    .arrived
                    .is_some_and(|arrived| arrived >= before && arrived <= ended),
                "the walk gave the time of its reply"
            );
            assert_eq!(answer.records.len(), 1);
            if ended.duration_since(before) < Duration::from_secs(1) {
                assert_eq!(answer.records[0].ttl, Ttl::new(300).unwrap());
            }
        }

        /// A root that answers nothing and counts every datagram it receives, the priming query
        /// included. For the tests that assert nothing leaves this server at all.
        async fn counting_root() -> (SocketAddr, Arc<AtomicUsize>) {
            let socket = tokio::net::UdpSocket::bind(("127.0.0.1", 0)).await.unwrap();
            let local = socket.local_addr().unwrap();
            let received = Arc::new(AtomicUsize::new(0));
            let counted = Arc::clone(&received);
            tokio::spawn(async move {
                let mut buffer = vec![0u8; 4096];
                while socket.recv_from(&mut buffer).await.is_ok() {
                    counted.fetch_add(1, Ordering::SeqCst);
                }
            });
            (local, received)
        }

        /// The one client these tests let recurse.
        const INSIDE: &str = "192.0.2.10";
        /// A client outside the list.
        const OUTSIDE: &str = "198.51.100.9";

        /// A service in the recursive mode whose list holds [`INSIDE`] alone, or nobody where
        /// `open` is false, with the test zone beside it.
        fn listed(root: SocketAddr, open: bool) -> DnsService {
            let service = recursing(root);
            let running = settings_of(&service);
            let allowed = match open {
                true => vec![ariadne_core::IpNet::parse("192.0.2.10/32").expect("a range")],
                false => Vec::new(),
            };
            service.reload(
                2,
                Settings {
                    recursion: ariadne_core::Recursion::of(allowed),
                    zones: zoned(),
                    ..running
                },
            );
            service
        }

        /// The same question with RD clear, which asks this server not to recurse.
        fn without_rd(mut query: Vec<u8>) -> Vec<u8> {
            query[2] &= !0x01;
            query
        }

        /// The recursive mode is behind the same list as the forwarding one, at the same place:
        /// a client outside it is refused with RA clear, and nothing leaves this server, not even
        /// the priming query.
        #[tokio::test]
        async fn a_client_outside_the_list_sends_no_query_anywhere() {
            let (root, received) = counting_root().await;
            let service = listed(root, true);

            let reply = answer_as(&service, &query("www.example.com"), OUTSIDE).await;

            assert_eq!(reply.rcode(), Rcode::REFUSED);
            assert!(
                !reply.flags.recursion_available(),
                "RA is clear in a refusal"
            );
            assert_eq!(received.load(Ordering::SeqCst), 0, "the walk never started");
        }

        /// A stranger's query with RD clear is refused with no cached answer in it, so it cannot
        /// learn what this network visits. The list is read before the cache, which this test
        /// does not see. It sees that the warm answer does not reach the stranger.
        #[tokio::test]
        async fn a_query_with_rd_clear_from_outside_is_refused() {
            let (root, _) = fake_root().await;
            let service = listed(root, true);
            let warm = answer_as(&service, &query("www.example.com"), INSIDE).await;
            assert_eq!(warm.rcode(), Rcode::NOERROR);

            let reply = answer_as(&service, &without_rd(query("www.example.com")), OUTSIDE).await;

            assert_eq!(reply.rcode(), Rcode::REFUSED);
            assert!(reply.answers.is_empty(), "the cache was not read");
        }

        /// A client inside the list with RD clear is answered from the cache, and the root hears
        /// nothing more. The same client asking about a cold name is refused, and no referral is
        /// built out of the store of zone cuts.
        #[tokio::test]
        async fn a_client_inside_the_list_with_rd_clear_reads_the_cache_alone() {
            let (root, asked) = fake_root().await;
            let service = listed(root, true);
            answer_as(&service, &query("www.example.com"), INSIDE).await;
            let before = asked.load(Ordering::SeqCst);

            let warm = answer_as(&service, &without_rd(query("www.example.com")), INSIDE).await;
            let cold = answer_as(&service, &without_rd(query("cold.example.com")), INSIDE).await;

            assert_eq!(warm.rcode(), Rcode::NOERROR);
            assert_eq!(
                warm.answers[0].rdata,
                RData::A(std::net::Ipv4Addr::new(203, 0, 113, 7))
            );
            assert_eq!(cold.rcode(), Rcode::REFUSED);
            assert!(cold.authorities.is_empty(), "no referral from the store");
            assert_eq!(
                asked.load(Ordering::SeqCst),
                before,
                "nothing left the server"
            );
        }

        /// A local alias that leaves its zone is answered with RD clear, and its target is not
        /// chased: the walk does not start.
        #[tokio::test]
        async fn a_local_alias_that_leaves_the_zone_sends_nothing_with_rd_clear() {
            let (root, received) = counting_root().await;
            let service = listed(root, true);

            let reply = answer_as(&service, &without_rd(query("away.example.test")), INSIDE).await;

            assert_eq!(reply.rcode(), Rcode::NOERROR);
            assert_eq!(reply.answers.len(), 1, "the alias alone");
            assert_eq!(reply.answers[0].record_type(), RecordType::CNAME);
            assert_eq!(received.load(Ordering::SeqCst), 0);
        }

        /// A local zone answers a client outside the list, and an empty list refuses everybody
        /// while it still answers the zone. Recursion changed neither rule.
        #[tokio::test]
        async fn a_local_zone_answers_whatever_the_list_says() {
            let (root, received) = counting_root().await;
            let listed_service = listed(root, true);
            let closed = listed(root, false);

            let outside = answer_as(&listed_service, &query("nas.example.test"), OUTSIDE).await;
            let zone = answer_as(&closed, &query("nas.example.test"), INSIDE).await;
            let refused = answer_as(&closed, &query("www.example.com"), INSIDE).await;

            assert_eq!(outside.rcode(), Rcode::NOERROR);
            assert_eq!(zone.rcode(), Rcode::NOERROR);
            assert_eq!(refused.rcode(), Rcode::REFUSED);
            assert_eq!(received.load(Ordering::SeqCst), 0);
        }

        /// A walk that spends its budget holds the client's prefix off that name for a second:
        /// the second query gets SERVFAIL and the root hears nothing. Another prefix still walks.
        /// A budget of four is the reserve of one exchange, so each walk here spends its budget.
        #[tokio::test]
        async fn a_costly_failure_holds_the_prefix_off_for_a_second() {
            let (root, asked) = fake_root().await;
            let service = recursing_within(
                root,
                resolver::Limits {
                    queries: 4,
                    ..resolver::Limits::default()
                },
            );

            let first = answer_as(&service, &query("www.example.test"), "192.0.2.10").await;
            assert_eq!(first.rcode(), Rcode::SERVFAIL, "priming spent the budget");
            let before = asked.load(Ordering::SeqCst);
            let second = answer_as(&service, &query("www.example.test"), "192.0.2.77").await;
            assert_eq!(second.rcode(), Rcode::SERVFAIL);
            assert_eq!(
                asked.load(Ordering::SeqCst),
                before,
                "the prefix was held off"
            );

            answer_as(&service, &query("www.example.test"), "198.51.100.10").await;
            assert!(
                asked.load(Ordering::SeqCst) > before,
                "another prefix walks"
            );
        }

        /// The hold lasts one second. The same prefix walks again after it.
        #[tokio::test]
        async fn a_costly_failure_is_held_for_one_second_alone() {
            let (root, asked) = fake_root().await;
            let service = recursing_within(
                root,
                resolver::Limits {
                    queries: 4,
                    ..resolver::Limits::default()
                },
            );
            answer_as(&service, &query("www.example.test"), "192.0.2.10").await;
            let before = asked.load(Ordering::SeqCst);
            tokio::time::sleep(crate::rate::SUPPRESSION + Duration::from_millis(100)).await;

            answer_as(&service, &query("www.example.test"), "192.0.2.10").await;
            assert!(asked.load(Ordering::SeqCst) > before, "it walked again");
        }

        /// A zone server on loopback that answers every A question under `example.test` with one
        /// address, echoing a client subnet option with SCOPE `scope`, and counts the questions.
        async fn tailoring_zone(scope: u8) -> (SocketAddr, Arc<AtomicUsize>) {
            tailoring_zone_with(scope, false).await
        }

        /// The same, answering every name with an alias of 300 seconds to `target.example.test`
        /// and that target's address at 0 seconds, where `chain` is set.
        async fn tailoring_zone_with(scope: u8, chain: bool) -> (SocketAddr, Arc<AtomicUsize>) {
            tailoring_zone_lasting(scope, chain, 300).await
        }

        /// The same, with the plain answer's lifetime at `lifetime` seconds.
        async fn tailoring_zone_lasting(
            scope: u8,
            chain: bool,
            lifetime: u32,
        ) -> (SocketAddr, Arc<AtomicUsize>) {
            let socket = tokio::net::UdpSocket::bind(("127.0.0.1", 0)).await.unwrap();
            let local = socket.local_addr().unwrap();
            let asked = Arc::new(AtomicUsize::new(0));
            let counted = Arc::clone(&asked);
            tokio::spawn(async move {
                let mut buffer = vec![0u8; 4096];
                while let Ok((len, from)) = socket.recv_from(&mut buffer).await {
                    let query = Message::parse(&buffer[..len]).unwrap();
                    counted.fetch_add(1, Ordering::SeqCst);
                    let mut reply = Message::response_to(&query, 1232).into_owned();
                    reply.flags = reply.flags.with_authoritative(true);
                    let asked_name = query.questions[0].name.clone().into_owned();
                    let (owner, lifetime) = match chain {
                        true => {
                            reply.answers.push(Record::new(
                                asked_name,
                                Class::IN,
                                Ttl::new(300).unwrap(),
                                RData::Cname(name("target.example.test")),
                            ));
                            (name("target.example.test"), 0)
                        }
                        false => (asked_name, lifetime),
                    };
                    reply.answers.push(Record::new(
                        owner,
                        Class::IN,
                        Ttl::new(lifetime).unwrap(),
                        RData::A(std::net::Ipv4Addr::new(203, 0, 113, 9)),
                    ));
                    if let Some(Some(Ok(option))) = query.edns.as_ref().map(Edns::client_subnet) {
                        reply.edns = Some(
                            Edns::new(1232).with_client_subnet(Some(&option.with_scope(scope))),
                        );
                    }
                    let mut out = Vec::new();
                    reply.write(&mut out).unwrap();
                    let _ = socket.send_to(&out, from).await;
                }
            });
            (local, asked)
        }

        /// A root that primes with one server at [`ROOT`] and refers every other name to
        /// `example.test`, served at `192.0.2.53`.
        async fn referring_root() -> SocketAddr {
            let socket = tokio::net::UdpSocket::bind(("127.0.0.1", 0)).await.unwrap();
            let local = socket.local_addr().unwrap();
            tokio::spawn(async move {
                let mut buffer = vec![0u8; 4096];
                while let Ok((len, from)) = socket.recv_from(&mut buffer).await {
                    let query = Message::parse(&buffer[..len]).unwrap();
                    let question = query.questions[0].clone().into_owned();
                    let mut reply = Message::response_to(&query, 1232).into_owned();
                    let ttl = Ttl::new(300).unwrap();
                    if question.name.is_root() {
                        reply.flags = reply.flags.with_authoritative(true);
                        reply.answers.push(Record::new(
                            Name::root(),
                            Class::IN,
                            ttl,
                            RData::Ns(name("a.root-servers.net")),
                        ));
                        reply.additionals.push(Record::new(
                            name("a.root-servers.net"),
                            Class::IN,
                            ttl,
                            RData::A(ROOT),
                        ));
                    } else {
                        reply.authorities.push(Record::new(
                            name("example.test"),
                            Class::IN,
                            ttl,
                            RData::Ns(name("ns.example.test")),
                        ));
                        reply.additionals.push(Record::new(
                            name("ns.example.test"),
                            Class::IN,
                            ttl,
                            RData::A(std::net::Ipv4Addr::new(192, 0, 2, 53)),
                        ));
                    }
                    let mut out = Vec::new();
                    reply.write(&mut out).unwrap();
                    let _ = socket.send_to(&out, from).await;
                }
            });
            local
        }

        /// A tailored answer goes to the network-aware store under the network the storage rules
        /// decide, and a client inside it reads it there while a client outside it walks again
        /// (RFC 7871 sections 7.3.1 and 7.3.2).
        #[tokio::test]
        async fn a_tailored_answer_is_read_by_its_network_alone() {
            let root = referring_root().await;
            let (zone, asked) = tailoring_zone(16).await;
            let walk = resolver::Iteration::new(
                resolver::UpstreamClient::new().with_timeout(Duration::from_millis(300)),
                Arc::new(resolver::Delegations::default()),
                resolver::Limits::default(),
            )
            .with_hints(vec![std::net::IpAddr::V4(ROOT)])
            .with_route(std::net::IpAddr::V4(ROOT), root)
            .with_route(
                std::net::IpAddr::V4(std::net::Ipv4Addr::new(192, 0, 2, 53)),
                zone,
            );
            let service = DnsService::new();
            service.reload(
                1,
                Settings {
                    recurse: Some(walk),
                    subnets: ariadne_core::SubnetPolicy::new(
                        Some(ariadne_core::SendBits { v4: 24, v6: 56 }),
                        false,
                        Vec::new(),
                    ),
                    ..settings()
                },
            );

            let first = answer_as(&service, &query("www.example.test"), "93.184.216.34").await;
            assert_eq!(first.rcode(), Rcode::NOERROR);
            assert_eq!(asked.load(Ordering::SeqCst), 1);

            let near = answer_as(&service, &query("www.example.test"), "93.184.1.1").await;
            assert_eq!(near.rcode(), Rcode::NOERROR);
            assert_eq!(
                asked.load(Ordering::SeqCst),
                1,
                "the /16 read the tailored answer"
            );

            let far = answer_as(&service, &query("www.example.test"), "94.1.1.1").await;
            assert_eq!(far.rcode(), Rcode::NOERROR);
            assert_eq!(
                asked.load(Ordering::SeqCst),
                2,
                "another network walked again"
            );
        }

        /// The service of the tailoring tests: the referring root, a zone that echoes SCOPE
        /// `scope`, and the outbound direction on at 24 and 56 bits, with `trusted` honoured.
        async fn tailoring_service(scope: u8, trusted: &str) -> (DnsService, Arc<AtomicUsize>) {
            tailoring_service_with(scope, trusted, false).await
        }

        /// The same, over the zone of [`tailoring_zone_with`].
        async fn tailoring_service_with(
            scope: u8,
            trusted: &str,
            chain: bool,
        ) -> (DnsService, Arc<AtomicUsize>) {
            tailoring_service_lasting(scope, trusted, chain, 300, None).await
        }

        /// The same, with the zone's answers lasting `lifetime` seconds and prefetch as given.
        async fn tailoring_service_lasting(
            scope: u8,
            trusted: &str,
            chain: bool,
            lifetime: u32,
            prefetch: Option<ariadne_core::Prefetch>,
        ) -> (DnsService, Arc<AtomicUsize>) {
            let root = referring_root().await;
            let (zone, asked) = tailoring_zone_lasting(scope, chain, lifetime).await;
            let walk = resolver::Iteration::new(
                resolver::UpstreamClient::new().with_timeout(Duration::from_millis(300)),
                Arc::new(resolver::Delegations::default()),
                resolver::Limits::default(),
            )
            .with_hints(vec![std::net::IpAddr::V4(ROOT)])
            .with_route(std::net::IpAddr::V4(ROOT), root)
            .with_route(
                std::net::IpAddr::V4(std::net::Ipv4Addr::new(192, 0, 2, 53)),
                zone,
            );
            let service = DnsService::new();
            service.reload(
                1,
                Settings {
                    recurse: Some(walk),
                    subnets: ariadne_core::SubnetPolicy::new(
                        Some(ariadne_core::SendBits { v4: 24, v6: 56 }),
                        true,
                        vec![ariadne_core::IpNet::parse(trusted).expect("a range")],
                    ),
                    prefetch,
                    ..settings()
                },
            );
            (service, asked)
        }

        /// The query for `www.example.test` with a client subnet option naming `subnet`, and RD
        /// as `recursion` says.
        fn claiming(subnet: ClientSubnet, recursion: bool) -> Vec<u8> {
            let mut message = Message::parse(&query("www.example.test"))
                .unwrap()
                .into_owned();
            message.edns = Some(Edns::new(1232).with_client_subnet(Some(&subnet)));
            message.flags = message.flags.with_recursion_desired(recursion);
            let mut out = Vec::new();
            message.write(&mut out).unwrap();
            out
        }

        fn subnet(text: &str, bits: u8) -> ClientSubnet {
            ClientSubnet::new(text.parse().unwrap(), bits)
        }

        /// A tailored answer is held to `minimum_ttl` and `maximum_ttl`, as the plain cache holds
        /// every answer. The zone says 300 seconds. Found while designing prefetch.
        #[tokio::test]
        async fn a_tailored_answer_is_held_to_the_ttl_limits() {
            for (limits, expected) in [((0, 60), 60), ((600, 86_400), 600)] {
                let (service, asked) = tailoring_service(16, "192.0.2.0/24").await;
                service.cache.reload(
                    TtlLimits {
                        minimum: Ttl::new(limits.0).unwrap(),
                        maximum: Ttl::new(limits.1).unwrap(),
                    },
                    cache::StaleLimits::OFF,
                    Cache::DEFAULT_BYTES,
                );
                let first = answer_as(&service, &query("www.example.test"), "93.184.216.34").await;
                assert_eq!(first.rcode(), Rcode::NOERROR);
                let near = answer_as(&service, &query("www.example.test"), "93.184.1.1").await;
                assert_eq!(
                    asked.load(Ordering::SeqCst),
                    1,
                    "read from the tailored store"
                );
                assert_eq!(near.answers[0].ttl.seconds(), expected, "{limits:?}");
            }
        }

        /// A tailored chain with one set of lifetime zero is not stored at all. An alias kept
        /// without its target answers a client with half a chain. Found by review.
        #[tokio::test]
        async fn a_tailored_chain_with_a_zero_lifetime_is_not_stored() {
            let (service, asked) = tailoring_service_with(16, "192.0.2.0/24", true).await;
            let first = answer_as(&service, &query("www.example.test"), "93.184.216.34").await;
            assert_eq!(first.rcode(), Rcode::NOERROR);
            let again = answer_as(&service, &query("www.example.test"), "93.184.1.1").await;
            assert_eq!(again.rcode(), Rcode::NOERROR);
            assert_eq!(asked.load(Ordering::SeqCst), 2, "nothing tailored was read");
            assert_eq!(again.answers.len(), 2, "the whole chain, from the walk");
        }

        /// A due hit on a tailored answer refreshes it with the client's own request, and the
        /// refreshed answer then serves that network past the old one's end
        /// (`06-advanced-cache/02-prefetch.md`, RFC 7871 section 7.1.1).
        #[tokio::test]
        async fn a_due_tailored_hit_refreshes_with_the_clients_request() {
            let rule = ariadne_core::Prefetch::new(50, Ttl::new(1).unwrap());
            let (service, asked) =
                tailoring_service_lasting(16, "192.0.2.0/24", false, 2, rule).await;
            let first = answer_as(&service, &query("www.example.test"), "93.184.216.34").await;
            assert_eq!(first.rcode(), Rcode::NOERROR);
            assert_eq!(asked.load(Ordering::SeqCst), 1);
            tokio::time::sleep(Duration::from_millis(1_200)).await;

            let near = answer_as(&service, &query("www.example.test"), "93.184.1.1").await;
            assert_eq!(near.rcode(), Rcode::NOERROR);
            let until = Instant::now() + Duration::from_secs(1);
            while asked.load(Ordering::SeqCst) < 2 && Instant::now() < until {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            assert_eq!(
                asked.load(Ordering::SeqCst),
                2,
                "the due tailored hit refreshed"
            );

            tokio::time::sleep(Duration::from_millis(900)).await;
            let later = answer_as(&service, &query("www.example.test"), "93.184.1.1").await;
            assert_eq!(later.rcode(), Rcode::NOERROR);
            assert_eq!(
                asked.load(Ordering::SeqCst),
                2,
                "the refreshed tailored answer served"
            );
        }

        /// An option this server does not trust never reads the network-aware store. It walks,
        /// and its answer says SCOPE 0, which is then true. Found by review.
        #[tokio::test]
        async fn an_ignored_option_never_reads_a_tailored_answer() {
            let (service, asked) = tailoring_service(16, "10.0.0.5").await;
            answer_as(&service, &query("www.example.test"), "93.184.216.34").await;
            assert_eq!(asked.load(Ordering::SeqCst), 1);

            let reply = answer_as(
                &service,
                &claiming(subnet("93.184.9.0", 24), true),
                "93.184.216.34",
            )
            .await;
            assert_eq!(asked.load(Ordering::SeqCst), 2, "it did not read the /16");
            let mirrored = reply.edns.as_ref().and_then(Edns::client_subnet);
            assert!(matches!(mirrored, Some(Ok(option)) if option.scope() == 0));
        }

        /// A trusted option with SOURCE 0 reads nothing tailored for the sender's own network,
        /// and sends no address anywhere. Found by review.
        #[tokio::test]
        async fn a_zero_source_reads_nothing_tailored_for_the_sender() {
            let (service, asked) = tailoring_service(16, "93.184.216.34").await;
            answer_as(&service, &query("www.example.test"), "93.184.216.34").await;

            let reply = answer_as(
                &service,
                &claiming(subnet("0.0.0.0", 0), true),
                "93.184.216.34",
            )
            .await;
            assert_eq!(reply.rcode(), Rcode::NOERROR);
            assert_eq!(
                asked.load(Ordering::SeqCst),
                2,
                "it walked rather than reading the /16"
            );
        }

        /// A trusted client inside a stored network reads it with RD clear too, rather than being
        /// refused for want of a plain answer. Found by review.
        #[tokio::test]
        async fn a_query_with_rd_clear_reads_the_tailored_answer() {
            let (service, asked) = tailoring_service(16, "93.184.216.34").await;
            answer_as(&service, &query("www.example.test"), "93.184.216.34").await;

            let reply = answer_as(
                &service,
                &claiming(subnet("93.184.216.0", 24), false),
                "93.184.216.34",
            )
            .await;
            assert_eq!(reply.rcode(), Rcode::NOERROR);
            assert_eq!(asked.load(Ordering::SeqCst), 1);
            let mirrored = reply.edns.as_ref().and_then(Edns::client_subnet);
            assert!(matches!(mirrored, Some(Ok(option)) if option.scope() == 16));
        }

        /// An answer with SCOPE 0 goes to the plain cache, which every network reads.
        #[tokio::test]
        async fn an_answer_for_everybody_is_shared_by_every_network() {
            let root = referring_root().await;
            let (zone, asked) = tailoring_zone(0).await;
            let walk = resolver::Iteration::new(
                resolver::UpstreamClient::new().with_timeout(Duration::from_millis(300)),
                Arc::new(resolver::Delegations::default()),
                resolver::Limits::default(),
            )
            .with_hints(vec![std::net::IpAddr::V4(ROOT)])
            .with_route(std::net::IpAddr::V4(ROOT), root)
            .with_route(
                std::net::IpAddr::V4(std::net::Ipv4Addr::new(192, 0, 2, 53)),
                zone,
            );
            let service = DnsService::new();
            service.reload(
                1,
                Settings {
                    recurse: Some(walk),
                    subnets: ariadne_core::SubnetPolicy::new(
                        Some(ariadne_core::SendBits { v4: 24, v6: 56 }),
                        false,
                        Vec::new(),
                    ),
                    ..settings()
                },
            );

            answer_as(&service, &query("www.example.test"), "93.184.216.34").await;
            answer_as(&service, &query("www.example.test"), "94.1.1.1").await;
            assert_eq!(asked.load(Ordering::SeqCst), 1);
        }

        /// A recursive miss counts as a resolution, as a forwarded one does.
        #[tokio::test]
        async fn a_walk_counts_as_a_resolution() {
            let (root, _) = fake_root().await;
            let service = recursing(root);
            let running = settings_of(&service);
            service.reload(
                2,
                Settings {
                    rates: ariadne_core::RateLimits::new(0, Vec::new()).with_resolutions(1, 10),
                    ..running
                },
            );
            let mut out = Vec::new();
            let first = service
                .handle(&query("a.example.test"), context(Transport::Udp), &mut out)
                .await;
            let mut out = Vec::new();
            let second = service
                .handle(&query("b.example.test"), context(Transport::Udp), &mut out)
                .await;
            assert_eq!(first, Response::Answered);
            assert_eq!(second, Response::Drop);
        }

        /// A failure the network caused is remembered, so the next query sends nothing.
        #[tokio::test]
        async fn a_failure_the_network_caused_is_cached() {
            let (root, asked) = fake_root().await;
            let service = recursing(root);

            let first = answer_as(&service, &query("www.broken.test"), "192.0.2.10").await;
            let before = asked.load(Ordering::SeqCst);
            let second = answer_as(&service, &query("www.broken.test"), "192.0.2.10").await;

            assert_eq!(first.rcode(), Rcode::SERVFAIL);
            assert_eq!(second.rcode(), Rcode::SERVFAIL);
            assert_eq!(
                asked.load(Ordering::SeqCst),
                before,
                "the second came from the cache"
            );
        }

        /// An NXDOMAIN answers the names below it from the cache (RFC 8020).
        #[tokio::test]
        async fn a_denial_answers_the_names_below_it() {
            let (root, asked) = fake_root().await;
            let service = recursing(root);

            let denied = answer_as(&service, &query("gone.test"), "192.0.2.10").await;
            let before = asked.load(Ordering::SeqCst);
            let below = answer_as(&service, &query("a.b.gone.test"), "192.0.2.10").await;

            assert_eq!(denied.rcode(), Rcode::NXDOMAIN);
            assert_eq!(below.rcode(), Rcode::NXDOMAIN);
            assert_eq!(
                asked.load(Ordering::SeqCst),
                before,
                "the name below was not asked"
            );
        }

        /// A name under a `[[forward]]` goes to that forward, whatever the walk cached for its
        /// parent. The reach of a denial is the walk's, and the router below it never spoke for
        /// the parent. Found by review.
        #[tokio::test]
        async fn a_denial_does_not_reach_into_a_forwarded_suffix() {
            let (root, _) = fake_root().await;
            let (router, _) = fake_router([198, 51, 100, 7]).await;
            let service = recursing(root);
            let running = settings_of(&service);
            service.reload(
                2,
                Settings {
                    forwards: ariadne_core::Forwards::of(vec![forward_to("x.gone.test", router)]),
                    ..running
                },
            );

            let denied = answer_as(&service, &query("gone.test"), "192.0.2.10").await;
            let forwarded = answer_as(&service, &query("a.x.gone.test"), "192.0.2.10").await;

            assert_eq!(denied.rcode(), Rcode::NXDOMAIN);
            assert_eq!(forwarded.rcode(), Rcode::NOERROR, "the forward answered");
            assert_eq!(
                forwarded.answers[0].rdata,
                RData::A(std::net::Ipv4Addr::new(198, 51, 100, 7))
            );
        }

        /// A failure this server caused is not remembered. With no root reachable, the next query
        /// is still refused by the priming cooldown rather than by a cached failure, and a cached
        /// failure would outlast the cooldown.
        #[tokio::test]
        async fn a_failure_of_this_servers_own_is_not_cached() {
            let silent = tokio::net::UdpSocket::bind(("127.0.0.1", 0)).await.unwrap();
            let service = recursing(silent.local_addr().unwrap());

            let reply = answer_as(&service, &query("www.example.test"), "192.0.2.10").await;
            assert_eq!(reply.rcode(), Rcode::SERVFAIL);

            let key = ariadne_core::CacheKey::new(
                name("www.example.test"),
                Class::IN,
                service.cache_generation(),
            );
            assert!(
                service
                    .cache()
                    .get(&key, RecordType::A, std::time::Instant::now())
                    .is_none(),
                "a failed priming was cached as the name's failure"
            );
        }
    }

    /// Serve-stale, end to end through `resolve` (`06-advanced-cache/01-serve-stale.md`).
    mod stale {
        use super::*;
        use std::sync::atomic::{AtomicBool, AtomicU8};

        /// What the upstream does with the next query.
        const ANSWER: u8 = 0;
        const SILENT: u8 = 1;
        const FAIL: u8 = 2;

        /// An upstream that answers an address with a lifetime of one second, stays silent, or
        /// answers SERVFAIL, as `mode` says, and counts every query it receives.
        async fn switchable(address: [u8; 4]) -> (Upstream, Arc<AtomicU8>, Arc<AtomicUsize>) {
            let socket = tokio::net::UdpSocket::bind(("127.0.0.1", 0)).await.unwrap();
            let local = socket.local_addr().unwrap();
            let mode = Arc::new(AtomicU8::new(ANSWER));
            let asked = Arc::new(AtomicUsize::new(0));
            let (reading, counting) = (Arc::clone(&mode), Arc::clone(&asked));
            let answered = Arc::new(std::sync::Mutex::new(address));
            tokio::spawn(async move {
                let mut buffer = vec![0u8; 4096];
                while let Ok((len, from)) = socket.recv_from(&mut buffer).await {
                    counting.fetch_add(1, Ordering::SeqCst);
                    let query = Message::parse(&buffer[..len]).unwrap();
                    let mut reply = Message::response_to(&query, 1232).into_owned();
                    match reading.load(Ordering::SeqCst) {
                        SILENT => continue,
                        FAIL => reply.set_rcode(Rcode::SERVFAIL),
                        _ => reply.answers.push(Record {
                            name: query.questions[0].name.clone().into_owned(),
                            class: Class::IN,
                            ttl: Ttl::new(1).unwrap(),
                            rdata: RData::A((*answered.lock().unwrap()).into()),
                        }),
                    }
                    let mut out = Vec::new();
                    reply.write(&mut out).unwrap();
                    let _ = socket.send_to(&out, from).await;
                }
            });
            (Upstream::udp([local]), mode, asked)
        }

        /// A service forwarding to `upstream`, with serve-stale on where `on` says and a wait of 200
        /// milliseconds. The forwarder makes one attempt of 100 milliseconds, so a failed refresh
        /// ends inside the wait rather than retrying past it.
        pub(super) fn serving_stale(upstream: Upstream, on: bool) -> DnsService {
            serving_stale_within(upstream, on, Duration::from_millis(100))
        }

        /// The same, with one attempt of `attempt`. A second or longer outlasts the wait, so the
        /// wait ends first.
        fn serving_stale_within(upstream: Upstream, on: bool, attempt: Duration) -> DnsService {
            let resolution = Resolution::new(
                resolver::UpstreamClient::new().with_timeout(attempt),
                resolver::RetryPolicy {
                    deadline: attempt + Duration::from_millis(50),
                    max_retries: 0,
                    ..resolver::RetryPolicy::default()
                },
            );
            let service = DnsService::new().built_with(Settings {
                forwarding: Forwarding {
                    resolution,
                    ..Forwarding::to(vec![upstream])
                },
                stale_wait: Duration::from_millis(200),
                ..settings()
            });
            let stale = match on {
                true => {
                    cache::StaleLimits::new(Ttl::new(60).unwrap(), Ttl::new(30).unwrap()).unwrap()
                }
                false => cache::StaleLimits::OFF,
            };
            service
                .cache
                .reload(TtlLimits::default(), stale, Cache::DEFAULT_BYTES);
            service
        }

        async fn ask(service: &DnsService) -> Message<'static> {
            let mut out = Vec::new();
            service
                .handle(
                    &query_for(b"\x03www\x07example\x03com\x00", RecordType::A),
                    context(Transport::Udp),
                    &mut out,
                )
                .await;
            Message::parse(&out).unwrap().into_owned()
        }

        fn address_in(reply: &Message<'_>) -> Option<(std::net::Ipv4Addr, u32)> {
            reply.answers.iter().find_map(|record| match record.rdata {
                RData::A(address) => Some((address, record.ttl.seconds())),
                _ => None,
            })
        }

        /// An upstream that answers an address with a lifetime of one second, at once while
        /// `holding` is false, and only after `release` is notified while it is true. It counts
        /// every query it receives.
        async fn held_back(
            address: [u8; 4],
        ) -> (
            Upstream,
            Arc<AtomicBool>,
            Arc<tokio::sync::Notify>,
            Arc<AtomicUsize>,
        ) {
            let socket = Arc::new(tokio::net::UdpSocket::bind(("127.0.0.1", 0)).await.unwrap());
            let local = socket.local_addr().unwrap();
            let holding = Arc::new(AtomicBool::new(false));
            let release = Arc::new(tokio::sync::Notify::new());
            let asked = Arc::new(AtomicUsize::new(0));
            let (held, released, counting) = (
                Arc::clone(&holding),
                Arc::clone(&release),
                Arc::clone(&asked),
            );
            tokio::spawn(async move {
                let mut buffer = vec![0u8; 4096];
                while let Ok((len, from)) = socket.recv_from(&mut buffer).await {
                    let query = Message::parse(&buffer[..len]).unwrap().into_owned();
                    let hold = held.load(Ordering::SeqCst);
                    let (socket, released) = (Arc::clone(&socket), Arc::clone(&released));
                    counting.fetch_add(1, Ordering::SeqCst);
                    tokio::spawn(async move {
                        if hold {
                            released.notified().await;
                        }
                        let mut reply = Message::response_to(&query, 1232).into_owned();
                        reply.answers.push(Record {
                            name: query.questions[0].name.clone().into_owned(),
                            class: Class::IN,
                            ttl: Ttl::new(1).unwrap(),
                            rdata: RData::A(address.into()),
                        });
                        let mut out = Vec::new();
                        reply.write(&mut out).unwrap();
                        let _ = socket.send_to(&out, from).await;
                    });
                }
            });
            (Upstream::udp([local]), holding, release, asked)
        }

        /// A flush while a stale name is refreshed drops the refresh's write. The reply is held
        /// until the flush is done, so the write comes after it, and the client meanwhile gets the
        /// stale answer, which shows the refresh was a stale one (`06-advanced-cache/04-cache-api.md`).
        #[tokio::test]
        async fn a_flush_during_a_refresh_drops_its_write() {
            let (upstream, holding, release, asked) = held_back([192, 0, 2, 7]).await;
            let service = serving_stale_within(upstream, true, Duration::from_secs(2));
            assert_eq!(ask(&service).await.rcode(), Rcode::NOERROR);
            tokio::time::sleep(Duration::from_millis(1_100)).await;
            holding.store(true, Ordering::SeqCst);

            let asking = {
                let service = service.clone();
                tokio::spawn(async move { ask(&service).await })
            };
            while asked.load(Ordering::SeqCst) < 2 {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            let name = Name::from_text("www.example.com").unwrap();
            service.flush(&cached::Flush::Name(name));
            let reply = asking.await.unwrap();
            assert_eq!(
                address_in(&reply),
                Some(([192, 0, 2, 7].into(), 30)),
                "the stale answer after the wait"
            );
            assert!(service.cache.is_empty(), "the flush left the stale entry");

            release.notify_one();
            // The refresh answers now, after the flush, and must store nothing.
            tokio::time::sleep(Duration::from_millis(200)).await;
            assert!(
                service.cache.is_empty(),
                "the refresh stored after the flush"
            );
        }

        /// A prefetch claim does not stop a stale read or a stale refresh. The entry was claimed, it
        /// expired, and the upstream went silent: the next query gets the stale answer, and the
        /// upstream saw the refresh.
        #[tokio::test]
        async fn a_claim_does_not_stop_a_stale_refresh() {
            let (upstream, mode, asked) = switchable([192, 0, 2, 7]).await;
            let service = serving_stale(upstream, true);
            assert_eq!(ask(&service).await.rcode(), Rcode::NOERROR);
            let key = ariadne_core::CacheKey::new(
                Name::from_text("www.example.com").unwrap(),
                Class::IN,
                service.cache_generation(),
            );
            let now = Instant::now();
            let peeked = service
                .cache
                .peek(&key, RecordType::A, now)
                .expect("the entry");
            assert!(
                service
                    .cache
                    .claim(&key, RecordType::A, peeked.expires_at, now)
            );
            // The claim's prefetch failed: nothing refreshed the entry, and it expired.
            tokio::time::sleep(Duration::from_millis(1_100)).await;
            mode.store(SILENT, Ordering::SeqCst);

            let before = asked.load(Ordering::SeqCst);
            let reply = ask(&service).await;
            assert_eq!(
                address_in(&reply),
                Some(([192, 0, 2, 7].into(), 30)),
                "the stale answer"
            );
            assert_eq!(
                asked.load(Ordering::SeqCst),
                before + 1,
                "the stale entry was refreshed"
            );
        }

        /// An upstream outage: the answer expired, the upstream went silent, and the client gets
        /// the old address with the stale answer lifetime once the wait ends.
        #[tokio::test]
        async fn an_outage_is_answered_stale_after_the_wait() {
            let (upstream, mode, _) = switchable([192, 0, 2, 7]).await;
            let service = serving_stale_within(upstream, true, Duration::from_secs(2));
            assert_eq!(ask(&service).await.rcode(), Rcode::NOERROR);
            tokio::time::sleep(Duration::from_millis(1_100)).await;
            mode.store(SILENT, Ordering::SeqCst);

            let started = Instant::now();
            let reply = ask(&service).await;
            assert_eq!(reply.rcode(), Rcode::NOERROR);
            assert_eq!(address_in(&reply), Some(([192, 0, 2, 7].into(), 30)));
            // The wait of 200 milliseconds ran out, and the attempt of two seconds did not.
            let took = started.elapsed();
            assert!(
                took >= Duration::from_millis(200) && took < Duration::from_secs(1),
                "{took:?}"
            );
        }

        /// A refresh that fails inside the wait sends the stale answer at once, and writes the
        /// recheck entry, so the next query is answered stale with no query upstream.
        #[tokio::test]
        async fn a_failed_refresh_is_answered_stale_and_held() {
            let (upstream, mode, asked) = switchable([192, 0, 2, 7]).await;
            let service = serving_stale(upstream, true);
            assert_eq!(ask(&service).await.rcode(), Rcode::NOERROR);
            tokio::time::sleep(Duration::from_millis(1_100)).await;
            mode.store(FAIL, Ordering::SeqCst);

            let started = Instant::now();
            let reply = ask(&service).await;
            assert_eq!(address_in(&reply), Some(([192, 0, 2, 7].into(), 30)));
            // The SERVFAIL ended the wait early rather than the 200 milliseconds running out.
            assert!(
                started.elapsed() < Duration::from_millis(200),
                "{:?}",
                started.elapsed()
            );
            let after_refresh = asked.load(Ordering::SeqCst);
            let held = ask(&service).await;
            assert_eq!(address_in(&held), Some(([192, 0, 2, 7].into(), 30)));
            assert_eq!(
                asked.load(Ordering::SeqCst),
                after_refresh,
                "the recheck entry held the question"
            );
        }

        /// A refresh that answers inside the wait answers the client, fresh.
        #[tokio::test]
        async fn a_refresh_inside_the_wait_answers_fresh() {
            let (upstream, _, asked) = switchable([192, 0, 2, 7]).await;
            let service = serving_stale(upstream, true);
            assert_eq!(ask(&service).await.rcode(), Rcode::NOERROR);
            tokio::time::sleep(Duration::from_millis(1_100)).await;

            let reply = ask(&service).await;
            assert_eq!(address_in(&reply), Some(([192, 0, 2, 7].into(), 1)));
            assert_eq!(asked.load(Ordering::SeqCst), 2);
        }

        /// A query with DNSSEC OK goes past the cache in both directions, so it never gets a stale
        /// answer. Found by review.
        #[tokio::test]
        async fn a_query_with_dnssec_ok_never_gets_a_stale_answer() {
            let (upstream, mode, _) = switchable([192, 0, 2, 7]).await;
            let service = serving_stale(upstream, true);
            assert_eq!(ask(&service).await.rcode(), Rcode::NOERROR);
            tokio::time::sleep(Duration::from_millis(1_100)).await;
            mode.store(FAIL, Ordering::SeqCst);
            let mut out = Vec::new();
            service
                .handle(
                    &query_with_dnssec(b"\x03www\x07example\x03com\x00", RecordType::A),
                    context(Transport::Udp),
                    &mut out,
                )
                .await;
            assert_eq!(Message::parse(&out).unwrap().rcode(), Rcode::SERVFAIL);
        }

        /// The longest wait with a short resolution deadline: the refresh ends at its own deadline
        /// and fails, so the stale answer goes out before the query's own deadline, which is the
        /// resolution deadline plus the allowance of `ariadne/src/main.rs`. The design leans on
        /// that allowance, and this holds it. Found by review.
        #[tokio::test]
        async fn the_longest_wait_ends_at_the_resolution_deadline() {
            let (upstream, mode, _) = switchable([192, 0, 2, 7]).await;
            let resolution = Resolution::new(
                resolver::UpstreamClient::new().with_timeout(Duration::from_millis(100)),
                resolver::RetryPolicy {
                    deadline: Duration::from_millis(100),
                    ..resolver::RetryPolicy::default()
                },
            );
            let service = DnsService::new().built_with(Settings {
                forwarding: Forwarding {
                    resolution,
                    ..Forwarding::to(vec![upstream])
                },
                // The resolution deadline plus 500 milliseconds, as the server builds it.
                deadline: Duration::from_millis(600),
                stale_wait: Duration::from_millis(1_800),
                ..settings()
            });
            let on = cache::StaleLimits::new(Ttl::new(60).unwrap(), Ttl::new(30).unwrap()).unwrap();
            service
                .cache
                .reload(TtlLimits::default(), on, Cache::DEFAULT_BYTES);
            assert_eq!(ask(&service).await.rcode(), Rcode::NOERROR);
            tokio::time::sleep(Duration::from_millis(1_100)).await;
            mode.store(SILENT, Ordering::SeqCst);

            let started = Instant::now();
            let reply = ask(&service).await;
            assert_eq!(address_in(&reply), Some(([192, 0, 2, 7].into(), 30)));
            assert!(
                started.elapsed() < Duration::from_millis(600),
                "{:?}",
                started.elapsed()
            );
        }

        /// With serve-stale off, an outage is SERVFAIL, as it was.
        #[tokio::test]
        async fn with_serve_stale_off_an_outage_is_servfail() {
            let (upstream, mode, _) = switchable([192, 0, 2, 7]).await;
            let service = serving_stale(upstream, false);
            assert_eq!(ask(&service).await.rcode(), Rcode::NOERROR);
            tokio::time::sleep(Duration::from_millis(1_100)).await;
            mode.store(FAIL, Ordering::SeqCst);
            assert_eq!(ask(&service).await.rcode(), Rcode::SERVFAIL);
        }

        /// A server at its cap answers stale and starts no refresh.
        #[tokio::test]
        async fn at_the_cap_the_answer_is_stale_and_nothing_is_asked() {
            let (upstream, _, asked) = switchable([192, 0, 2, 7]).await;
            let service = serving_stale(upstream, true);
            assert_eq!(ask(&service).await.rcode(), Rcode::NOERROR);
            tokio::time::sleep(Duration::from_millis(1_100)).await;
            let settings = Settings {
                max_resolutions: 0,
                ..settings_of(&service)
            };
            service.reload(2, settings);
            let before = asked.load(Ordering::SeqCst);

            let reply = ask(&service).await;
            assert_eq!(address_in(&reply), Some(([192, 0, 2, 7].into(), 30)));
            assert_eq!(asked.load(Ordering::SeqCst), before, "no refresh started");
        }
    }

    /// Hit prefetch, end to end through `resolve` (`06-advanced-cache/02-prefetch.md`).
    mod prefetching {
        use super::*;

        /// An upstream that answers its first `answers` questions with an address of a two second
        /// lifetime, or NXDOMAIN for `gone.example.com`, and SERVFAIL after them. It counts what it
        /// is asked.
        pub(super) async fn counting(answers: usize) -> (Upstream, Arc<AtomicUsize>) {
            let socket = tokio::net::UdpSocket::bind(("127.0.0.1", 0)).await.unwrap();
            let local = socket.local_addr().unwrap();
            let asked = Arc::new(AtomicUsize::new(0));
            let counted = Arc::clone(&asked);
            tokio::spawn(async move {
                let mut buffer = vec![0u8; 4096];
                while let Ok((len, from)) = socket.recv_from(&mut buffer).await {
                    let number = counted.fetch_add(1, Ordering::SeqCst);
                    let query = Message::parse(&buffer[..len]).unwrap();
                    let mut reply = Message::response_to(&query, 1232).into_owned();
                    let name = query.questions[0].name.clone().into_owned();
                    if number >= answers {
                        reply.set_rcode(Rcode::SERVFAIL);
                    } else if name.to_string().starts_with("gone.") {
                        reply.set_rcode(Rcode::NXDOMAIN);
                        reply.authorities.push(Record {
                            name: Name::from_text("example.com").unwrap(),
                            class: Class::IN,
                            ttl: Ttl::new(2).unwrap(),
                            rdata: RData::Soa(dns_proto::Soa {
                                mname: Name::from_text("ns.example.com").unwrap(),
                                rname: Name::from_text("root.example.com").unwrap(),
                                serial: 1,
                                refresh: 7200,
                                retry: 3600,
                                expire: 604_800,
                                minimum: 2,
                            }),
                        });
                    } else {
                        reply.answers.push(Record {
                            name,
                            class: Class::IN,
                            ttl: Ttl::new(2).unwrap(),
                            rdata: RData::A([192, 0, 2, 9].into()),
                        });
                    }
                    let mut out = Vec::new();
                    reply.write(&mut out).unwrap();
                    let _ = socket.send_to(&out, from).await;
                }
            });
            (Upstream::udp([local]), asked)
        }

        /// Due in the last half of a two second life, and serve-stale off so an expiry is plain.
        fn prefetching(
            upstream: Upstream,
            on: bool,
            rates: ariadne_core::RateLimits,
        ) -> DnsService {
            // One attempt, so a SERVFAIL ends a refresh rather than retrying it.
            let resolution = Resolution::new(
                resolver::UpstreamClient::new().with_timeout(Duration::from_millis(200)),
                resolver::RetryPolicy {
                    deadline: Duration::from_millis(250),
                    max_retries: 0,
                    ..resolver::RetryPolicy::default()
                },
            );
            DnsService::new().built_with(Settings {
                forwarding: Forwarding {
                    resolution,
                    ..Forwarding::to(vec![upstream])
                },
                prefetch: on
                    .then(|| ariadne_core::Prefetch::new(50, Ttl::new(1).unwrap()))
                    .flatten(),
                rates,
                ..settings()
            })
        }

        async fn ask(service: &DnsService, wire: &[u8]) -> Message<'static> {
            let mut out = Vec::new();
            service
                .handle(
                    &query_for(wire, RecordType::A),
                    context(Transport::Udp),
                    &mut out,
                )
                .await;
            Message::parse(&out).unwrap().into_owned()
        }

        const WWW: &[u8] = b"\x03www\x07example\x03com\x00";

        /// Wait up to a second for the upstream to have heard `count` questions.
        async fn heard(asked: &AtomicUsize, count: usize) -> usize {
            let until = Instant::now() + Duration::from_secs(1);
            while asked.load(Ordering::SeqCst) < count && Instant::now() < until {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            asked.load(Ordering::SeqCst)
        }

        /// Wait a moment for any refresh a hit started, and answer the count it settled on.
        async fn settled(asked: &AtomicUsize) -> usize {
            tokio::time::sleep(Duration::from_millis(200)).await;
            asked.load(Ordering::SeqCst)
        }

        /// A hit in the due window answers from the cache and refreshes behind it. The refreshed
        /// entry then answers past the old one's end.
        #[tokio::test]
        async fn a_due_hit_refreshes_behind_a_cached_answer() {
            let (upstream, asked) = counting(usize::MAX).await;
            let service = prefetching(upstream, true, ariadne_core::RateLimits::off());
            assert_eq!(ask(&service, WWW).await.rcode(), Rcode::NOERROR);
            tokio::time::sleep(Duration::from_millis(1_200)).await;

            assert_eq!(ask(&service, WWW).await.rcode(), Rcode::NOERROR);
            assert_eq!(heard(&asked, 2).await, 2, "the due hit refreshed");
            // Past the end of the first answer, and inside the refreshed one's first half.
            tokio::time::sleep(Duration::from_millis(900)).await;
            assert_eq!(ask(&service, WWW).await.rcode(), Rcode::NOERROR);
            assert_eq!(settled(&asked).await, 2, "the refreshed entry answered");
        }

        /// One prefetch per life. The refresh fails, so the same entry stays live and claimed, and
        /// a second due hit starts nothing. The entry it reads is the one the claim is on, not one a
        /// refresh replaced. Found by review.
        #[tokio::test]
        async fn a_second_due_hit_in_one_life_starts_nothing() {
            let (upstream, asked) = counting(1).await;
            let service = prefetching(upstream, true, ariadne_core::RateLimits::off());
            assert_eq!(ask(&service, WWW).await.rcode(), Rcode::NOERROR);
            tokio::time::sleep(Duration::from_millis(1_100)).await;

            assert_eq!(ask(&service, WWW).await.rcode(), Rcode::NOERROR);
            assert_eq!(
                settled(&asked).await,
                2,
                "the due hit refreshed, and it failed"
            );
            let again = ask(&service, WWW).await;
            assert_eq!(
                again.rcode(),
                Rcode::NOERROR,
                "the live entry still answers"
            );
            assert_eq!(settled(&asked).await, 2, "the claim held");
        }

        /// With prefetch off, a hit in the same window asks nothing.
        #[tokio::test]
        async fn with_prefetch_off_a_hit_asks_nothing() {
            let (upstream, asked) = counting(usize::MAX).await;
            let service = prefetching(upstream, false, ariadne_core::RateLimits::off());
            assert_eq!(ask(&service, WWW).await.rcode(), Rcode::NOERROR);
            tokio::time::sleep(Duration::from_millis(1_200)).await;
            assert_eq!(ask(&service, WWW).await.rcode(), Rcode::NOERROR);
            assert_eq!(settled(&asked).await, 1);
        }

        /// A denial is never refreshed early.
        #[tokio::test]
        async fn a_denial_is_not_prefetched() {
            let (upstream, asked) = counting(usize::MAX).await;
            let service = prefetching(upstream, true, ariadne_core::RateLimits::off());
            let gone = b"\x04gone\x07example\x03com\x00";
            assert_eq!(ask(&service, gone).await.rcode(), Rcode::NXDOMAIN);
            tokio::time::sleep(Duration::from_millis(1_200)).await;
            assert_eq!(ask(&service, gone).await.rcode(), Rcode::NXDOMAIN);
            assert_eq!(settled(&asked).await, 1);
        }

        /// A client that spent half its resolutions a minute gets its hit, and no prefetch starts.
        #[tokio::test]
        async fn a_client_past_half_its_budget_starts_no_prefetch() {
            let (upstream, asked) = counting(usize::MAX).await;
            let rates = ariadne_core::RateLimits::new(1_000, Vec::new()).with_resolutions(2, 10);
            let service = prefetching(upstream, true, rates);
            assert_eq!(ask(&service, WWW).await.rcode(), Rcode::NOERROR);
            tokio::time::sleep(Duration::from_millis(1_200)).await;
            assert_eq!(ask(&service, WWW).await.rcode(), Rcode::NOERROR);
            assert_eq!(settled(&asked).await, 1, "one of two spent is half");
        }
    }

    /// The cache snapshot through the pipeline: the identity and the restore
    /// (`06-advanced-cache/03-persistent-cache.md`).
    mod snapshots {
        use super::*;

        fn upstream_at(port: u16) -> Upstream {
            Upstream::udp([SocketAddr::from(([192, 0, 2, 1], port))])
        }

        fn forwarding_to(upstream: Upstream) -> Settings {
            Settings {
                forwarding: Forwarding::to(vec![upstream]),
                ..settings()
            }
        }

        /// The same settings give the same bytes, and each setting the identity holds changes them.
        #[test]
        fn the_identity_is_the_settings_an_answer_depends_on() {
            let one = identity::AnswerIdentity::of(&forwarding_to(upstream_at(53)));
            let again = identity::AnswerIdentity::of(&forwarding_to(upstream_at(53)));
            assert_eq!(one.to_bytes(), again.to_bytes());
            let other = identity::AnswerIdentity::of(&forwarding_to(upstream_at(54)));
            assert_ne!(one.to_bytes(), other.to_bytes(), "another upstream");
            let sending = identity::AnswerIdentity::of(&Settings {
                subnets: ariadne_core::SubnetPolicy::new(
                    Some(ariadne_core::SendBits { v4: 24, v6: 56 }),
                    false,
                    Vec::new(),
                ),
                ..forwarding_to(upstream_at(53))
            });
            assert_ne!(one.to_bytes(), sending.to_bytes(), "a subnet goes out");
            let later = identity::AnswerIdentity::of(&Settings {
                deadline: Duration::from_secs(9),
                failure_ttl: Ttl::new(5).unwrap(),
                ..forwarding_to(upstream_at(53))
            });
            assert_eq!(
                one.to_bytes(),
                later.to_bytes(),
                "a deadline decides no answer"
            );

            // Each other field, and each order rule. Found by review.
            let base = forwarding_to(upstream_at(53));
            let bytes = |settings: &Settings| identity::AnswerIdentity::of(settings).to_bytes();
            let walk = |hints: Vec<std::net::IpAddr>, mode| {
                resolver::Iteration::new(
                    resolver::UpstreamClient::new(),
                    Arc::new(resolver::Delegations::default()),
                    resolver::Limits::default(),
                )
                .with_hints(hints)
                .with_minimiser(resolver::Minimiser::new(mode))
            };
            let hint = |last: u8| std::net::IpAddr::from([192, 0, 2, last]);
            let recursing = |hints, mode| Settings {
                recurse: Some(walk(hints, mode)),
                ..base.clone()
            };
            let relaxed = bytes(&recursing(vec![hint(1), hint(2)], resolver::Mode::Relaxed));
            assert_ne!(relaxed, bytes(&base), "the recursive mode");
            assert_ne!(
                relaxed,
                bytes(&recursing(vec![hint(2), hint(1)], resolver::Mode::Relaxed)),
                "the hints keep their order"
            );
            assert_ne!(
                relaxed,
                bytes(&recursing(vec![hint(1), hint(2)], resolver::Mode::Strict)),
                "the minimisation mode"
            );
            let router = |port| SocketAddr::from(([192, 168, 1, 1], port));
            let forwarding = |forwards: Vec<ariadne_core::Forward>| Settings {
                forwards: ariadne_core::Forwards::of(forwards),
                ..base.clone()
            };
            let two = bytes(&forwarding(vec![
                forward_to("home.lan", router(53)),
                forward_to("iot.lan", router(54)),
            ]));
            assert_eq!(
                two,
                bytes(&forwarding(vec![
                    forward_to("iot.lan", router(54)),
                    forward_to("home.lan", router(53)),
                ])),
                "the map of forwards, in any order"
            );
            assert_ne!(
                two,
                bytes(&forwarding(vec![
                    forward_to("home.lan", router(55)),
                    forward_to("iot.lan", router(54)),
                ])),
                "a destination"
            );
            let off = Settings {
                rebinding: ariadne_core::Rebinding::new(false, Vec::new(), Vec::new(), Vec::new()),
                ..base.clone()
            };
            assert_ne!(bytes(&base), bytes(&off), "the rebinding switch");
        }

        /// A snapshot load drops every name at or below a `[[negative_trust_anchor]]` of the file,
        /// an ended entry too, and keeps the names beside it. The list stays out of the identity,
        /// so the file loads (`07-dnssec-validation/04-trust-anchors.md`).
        #[tokio::test]
        async fn a_snapshot_load_drops_the_tree_of_each_negative_anchor() {
            let filled = DnsService::new();
            for name in ["broken.example", "www.broken.example", "fine.example"] {
                let set = RecordSet::new(vec![Record {
                    name: Name::from_text(name).unwrap(),
                    class: Class::IN,
                    ttl: Ttl::new(300).unwrap(),
                    rdata: RData::A([192, 0, 2, 7].into()),
                }])
                .unwrap();
                filled.cache().insert(
                    filled.cache_generation(),
                    set,
                    ariadne_core::Kept::UNCHECKED,
                    Instant::now(),
                );
            }
            let bytes = filled.cache_snapshot().expect("store_names is on");
            let ended = std::time::UNIX_EPOCH + Duration::from_secs(1);
            let settings = Settings {
                negative_anchors: ariadne_core::NegativeAnchors::new(vec![
                    ariadne_core::NegativeAnchor::new(
                        Name::from_text("broken.example").unwrap(),
                        ended,
                        None,
                        true,
                    ),
                ]),
                ..Settings::default()
            };
            assert_eq!(
                identity::AnswerIdentity::of(&settings).to_bytes(),
                identity::AnswerIdentity::of(&Settings::default()).to_bytes(),
                "the flushes do the work, so the list decides no identity"
            );
            let service = DnsService::new().built_with(settings);
            let restored = service.restore_cache(bytes, || true).unwrap();
            assert_eq!(restored.negative_dropped, 2);
            assert_eq!(restored.restored.filed, 1);
            let generation = service.cache_generation();
            let at = |name: &str| {
                service.cache().get(
                    &ariadne_core::CacheKey::new(
                        Name::from_text(name).unwrap(),
                        Class::IN,
                        generation,
                    ),
                    RecordType::A,
                    Instant::now(),
                )
            };
            assert!(at("fine.example").is_some());
            assert!(at("www.broken.example").is_none());
        }

        /// A forward that goes from `insecure` to `validate` moves the cache generation, and a
        /// snapshot written under the first refuses to load under the second. An answer of that
        /// suffix stored without validation has no state to serve to a validating route. The note
        /// changes no answer, so a new note moves nothing. Found by review.
        #[tokio::test]
        async fn the_dnssec_word_of_a_forward_decides_the_answers() {
            let router = SocketAddr::from(([192, 168, 1, 1], 53));
            let with = |dnssec: ariadne_core::Dnssec| Settings {
                forwards: ariadne_core::Forwards::of(vec![ariadne_core::Forward::new(
                    Name::from_text("home.lan").unwrap(),
                    router,
                    Vec::new(),
                    dnssec,
                    true,
                )]),
                dnssec: Some(validating(resolver::TrustAnchors::built_in(
                    std::time::SystemTime::now(),
                ))),
                ..forwarding_to(upstream_at(53))
            };
            let insecure = with(ariadne_core::Dnssec::Insecure { note: None });
            let service = DnsService::new().built_with(insecure.clone());
            let before = service.cache_generation();
            let bytes = service.cache_snapshot().expect("store_names is on");

            let noted = with(ariadne_core::Dnssec::Insecure {
                note: Some("a local zone".to_owned()),
            });
            assert_eq!(
                identity::AnswerIdentity::of(&noted).to_bytes(),
                identity::AnswerIdentity::of(&insecure).to_bytes(),
                "the note stays out of the snapshot"
            );
            service.reload(2, noted);
            assert_eq!(
                service.cache_generation(),
                before,
                "a note decides no answer"
            );

            let validate = with(ariadne_core::Dnssec::Validate);
            service.reload(3, validate.clone());
            let validated = service.cache_generation();
            assert_ne!(validated, before, "insecure to validate");
            // The reverse too: a state judged under `validate` is not an answer for `insecure`.
            service.reload(4, insecure.clone());
            assert_ne!(
                service.cache_generation(),
                validated,
                "validate to insecure"
            );

            let other = DnsService::new().built_with(validate.clone());
            assert_eq!(
                other.restore_cache(bytes.clone(), || true),
                Err(RestoreProblem::OtherConfiguration)
            );
            let same = DnsService::new().built_with(insecure);
            assert!(same.restore_cache(bytes, || true).is_ok());
            let back = other.cache_snapshot().expect("store_names is on");
            assert_eq!(
                same.restore_cache(back, || true),
                Err(RestoreProblem::OtherConfiguration),
                "a snapshot written under validate"
            );

            // The word stays with its suffix. Two forwards that swap their words are another map.
            let two = |first: ariadne_core::Dnssec, second: ariadne_core::Dnssec| {
                let forward = |suffix: &str, dnssec| {
                    ariadne_core::Forward::new(
                        Name::from_text(suffix).unwrap(),
                        router,
                        Vec::new(),
                        dnssec,
                        true,
                    )
                };
                identity::AnswerIdentity::of(&Settings {
                    forwards: ariadne_core::Forwards::of(vec![
                        forward("home.lan", first),
                        forward("iot.lan", second),
                    ]),
                    ..validate.clone()
                })
                .to_bytes()
            };
            let insecure_word = || ariadne_core::Dnssec::Insecure { note: None };
            assert_ne!(
                two(insecure_word(), ariadne_core::Dnssec::Validate),
                two(ariadne_core::Dnssec::Validate, insecure_word()),
                "the words swap between two suffixes"
            );
        }

        /// `dnssec_sha1` decides the answers of a zone signed with SHA-1: Secure under one word,
        /// Insecure under the other. So a change of the word moves the generation both ways, and a
        /// snapshot written under one word does not load under the other. A new validator with the
        /// same word moves nothing (ADR-047). A validating forward keeps its store of links under
        /// the same word and starts a new one under the other, because a link proved under
        /// `validate` is not a link under `insecure`. Found by review.
        #[tokio::test]
        async fn the_sha1_word_decides_the_answers() {
            let router = SocketAddr::from(([192, 168, 1, 1], 53));
            let under = |sha1: resolver::Sha1| Settings {
                dnssec: Some(Arc::new(resolver::Validator {
                    support: resolver::Support::new(sha1),
                    ..(*validating(resolver::TrustAnchors::built_in(
                        std::time::SystemTime::now(),
                    )))
                    .clone()
                })),
                forwards: ariadne_core::Forwards::of(vec![forward_to("corp.example", router)]),
                ..forwarding_to(upstream_at(53))
            };
            let links = |service: &DnsService| {
                let policy = service.policy.load_full();
                Arc::clone(&policy.by_suffix[0].1.validator.as_ref().unwrap().chain)
            };
            let insecure = under(resolver::Sha1::Insecure);
            let service = DnsService::new().built_with(insecure.clone());
            let before = service.cache_generation();
            let bytes = service.cache_snapshot().expect("store_names is on");
            let first = links(&service);

            service.reload(2, under(resolver::Sha1::Insecure));
            assert_eq!(service.cache_generation(), before, "the same word");
            assert!(Arc::ptr_eq(&links(&service), &first), "the same word");
            let validate = under(resolver::Sha1::Validate);
            service.reload(3, validate.clone());
            let validated = service.cache_generation();
            assert_ne!(validated, before, "insecure to validate");
            let proved = links(&service);
            assert!(!Arc::ptr_eq(&proved, &first), "insecure to validate");
            service.reload(4, insecure.clone());
            assert_ne!(
                service.cache_generation(),
                validated,
                "validate to insecure"
            );
            assert!(
                !Arc::ptr_eq(&links(&service), &proved),
                "validate to insecure"
            );

            let other = DnsService::new().built_with(validate);
            assert_eq!(
                other.restore_cache(bytes.clone(), || true),
                Err(RestoreProblem::OtherConfiguration)
            );
            let same = DnsService::new().built_with(insecure);
            assert!(same.restore_cache(bytes, || true).is_ok());
            let back = other.cache_snapshot().expect("store_names is on");
            assert_eq!(
                same.restore_cache(back, || true),
                Err(RestoreProblem::OtherConfiguration),
                "a snapshot written under validate"
            );
        }

        /// A snapshot written under KSK-2017 alone does not load under both keys, and it loads
        /// under KSK-2017 alone. A snapshot that starts inside a change of the anchors writes
        /// nothing, and a restore inside one files nothing
        /// (`07-dnssec-validation/04-trust-anchors.md`).
        #[tokio::test]
        async fn a_snapshot_refuses_other_anchors() {
            let before_2024 = std::time::UNIX_EPOCH + Duration::from_secs(1_721_260_800 - 1);
            let now = std::time::UNIX_EPOCH + Duration::from_secs(1_790_000_000);
            let under = |validator: &Arc<resolver::Validator>| Settings {
                dnssec: Some(Arc::clone(validator)),
                ..forwarding_to(upstream_at(53))
            };
            let alone = validating(resolver::TrustAnchors::built_in(before_2024));
            assert_eq!(alone.anchors.load().tags(), [20326]);
            let bytes = DnsService::new()
                .built_with(under(&alone))
                .cache_snapshot()
                .expect("store_names is on");

            let both = validating(resolver::TrustAnchors::built_in(now));
            let service = DnsService::new().built_with(under(&both));
            assert_eq!(
                service.restore_cache(bytes.clone(), || true),
                Err(RestoreProblem::OtherAnchors)
            );
            let same = DnsService::new().built_with(under(&validating(
                resolver::TrustAnchors::built_in(before_2024),
            )));
            assert!(same.restore_cache(bytes, || true).is_ok());

            let under_both = service.cache_snapshot().expect("no change runs");
            let change = both.anchors.change();
            assert!(service.cache_snapshot().is_none(), "a change runs");
            assert_eq!(
                service.restore_cache(under_both, || true),
                Err(RestoreProblem::OtherAnchors),
                "the anchors the change ends with are not known yet"
            );
            change.store(resolver::TrustAnchors::built_in(before_2024));
            change.finish();
            let after = service.cache_snapshot().expect("the change ended");
            assert!(
                same.restore_cache(after, || true).is_ok(),
                "written under the anchors the change put in place"
            );
        }

        /// A snapshot restores into a new service with the same configuration, which then answers
        /// from it, and a service with another configuration refuses it.
        #[tokio::test]
        async fn a_snapshot_restores_under_the_same_configuration_alone() {
            let (upstream, asked) = prefetching::counting(usize::MAX).await;
            let first = DnsService::new().built_with(forwarding_to(upstream.clone()));
            let mut out = Vec::new();
            let query = query_for(b"\x03www\x07example\x03com\x00", RecordType::A);
            first
                .handle(&query, context(Transport::Udp), &mut out)
                .await;
            assert_eq!(asked.load(Ordering::SeqCst), 1);
            let bytes = first.cache_snapshot().expect("store_names is on");

            let second = DnsService::new().built_with(forwarding_to(upstream.clone()));
            let restored = second
                .restore_cache(bytes.clone(), || true)
                .expect("the same configuration");
            assert_eq!(restored.restored.filed, 1, "{restored:?}");
            let mut out = Vec::new();
            second
                .handle(&query, context(Transport::Udp), &mut out)
                .await;
            assert_eq!(Message::parse(&out).unwrap().rcode(), Rcode::NOERROR);
            assert_eq!(
                asked.load(Ordering::SeqCst),
                1,
                "answered from the restored cache"
            );

            let elsewhere = DnsService::new().built_with(forwarding_to(upstream_at(99)));
            assert_eq!(
                elsewhere.restore_cache(bytes, || true),
                Err(RestoreProblem::OtherConfiguration)
            );
        }

        /// An answer that arrived while `store_names` was off never reaches a snapshot. With the
        /// switch off there is no snapshot, and after a reload turns it on the name stays out. A
        /// name asked after that reaches the next one.
        #[tokio::test]
        async fn an_answer_from_while_names_were_off_stays_out_of_the_snapshot() {
            let (upstream, asked) = prefetching::counting(usize::MAX).await;
            let on = forwarding_to(upstream);
            let off = Settings {
                store_names: false,
                ..on.clone()
            };
            let service = DnsService::new().built_with(on.clone());
            service.reload(1, off);
            let query = query_for(b"\x03www\x07example\x03com\x00", RecordType::A);
            let mut out = Vec::new();
            service
                .handle(&query, context(Transport::Udp), &mut out)
                .await;
            assert_eq!(asked.load(Ordering::SeqCst), 1);
            assert!(
                service.cache_snapshot().is_none(),
                "a snapshot with names off"
            );

            service.reload(2, on);
            assert_eq!(service.names_turned_off(), 1);
            let bytes = service.cache_snapshot().expect("store_names is on");
            let read = cache::snapshot::decode(&bytes).expect("a snapshot");
            assert!(read.blocks.is_empty(), "{} names", read.blocks.len());

            let later = query_for(b"\x05later\x07example\x03com\x00", RecordType::A);
            let mut out = Vec::new();
            service
                .handle(&later, context(Transport::Udp), &mut out)
                .await;
            let bytes = service.cache_snapshot().expect("store_names is on");
            let read = cache::snapshot::decode(&bytes).expect("a snapshot");
            let names: Vec<String> = read
                .blocks
                .iter()
                .map(|block| block.name.to_string())
                .collect();
            assert_eq!(names, ["later.example.com."], "{names:?}");
        }

        /// A fetch that started with `store_names` off and outlives its query stores its answer
        /// after a reload turned the switch on. No snapshot is written while it runs, and the one
        /// after it ends leaves its name out.
        #[tokio::test]
        async fn a_fetch_from_while_names_were_off_that_ends_late_stays_out() {
            let (upstream, asked) =
                super::slow_upstream(Duration::from_millis(600), [192, 0, 2, 1]).await;
            let on = forwarding_to(upstream);
            let off = Settings {
                store_names: false,
                deadline: Duration::from_millis(100),
                ..on.clone()
            };
            let service = DnsService::new().built_with(on.clone());
            service.reload(1, off);
            let query = query_for(b"\x04late\x07example\x03com\x00", RecordType::A);
            let mut out = Vec::new();
            service
                .handle(&query, context(Transport::Udp), &mut out)
                .await;
            assert_eq!(asked.load(Ordering::SeqCst), 1);
            service.reload(2, on);
            assert!(
                service.cache_snapshot().is_none(),
                "a snapshot while the fetch runs"
            );

            let began = Instant::now();
            let mut bytes = None;
            while bytes.is_none() && began.elapsed() < Duration::from_secs(5) {
                tokio::time::sleep(Duration::from_millis(20)).await;
                bytes = service.cache_snapshot();
            }
            let read = cache::snapshot::decode(&bytes.expect("a snapshot once the fetch ended"))
                .expect("a snapshot");
            assert!(read.blocks.is_empty(), "{} names", read.blocks.len());

            // The late answer is in the cache, so the snapshot left it out rather than missed it.
            let mut out = Vec::new();
            service
                .handle(&query, context(Transport::Udp), &mut out)
                .await;
            assert_eq!(Message::parse(&out).unwrap().rcode(), Rcode::NOERROR);
            assert_eq!(asked.load(Ordering::SeqCst), 1, "answered from the cache");
        }

        /// While a policy that ran with `store_names` off is still held, as a fetch task holds the
        /// one it started under, no snapshot is written. The first snapshot after the last holder
        /// lets go starts the moment from there.
        #[test]
        fn a_held_off_policy_keeps_every_answer_out() {
            let service = DnsService::new();
            let off = service.policy.load_full();
            let mut names = NamesKept::default();
            names.off.push(Arc::downgrade(&off));
            let first = Instant::now();
            assert_eq!(names.settle(first), Kept::Waiting);
            assert_eq!(names.since, None);
            drop(off);
            drop(service);
            let second = first + Duration::from_secs(1);
            assert_eq!(names.settle(second), Kept::From(Some(second)));
            assert_eq!(
                names.settle(second + Duration::from_secs(5)),
                Kept::From(Some(second))
            );
        }

        /// In the recursive mode a denial of a whole name is dropped, because the store of zone
        /// cuts starts empty and the denial would reach below a cut nobody knows.
        #[test]
        fn the_recursive_mode_drops_denials_of_a_name() {
            let walk = resolver::Iteration::new(
                resolver::UpstreamClient::new(),
                Arc::new(resolver::Delegations::default()),
                resolver::Limits::default(),
            );
            let recursing = Settings {
                recurse: Some(walk),
                ..settings()
            };
            let first = DnsService::new().built_with(recursing.clone());
            let generation = first.cache_generation();
            let soa = Record::new(
                Name::from_text("example.com").unwrap(),
                Class::IN,
                Ttl::new(300).unwrap(),
                RData::Soa(dns_proto::Soa {
                    mname: Name::from_text("ns.example.com").unwrap(),
                    rname: Name::from_text("root.example.com").unwrap(),
                    serial: 1,
                    refresh: 7200,
                    retry: 3600,
                    expire: 604_800,
                    minimum: 300,
                }),
            );
            let now = Instant::now();
            let denial = |name: &str, rtype| ariadne_core::NegativeAnswer {
                name: Name::from_text(name).unwrap(),
                class: Class::IN,
                rtype,
                denial: ariadne_core::Denial::new(soa.clone()),
                ttl: Ttl::new(300).unwrap(),
            };
            assert!(first.cache.deny(
                generation,
                &denial("gone.example.com", None),
                ariadne_core::Kept::UNCHECKED,
                now
            ));
            // A NODATA and a positive answer, which the restore keeps. Found by review.
            assert!(first.cache.deny(
                generation,
                &denial("www.example.com", Some(RecordType::MX)),
                ariadne_core::Kept::UNCHECKED,
                now
            ));
            let set = RecordSet::new(vec![Record::new(
                Name::from_text("www.example.com").unwrap(),
                Class::IN,
                Ttl::new(300).unwrap(),
                RData::A([192, 0, 2, 9].into()),
            )])
            .unwrap();
            assert!(
                first
                    .cache
                    .insert(generation, set, ariadne_core::Kept::UNCHECKED, now)
            );
            let bytes = first.cache_snapshot().expect("store_names is on");
            let second = DnsService::new().built_with(recursing);
            let restored = second
                .restore_cache(bytes, || true)
                .expect("the same configuration");
            assert_eq!(restored.denials_dropped, 1, "{restored:?}");
            assert_eq!(
                restored.restored.filed, 1,
                "the name with the set and the NODATA"
            );
            let key = ariadne_core::CacheKey::new(
                Name::from_text("www.example.com").unwrap(),
                Class::IN,
                second.cache_generation(),
            );
            let later = Instant::now();
            assert!(second.cache.get(&key, RecordType::A, later).is_some());
            assert!(second.cache.get(&key, RecordType::MX, later).is_some());
        }

        /// A reload that moves the generation during a restore leaves the restored names under the
        /// old one, where no lookup finds them, as ADR-004 says of any old generation. Found by
        /// review.
        /// A flush during the load stops it before the next name, so no name the flush removed comes
        /// back from the file, and the count says the rest were flushed.
        #[tokio::test]
        async fn a_flush_during_a_restore_stops_it() {
            let (upstream, _) = prefetching::counting(usize::MAX).await;
            let first = DnsService::new().built_with(forwarding_to(upstream.clone()));
            for wire in [
                &b"\x03www\x07example\x03com\x00"[..],
                b"\x04mail\x07example\x03com\x00",
            ] {
                let mut out = Vec::new();
                first
                    .handle(
                        &query_for(wire, RecordType::A),
                        context(Transport::Udp),
                        &mut out,
                    )
                    .await;
            }
            let bytes = first.cache_snapshot().expect("store_names is on");

            let second = DnsService::new().built_with(forwarding_to(upstream));
            let mut flushed = false;
            let restored = second
                .restore_cache(bytes, || {
                    if !flushed {
                        flushed = true;
                        second.flush(&cached::Flush::All);
                    }
                    true
                })
                .expect("the same configuration");
            assert_eq!(restored.restored.filed, 0, "{restored:?}");
            assert_eq!(restored.restored.flushed, 2, "{restored:?}");
            assert!(second.cache.is_empty());
        }

        #[tokio::test]
        async fn a_reload_during_a_restore_leaves_it_under_the_old_generation() {
            let (upstream, asked) = prefetching::counting(usize::MAX).await;
            let first = DnsService::new().built_with(forwarding_to(upstream.clone()));
            let query = query_for(b"\x03www\x07example\x03com\x00", RecordType::A);
            let mut out = Vec::new();
            first
                .handle(&query, context(Transport::Udp), &mut out)
                .await;
            let bytes = first.cache_snapshot().expect("store_names is on");

            let second = DnsService::new().built_with(forwarding_to(upstream.clone()));
            let mut reloaded = false;
            second
                .restore_cache(bytes, || {
                    if !reloaded {
                        reloaded = true;
                        second.reload(
                            2,
                            Settings {
                                forwarding: Forwarding::to(vec![upstream.clone(), upstream_at(7)]),
                                ..settings_of(&second)
                            },
                        );
                    }
                    true
                })
                .expect("the configuration matched when the restore began");
            let before = asked.load(Ordering::SeqCst);
            let mut out = Vec::new();
            second
                .handle(&query, context(Transport::Udp), &mut out)
                .await;
            assert_eq!(
                asked.load(Ordering::SeqCst),
                before + 1,
                "the restored answer was under the old generation"
            );
        }
    }

    /// The flush and the browse of the three stores, through `DnsService`
    /// (`06-advanced-cache/04-cache-api.md`).
    mod browsing {
        use super::*;
        use ariadne_core::cached::{Flush, Label, Page};

        fn at(text: &str) -> Name<'static> {
            Name::from_text(text).unwrap()
        }

        fn addresses_at(text: &str) -> RecordSet {
            RecordSet::new(vec![Record::new(
                at(text),
                Class::IN,
                Ttl::new(300).unwrap(),
                RData::A([192, 0, 2, 1].into()),
            )])
            .unwrap()
        }

        fn serving(settings: Settings, names: &[&str]) -> DnsService {
            let service = DnsService::new().built_with(settings);
            let now = Instant::now();
            for text in names {
                assert!(service.cache.insert(
                    service.cache_generation(),
                    addresses_at(text),
                    ariadne_core::Kept::UNCHECKED,
                    now
                ));
            }
            service
        }

        fn tailor(service: &DnsService, text: &str) {
            service.scoped.insert(
                &at(text),
                RecordType::A,
                Class::IN,
                service.cache_generation(),
                ariadne_core::IpNet::parse("198.51.100.0/24").unwrap(),
                scoped::Match::Inside,
                vec![addresses_at(text)],
                ariadne_core::Validation::Unchecked,
                Instant::now(),
            );
        }

        fn page(limit: usize, after: Option<&[u8]>) -> Page {
            Page::new(limit, after.and_then(Label::new)).unwrap()
        }

        /// Pages join up: three labels at two a page give two and a `more`, then the third and no
        /// `more`.
        #[test]
        fn pages_join_up() {
            let service = serving(settings(), &["a.example", "b.example", "c.x.example"]);
            let now = Instant::now();
            let first = service.survey(&at("example"), &page(2, None), now);
            let listed: Vec<String> = first
                .below
                .iter()
                .map(|below| below.label.to_string())
                .collect();
            assert_eq!(listed, ["a", "b"]);
            let more = first.more.clone().expect("a next page");
            let second = service.survey(&at("example"), &Page::new(2, Some(more)).unwrap(), now);
            let listed: Vec<String> = second
                .below
                .iter()
                .map(|below| below.label.to_string())
                .collect();
            assert_eq!(listed, ["x"]);
            assert!(second.more.is_none());
            assert!(
                first.delegation.is_none(),
                "the forwarding mode has no walk"
            );
        }

        /// With `store_names` off a browse names no name the caller did not send, and the exact
        /// name still answers, and the totals still count.
        #[test]
        fn with_names_off_no_name_leaves_that_the_caller_did_not_send() {
            let quiet = Settings {
                store_names: false,
                ..settings()
            };
            let service = serving(quiet, &["www.example.com", "mail.example.com"]);
            tailor(&service, "tailored.example.com");
            let now = Instant::now();
            let root = service.survey(&Name::root(), &page(100, None), now);
            assert!(root.names_hidden);
            assert!(root.below.is_empty() && root.more.is_none());
            assert_eq!(root.totals.answers.names, 2);
            // Nothing at the root itself, so the only names a browse of the root could carry are below.
            // The route's own test reads the whole body for them.
            assert!(
                root.entries.is_empty() && root.tailored.is_empty(),
                "{root:?}"
            );
            assert!(
                root.denied_by.is_none() && root.delegation.is_none(),
                "{root:?}"
            );
            assert_eq!(root.totals.tailored.answers, 1);
            let exact = service.survey(&at("www.example.com"), &page(100, None), now);
            assert_eq!(exact.entries.len(), 1);
        }

        /// With `store_clients` off a tailored answer shows no network, and it is still shown.
        #[test]
        fn with_clients_off_no_network_is_shown() {
            let quiet = Settings {
                store_clients: false,
                ..settings()
            };
            let service = serving(quiet, &[]);
            tailor(&service, "www.example.com");
            let survey = service.survey(&at("www.example.com"), &page(100, None), Instant::now());
            let [answer] = survey.tailored.as_slice() else {
                panic!("{survey:?}");
            };
            assert!(answer.network.is_none());
            let open = serving(settings(), &[]);
            tailor(&open, "www.example.com");
            let survey = open.survey(&at("www.example.com"), &page(100, None), Instant::now());
            assert!(survey.tailored[0].network.is_some());
        }

        /// A denial above is named where the walk would answer the name from it, and not in the
        /// forwarding mode, which reads the name alone.
        #[tokio::test]
        async fn a_denial_above_is_named_where_the_walk_reads_it() {
            let (root, _) = super::recursing::fake_root().await;
            let walking = super::recursing::recursing(root);
            let forwarding = serving(settings(), &[]);
            let now = Instant::now();
            for service in [&walking, &forwarding] {
                let soa = Record::new(
                    at("example.test"),
                    Class::IN,
                    Ttl::new(300).unwrap(),
                    RData::Soa(dns_proto::Soa {
                        mname: at("ns.example.test"),
                        rname: at("admin.example.test"),
                        serial: 1,
                        refresh: 3600,
                        retry: 600,
                        expire: 86400,
                        minimum: 300,
                    }),
                );
                let denied = NegativeAnswer {
                    name: at("example.test"),
                    class: Class::IN,
                    rtype: None,
                    denial: ariadne_core::Denial::new(soa),
                    ttl: Ttl::new(300).unwrap(),
                };
                assert!(service.cache.deny(
                    service.cache_generation(),
                    &denied,
                    ariadne_core::Kept::UNCHECKED,
                    now
                ));
            }
            let name = at("www.example.test");
            let walked = walking.survey(&name, &page(100, None), now);
            assert_eq!(walked.denied_by, Some(at("example.test")));
            let forwarded = forwarding.survey(&name, &page(100, None), now);
            assert_eq!(forwarded.denied_by, None);
        }

        /// A resolution in flight when a flush runs answers its client and stores nothing, and the
        /// next one stores as usual.
        #[tokio::test]
        async fn a_resolution_in_flight_stores_nothing_after_a_flush() {
            let (upstream, asked) = slow_upstream(Duration::from_millis(300), [192, 0, 2, 7]).await;
            let service = DnsService::new().built_with(Settings {
                forwarding: Forwarding::to(vec![upstream]),
                ..settings()
            });
            let mut wire = Vec::new();
            at("www.example.com").write(&mut wire);
            let query = query_for(&wire, RecordType::A);
            let asking = {
                let (service, query) = (service.clone(), query.clone());
                tokio::spawn(async move {
                    let mut out = Vec::new();
                    service
                        .handle(&query, context(Transport::Udp), &mut out)
                        .await;
                    out
                })
            };
            while asked.load(Ordering::Relaxed) == 0 {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            service.flush(&Flush::Name(at("www.example.com")));
            let out = asking.await.unwrap();
            assert_eq!(Message::parse(&out).unwrap().rcode(), Rcode::NOERROR);
            assert!(
                service.cache.is_empty(),
                "the answer was stored after the flush"
            );

            let mut out = Vec::new();
            service
                .handle(&query, context(Transport::Udp), &mut out)
                .await;
            assert!(
                !service.cache.is_empty(),
                "a resolution after the flush stores"
            );
            assert_eq!(asked.load(Ordering::Relaxed), 2);
        }

        /// A counter per labelled name, for the tests that read what a flush counted.
        #[derive(Default)]
        pub(super) struct Tally {
            counts: std::sync::Mutex<
                std::collections::HashMap<String, Arc<std::sync::atomic::AtomicU64>>,
            >,
        }

        impl Tally {
            pub(super) fn of(&self, name: &str, label: Option<(&str, &str)>) -> u64 {
                let key = match label {
                    Some((key, value)) => format!("{name}{{{key}={value}}}"),
                    None => String::from(name),
                };
                self.counts
                    .lock()
                    .unwrap()
                    .get(&key)
                    .map_or(0, |count| count.load(Ordering::Relaxed))
            }
        }

        impl metrics::Recorder for Tally {
            fn describe_counter(
                &self,
                _key: metrics::KeyName,
                _unit: Option<metrics::Unit>,
                _description: metrics::SharedString,
            ) {
            }

            fn describe_gauge(
                &self,
                _key: metrics::KeyName,
                _unit: Option<metrics::Unit>,
                _description: metrics::SharedString,
            ) {
            }

            fn describe_histogram(
                &self,
                _key: metrics::KeyName,
                _unit: Option<metrics::Unit>,
                _description: metrics::SharedString,
            ) {
            }

            fn register_counter(
                &self,
                key: &metrics::Key,
                _metadata: &metrics::Metadata<'_>,
            ) -> metrics::Counter {
                let labels: Vec<String> = key
                    .labels()
                    .map(|label| format!("{}={}", label.key(), label.value()))
                    .collect();
                let name = match labels.is_empty() {
                    true => key.name().to_string(),
                    false => format!("{}{{{}}}", key.name(), labels.join(",")),
                };
                let mut counts = self.counts.lock().unwrap();
                let count = counts.entry(name).or_default();
                metrics::Counter::from_arc(Arc::clone(count))
            }

            fn register_gauge(
                &self,
                _key: &metrics::Key,
                _metadata: &metrics::Metadata<'_>,
            ) -> metrics::Gauge {
                metrics::Gauge::noop()
            }

            fn register_histogram(
                &self,
                _key: &metrics::Key,
                _metadata: &metrics::Metadata<'_>,
            ) -> metrics::Histogram {
                metrics::Histogram::noop()
            }
        }

        /// One flush reaches the three stores: an answer, a tailored answer and the root's cut the
        /// walk primed. A browse after it shows none of them. The flush counters move, and the
        /// eviction counter does not, so it keeps meaning memory pressure.
        ///
        /// A plain test rather than `#[tokio::test]`, because the recorder is installed for this
        /// thread and the runtime has to run inside it.
        #[test]
        fn a_flush_reaches_every_store_and_is_not_an_eviction() {
            let tally = Tally::default();
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("a runtime");
            metrics::with_local_recorder(&tally, || {
                runtime.block_on(async {
                    let (root, _) = super::recursing::fake_root().await;
                    let service = super::recursing::recursing(root);
                    let mut wire = Vec::new();
                    at("www.example.test").write(&mut wire);
                    let reply =
                        answer_as(&service, &query_for(&wire, RecordType::A), "192.0.2.10").await;
                    assert_eq!(reply.rcode(), Rcode::NOERROR);
                    tailor(&service, "www.example.test");
                    let now = Instant::now();
                    let before = service.survey(&Name::root(), &page(100, None), now);
                    assert!(
                        before.delegation.is_some(),
                        "the walk primed the root's cut"
                    );

                    let flushed = service.flush(&Flush::All);
                    assert!(flushed.answers >= 1, "{flushed:?}");
                    assert_eq!(flushed.tailored, 1);
                    assert!(flushed.delegations >= 1, "{flushed:?}");

                    let after = service.survey(&Name::root(), &page(100, None), now);
                    assert!(after.below.is_empty(), "{after:?}");
                    assert!(after.delegation.is_none());
                    assert_eq!(after.totals.answers.names, 0);
                    assert_eq!(after.totals.tailored.answers, 0);
                    assert_eq!(after.totals.delegations.cuts, 0);
                });
            });
            use cache::telemetry as t;
            assert_eq!(tally.of(t::FLUSHES, Some(("reach", t::REACH_ALL))), 1);
            assert_eq!(tally.of(t::FLUSHED, Some(("store", t::STORE_TAILORED))), 1);
            assert!(tally.of(t::FLUSHED, Some(("store", t::STORE_ANSWERS))) >= 1);
            assert!(tally.of(t::FLUSHED, Some(("store", t::STORE_DELEGATIONS))) >= 1);
            assert_eq!(
                tally.of(t::EVICTIONS, None),
                0,
                "a flush is not an eviction"
            );
        }
    }

    /// The Extended DNS Errors `handle` writes (`07-dnssec-validation/06-extended-dns-errors.md`).
    mod extended_errors {
        use super::*;

        /// The info codes of a response, in the order they arrived.
        fn codes(response: &Message<'_>) -> Vec<u16> {
            response.edns.as_ref().map_or_else(Vec::new, |edns| {
                edns.extended_errors()
                    .map(|error| error.expect("an option this server wrote").code().value())
                    .collect()
            })
        }

        /// Asks `name` twice from `client`, with and without an OPT record, and returns both.
        ///
        /// Both answers must carry the same response code and the same flags, because a code
        /// explains an answer and changes nothing in it. The one without OPT carries no option.
        async fn asked_both_ways(
            service: &DnsService,
            name: &[u8],
            rd: bool,
            client: &str,
        ) -> (Message<'static>, Message<'static>) {
            asked_both_ways_for(service, name, RecordType::A, rd, client).await
        }

        /// [`asked_both_ways`] for a type other than A.
        async fn asked_both_ways_for(
            service: &DnsService,
            name: &[u8],
            qtype: RecordType,
            rd: bool,
            client: &str,
        ) -> (Message<'static>, Message<'static>) {
            let mut plain = query_for(name, qtype);
            let mut opt = query_with_edns(name, qtype, 1232);
            if !rd {
                plain[2] = 0x00;
                opt[2] = 0x00;
            }
            let without = answer_as(service, &plain, client).await;
            let with = answer_as(service, &opt, client).await;
            assert!(without.edns.is_none(), "a query with no OPT record got one");
            assert_eq!(
                with.rcode(),
                without.rcode(),
                "a code changed the response code"
            );
            assert_eq!(with.flags, without.flags, "a code changed a flag");
            (with, without)
        }

        /// A client outside `allow_recursion` gets REFUSED with code 18, Prohibited, over a
        /// connection. Over UDP the refusal carries no code, and it is no larger than the query.
        #[tokio::test]
        async fn a_stranger_is_refused_with_code_18_over_a_connection() {
            let service = service();
            let settings = Settings {
                recursion: ariadne_core::Recursion::default(),
                ..settings_of(&service)
            };
            let service = service.built_with(settings);
            let query = query_with_edns(b"\x07example\x03com\x00", RecordType::A, 1232);
            let stranger = |transport| QueryContext {
                client: "198.51.100.7:53535".parse().expect("a valid address"),
                ..context(transport)
            };

            let mut out = Vec::new();
            service
                .handle(&query, stranger(Transport::Tcp), &mut out)
                .await;
            let over_tcp = Message::parse(&out).expect("a response").into_owned();
            assert_eq!(over_tcp.rcode(), Rcode::REFUSED);
            assert_eq!(codes(&over_tcp), [18]);

            out.clear();
            service
                .handle(&query, stranger(Transport::Udp), &mut out)
                .await;
            assert!(
                out.len() <= query.len(),
                "a refusal of {} octets answered a query of {}",
                out.len(),
                query.len()
            );
            let over_udp = Message::parse(&out).expect("a response");
            assert_eq!(over_udp.rcode(), Rcode::REFUSED);
            assert!(codes(&over_udp).is_empty(), "a UDP refusal carried a code");
            assert_eq!(over_udp.flags, over_tcp.flags, "the code changed a flag");
        }

        /// A query with RD clear, for a name that no zone and no cache entry holds, gets REFUSED
        /// with code 20, Not Authoritative.
        ///
        /// The suffix names a destination nothing listens on. RD clear sends nothing there, so
        /// the test waits for no timeout.
        #[tokio::test]
        async fn a_query_with_rd_clear_is_refused_with_code_20() {
            let silent: std::net::SocketAddr = "127.0.0.1:1".parse().expect("an address");
            let service =
                forwarding_suffixes(zoned(), vec![forward_to("home.lan", silent)], Vec::new());
            let (with, _) = asked_both_ways(
                &service,
                b"\x06tablet\x04home\x03lan\x00",
                false,
                "192.0.2.1",
            )
            .await;
            assert_eq!(with.rcode(), Rcode::REFUSED);
            assert_eq!(codes(&with), [20]);
        }

        /// A server with no upstream answers a name no zone holds NXDOMAIN, with code 20.
        #[tokio::test]
        async fn a_server_with_nobody_to_ask_says_so_with_code_20() {
            let (with, _) =
                asked_both_ways(&service(), b"\x07example\x03com\x00", true, "192.0.2.1").await;
            assert_eq!(with.rcode(), Rcode::NXDOMAIN);
            assert_eq!(codes(&with), [20]);
        }

        /// An answer that no fact explains carries no code, and its OPT record no option.
        #[tokio::test]
        async fn a_zone_answer_carries_no_code() {
            let service = forwarding_suffixes(zoned(), Vec::new(), Vec::new());
            let (with, _) = asked_both_ways(
                &service,
                b"\x02ns\x07example\x04test\x00",
                true,
                "192.0.2.1",
            )
            .await;
            assert_eq!(with.rcode(), Rcode::NOERROR);
            assert!(codes(&with).is_empty(), "a zone answer carried a code");
            assert_eq!(
                with.edns.as_ref().map(|edns| edns.options().count()),
                Some(0)
            );
        }

        /// The info codes of a response with their extra text.
        fn explained(response: &Message<'_>) -> Vec<(u16, String)> {
            response.edns.as_ref().map_or_else(Vec::new, |edns| {
                edns.extended_errors()
                    .map(|error| error.expect("an option this server wrote"))
                    .map(|error| (error.code().value(), error.text().to_string()))
                    .collect()
            })
        }

        /// A service that blocks `ads.example.com` with this mode, and with `block_report` set.
        fn blocking_in(mode: ariadne_core::Blocked, report: bool) -> DnsService {
            blocking_with(&["ads.example.com"], report, |group| Group {
                blocked: mode,
                ..group
            })
        }

        /// A service that blocks these names, with `block_report` set and the default group
        /// changed by `group`.
        fn blocking_with(
            names: &[&str],
            report: bool,
            group: impl FnOnce(Group) -> Group,
        ) -> DnsService {
            let service = blocking(names, &[], &[], &[]);
            let mut settings = settings_of(&service);
            settings.blocking.report = report;
            settings.groups = Arc::new(Groups::new(
                group(settings.groups.default.clone()),
                Vec::new(),
            ));
            service.reload(2, settings);
            service
        }

        const ADS: &[u8] = b"\x03ads\x07example\x03com\x00";
        const REPORT: &str = "blocked by ariadne: list ours, rule *.ads.example.com";

        /// A blocked answer that holds records carries code 4, Forged Answer, with the report as
        /// its text. That is `zero` and `address` for a type they answer, and the TXT report.
        #[tokio::test]
        async fn a_blocked_answer_with_records_carries_code_4() {
            let four = std::net::Ipv4Addr::new(192, 0, 2, 99);
            let cases = [
                (ariadne_core::Blocked::Zero, RecordType::A),
                (ariadne_core::Blocked::Zero, RecordType::AAAA),
                (ariadne_core::Blocked::V4(four), RecordType::A),
                (ariadne_core::Blocked::NxDomain, RecordType::TXT),
            ];
            for (mode, qtype) in cases {
                let service = blocking_in(mode, true);
                let (with, _) = asked_both_ways_for(&service, ADS, qtype, true, "192.0.2.1").await;
                assert!(!with.answers.is_empty(), "{mode:?} {qtype}: no record");
                assert_eq!(
                    explained(&with),
                    [(4, REPORT.to_string())],
                    "{mode:?} {qtype}"
                );
            }
        }

        /// A blocked answer that holds no record carries code 15, Blocked, with the report as
        /// its text. That is `nxdomain`, `nodata`, and a type that `zero` or `address` has no
        /// record for.
        #[tokio::test]
        async fn a_blocked_answer_with_no_record_carries_code_15() {
            let four = std::net::Ipv4Addr::new(192, 0, 2, 99);
            let cases = [
                (
                    ariadne_core::Blocked::NxDomain,
                    RecordType::A,
                    Rcode::NXDOMAIN,
                ),
                (ariadne_core::Blocked::NoData, RecordType::A, Rcode::NOERROR),
                (ariadne_core::Blocked::Zero, RecordType::MX, Rcode::NOERROR),
                (
                    ariadne_core::Blocked::V4(four),
                    RecordType::AAAA,
                    Rcode::NOERROR,
                ),
            ];
            for (mode, qtype, rcode) in cases {
                let service = blocking_in(mode, true);
                let (with, _) = asked_both_ways_for(&service, ADS, qtype, true, "192.0.2.1").await;
                assert_eq!(with.rcode(), rcode, "{mode:?} {qtype}");
                assert!(with.answers.is_empty(), "{mode:?} {qtype}: a record");
                assert_eq!(
                    explained(&with),
                    [(15, REPORT.to_string())],
                    "{mode:?} {qtype}"
                );
            }
        }

        /// With `block_report` off, the code still goes out, and it carries no text. The TXT
        /// question then reads the mode like any other type.
        #[tokio::test]
        async fn with_the_report_off_a_blocked_code_carries_no_text() {
            let four = std::net::Ipv4Addr::new(192, 0, 2, 99);
            let cases = [
                (ariadne_core::Blocked::Zero, 4),
                (ariadne_core::Blocked::V4(four), 4),
                (ariadne_core::Blocked::NoData, 15),
                (ariadne_core::Blocked::NxDomain, 15),
            ];
            for (mode, code) in cases {
                let service = blocking_in(mode, false);
                let (with, _) = asked_both_ways(&service, ADS, true, "192.0.2.1").await;
                assert_eq!(explained(&with), [(code, String::new())], "{mode:?}");
            }
            let service = blocking_in(ariadne_core::Blocked::Zero, false);
            let (with, _) =
                asked_both_ways_for(&service, ADS, RecordType::TXT, true, "192.0.2.1").await;
            assert!(with.answers.is_empty(), "the report went out while off");
            assert_eq!(explained(&with), [(15, String::new())]);
        }

        /// The two built-in answers carry code 15, with the origin as their text.
        #[tokio::test]
        async fn a_built_in_answer_carries_code_15() {
            let service = blocking_with(&["ads.example.com"], true, |group| Group {
                private_relay_blocked: true,
                ..group
            });
            let cases: [(&[u8], &str); 2] = [
                (
                    b"\x13use-application-dns\x03net\x00",
                    "blocked by ariadne: canary",
                ),
                (
                    b"\x04mask\x06icloud\x03com\x00",
                    "blocked by ariadne: private-relay",
                ),
            ];
            for (name, text) in cases {
                let (with, _) = asked_both_ways(&service, name, true, "192.0.2.1").await;
                assert_eq!(with.rcode(), Rcode::NXDOMAIN, "{text}");
                assert_eq!(explained(&with), [(15, text.to_string())]);
            }
        }

        /// A name that an alias chain from an upstream leads to a blocked target carries the code
        /// of the blocked answer that replaces the chain.
        #[tokio::test]
        async fn a_cloaked_name_carries_the_code_of_its_block() {
            let (upstream, _) = answering_upstream(cloaked_chain()).await;
            let service = cloaking(&["tracker.adtech.test"], &[], upstream);
            let (with, _) =
                asked_both_ways(&service, &wire_of("metrics.example.com"), true, "192.0.2.1").await;
            assert_eq!(codes(&with), [4]);
        }

        /// A local alias to a blocked target carries the code of the block. Under `nxdomain` the
        /// alias of the zone stays in front, and the code is still 15: the alias is data of the
        /// zone, and the block made no record up.
        ///
        /// Each service has an upstream, because the chase blocks the target only where it has
        /// somewhere to send it. Nothing reaches the upstream.
        #[tokio::test]
        async fn a_local_alias_to_a_blocked_target_carries_the_code_of_the_block() {
            let away = b"\x04away\x07example\x04test\x00";
            let (upstream, _) = counting_upstream([203, 0, 113, 7]).await;
            let service =
                blocking(&["outside.example.com"], &[], &[], &[]).with_upstreams(vec![upstream]);
            let (with, _) = asked_both_ways(&service, away, true, "192.0.2.1").await;
            assert_eq!(codes(&with), [4]);

            let (upstream, _) = counting_upstream([203, 0, 113, 7]).await;
            let service = blocking_with(&["outside.example.com"], true, |group| Group {
                blocked: ariadne_core::Blocked::NxDomain,
                ..group
            })
            .with_upstreams(vec![upstream]);
            let (with, _) = asked_both_ways(&service, away, true, "192.0.2.1").await;
            assert_eq!(with.rcode(), Rcode::NXDOMAIN);
            assert!(
                with.answers
                    .iter()
                    .all(|record| matches!(record.rdata, RData::Cname(_)))
                    && !with.answers.is_empty(),
                "{:?} is not the alias of the zone",
                with.answers
            );
            assert_eq!(codes(&with), [15]);
        }

        /// An upstream that answers `gone.example.com` NXDOMAIN, `empty.example.com` with no
        /// record, and any other name with an address, each with a lifetime of one second. It
        /// stays silent once `silent` is set.
        async fn denying_upstream() -> (Upstream, Arc<std::sync::atomic::AtomicBool>) {
            let socket = tokio::net::UdpSocket::bind(("127.0.0.1", 0))
                .await
                .expect("a socket");
            let local = socket.local_addr().expect("an address");
            let silent = Arc::new(std::sync::atomic::AtomicBool::new(false));
            let reading = Arc::clone(&silent);
            tokio::spawn(async move {
                let one = Ttl::new(1).expect("a lifetime");
                let mut buffer = vec![0u8; 4096];
                while let Ok((len, from)) = socket.recv_from(&mut buffer).await {
                    if reading.load(Ordering::SeqCst) {
                        continue;
                    }
                    let query = Message::parse(&buffer[..len]).expect("a query");
                    let mut reply = Message::response_to(&query, 1232).into_owned();
                    let asked = query.questions[0].name.clone().into_owned();
                    let first = asked.labels().next().map(<[u8]>::to_vec);
                    let soa = Record::new(
                        Name::from_text("example.com").expect("a name"),
                        Class::IN,
                        one,
                        RData::Soa(dns_proto::Soa {
                            mname: Name::from_text("ns.example.com").expect("a name"),
                            rname: Name::from_text("admin.example.com").expect("a name"),
                            serial: 1,
                            refresh: 1800,
                            retry: 900,
                            expire: 604_800,
                            minimum: 1,
                        }),
                    );
                    match first.as_deref() {
                        Some(b"gone") => {
                            reply.set_rcode(Rcode::NXDOMAIN);
                            reply.authorities.push(soa);
                        }
                        Some(b"empty") => reply.authorities.push(soa),
                        _ => reply.answers.push(Record::new(
                            asked,
                            Class::IN,
                            one,
                            RData::A([192, 0, 2, 7].into()),
                        )),
                    }
                    let mut out = Vec::new();
                    reply.write(&mut out).expect("a reply");
                    let _ = socket.send_to(&out, from).await;
                }
            });
            (Upstream::udp([local]), silent)
        }

        /// A stale answer carries code 3, a stale NODATA code 3, and a stale NXDOMAIN code 19
        /// alone. The same answers fresh carry no code.
        #[tokio::test]
        async fn a_stale_answer_carries_code_3_and_a_stale_nxdomain_code_19() {
            let (upstream, silent) = denying_upstream().await;
            let service = super::stale::serving_stale(upstream, true);
            let asked: [(&str, Rcode, u16); 3] = [
                ("www.example.com", Rcode::NOERROR, 3),
                ("empty.example.com", Rcode::NOERROR, 3),
                ("gone.example.com", Rcode::NXDOMAIN, 19),
            ];
            for (name, rcode, _) in asked {
                let fresh = answer_from(
                    &service,
                    &query_with_edns(&wire_of(name), RecordType::A, 1232),
                )
                .await;
                assert_eq!(fresh.rcode(), rcode, "{name} fresh");
                assert!(codes(&fresh).is_empty(), "{name} fresh carried a code");
            }
            tokio::time::sleep(Duration::from_millis(1_100)).await;
            silent.store(true, Ordering::SeqCst);
            for (name, rcode, code) in asked {
                let (stale, _) = asked_both_ways(&service, &wire_of(name), true, "192.0.2.1").await;
                assert_eq!(stale.rcode(), rcode, "{name} stale");
                assert_eq!(codes(&stale), [code], "{name} stale");
            }
        }

        /// A signed answer whose record the signature does not cover.
        fn tampered(example: &resolver::testing::Signed) -> Vec<Record<'static>> {
            let mut signed = example.sign(vec![a_record("www.example")]);
            signed[0] = Record {
                rdata: RData::A([192, 0, 2, 99].into()),
                ..signed[0].clone()
            };
            signed
        }

        /// A forwarded answer that failed validation is SERVFAIL with the code of its fault, fresh
        /// and again from the cache. A client with CD set reads the data, with the same code. A
        /// Secure answer carries none.
        #[tokio::test]
        async fn a_bogus_answer_carries_the_code_of_its_fault() {
            let wire = b"\x03www\x07example\x00";
            let (service, _) = signed_forwarding(tampered).await;
            for read in ["fresh", "from the cache"] {
                let reply =
                    answer_from(&service, &query_with_edns(wire, RecordType::A, 1232)).await;
                assert_eq!(reply.rcode(), Rcode::SERVFAIL, "{read}");
                assert_eq!(codes(&reply), [6], "{read}");
            }
            let mut cd = query_with_edns(wire, RecordType::A, 1232);
            cd[3] |= 0x10;
            let reply = answer_from(&service, &cd).await;
            assert_eq!(reply.rcode(), Rcode::NOERROR, "CD asked for the data");
            assert_eq!(codes(&reply), [6]);

            let (service, _) =
                signed_forwarding(|example| example.sign(vec![a_record("www.example")])).await;
            let reply = answer_from(&service, &query_with_edns(wire, RecordType::A, 1232)).await;
            assert_eq!(reply.rcode(), Rcode::NOERROR);
            assert!(codes(&reply).is_empty(), "a Secure answer carried a code");
        }

        /// The validator reads the list the NTA task publishes, with no reload. Under an active
        /// entry, a broken answer is data. After the entry ends and its tree is flushed, the same
        /// name is SERVFAIL again (`07-dnssec-validation/04-trust-anchors.md`).
        #[tokio::test]
        async fn a_published_negative_anchor_acts_without_a_reload() {
            let wire = b"\x03www\x07example\x00";
            let (service, _) = signed_forwarding(tampered).await;
            let validator = service.settings().dnssec.expect("the route validates");
            validator
                .negative
                .store(Arc::new(ariadne_core::NegativeAnchors::new(vec![
                    ariadne_core::NegativeAnchor::new(
                        Name::from_text("example").unwrap(),
                        std::time::SystemTime::now() + Duration::from_secs(3_600),
                        None,
                        true,
                    ),
                ])));
            // A query with DO set, which is the one that gets AD where the data is Secure.
            let reply = answer_from(&service, &query_with_dnssec(wire, RecordType::A)).await;
            assert_eq!(reply.rcode(), Rcode::NOERROR, "under the entry");
            assert!(!reply.answers.is_empty(), "the data");
            assert!(
                !reply.flags.authentic_data(),
                "and no AD, because nothing proved it"
            );
            // Code 33 names the entry, from the resolution and again from the cache.
            let until = validator.negative.load().iter().next().unwrap().until();
            let text = format!("example. until {}", moment_text(until));
            assert_eq!(explained(&reply), [(33, text.clone())], "fresh");
            let reply = answer_from(&service, &query_with_edns(wire, RecordType::A, 1232)).await;
            assert_eq!(explained(&reply), [(33, text)], "from the cache");

            let example = Name::from_text("example").unwrap();
            service.flush(&cached::Flush::Below(example.clone()));
            validator
                .negative
                .store(Arc::new(ariadne_core::NegativeAnchors::default()));
            service.flush(&cached::Flush::Below(example));
            let reply = answer_from(&service, &query_with_edns(wire, RecordType::A, 1232)).await;
            assert_eq!(reply.rcode(), Rcode::SERVFAIL, "after the end");
        }

        /// One count per answer that carries code 33. The fresh answer to a query with no OPT
        /// record counts too, although the client gets no code. A Secure answer counts nothing.
        ///
        /// A plain test rather than `#[tokio::test]`, because the recorder is installed for this
        /// thread and the runtime has to run inside it.
        #[test]
        fn each_answer_under_a_negative_anchor_is_counted() {
            let tally = super::browsing::Tally::default();
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("a runtime");
            metrics::with_local_recorder(&tally, || {
                runtime.block_on(async {
                    let wire = b"\x03www\x07example\x00";
                    let (service, _) = signed_forwarding(tampered).await;
                    let validator = service.settings().dnssec.expect("the route validates");
                    validator
                        .negative
                        .store(Arc::new(ariadne_core::NegativeAnchors::new(vec![
                            ariadne_core::NegativeAnchor::new(
                                Name::from_text("example").unwrap(),
                                std::time::SystemTime::now() + Duration::from_secs(3_600),
                                None,
                                true,
                            ),
                        ])));
                    // The query with no OPT record goes first, so its answer is a fresh one.
                    let reply = answer_from(&service, &query_for(wire, RecordType::A)).await;
                    assert_eq!(reply.rcode(), Rcode::NOERROR, "under the entry");
                    assert!(
                        codes(&reply).is_empty(),
                        "a query with no OPT record got a code"
                    );
                    let reply =
                        answer_from(&service, &query_with_edns(wire, RecordType::A, 1232)).await;
                    assert_eq!(codes(&reply), [33], "from the cache");

                    let (secure, _) =
                        signed_forwarding(|example| example.sign(vec![a_record("www.example")]))
                            .await;
                    let reply =
                        answer_from(&secure, &query_with_edns(wire, RecordType::A, 1232)).await;
                    assert!(codes(&reply).is_empty(), "a Secure answer carried a code");
                });
            });
            assert_eq!(
                tally.of(telemetry::NTA_ANSWERS, None),
                2,
                "the two answers under the entry"
            );
            assert_eq!(
                tally.of(telemetry::EXTENDED_ERRORS, Some(("code", "33"))),
                1,
                "the one code 33 that went out"
            );
        }

        /// A signature that ended is code 7, fresh and from the cache.
        #[tokio::test]
        async fn an_expired_signature_carries_code_7() {
            let (service, _) = signed_forwarding(|example| {
                let now = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .expect("after the epoch")
                    .as_secs() as u32;
                example.sign_within(vec![a_record("www.example")], (now - 7_200, now - 3_600))
            })
            .await;
            for read in ["fresh", "from the cache"] {
                let reply = answer_from(
                    &service,
                    &query_with_edns(b"\x03www\x07example\x00", RecordType::A, 1232),
                )
                .await;
                assert_eq!(reply.rcode(), Rcode::SERVFAIL, "{read}");
                assert_eq!(codes(&reply), [7], "{read}");
            }
        }

        /// Under a clock no time client set, a name outside the grace names is SERVFAIL with code
        /// 14 and the refusal text. A grace name gets the data with code 5 and the grace text. A
        /// client with CD set gets the data and no code, because the gate did not act for it.
        #[tokio::test]
        async fn the_clock_gate_explains_what_it_did() {
            let (service, _) = unconfirmed_clock().await;
            let unconfirmed = ariadne_core::Clock::Unconfirmed;
            let www = b"\x03www\x07example\x00";
            let refused = answer_from(&service, &query_with_edns(www, RecordType::A, 1232)).await;
            assert_eq!(refused.rcode(), Rcode::SERVFAIL);
            assert_eq!(
                explained(&refused),
                [(14, unconfirmed.refusal_text().to_string())]
            );

            let grace = b"\x04time\x07example\x00";
            let graced = answer_from(&service, &query_with_edns(grace, RecordType::A, 1232)).await;
            assert_eq!(graced.rcode(), Rcode::NOERROR);
            assert_eq!(
                explained(&graced),
                [(5, unconfirmed.grace_text().to_string())]
            );

            let mut cd = query_with_edns(www, RecordType::A, 1232);
            cd[3] |= 0x10;
            let with_cd = answer_from(&service, &cd).await;
            assert_eq!(with_cd.rcode(), Rcode::NOERROR);
            assert!(codes(&with_cd).is_empty(), "the gate did not act for CD");
        }

        /// A stale read of `www.example` in `state`, as `from_cache` builds it.
        fn stale_read(state: ariadne_core::Validation) -> Answer<'static> {
            from_cache(
                resolver::CachedAnswer {
                    rcode: Rcode::NOERROR,
                    records: vec![a_record("www.example")],
                    authorities: Vec::new(),
                    freshness: cache::Freshness::Stale,
                    held: None,
                    claimed: false,
                    validation: state,
                },
                Source::Stale,
            )
        }

        fn question_of(answer: &Answer<'static>) -> Question<'static> {
            Question {
                name: answer.records[0].name.clone(),
                qtype: RecordType::A,
                qclass: Class::IN,
            }
        }

        const PLAIN: Asked = Asked {
            dnssec_ok: false,
            checking_disabled: false,
            authentic_data: false,
        };

        /// A stale answer carries the code of its state first, then code 3. Found by review, which
        /// asked for the order with validation on.
        #[test]
        fn a_stale_answer_carries_its_validation_code_first() {
            let service = service();
            let policy = service.policy.load_full();
            let answer = stale_read(ariadne_core::Validation::Insecure(
                ariadne_core::Unsigned::Algorithm,
            ));
            let question = question_of(&answer);
            let (answer, _) = written(answer, Some(&question), PLAIN, &policy);
            let codes: Vec<u16> = answer.extended.iter().map(|e| e.code().value()).collect();
            assert_eq!(codes, [1, 3]);
        }

        /// A stale Secure answer sets AD for a client that asked, as a fresh one does. The stale
        /// window of a Secure set ends at its signatures, so the set is inside them. Found by
        /// review: a rule from before that window still cleared AD.
        #[test]
        fn a_stale_secure_answer_sets_ad() {
            let service = service();
            let policy = service.policy.load_full();
            let answer = stale_read(ariadne_core::Validation::Secure);
            let question = question_of(&answer);
            let asked = Asked {
                authentic_data: true,
                ..PLAIN
            };
            let (answer, authentic) = written(answer, Some(&question), asked, &policy);
            assert!(authentic, "a stale Secure answer cleared AD");
            let codes: Vec<u16> = answer.extended.iter().map(|e| e.code().value()).collect();
            assert_eq!(codes, [3]);
        }

        /// A judged set whose proof holds the NSEC set at `w.example`.
        fn proved_set(state: ariadne_core::Validation) -> resolver::Judged {
            let nsec = RecordSet::new(vec![wildcard_proof()]).expect("a set");
            resolver::Judged {
                owner: Name::from_text("www.example").expect("a name"),
                class: Class::IN,
                rtype: Some(RecordType::A),
                validation: state,
                ttl: None,
                proof: ariadne_core::Evidence::new(vec![nsec], Vec::new()).expect("a proof"),
                spans: None,
                negative: None,
            }
        }

        /// A fresh wildcard answer keeps the proof the chase used, with its signature, and no
        /// other authority record: not an NS record, and not an NSEC record the chase did not
        /// use. An answer from the cache holds its stored proof alone, so it keeps each NSEC
        /// record, and nothing else.
        #[test]
        fn a_judged_answer_keeps_the_proof_the_chase_used() {
            let service = service();
            let policy = service.policy.load_full();
            let secure = ariadne_core::Validation::Secure;
            let unused = Record {
                name: Name::from_text("a.example").unwrap(),
                ..wildcard_proof()
            };
            let authorities = vec![
                Record {
                    name: Name::from_text("example").unwrap(),
                    class: Class::IN,
                    ttl: Ttl::new(300).unwrap(),
                    rdata: RData::Ns(Name::from_text("ns.example").unwrap()),
                },
                wildcard_proof(),
                signature_over("w.example", RecordType::NSEC),
                unused,
                signature_over("a.example", RecordType::NSEC),
            ];
            let dnssec = Asked {
                dnssec_ok: true,
                ..PLAIN
            };
            let mut fresh = judged_answer(
                vec![a_record("www.example")],
                secure,
                vec![proved_set(secure)],
            );
            fresh.authorities = authorities.clone();
            let question = question_of(&fresh);
            let names = |answer: &Answer<'_>| -> Vec<(String, RecordType)> {
                answer
                    .authorities
                    .iter()
                    .map(|record| (record.name.to_string(), record.record_type()))
                    .collect()
            };
            let (answer, authentic) = written(fresh.clone(), Some(&question), dnssec, &policy);
            assert!(authentic, "the proof is judged");
            assert_eq!(
                names(&answer),
                [
                    ("w.example.".to_owned(), RecordType::NSEC),
                    ("w.example.".to_owned(), RecordType::RRSIG),
                ]
            );

            let mut stale = stale_read(secure);
            stale.authorities = authorities;
            let (answer, authentic) = written(stale, Some(&question), dnssec, &policy);
            assert!(authentic, "a stale Secure wildcard answer");
            assert_eq!(
                names(&answer).len(),
                4,
                "the stored proofs, and no NS record"
            );

            // An opt-out answer keeps its proof too, and AD stays clear.
            let opt_out = ariadne_core::Validation::Insecure(ariadne_core::Unsigned::OptOut);
            let mut insecure = judged_answer(
                vec![a_record("www.example")],
                opt_out,
                vec![proved_set(opt_out)],
            );
            insecure.authorities = fresh.authorities;
            let (answer, authentic) = written(insecure, Some(&question), dnssec, &policy);
            assert!(!authentic);
            assert_eq!(names(&answer).len(), 2, "the proof of the opt-out");
        }

        /// A verdict with a set of another `Indeterminate` reason beside the clock is not the
        /// gate's. It keeps the data and code 5, with no text about the clock, for every client.
        /// Found by review.
        #[tokio::test]
        async fn a_verdict_the_gate_did_not_act_on_says_nothing_of_the_clock() {
            use ariadne_core::{Undecided, Validation};
            let (service, _) = unconfirmed_clock().await;
            let policy = service.policy.load_full();
            let mut answer = Answer::authoritative(vec![a_record("www.example")]);
            answer.source = Source::Forwarded;
            answer.authoritative = false;
            let judged = |state| resolver::Judged {
                owner: Name::from_text("www.example").expect("a name"),
                class: Class::IN,
                rtype: Some(RecordType::A),
                validation: state,
                ttl: None,
                proof: ariadne_core::Evidence::default(),
                spans: None,
                negative: None,
            };
            answer.verdict = Some(resolver::Verdict {
                validation: Validation::Indeterminate(Undecided::Clock),
                sets: vec![
                    judged(Validation::Indeterminate(Undecided::Clock)),
                    judged(Validation::Indeterminate(Undecided::Anchor)),
                ],
            });
            let question = question_of(&answer);
            for asked in [
                PLAIN,
                Asked {
                    checking_disabled: true,
                    ..PLAIN
                },
            ] {
                let (answer, _) = written(answer.clone(), Some(&question), asked, &policy);
                assert_eq!(answer.rcode, Rcode::NOERROR, "{asked:?}");
                let codes: Vec<(u16, &str)> = answer
                    .extended
                    .iter()
                    .map(|e| (e.code().value(), e.text()))
                    .collect();
                assert_eq!(codes, [(5, "")], "{asked:?}");
            }
        }

        /// An entry that ends on 2100-01-01T00:00:00Z.
        fn standing(suffix: &str, note: Option<&str>) -> ariadne_core::NegativeAnchor {
            ariadne_core::NegativeAnchor::new(
                Name::from_text(suffix).expect("a name"),
                std::time::UNIX_EPOCH + Duration::from_secs(4_102_444_800),
                note.map(str::to_owned),
                true,
            )
        }

        /// The policy of a route that validates under these entries, with the zone of `zoned`.
        fn under_anchors(entries: Vec<ariadne_core::NegativeAnchor>) -> Arc<Policy> {
            let validator = validating(resolver::TrustAnchors::built_in(
                std::time::SystemTime::now(),
            ));
            validator
                .negative
                .store(Arc::new(ariadne_core::NegativeAnchors::new(entries)));
            let service = DnsService::new().built_with(Settings {
                dnssec: Some(validator),
                zones: zoned(),
                ..settings()
            });
            service.policy.load_full()
        }

        /// A forwarded answer in the state `validation`, with these sets judged, as a cache read
        /// or a resolution gives it.
        fn judged_answer(
            records: Vec<Record<'static>>,
            validation: ariadne_core::Validation,
            sets: Vec<resolver::Judged>,
        ) -> Answer<'static> {
            let mut answer = Answer::authoritative(records);
            answer.source = Source::Forwarded;
            answer.authoritative = false;
            answer.verdict = Some(resolver::Verdict { validation, sets });
            answer
        }

        fn anchor_codes(answer: &Answer<'_>) -> Vec<(String, String)> {
            answer
                .extended
                .iter()
                .filter(|e| e.code() == InfoCode::NEGATIVE_TRUST_ANCHOR)
                .map(|e| (e.text().to_owned(), e.kept().to_owned()))
                .collect()
        }

        /// A cached answer has no resolution, so each name of its alias chain is matched against
        /// the entries that stand. The local alias is never matched, because nothing validated it,
        /// although the entry for `test` covers it. The code goes on NXDOMAIN, and to a client with
        /// CD set. A Secure answer gets none.
        #[test]
        fn a_cached_answer_names_the_anchor_over_its_chain_and_not_a_local_name() {
            let policy = under_anchors(vec![
                standing("test", None),
                standing("example.com", Some("DS at the parent matches no key")),
            ]);
            let records = vec![
                Record {
                    name: Name::from_text("away.example.test").unwrap(),
                    class: Class::IN,
                    ttl: Ttl::new(300).unwrap(),
                    rdata: RData::Cname(Name::from_text("outside.example.com").unwrap()),
                },
                a_record("outside.example.com"),
            ];
            let question = Question {
                name: Name::from_text("away.example.test").unwrap(),
                qtype: RecordType::A,
                qclass: Class::IN,
            };
            let operator = ariadne_core::Validation::Insecure(ariadne_core::Unsigned::Operator);
            let expected = vec![(
                "example.com. until 2100-01-01T00:00:00Z: DS at the parent matches no key"
                    .to_owned(),
                "example.com.".to_owned(),
            )];
            for rcode in [Rcode::NOERROR, Rcode::NXDOMAIN] {
                for asked in [
                    PLAIN,
                    Asked {
                        checking_disabled: true,
                        ..PLAIN
                    },
                ] {
                    let mut answer = judged_answer(records.clone(), operator, Vec::new());
                    answer.rcode = rcode;
                    let (answer, _) = written(answer, Some(&question), asked, &policy);
                    assert_eq!(anchor_codes(&answer), expected, "{rcode:?} {asked:?}");
                }
            }
            let secure = judged_answer(records, ariadne_core::Validation::Secure, Vec::new());
            let (answer, _) = written(secure, Some(&question), PLAIN, &policy);
            assert!(anchor_codes(&answer).is_empty(), "a Secure answer");
        }

        /// The verdict names the entry the resolution passed, as it stood then. The list that
        /// stands now holds the same suffix with a new note and one more entry, and a fresh answer
        /// reads neither. Two sets under one entry name it once. An answer the writer turns into
        /// SERVFAIL names none, nor does one that was not validated.
        #[test]
        fn a_resolution_names_the_anchor_it_passed_once() {
            use ariadne_core::{Fault, Unsigned, Validation};
            let policy = under_anchors(vec![
                standing("example", Some("a note written after the resolution")),
                standing("www.example", None),
            ]);
            let entry = standing("example", None);
            let set =
                |validation, negative: Option<ariadne_core::NegativeAnchor>| resolver::Judged {
                    owner: Name::from_text("www.example").unwrap(),
                    class: Class::IN,
                    rtype: Some(RecordType::A),
                    validation,
                    ttl: None,
                    proof: ariadne_core::Evidence::default(),
                    spans: None,
                    negative,
                };
            let operator = Validation::Insecure(Unsigned::Operator);
            let passed = judged_answer(
                vec![a_record("www.example")],
                operator,
                vec![
                    set(operator, Some(entry.clone())),
                    set(operator, Some(entry.clone())),
                ],
            );
            let question = question_of(&passed);
            let (answer, _) = written(passed.clone(), Some(&question), PLAIN, &policy);
            assert_eq!(
                anchor_codes(&answer),
                [(
                    "example. until 2100-01-01T00:00:00Z".to_owned(),
                    "example.".to_owned()
                )]
            );

            // A later link failed. The client with CD clear gets SERVFAIL and code 6 alone. The
            // client with CD set gets the data, so it learns both.
            let bogus = Validation::Bogus(Fault::Signature);
            let failed = judged_answer(
                vec![a_record("www.example")],
                bogus,
                vec![set(operator, Some(entry.clone())), set(bogus, None)],
            );
            let (answer, _) = written(failed.clone(), Some(&question), PLAIN, &policy);
            assert_eq!(answer.rcode, Rcode::SERVFAIL);
            assert!(anchor_codes(&answer).is_empty());
            let cd = Asked {
                checking_disabled: true,
                ..PLAIN
            };
            let (answer, _) = written(failed, Some(&question), cd, &policy);
            assert_eq!(anchor_codes(&answer).len(), 1);

            let mut refused = passed.clone();
            refused.rcode = Rcode::REFUSED;
            let (answer, _) = written(refused, Some(&question), PLAIN, &policy);
            assert!(anchor_codes(&answer).is_empty(), "a refusal");
            let mut plain = passed;
            plain.verdict = None;
            let (answer, _) = written(plain, Some(&question), PLAIN, &policy);
            assert!(anchor_codes(&answer).is_empty(), "no validation");
        }

        /// The end time is RFC 3339 in UTC, to the second.
        #[test]
        fn the_end_time_reads_as_rfc_3339() {
            let at = |seconds| std::time::UNIX_EPOCH + Duration::from_secs(seconds);
            assert_eq!(moment_text(at(0)), "1970-01-01T00:00:00Z");
            assert_eq!(moment_text(at(951_782_400)), "2000-02-29T00:00:00Z");
            assert_eq!(
                moment_text(at(1_790_877_600) + Duration::from_millis(900)),
                "2026-10-01T18:00:00Z"
            );
            assert_eq!(moment_text(at(253_402_300_799)), "9999-12-31T23:59:59Z");
        }

        /// The codes go out in the fixed order, each once. A code 33 is the same one only where
        /// its text is the same, because each names one negative trust anchor.
        #[test]
        fn the_codes_go_out_in_one_order_each_once() {
            let code = |value| ExtendedError::new(InfoCode::new(value));
            let anchor = |suffix: &'static str| {
                ExtendedError::new(InfoCode::NEGATIVE_TRUST_ANCHOR).with_text(suffix)
            };
            let mut extended = vec![
                code(15),
                code(3).with_text("first"),
                anchor("b.example."),
                code(6),
                anchor("a.example."),
                anchor("b.example."),
                code(3).with_text("second"),
                code(15),
            ];
            in_wire_order(&mut extended);
            let written: Vec<(u16, &str)> = extended
                .iter()
                .map(|error| (error.code().value(), error.text()))
                .collect();
            assert_eq!(
                written,
                [
                    (6, ""),
                    (3, "first"),
                    (33, "b.example."),
                    (33, "a.example."),
                    (15, ""),
                ]
            );
        }

        /// The counter counts each code a client received, by its number, and nothing for a
        /// query with no OPT record.
        #[test]
        fn each_code_sent_is_counted() {
            let tally = super::browsing::Tally::default();
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("a runtime");
            metrics::with_local_recorder(&tally, || {
                runtime.block_on(async {
                    let service = blocking_in(ariadne_core::Blocked::NxDomain, true);
                    let (with, _) = asked_both_ways(&service, ADS, true, "192.0.2.1").await;
                    assert_eq!(codes(&with), [15]);
                    // A refusal holds its code whether or not the query carried OPT.
                    let silent: SocketAddr = "127.0.0.1:1".parse().expect("an address");
                    let service = forwarding_suffixes(
                        zoned(),
                        vec![forward_to("home.lan", silent)],
                        Vec::new(),
                    );
                    let tablet = b"\x06tablet\x04home\x03lan\x00";
                    let (with, _) = asked_both_ways(&service, tablet, false, "192.0.2.1").await;
                    assert_eq!(codes(&with), [20]);
                });
            });
            let of = |code| tally.of(telemetry::EXTENDED_ERRORS, Some(("code", code)));
            assert_eq!(of("15"), 1, "the query with no OPT record counted a code");
            assert_eq!(
                of("20"),
                1,
                "the refusal with no OPT record counted its code"
            );
            assert_eq!(of("4"), 0);
        }

        /// The query log row holds the codes the client received, and none for the same answer
        /// to a query with no OPT record.
        #[tokio::test]
        async fn the_row_holds_the_codes_the_client_received() {
            let dir = tempfile::tempdir().expect("a directory");
            let telemetry = query_log(dir.path());
            let service = blocking_in(ariadne_core::Blocked::NxDomain, true)
                .with_query_log(telemetry.log.clone());
            let (with, _) = asked_both_ways(&service, ADS, true, "192.0.2.1").await;
            assert_eq!(codes(&with), [15]);
            let rows = wait_for_rows(&telemetry.store, 2);
            // Newest first: the query with OPT went second.
            assert_eq!(rows[0].extended_errors, Some(vec![15]));
            assert_eq!(
                rows[1].extended_errors,
                Some(Vec::new()),
                "the query with no OPT record logged a code it never received"
            );
        }

        /// The codes received are the codes of the answer, unless the response has no OPT record
        /// or the writer dropped every code. A test through `handle` would need an answer sized to
        /// the byte, so the rule is held here, where `handle` reads it.
        #[test]
        fn the_codes_received_follow_the_writer() {
            let extended = [
                ExtendedError::new(InfoCode::STALE_ANSWER),
                ExtendedError::new(InfoCode::BLOCKED).with_text("ours"),
            ];
            assert_eq!(
                codes_received(&extended, true, dns_proto::Kept::Whole),
                [3, 15]
            );
            assert_eq!(
                codes_received(&extended, true, dns_proto::Kept::Codes),
                [3, 15]
            );
            assert!(codes_received(&extended, true, dns_proto::Kept::Nothing).is_empty());
            assert!(codes_received(&extended, false, dns_proto::Kept::Whole).is_empty());
            assert!(codes_received(&[], true, dns_proto::Kept::Whole).is_empty());
        }

        /// An upstream that answers every name with an address and code 6, where the query
        /// carries an OPT record. It counts the replies that carried the code.
        async fn coding_upstream() -> (Upstream, Arc<AtomicUsize>) {
            let socket = tokio::net::UdpSocket::bind(("127.0.0.1", 0))
                .await
                .expect("a socket");
            let local = socket.local_addr().expect("an address");
            let coded = Arc::new(AtomicUsize::new(0));
            let counted = Arc::clone(&coded);
            tokio::spawn(async move {
                let mut buffer = vec![0u8; 4096];
                while let Ok((len, from)) = socket.recv_from(&mut buffer).await {
                    let query = Message::parse(&buffer[..len]).expect("a query");
                    let mut reply = Message::response_to(&query, 1232).into_owned();
                    reply.answers.push(Record::new(
                        query.questions[0].name.clone().into_owned(),
                        Class::IN,
                        Ttl::new(300).expect("a lifetime"),
                        RData::A([192, 0, 2, 7].into()),
                    ));
                    if let Some(edns) = reply.edns.take() {
                        counted.fetch_add(1, Ordering::SeqCst);
                        reply.edns = Some(
                            edns.with_extended_errors(&[ExtendedError::new(
                                InfoCode::DNSSEC_BOGUS,
                            )
                            .with_text("from the upstream")]),
                        );
                    }
                    let mut out = Vec::new();
                    reply.write(&mut out).expect("a reply");
                    let _ = socket.send_to(&out, from).await;
                }
            });
            (Upstream::udp([local]), coded)
        }

        /// An upstream's Extended DNS Error never reaches the client, in the forwarding mode and
        /// in the recursive mode. The answer is built from records alone, and the option comes
        /// from this server. A code passed on would say something of an answer this server did
        /// not judge.
        #[tokio::test]
        async fn an_upstream_code_never_reaches_the_client() {
            // The query with OPT goes first, so that it reaches the upstream and not the cache.
            let (upstream, coded) = coding_upstream().await;
            let service = service().with_upstreams(vec![upstream]);
            let www = b"\x03www\x07example\x03com\x00";
            let with = answer_as(
                &service,
                &query_with_edns(www, RecordType::A, 1232),
                "192.0.2.1",
            )
            .await;
            assert_eq!(with.rcode(), Rcode::NOERROR);
            assert!(!with.answers.is_empty());
            assert_eq!(
                coded.load(Ordering::SeqCst),
                1,
                "the upstream sent no code, so the test proves nothing"
            );
            assert!(
                codes(&with).is_empty(),
                "the upstream's code reached the client"
            );

            let (root, _, coded) = super::recursing::coding_root().await;
            let service = super::recursing::recursing(root);
            let www = b"\x03www\x07example\x04test\x00";
            let with = answer_as(
                &service,
                &query_with_edns(www, RecordType::A, 1232),
                "192.0.2.10",
            )
            .await;
            assert_eq!(with.rcode(), Rcode::NOERROR);
            assert!(!with.answers.is_empty());
            assert!(
                coded.load(Ordering::SeqCst) >= 1,
                "the root sent no code, so the test proves nothing"
            );
            assert!(
                codes(&with).is_empty(),
                "the root's code reached the client"
            );
        }
    }

    /// The probe of a negative trust anchor (`07-dnssec-validation/04-trust-anchors.md`).
    mod probe {
        use super::*;

        /// A signed root and a signed `example` behind one upstream, with the SOA set of `example`
        /// as `soa` gives it. The service forwards there and validates.
        async fn probed(
            soa: impl FnOnce(&resolver::testing::Signed) -> Vec<Record<'static>>,
        ) -> (Upstream, Arc<resolver::Validator>) {
            let root = resolver::testing::Signed::around_now(".");
            let example = resolver::testing::Signed::around_now("example");
            let mut table = std::collections::HashMap::new();
            table.insert((".".to_string(), RecordType::DNSKEY), root.key_set());
            table.insert(
                ("example.".to_string(), RecordType::DS),
                root.sign(vec![example.ds()]),
            );
            table.insert(
                ("example.".to_string(), RecordType::DNSKEY),
                example.key_set(),
            );
            table.insert(("example.".to_string(), RecordType::SOA), soa(&example));
            let (upstream, _) = scripted_upstream(table).await;
            (upstream, validating(root.anchor()))
        }

        fn soa() -> Record<'static> {
            Record::new(
                Name::from_text("example").unwrap(),
                Class::IN,
                Ttl::new(300).unwrap(),
                RData::Soa(dns_proto::Soa {
                    mname: Name::from_text("ns.example").unwrap(),
                    rname: Name::from_text("admin.example").unwrap(),
                    serial: 1,
                    refresh: 1,
                    retry: 1,
                    expire: 1,
                    minimum: 300,
                }),
            )
        }

        fn signed(example: &resolver::testing::Signed) -> Vec<Record<'static>> {
            example.sign(vec![soa()])
        }

        /// A signed SOA set whose record the signature does not cover.
        fn tampered(example: &resolver::testing::Signed) -> Vec<Record<'static>> {
            let mut signed = example.sign(vec![soa()]);
            if let RData::Soa(soa) = &mut signed[0].rdata {
                soa.serial = 2;
            }
            signed
        }

        fn service(upstream: Upstream, validator: Arc<resolver::Validator>) -> DnsService {
            DnsService::new().built_with(Settings {
                forwarding: Forwarding::to(vec![upstream]),
                dnssec: Some(validator),
                ..settings()
            })
        }

        fn example() -> Name<'static> {
            Name::from_text("example").unwrap()
        }

        /// A chain that validates again is Fixed, and a broken one is Broken.
        #[tokio::test]
        async fn a_probe_reads_the_state_of_the_chain() {
            let (upstream, validator) = probed(signed).await;
            assert_eq!(
                service(upstream, validator).probe(&example()).await,
                Probed::Fixed
            );
            let (upstream, validator) = probed(tampered).await;
            assert_eq!(
                service(upstream, validator).probe(&example()).await,
                Probed::Broken
            );
        }

        /// The entry the probe asks about does not decide it. Under an entry for `example`, a
        /// broken chain is still Broken, and the list stays as it was.
        #[tokio::test]
        async fn a_probe_ignores_the_negative_anchors() {
            let (upstream, validator) = probed(tampered).await;
            let entries = Arc::new(ariadne_core::NegativeAnchors::new(vec![
                ariadne_core::NegativeAnchor::new(
                    example(),
                    std::time::SystemTime::now() + Duration::from_secs(3_600),
                    None,
                    true,
                ),
            ]));
            validator.negative.store(Arc::clone(&entries));
            let service = service(upstream, Arc::clone(&validator));
            assert_eq!(service.probe(&example()).await, Probed::Broken);
            assert_eq!(*validator.negative.load_full(), *entries);
        }

        /// A Bogus link that an earlier probe stored does not decide the next one. The probe drops
        /// the links at and below the suffix first.
        #[tokio::test]
        async fn a_probe_does_not_read_the_failure_of_the_last_one() {
            let root = resolver::testing::Signed::around_now(".");
            let example_zone = resolver::testing::Signed::around_now("example");
            let broken = Arc::new(std::sync::atomic::AtomicBool::new(true));
            let upstream = {
                let broken = Arc::clone(&broken);
                let socket = tokio::net::UdpSocket::bind(("127.0.0.1", 0)).await.unwrap();
                let local = socket.local_addr().unwrap();
                let keys = root.key_set();
                let ds = root.sign(vec![example_zone.ds()]);
                let wrong = resolver::testing::Signed::around_now("example").key_set();
                let right = example_zone.key_set();
                let soa = signed(&example_zone);
                tokio::spawn(async move {
                    let mut buffer = vec![0u8; 4096];
                    while let Ok((len, from)) = socket.recv_from(&mut buffer).await {
                        let query = Message::parse(&buffer[..len]).unwrap();
                        let question = &query.questions[0];
                        let name = question.name.to_string().to_lowercase();
                        let mut reply = Message::response_to(&query, 1232).into_owned();
                        reply.answers = match (name.as_str(), question.qtype) {
                            (".", RecordType::DNSKEY) => keys.clone(),
                            ("example.", RecordType::DS) => ds.clone(),
                            // Keys that the DS matches none of, until the test repairs them.
                            ("example.", RecordType::DNSKEY) if broken.load(Ordering::SeqCst) => {
                                wrong.clone()
                            }
                            ("example.", RecordType::DNSKEY) => right.clone(),
                            ("example.", RecordType::SOA) => soa.clone(),
                            _ => Vec::new(),
                        };
                        let mut out = Vec::new();
                        reply.write(&mut out).unwrap();
                        let _ = socket.send_to(&out, from).await;
                    }
                });
                Upstream::udp([local])
            };
            let service = service(upstream, validating(root.anchor()));
            assert_eq!(service.probe(&example()).await, Probed::Broken);
            broken.store(false, Ordering::SeqCst);
            assert_eq!(service.probe(&example()).await, Probed::Fixed);
        }

        /// Under a forward with `dnssec = "insecure"`, the probe validates with the validator of
        /// the ordinary route. An entry below such a forward lifts on a proof, never on the policy.
        #[tokio::test]
        async fn an_insecure_forward_is_probed_with_the_ordinary_validator() {
            let (upstream, validator) = probed(tampered).await;
            let socket = upstream.addresses[0].socket;
            let service = DnsService::new().built_with(Settings {
                forwarding: Forwarding::to(vec![upstream]),
                forwards: ariadne_core::Forwards::of(vec![ariadne_core::Forward::new(
                    example(),
                    socket,
                    Vec::new(),
                    ariadne_core::Dnssec::Insecure { note: None },
                    true,
                )]),
                dnssec: Some(validator),
                ..settings()
            });
            assert_eq!(service.probe(&example()).await, Probed::Broken);
        }

        /// With no validator on the route, nothing is asked.
        #[tokio::test]
        async fn a_route_that_does_not_validate_is_skipped() {
            let (upstream, _) = probed(signed).await;
            let service = DnsService::new().built_with(Settings {
                forwarding: Forwarding::to(vec![upstream]),
                ..settings()
            });
            assert_eq!(service.probe(&example()).await, Probed::Skipped);
        }

        /// Each probe is counted once, under the word of its outcome. An upstream that gives no
        /// reply is `failed`, and a service with no upstream is `skipped`.
        #[test]
        fn each_outcome_is_counted_under_its_word() {
            let tally = super::browsing::Tally::default();
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("a runtime");
            metrics::with_local_recorder(&tally, || {
                runtime.block_on(async {
                    let (upstream, validator) = probed(signed).await;
                    let fixed = service(upstream, validator).probe(&example()).await;
                    assert_eq!(fixed, Probed::Fixed);
                    let (upstream, validator) = probed(tampered).await;
                    let broken = service(upstream, validator).probe(&example()).await;
                    assert_eq!(broken, Probed::Broken);
                    // Nothing listens there. The client carries a short timeout, or the probe
                    // waits the default on a host that drops the reply that the port is closed.
                    let silent = Upstream::udp(["127.0.0.1:1".parse().expect("an address")]);
                    let (_, validator) = probed(signed).await;
                    let failed = DnsService::new()
                        .built_with(Settings {
                            forwarding: Forwarding {
                                resolution: Resolution::new(
                                    resolver::UpstreamClient::new()
                                        .with_timeout(Duration::from_millis(100)),
                                    resolver::RetryPolicy {
                                        deadline: Duration::from_millis(300),
                                        max_retries: 0,
                                        ..resolver::RetryPolicy::default()
                                    },
                                ),
                                ..Forwarding::to(vec![silent])
                            },
                            dnssec: Some(validator),
                            ..settings()
                        })
                        .probe(&example())
                        .await;
                    assert_eq!(failed, Probed::Failed);
                    assert_eq!(DnsService::new().probe(&example()).await, Probed::Skipped);
                });
            });
            for word in ["fixed", "broken", "failed", "skipped"] {
                let count = tally.of(telemetry::NTA_PROBES, Some(("outcome", word)));
                assert_eq!(count, 1, "{word}");
            }
        }

        /// One Bogus reply keeps the entry, whatever the others say. An Indeterminate reply keeps
        /// it too, and so does no reply at all. A server with no reply beside one that validates
        /// does not keep it. No state at all means that nothing was asked.
        #[test]
        fn the_outcome_needs_every_reply() {
            use ariadne_core::{Fault, Undecided, Unsigned, Validation};
            let bogus = Some(Validation::Bogus(Fault::RrsigsMissing));
            let insecure = Some(Validation::Insecure(Unsigned::Proved));
            let secure = Some(Validation::Secure);
            let undecided = Some(Validation::Indeterminate(Undecided::Clock));
            assert_eq!(Probed::of(&[secure, insecure]), Probed::Fixed);
            assert_eq!(Probed::of(&[secure, bogus]), Probed::Broken);
            assert_eq!(Probed::of(&[None, bogus]), Probed::Broken);
            assert_eq!(Probed::of(&[secure, None]), Probed::Fixed);
            assert_eq!(Probed::of(&[None, None]), Probed::Failed);
            assert_eq!(Probed::of(&[secure, undecided]), Probed::Failed);
            assert_eq!(Probed::of(&[]), Probed::Skipped);
        }
    }
}
