//! `server.toml`: how this server resolves.
//!
//! Shared. In a cluster every node runs the same copy of this file, because
//! nothing in it is about one machine.
//!
//! The numbers here are the ones phase 02 left as constants. Each was chosen
//! with a reason written next to it, and each is now a value an operator can
//! disagree with.

use std::net::IpAddr;
use std::path::Path;
use std::time::{Duration, SystemTime};

use crate::check;
use crate::error::ConfigError;
use crate::raw;
use crate::rules::{Limit, Rule, between, between_u64};

/// The name of this file inside the config root.
pub const FILE: &str = "server.toml";

/// How this server resolves, with every value checked.
///
/// The fields are private and the accessors return what is inside. `validate`
/// is the only way to make one, so a value of this type has been through every
/// check: `06-rust-style.md` asks for invariants enforced at construction, and a
/// public field is a way around them. That matters most for the pairs, because
/// a `minimum_ttl` written over a valid value can leave a floor above its
/// ceiling, and nothing downstream checks again.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Server {
    resolving: Resolving,
    /// `None` for the list built into the server, which the resolver owns.
    root_hints: Option<Vec<IpAddr>>,
    minimization: Minimization,
    case_randomization: bool,
    dnssec_validation: bool,
    dnssec_sha1: Sha1,
    aggressive_nsec: bool,
    lame_interval: Duration,
    hedge: bool,
    recursion_parallel: RecursionParallel,
    rate_queries_per_minute: u32,
    /// `None` where the file names none: UDP then takes `rate_queries_per_minute`, and a change of
    /// that setting reaches it.
    rate_udp_queries_per_minute: Option<u32>,
    rate_resolutions_per_minute: u32,
    rate_resolutions_in_flight: u16,
    rate_connections: u16,
    rate_window_minutes: u8,
    rate_prefix: RatePrefix,
    edns_answer_payload: u16,
    edns_upstream_payload: u16,
    ecs_send: Option<tadoru_core::SendBits>,
    ecs_accept: bool,
    ecs_exclude: Vec<dns_proto::Name<'static>>,
    ecs_network: tadoru_core::DeclaredNetwork,
    max_concurrent_resolutions: u32,
    ipv6: Ipv6,
    delegation_bytes: usize,
    resolution_deadline: Duration,
    upstream_timeout: Duration,
    max_retries: usize,
    /// `None` where the file names none: a forwarder then waits `upstream_timeout`, and a change of
    /// that setting reaches it.
    forwarder_timeout: Option<Duration>,
    /// `None` where the file names none: a forwarder then takes `max_retries`.
    forwarder_retries: Option<usize>,
    forwarder_concurrency: Concurrency,
    latency_alpha: u32,
    cache_bytes: usize,
    minimum_ttl: u32,
    maximum_ttl: u32,
    failure_ttl: u32,
    denial_without_soa_ttl: u32,
    stale_ttl: u32,
    stale_answer_ttl: u32,
    stale_reset_ttl: u32,
    stale_max_wait_ms: u32,
    prefetch_trigger_percent: u32,
    prefetch_minimum_ttl: u32,
    rebinding: tadoru_core::Rebinding,
    local_zones: zone::Served,
    forwards: tadoru_core::Forwards,
    negative_anchors: tadoru_core::NegativeAnchors,
    store_names: bool,
    store_clients: bool,
    retention_days: u32,
    retention_mib: u32,
    stats_retention_days: u32,
    zone_defaults: crate::zone_defaults::ZoneDefaults,
}

/// How a question no zone and no `[[forward]]` covers is answered.
///
/// One value for the setting and the list together, so "recurse, and here are forwarders" is not a
/// state anything downstream can meet. The reader refuses that file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Resolving {
    /// Hand the question to these. Empty means nothing is forwarded, and the server answers only
    /// from its own data.
    Forward(Vec<tadoru_core::Forwarder>),
    /// Walk from the root.
    Recurse,
}

/// How much of a name the recursive mode tells each server on the way down (RFC 9156).
///
/// The resolver's own type holds the schedule. This one is the setting, because `config` does not
/// depend on the resolver. See `docs/05-recursive-resolver/03-qname-minimization.md`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Minimization {
    /// Shorten, and ask the whole name once where a server denies a name in the middle of a chain.
    #[default]
    Relaxed,
    /// Shorten, and never fall back.
    Strict,
    /// Send the whole name.
    Off,
}

/// How many forwarders one question asks at once: `forwarder_concurrency`, 1 or 2.
///
/// The pipeline's own type runs the race. This one is the setting, because `config` does not
/// depend on the pipeline. See `docs/11-console-parity/05-resolver-and-forwarders.md`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Concurrency {
    /// One forwarder at a time, as before.
    #[default]
    One,
    /// Two forwarders at once for a question that a client waits for, and the first answer that
    /// passes.
    Two,
}

impl Concurrency {
    /// The number the file writes.
    pub fn count(self) -> u32 {
        match self {
            Self::One => 1,
            Self::Two => 2,
        }
    }
}

/// How many addresses of a zone the walk asks at once at its first exchange with the zone:
/// `recursion_parallel`, 1 to 3.
///
/// The resolver's own type runs the group. This one is the setting, because `config` does not
/// depend on the resolver. See "Parallel queries of the walk" in
/// `docs/11-console-parity/05-resolver-and-forwarders.md`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum RecursionParallel {
    /// One address, with the hedge, as before.
    #[default]
    One,
    Two,
    Three,
}

impl RecursionParallel {
    /// The number the file writes.
    pub fn count(self) -> u32 {
        match self {
            Self::One => 1,
            Self::Two => 2,
            Self::Three => 3,
        }
    }
}

/// Which address family the recursive mode reaches a name server over.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ipv6 {
    /// Both families, and a race of the two for a server not yet measured.
    Enabled,
    /// IPv4 alone.
    Disabled,
    /// Both, with IPv6 first for a server not yet measured.
    Preferred,
}

impl Ipv6 {
    /// The spelling the file uses.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Enabled => "enabled",
            Self::Disabled => "disabled",
            Self::Preferred => "preferred",
        }
    }
}

/// What a signature of DNSSEC algorithm 5 or 7, RSA with SHA-1, proves (RFC 9905).
///
/// The resolver's own type holds the rule, and this one is the setting, for the reason
/// [`Minimization`] gives. See `docs/07-dnssec-validation/02-signature-validation.md`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Sha1 {
    /// The two algorithms are unsupported, so a zone signed only with them is insecure.
    #[default]
    Insecure,
    /// Validate them as the other algorithms are validated.
    Validate,
}

impl Sha1 {
    /// The word the file spells it with, which is one of the words of `[[forward]] dnssec`.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Insecure => "insecure",
            Self::Validate => "validate",
        }
    }
}

impl Minimization {
    /// The word the file spells it with.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Relaxed => "relaxed",
            Self::Strict => "strict",
            Self::Off => "off",
        }
    }
}

impl Server {
    /// Whether each outgoing query writes its name in a random case (draft-vixie-dnsext-dns0x20).
    pub fn case_randomization(&self) -> bool {
        self.case_randomization
    }

    /// Whether an answer is checked against the DNSSEC signatures of its zone.
    /// It moves the cache generation, because an
    /// answer stored under one of the two is not an answer under the other.
    pub fn dnssec_validation(&self) -> bool {
        self.dnssec_validation
    }

    /// What a zone signed with SHA-1 proves. It moves the cache generation, for the
    /// reason `dnssec_validation` gives.
    pub fn dnssec_sha1(&self) -> Sha1 {
        self.dnssec_sha1
    }

    /// Whether proven denials answer the other names they cover (RFC 8198,
    /// `07-dnssec-validation/03-denial-of-existence.md`). It moves no cache generation, because
    /// no answer in the cache depends on it.
    pub fn aggressive_nsec(&self) -> bool {
        self.aggressive_nsec
    }

    /// How long the recursive mode leaves a lame name server alone for the zone it failed
    /// (RFC 4697 section 2.2.1).
    pub fn lame_interval(&self) -> Duration {
        self.lame_interval
    }

    /// How many queries one client address can send in a minute, where zero turns the limit off.
    pub fn rate_queries_per_minute(&self) -> u32 {
        self.rate_queries_per_minute
    }

    /// How many queries over plain UDP one client address can send in a minute, on the same count
    /// as `rate_queries_per_minute`, where zero turns this bar off:
    /// `rate_udp_queries_per_minute`, or `rate_queries_per_minute` where the file names none.
    pub fn rate_udp_queries_per_minute(&self) -> u32 {
        self.rate_udp_queries_per_minute
            .unwrap_or(self.rate_queries_per_minute)
    }

    /// How many resolutions one client address can start in a minute, where zero is off.
    pub fn rate_resolutions_per_minute(&self) -> u32 {
        self.rate_resolutions_per_minute
    }

    /// How many resolutions one client address can have running at once, where zero is off.
    pub fn rate_resolutions_in_flight(&self) -> u16 {
        self.rate_resolutions_in_flight
    }

    /// How many TCP connections one client address can hold open at once, where zero is off.
    pub fn rate_connections(&self) -> u16 {
        self.rate_connections
    }

    /// How many minutes one count of a client runs over, from 1 to 60. Each limit of a minute
    /// counts that many times over it.
    pub fn rate_window_minutes(&self) -> u8 {
        self.rate_window_minutes
    }

    /// The two prefix lengths that group the clients of the rate limits.
    pub fn rate_prefix(&self) -> RatePrefix {
        self.rate_prefix
    }

    /// The largest answer over UDP that this server sends to a client, and the size that the OPT
    /// record of each answer offers (RFC 6891 section 6.2.5,
    /// `11-console-parity/06-transport-settings.md`).
    pub fn edns_answer_payload(&self) -> u16 {
        self.edns_answer_payload
    }

    /// The size that this server offers in the OPT record of each query that it sends: to a
    /// forwarder, and to each server of the walk (RFC 6891 section 6.2.3,
    /// `11-console-parity/06-transport-settings.md`).
    pub fn edns_upstream_payload(&self) -> u16 {
        self.edns_upstream_payload
    }

    /// The bits of a client's address queries carry, or `None` where no option is sent.
    pub fn ecs_send(&self) -> Option<tadoru_core::SendBits> {
        self.ecs_send
    }

    /// Whether an EDNS Client Subnet option from a trusted sender is honoured.
    pub fn ecs_accept(&self) -> bool {
        self.ecs_accept
    }

    /// Zones whose servers never hear part of a client's address, beside the ones this build
    /// knows.
    pub fn ecs_exclude(&self) -> &[dns_proto::Name<'static>] {
        &self.ecs_exclude
    }

    /// The networks that a query of the walk carries in place of the address of a client that
    /// sent no option, at most one of each family.
    pub fn ecs_network(&self) -> tadoru_core::DeclaredNetwork {
        self.ecs_network
    }

    /// How many resolutions this server runs at once.
    pub fn max_concurrent_resolutions(&self) -> u32 {
        self.max_concurrent_resolutions
    }

    /// Which address family the recursive mode reaches a name server over.
    pub fn ipv6(&self) -> Ipv6 {
        self.ipv6
    }

    /// Whether the recursive mode asks a second name server where the first is slow.
    pub fn hedge(&self) -> bool {
        self.hedge
    }

    /// How many addresses of a zone the walk asks at once at its first exchange with the zone:
    /// `recursion_parallel`. Background work, such as a prefetch, walks as with one whatever this
    /// says.
    pub fn recursion_parallel(&self) -> RecursionParallel {
        self.recursion_parallel
    }

    /// How much of a name the recursive mode tells each server.
    pub fn minimization(&self) -> Minimization {
        self.minimization
    }

    /// Where to send a question this server cannot answer itself. Empty means
    /// it forwards nothing and answers only from its own data, and it is empty in the recursive
    /// mode.
    pub fn forwarders(&self) -> &[tadoru_core::Forwarder] {
        match &self.resolving {
            Resolving::Forward(forwarders) => forwarders,
            Resolving::Recurse => &[],
        }
    }

    /// Whether this server forwards or walks.
    pub fn resolving(&self) -> &Resolving {
        &self.resolving
    }

    /// The addresses priming asks, or `None` for the list built into the server.
    pub fn root_hints(&self) -> Option<&[IpAddr]> {
        self.root_hints.as_deref()
    }

    /// How much memory the store of zone cuts accounts for.
    pub fn delegation_bytes(&self) -> usize {
        self.delegation_bytes
    }

    /// How long one resolution takes at most, across every attempt and every
    /// upstream.
    pub fn resolution_deadline(&self) -> Duration {
        self.resolution_deadline
    }

    /// How long to wait for one upstream before trying somewhere else. The walk of the recursive
    /// mode waits this long for each name server, and so does a forwarder where the file names no
    /// `forwarder_timeout_ms`.
    pub fn upstream_timeout(&self) -> Duration {
        self.upstream_timeout
    }

    /// How many times to try again after the first attempt fails, for a forwarder where the file
    /// names no `forwarder_retries`. Every configured upstream is tried at least once whatever this
    /// says.
    pub fn max_retries(&self) -> usize {
        self.max_retries
    }

    /// How long to wait for one forwarder before trying the next: `forwarder_timeout_ms`, or
    /// `upstream_timeout_ms` where the file names none. An entry of `forwarders` and of the `to`
    /// of a `[[forward]]` alike.
    pub fn forwarder_timeout(&self) -> Duration {
        self.forwarder_timeout.unwrap_or(self.upstream_timeout)
    }

    /// How many times to try a forwarder again after the first attempt fails: `forwarder_retries`,
    /// or `max_retries` where the file names none. Every forwarder of a route is still tried at
    /// least once whatever this says.
    pub fn forwarder_retries(&self) -> usize {
        self.forwarder_retries.unwrap_or(self.max_retries)
    }

    /// How many forwarders a question that a client waits for asks at once:
    /// `forwarder_concurrency`. Background work, such as a prefetch, asks one at a time whatever
    /// this says.
    pub fn forwarder_concurrency(&self) -> Concurrency {
        self.forwarder_concurrency
    }

    /// How far one measurement moves an upstream's average round-trip time, in
    /// hundredths.
    pub fn latency_alpha(&self) -> u32 {
        self.latency_alpha
    }

    /// How much memory the cache accounts for.
    pub fn cache_bytes(&self) -> usize {
        self.cache_bytes
    }

    /// The shortest time to live an answer is stored with. Zero means the zone
    /// decides, which is the default: a floor is this server overruling the
    /// zone, and an operator who wants that asks for it.
    pub fn minimum_ttl(&self) -> u32 {
        self.minimum_ttl
    }

    /// The longest, which bounds how stale an entry can be after the zone
    /// changes its mind.
    pub fn maximum_ttl(&self) -> u32 {
        self.maximum_ttl
    }

    /// How long a resolution failure is remembered, so an upstream outage does
    /// not become a flood this server aims at itself.
    pub fn failure_ttl(&self) -> u32 {
        self.failure_ttl
    }

    /// How long a denial with no SOA, a bare denial, is kept, in seconds. Zero keeps none, as RFC
    /// 2308 section 5 advises. The cache keeps one for the smaller of this and `maximum_ttl`, and
    /// no longer than its proof.
    pub fn denial_without_soa_ttl(&self) -> u32 {
        self.denial_without_soa_ttl
    }

    /// How long past its time to live an answer is kept for serve-stale, in seconds. Zero is off.
    pub fn stale_ttl(&self) -> u32 {
        self.stale_ttl
    }

    /// The time to live a stale answer goes out with, in seconds. Never zero.
    pub fn stale_answer_ttl(&self) -> u32 {
        self.stale_answer_ttl
    }

    /// How long a failed refresh with stale data behind it is remembered, in seconds.
    pub fn stale_reset_ttl(&self) -> u32 {
        self.stale_reset_ttl
    }

    /// When a hit refreshes a cached answer before it expires, or `None` where prefetch is off.
    pub fn prefetch(&self) -> Option<tadoru_core::Prefetch> {
        let percent = u8::try_from(self.prefetch_trigger_percent).unwrap_or(u8::MAX);
        let minimum = dns_proto::Ttl::new(self.prefetch_minimum_ttl)?;
        tadoru_core::Prefetch::new(percent, minimum)
    }

    /// How long a query with stale data behind it waits for a refresh.
    pub fn stale_max_wait(&self) -> Duration {
        Duration::from_millis(u64::from(self.stale_max_wait_ms))
    }

    /// Whether an answer from outside may point at a private address, and which names may.
    pub fn rebinding(&self) -> &tadoru_core::Rebinding {
        &self.rebinding
    }

    /// Whether this server answers the reverse zones of RFC 6303 itself. The three names of
    /// RFC 6761 are answered here whatever this is.
    pub fn local_zones(&self) -> zone::Served {
        self.local_zones
    }

    /// The suffixes that go to a resolver the operator chose. Empty means every name this server
    /// does not hold goes to `forwarders`.
    pub fn forwards(&self) -> &tadoru_core::Forwards {
        &self.forwards
    }

    /// The suffixes the operator took out of validation until a time, in the order of the file.
    /// Every entry is here, including one past its `until`. Which of them act is a question of the
    /// clock, and the file read does not ask it.
    pub fn negative_anchors(&self) -> &tadoru_core::NegativeAnchors {
        &self.negative_anchors
    }

    /// Whether the query log stores the name that was asked for, the upstream that answered, and
    /// the path of the answer.
    pub fn store_names(&self) -> bool {
        self.store_names
    }

    /// Whether the query log stores who asked: the address, and the client name.
    pub fn store_clients(&self) -> bool {
        self.store_clients
    }

    /// The values a zone gets where nobody wrote one (`[zones]`).
    pub fn zone_defaults(&self) -> &crate::zone_defaults::ZoneDefaults {
        &self.zone_defaults
    }

    /// How long a query log row is kept.
    pub fn retention_days(&self) -> u32 {
        self.retention_days
    }

    /// The most room that the query log and its statistics take, in MiB.
    pub fn retention_mib(&self) -> u32 {
        self.retention_mib
    }

    /// How long the hourly counts are kept.
    pub fn stats_retention_days(&self) -> u32 {
        self.stats_retention_days
    }

    /// Milliseconds a resolution can be given. Below 100 nothing finishes, and
    /// above 10000 every client has given up first.
    const DEADLINE_MS: (u64, u64) = (100, 10_000);
    /// RFC 9520 section 3.1 wants a bound per server. Ten is past any use.
    const RETRIES: (u32, u32) = (0, 10);
    /// Forwarders asked at once. A third doubles the queries again and seldom wins.
    const CONCURRENCY: (u32, u32) = (1, 2);
    /// Addresses of a zone asked at once by the walk. Three is the bound of ADR-341 point 3.
    const PARALLEL: (u32, u32) = (1, 3);
    /// Hundredths. Zero would freeze every average at its first sample.
    const ALPHA: (u32, u32) = (1, 100);
    /// One shard's worth. The cache enforces its own per-shard floor, and the
    /// shard count comes from the machine, so this refuses only the values that
    /// never reach that check.
    const LEAST_CACHE_BYTES: u64 = 32_768;
    /// One shard of the store of zone cuts, which holds eight of the largest delegation that store
    /// takes. The store enforces the same floor per shard (`Delegations::MIN_SHARD_BYTES`).
    const LEAST_DELEGATION_BYTES: u64 = 524_288;
    /// How many root hints the file may carry. The published list is 26 addresses, and an operator's
    /// own root has a few.
    pub const MAX_ROOT_HINTS: usize = 64;
    /// A day. A floor longer than this is not a cache, it is a zone.
    const MINIMUM_TTL: (u32, u32) = (0, 86_400);
    /// A minute to a week, which is what a ceiling is worth bounding to.
    const MAXIMUM_TTL: (u32, u32) = (60, 604_800);
    /// RFC 9520 section 3.2 allows one second to five minutes.
    const FAILURE_TTL: (u32, u32) = (1, 300);
    /// Zero keeps none. Five minutes bounds what one copy of a bare denial adds, which ADR-341 point 5
    /// sets.
    const DENIAL_WITHOUT_SOA_TTL: (u32, u32) = (0, 300);
    /// Seven days is the longest RFC 8767 section 6 names, and zero is off.
    const STALE_TTL: (u32, u32) = (0, 604_800);
    /// RFC 8767 section 4 forbids zero, and five minutes is past any reason to go longer.
    const STALE_ANSWER_TTL: (u32, u32) = (1, 300);
    /// The range `failure_ttl` has, from RFC 9520 section 3.2.
    const STALE_RESET_TTL: (u32, u32) = (1, 300);
    /// Milliseconds. Past 1.8 seconds a stub resolver gives up, which is where RFC 8767 section 5
    /// puts the default.
    const STALE_MAX_WAIT: (u32, u32) = (0, 1_800);
    /// Percent. Past half, a name is refreshed more often than it expires.
    const PREFETCH_TRIGGER: (u32, u32) = (0, 50);
    /// Seconds. A day at the top, which is the default `maximum_ttl`.
    const PREFETCH_MINIMUM_TTL: (u32, u32) = (1, 86_400);
    /// Minutes. RFC 4697 section 2.2.1 recommends at least thirty, so a value below it is refused
    /// rather than raised. A day at the top, because a lame server that was fixed is otherwise
    /// left alone long after it answers.
    const LAME_INTERVAL: (u32, u32) = (30, 1440);
    /// Queries a minute. Zero turns the limit off. A million is a query every 60 microseconds
    /// from one address, past which a number is a typo rather than a limit.
    const RATE_QUERIES: (u32, u32) = (0, 1_000_000);
    /// Resolutions a minute. A tenth of the query ceiling, because each one costs a forward or a
    /// walk.
    const RATE_RESOLUTIONS: (u32, u32) = (0, 100_000);
    /// Resolutions at once. The TCP listener holds a thousand connections, and one client with a
    /// thousand walks running is the whole server.
    const RATE_IN_FLIGHT: (u32, u32) = (0, 1000);
    /// Connections open at once. The TCP listener holds a thousand, which is the most one
    /// client can fill.
    const RATE_CONNECTIONS: (u32, u32) = (0, 1000);
    /// Minutes of the window of the rate limits. At least one, and at most an hour, which keeps
    /// the entry of a client at or over half of a limit from eviction for that long.
    const RATE_WINDOW: (u32, u32) = (1, 60);
    /// Bytes of an EDNS payload size. 512 is the floor of RFC 6891 section 6.2.5, and 4096 is the
    /// largest datagram that a socket of this server reads.
    const EDNS_PAYLOAD: (u32, u32) = (512, 4096);
    /// Resolutions at once. At least one, or nothing resolves, and at most the 1024 query sockets
    /// this server holds.
    const MAX_RESOLUTIONS: (u32, u32) = (1, 1024);

    /// How many names `rebind_allow` may hold.
    ///
    /// The same bound `bypass` carries, for a weaker reason: this list is read once per answer
    /// that arrived from outside rather than once per query. It is a list of exceptions an
    /// operator writes by hand, so a file with hundreds of them is a file that means something
    /// else.
    pub const MAX_REBIND_ALLOW: usize = 64;

    /// How many names `ecs_exclude` may hold: the bound of `rebind_allow`, because it is a list of
    /// exceptions an operator writes by hand as well.
    pub const MAX_ECS_EXCLUDE: usize = Self::MAX_REBIND_ALLOW;

    /// How many prefixes `rebind_inside` may hold.
    ///
    /// Smaller than the name list above, because a house has one delegated prefix and perhaps a
    /// second range of its own. A file naming sixteen of them is a file describing something this
    /// setting is not for, and every answer from outside reads the whole list.
    pub const MAX_REBIND_INSIDE: usize = 16;

    /// How many NAT64 prefixes `rebind_nat64` may hold.
    ///
    /// A network translates through one, and RFC 6147 allows a resolver to know more than one. Four
    /// leaves room for a network in the middle of a change.
    pub const MAX_REBIND_NAT64: usize = 4;

    /// How many `[[forward]]` entries this file may hold.
    ///
    /// Every entry is a suffix test on every name no zone covers, so this bounds the work a
    /// query does before it reaches the upstream list. A house has one suffix for the router's
    /// names and one per private range it uses, and thirty-two leaves room for a network with
    /// several of each.
    pub const MAX_FORWARDS: usize = 32;

    /// How many addresses one `[[forward]]` may send to.
    ///
    /// Each one is a health slot and a share of the socket budget, made per suffix rather than
    /// shared. A router answers on one address, or two where it has an address of each family.
    pub const MAX_DESTINATIONS: usize = 8;

    /// How many addresses `forwarders` may hold: the bound of one `[[forward]]`, because the list
    /// is the same thing for every name no `[[forward]]` covers. Each address is a health slot and
    /// a share of the socket budget, and the retry floor of one attempt per upstream grows with
    /// the list. A house names one resolver, or two for a spare.
    pub const MAX_FORWARDERS: usize = Self::MAX_DESTINATIONS;

    /// How many `[[negative_trust_anchor]]` entries this file may hold.
    ///
    /// The bound `[[forward]]` has. An entry is a suffix test on every resolved name, and the probe
    /// asks each one every 5 minutes. RFC 7646 keeps an entry to one broken domain, and a house
    /// meets few of those at one time.
    pub const MAX_NEGATIVE_ANCHORS: usize = 32;

    /// How long the note of a `[[forward]]` or of a `[[negative_trust_anchor]]` may be, in bytes.
    ///
    /// A note shows in the file, on the API and in the log line of a load. No client receives the
    /// note of a forward. The note of a negative trust anchor goes to each client under its
    /// suffix, in the text of Extended DNS Error 33. 255 bytes is a sentence, which is what the
    /// reader of a log line wants.
    pub const MAX_NOTE_BYTES: usize = 255;

    /// The longest a `[[negative_trust_anchor]]` entry runs, from the write that makes it.
    ///
    /// RFC 7646 section 4 recommends one week at most. An entry is a repair while the owner of the
    /// zone fixes it, and an entry that nobody removes ends by itself.
    pub const LONGEST_NEGATIVE_ANCHOR: Duration = Duration::from_secs(7 * 86_400);

    /// The names a `[[forward]]` cannot cover, with the reason each one gives.
    ///
    /// Each is a special name that this server answers itself whatever `local_zones` says, and a
    /// forward would beat those answers. `localhost` has to answer a loopback
    /// address, because a program that connects to it connects to this machine (RFC 6761
    /// section 6.3). A user can assume that a name under `invalid` answers NXDOMAIN (RFC 6761
    /// section 6.4), and a resolver that answered otherwise would break the assumption. The answer
    /// under `resolver.arpa` describes this server (RFC 9462 section 6.1).
    ///
    /// `test` is not here. RFC 6761 section 6.2 lets an administrator configure that name
    /// otherwise, and a `[[forward]]` for it is how they do so.
    const NOT_FORWARDED: [(&'static str, &'static str); 3] = [
        (
            "localhost",
            "Every name there answers a loopback address, because a program that connects to one \
             connects to this machine",
        ),
        (
            "invalid",
            "Every name there answers NXDOMAIN, which is what a program that reads one is allowed \
             to assume",
        ),
        // RFC 9462 section 6.1 asks a forwarder not to send these names on. The upstream answers
        // with its own endpoints, and a client finds no address of this server in its certificate.
        (
            "resolver.arpa",
            "A client asks there for the encrypted endpoints of this server, and a forward would \
             answer with those of another server",
        ),
    ];

    /// How long a query log row may be kept, in days.
    ///
    /// One day at the bottom, because zero would mean the log writes rows and
    /// prunes them in the same pass, and turning the log off is not this setting's
    /// job. Ten years at the top, which is longer than the disk.
    const RETENTION: (u32, u32) = (1, 3650);

    /// The room of the query log, in MiB. 64 at the bottom holds a month of counts in its quarter
    /// and room for rows beside them. 64 GiB at the top is past any disk that a log should take.
    const RETENTION_MIB: (u32, u32) = (64, 65_536);

    /// How long the hourly counts are kept, in days. A month at the bottom, which is the longest
    /// range the console draws, and ten years at the top, as for the rows.
    const STATS_RETENTION: (u32, u32) = (30, 3650);

    /// The rule of each setting of this file, for the schema and for the test of the default file.
    ///
    /// Each limit names the const its check reads, so the two cannot hold two numbers. The test in
    /// `rules.rs` holds each limit to [`Server::validate`]. A bound that another setting moves, such
    /// as `upstream_timeout_ms` at most `resolution_deadline_ms`, has its fixed part here alone, and
    /// the description says the rest. `zones` is a table, and its keys have rules of their own.
    /// Every setting of this file applies at once.
    pub const RULES: &'static [Rule] = &[
        Rule::of("forwarders", &[Limit::MostItems(Self::MAX_FORWARDERS)]),
        Rule::of("resolution", &[Limit::Choices(&["forward", "recurse"])]),
        Rule::of(
            "root_hints",
            &[Limit::LeastItems(1), Limit::MostItems(Self::MAX_ROOT_HINTS)],
        ),
        Rule::of("dnssec_validation", &[]),
        Rule::of(
            "dnssec_sha1",
            &[Limit::Choices(&tadoru_core::Dnssec::WORDS)],
        ),
        Rule::of("aggressive_nsec", &[]),
        Rule::of("case_randomization", &[]),
        Rule::of("lame_interval_minutes", &[between(Self::LAME_INTERVAL)]),
        Rule::of("rate_queries_per_minute", &[between(Self::RATE_QUERIES)]),
        Rule::of(
            "rate_udp_queries_per_minute",
            &[between(Self::RATE_QUERIES)],
        ),
        Rule::of(
            "rate_resolutions_per_minute",
            &[between(Self::RATE_RESOLUTIONS)],
        ),
        Rule::of(
            "rate_resolutions_in_flight",
            &[between(Self::RATE_IN_FLIGHT)],
        ),
        Rule::of("rate_connections", &[between(Self::RATE_CONNECTIONS)]),
        Rule::of("rate_window_minutes", &[between(Self::RATE_WINDOW)]),
        // The form alone: the pattern takes "7/56", and the read refuses its range.
        Rule::of("rate_prefix", &[Limit::Pattern(RatePrefix::PATTERN)]),
        Rule::of("edns_answer_payload", &[between(Self::EDNS_PAYLOAD)]),
        Rule::of("edns_upstream_payload", &[between(Self::EDNS_PAYLOAD)]),
        // `off` or a pair of prefix lengths, which is open text.
        Rule::of("ecs_send", &[]),
        Rule::of("ecs_accept", &[Limit::Choices(&["off", "trusted"])]),
        Rule::of("ecs_exclude", &[Limit::MostItems(Self::MAX_ECS_EXCLUDE)]),
        // One network of each family.
        Rule::of("ecs_network", &[Limit::MostItems(2)]),
        Rule::of(
            "max_concurrent_resolutions",
            &[between(Self::MAX_RESOLUTIONS)],
        ),
        Rule::of(
            "ipv6",
            &[Limit::Choices(&["enabled", "disabled", "preferred"])],
        ),
        Rule::of("hedge", &[]),
        Rule::of("recursion_parallel", &[between(Self::PARALLEL)]),
        Rule::of(
            "qname_minimization",
            &[Limit::Choices(&["relaxed", "strict", "off"])],
        ),
        Rule::of(
            "delegation_bytes",
            &[Limit::AtLeast(Self::LEAST_DELEGATION_BYTES as i64)],
        ),
        Rule::of("resolution_deadline_ms", &[between_u64(Self::DEADLINE_MS)]),
        Rule::of("upstream_timeout_ms", &[between_u64(Self::DEADLINE_MS)]),
        Rule::of("max_retries", &[between(Self::RETRIES)]),
        Rule::of("forwarder_timeout_ms", &[between_u64(Self::DEADLINE_MS)]),
        Rule::of("forwarder_retries", &[between(Self::RETRIES)]),
        Rule::of("forwarder_concurrency", &[between(Self::CONCURRENCY)]),
        Rule::of("latency_alpha", &[between(Self::ALPHA)]),
        Rule::of(
            "cache_bytes",
            &[Limit::AtLeast(Self::LEAST_CACHE_BYTES as i64)],
        ),
        Rule::of("minimum_ttl", &[between(Self::MINIMUM_TTL)]),
        Rule::of("maximum_ttl", &[between(Self::MAXIMUM_TTL)]),
        Rule::of("failure_ttl", &[between(Self::FAILURE_TTL)]),
        Rule::of(
            "denial_without_soa_ttl",
            &[between(Self::DENIAL_WITHOUT_SOA_TTL)],
        ),
        Rule::of("stale_ttl", &[between(Self::STALE_TTL)]),
        Rule::of("stale_answer_ttl", &[between(Self::STALE_ANSWER_TTL)]),
        Rule::of("stale_reset_ttl", &[between(Self::STALE_RESET_TTL)]),
        Rule::of("stale_max_wait_ms", &[between(Self::STALE_MAX_WAIT)]),
        Rule::of(
            "prefetch_trigger_percent",
            &[between(Self::PREFETCH_TRIGGER)],
        ),
        Rule::of(
            "prefetch_minimum_ttl",
            &[between(Self::PREFETCH_MINIMUM_TTL)],
        ),
        Rule::of("rebind_protection", &[]),
        Rule::of("rebind_allow", &[Limit::MostItems(Self::MAX_REBIND_ALLOW)]),
        Rule::of(
            "rebind_inside",
            &[Limit::MostItems(Self::MAX_REBIND_INSIDE)],
        ),
        Rule::of("rebind_nat64", &[Limit::MostItems(Self::MAX_REBIND_NAT64)]),
        Rule::of("local_zones", &[]),
        Rule::of("store_names", &[]),
        Rule::of("store_clients", &[]),
        Rule::of("retention_days", &[between(Self::RETENTION)]),
        Rule::of("retention_mib", &[between(Self::RETENTION_MIB)]),
        Rule::of("stats_retention_days", &[between(Self::STATS_RETENTION)]),
        Rule::of("forward", &[Limit::Tables(Self::MAX_FORWARDS)]),
        Rule::of(
            "negative_trust_anchor",
            &[Limit::Tables(Self::MAX_NEGATIVE_ANCHORS)],
        ),
    ];

    /// Read, parse and validate the file.
    pub fn read(path: &Path) -> Result<Self, ConfigError> {
        let text = std::fs::read_to_string(path)
            .map_err(|source| ConfigError::unreadable(path, &source))?;
        let raw: raw::Server = toml::from_str(&text)
            .map_err(|source| ConfigError::unparsable(path, &source, &text))?;
        Self::validate(raw, path)
    }

    /// [`Server::read`], with the routes of the forwarders left for `cross_file::routed`.
    pub(crate) fn read_unrouted(path: &Path) -> Result<Unrouted, ConfigError> {
        let text = std::fs::read_to_string(path)
            .map_err(|source| ConfigError::unreadable(path, &source))?;
        let raw: raw::Server = toml::from_str(&text)
            .map_err(|source| ConfigError::unparsable(path, &source, &text))?;
        Self::validate_unrouted(raw, path)
    }

    /// Apply the defaults and check every value, with each forwarder on a direct route.
    ///
    /// The check of one file, which cannot see `node.toml`. An encrypted entry with no list of
    /// addresses keeps the refusal of today here, and a forwarder under `onion` with addresses is
    /// refused. The reader of a set gives the forwarders the routes of its `node.toml` in place of
    /// the direct ones (`Server::validate_unrouted`, `cross_file::routed`).
    pub fn validate(raw: raw::Server, file: &Path) -> Result<Self, ConfigError> {
        let direct = tadoru_core::Routes::direct();
        Self::validate_routed(
            raw,
            file,
            crate::cross_file::Routing::Node(&direct),
            crate::cross_file::Judged::New,
        )
    }

    /// [`Server::validate`] with the routes of `routing`, for the generation that `judged` names.
    /// A generation of the history, and the one that a restore makes active, are not refused for a
    /// forwarder under `onion` with addresses, which a build before this one took (review
    /// PS-A-001, decision 776).
    pub(crate) fn validate_routed(
        raw: raw::Server,
        file: &Path,
        routing: crate::cross_file::Routing<'_>,
        judged: crate::cross_file::Judged,
    ) -> Result<Self, ConfigError> {
        crate::cross_file::routed_by(Self::validate_unrouted(raw, file)?, routing, judged)
    }

    /// [`Server::validate`] with the routes of the forwarders left to the check of the set
    /// (`cross_file::Routing::Deferred`): for a reader that takes a value out of a text, which no
    /// route changes.
    pub(crate) fn validate_deferred(
        raw: raw::Server,
        file: &Path,
        judged: crate::cross_file::Judged,
    ) -> Result<Self, ConfigError> {
        Self::validate_routed(raw, file, crate::cross_file::Routing::Deferred, judged)
    }

    /// Apply the defaults and check every value but the routes of the forwarders, which need
    /// `node.toml`. The entries of `forwarders` and of each `to` are held in
    /// [`Unrouted`] as read, and an encrypted entry that [`tadoru_core::Forwarder::parse`] refused
    /// for no list of addresses alone is held as its text. `cross_file::routed` gives each its
    /// route, makes the named form of such an entry where its route is SOCKS5, and only then
    /// counts the addresses of each list and checks that it holds one kind.
    #[allow(clippy::too_many_lines)]
    pub(crate) fn validate_unrouted(
        raw: raw::Server,
        file: &Path,
    ) -> Result<Unrouted, ConfigError> {
        let defaults = Self::default();

        let forwarders = match raw.forwarders {
            None => defaults
                .forwarders()
                .iter()
                .enumerate()
                .map(|(at, entry)| Entry {
                    setting: format!("forwarders[{at}]"),
                    text: entry.to_string(),
                    read: Some(entry.clone()),
                })
                .collect(),
            Some(entries) => {
                if entries.len() > Server::MAX_FORWARDERS {
                    return Err(ConfigError::invalid(
                        file,
                        "forwarders",
                        format!(
                            "holds {} entries, and this file carries {}",
                            entries.len(),
                            Server::MAX_FORWARDERS
                        ),
                    ));
                }
                let mut forwarders = Vec::with_capacity(entries.len());
                // The index is in the setting, so a refusal about the third entry says
                // three rather than leaving an operator to read the whole list. Review
                // found the first version naming the list alone.
                for (at, entry) in entries.iter().enumerate() {
                    forwarders.push(unrouted_entry(file, format!("forwarders[{at}]"), entry)?);
                }
                forwarders
            }
        };

        // The mode and the list are read into one value, and a file that asks for both is refused.
        // An operator who wrote both means one of them, and the file cannot say which. An empty
        // list beside `recurse` says the same thing twice, so it is allowed.
        let resolving = match raw.resolution.as_deref() {
            None | Some("forward") => Some(forwarders),
            // Every entry counts, the ones held for their route too.
            Some("recurse") if forwarders.is_empty() => None,
            Some("recurse") => {
                return Err(ConfigError::invalid(
                    file,
                    "resolution",
                    "recurse walks from the root, and forwarders names resolvers to hand every \
                     question to. Write one of them: remove forwarders to recurse, or set \
                     resolution to forward"
                        .to_string(),
                ));
            }
            Some(other) => {
                return Err(ConfigError::invalid(
                    file,
                    "resolution",
                    format!("{other} is not a mode. Write forward or recurse"),
                ));
            }
        };

        // Read in the forwarding mode as well, and inert there. An operator who switches to
        // `recurse` later wants the setting they wrote to take effect.
        let minimization = match raw.qname_minimization.as_deref() {
            None => defaults.minimization,
            Some("relaxed") => Minimization::Relaxed,
            Some("strict") => Minimization::Strict,
            Some("off") => Minimization::Off,
            Some(other) => {
                return Err(ConfigError::invalid(
                    file,
                    "qname_minimization",
                    format!("{other} is not a mode. Write relaxed, strict or off"),
                ));
            }
        };

        // The words of `[[forward]] dnssec`, read by the same parser, so one vocabulary covers
        // both.
        let dnssec_sha1 = match raw.dnssec_sha1.as_deref() {
            None => defaults.dnssec_sha1,
            Some(word) => match tadoru_core::Dnssec::parse(word) {
                Some(tadoru_core::Dnssec::Insecure { .. }) => Sha1::Insecure,
                Some(tadoru_core::Dnssec::Validate) => Sha1::Validate,
                None => {
                    return Err(ConfigError::invalid(
                        file,
                        "dnssec_sha1",
                        format!(
                            "is {word:?}, and the words are {}",
                            tadoru_core::Dnssec::WORDS.join(" or ")
                        ),
                    ));
                }
            },
        };

        let root_hints = match raw.root_hints {
            None => None,
            Some(entries) => Some(root_hints(file, &entries)?),
        };

        let delegation_bytes = match raw.delegation_bytes {
            None => defaults.delegation_bytes,
            Some(bytes) => {
                let bytes = check::at_least(
                    file,
                    "delegation_bytes",
                    bytes,
                    Self::LEAST_DELEGATION_BYTES,
                    " bytes",
                )?;
                usize::try_from(bytes).map_err(|_| {
                    ConfigError::invalid(
                        file,
                        "delegation_bytes",
                        format!("{bytes} bytes is more than this machine can address"),
                    )
                })?
            }
        };

        let deadline_ms = match raw.resolution_deadline_ms {
            None => as_millis(defaults.resolution_deadline),
            Some(ms) => check::in_range(
                file,
                "resolution_deadline_ms",
                ms,
                Self::DEADLINE_MS,
                " milliseconds",
            )?,
        };

        let timeout_ms = match raw.upstream_timeout_ms {
            None => as_millis(defaults.upstream_timeout),
            Some(ms) => check::in_range(
                file,
                "upstream_timeout_ms",
                ms,
                Self::DEADLINE_MS,
                " milliseconds",
            )?,
        };

        // A timeout longer than the deadline is a timeout that never fires: the
        // resolution is abandoned first, so the second upstream is never tried.
        check::not_larger_than(
            file,
            "upstream_timeout_ms",
            timeout_ms,
            deadline_ms,
            "resolution_deadline_ms",
            " milliseconds",
        )?;

        let max_retries = match raw.max_retries {
            None => u32::try_from(defaults.max_retries).unwrap_or(u32::MAX),
            Some(n) => check::in_range(file, "max_retries", n, Self::RETRIES, "")?,
        };

        // A forwarder of its own wait and retries. Absent, each stays `None`, so a forwarder takes
        // the two settings above, as before the keys existed, and a change of them reaches it.
        let forwarder_timeout = match raw.forwarder_timeout_ms {
            None => None,
            Some(ms) => {
                let ms = check::in_range(
                    file,
                    "forwarder_timeout_ms",
                    ms,
                    Self::DEADLINE_MS,
                    " milliseconds",
                )?;
                // The rule of `upstream_timeout_ms`, for the same reason: a wait past the deadline
                // never ends, so the next forwarder is never asked.
                check::not_larger_than(
                    file,
                    "forwarder_timeout_ms",
                    ms,
                    deadline_ms,
                    "resolution_deadline_ms",
                    " milliseconds",
                )?;
                Some(Duration::from_millis(ms))
            }
        };
        let forwarder_retries = match raw.forwarder_retries {
            None => None,
            Some(n) => {
                Some(check::in_range(file, "forwarder_retries", n, Self::RETRIES, "")? as usize)
            }
        };
        let forwarder_concurrency = match raw.forwarder_concurrency {
            None => defaults.forwarder_concurrency,
            Some(n) => {
                match check::in_range(file, "forwarder_concurrency", n, Self::CONCURRENCY, "")? {
                    1 => Concurrency::One,
                    // The range leaves 2 alone.
                    _ => Concurrency::Two,
                }
            }
        };

        let latency_alpha = match raw.latency_alpha {
            None => defaults.latency_alpha,
            Some(n) => check::in_range(file, "latency_alpha", n, Self::ALPHA, " hundredths")?,
        };

        let cache_bytes = match raw.cache_bytes {
            None => defaults.cache_bytes,
            Some(bytes) => {
                let bytes = check::at_least(
                    file,
                    "cache_bytes",
                    bytes,
                    Self::LEAST_CACHE_BYTES,
                    " bytes",
                )?;
                // A 64-bit number in a file and a `usize` in the program. On a
                // 32-bit machine the file can say more memory than the machine
                // can address, and saying so beats wrapping to something small.
                usize::try_from(bytes).map_err(|_| {
                    ConfigError::invalid(
                        file,
                        "cache_bytes",
                        format!("{bytes} bytes is more than this machine can address"),
                    )
                })?
            }
        };

        let minimum_ttl = match raw.minimum_ttl {
            None => defaults.minimum_ttl,
            Some(ttl) => check::in_range(file, "minimum_ttl", ttl, Self::MINIMUM_TTL, " seconds")?,
        };

        let maximum_ttl = match raw.maximum_ttl {
            None => defaults.maximum_ttl,
            Some(ttl) => check::in_range(file, "maximum_ttl", ttl, Self::MAXIMUM_TTL, " seconds")?,
        };

        // A floor above the ceiling is not a policy, it is two rules that
        // cannot both hold. The clamp would apply them in whichever order it
        // happens to be written, which is not something to leave to chance.
        check::not_larger_than(
            file,
            "minimum_ttl",
            minimum_ttl,
            maximum_ttl,
            "maximum_ttl",
            " seconds",
        )?;

        let failure_ttl = match raw.failure_ttl {
            None => defaults.failure_ttl,
            Some(ttl) => check::in_range(file, "failure_ttl", ttl, Self::FAILURE_TTL, " seconds")?,
        };
        let denial_without_soa_ttl = match raw.denial_without_soa_ttl {
            None => defaults.denial_without_soa_ttl,
            Some(ttl) => check::in_range(
                file,
                "denial_without_soa_ttl",
                ttl,
                Self::DENIAL_WITHOUT_SOA_TTL,
                " seconds",
            )?,
        };
        let stale_ttl = match raw.stale_ttl {
            None => defaults.stale_ttl,
            Some(ttl) => check::in_range(file, "stale_ttl", ttl, Self::STALE_TTL, " seconds")?,
        };
        let stale_answer_ttl = match raw.stale_answer_ttl {
            None => defaults.stale_answer_ttl,
            Some(ttl) => check::in_range(
                file,
                "stale_answer_ttl",
                ttl,
                Self::STALE_ANSWER_TTL,
                " seconds",
            )?,
        };
        let stale_reset_ttl = match raw.stale_reset_ttl {
            None => defaults.stale_reset_ttl,
            Some(ttl) => check::in_range(
                file,
                "stale_reset_ttl",
                ttl,
                Self::STALE_RESET_TTL,
                " seconds",
            )?,
        };
        let stale_max_wait_ms = match raw.stale_max_wait_ms {
            None => defaults.stale_max_wait_ms,
            Some(wait) => check::in_range(
                file,
                "stale_max_wait_ms",
                wait,
                Self::STALE_MAX_WAIT,
                " milliseconds",
            )?,
        };
        let prefetch_trigger_percent = match raw.prefetch_trigger_percent {
            None => defaults.prefetch_trigger_percent,
            Some(percent) => check::in_range(
                file,
                "prefetch_trigger_percent",
                percent,
                Self::PREFETCH_TRIGGER,
                " percent",
            )?,
        };
        let prefetch_minimum_ttl = match raw.prefetch_minimum_ttl {
            None => defaults.prefetch_minimum_ttl,
            Some(ttl) => check::in_range(
                file,
                "prefetch_minimum_ttl",
                ttl,
                Self::PREFETCH_MINIMUM_TTL,
                " seconds",
            )?,
        };
        // A minimum above the ceiling makes no entry eligible, and the setting then reads like it
        // does something. The same rule `minimum_ttl` follows.
        check::not_larger_than(
            file,
            "prefetch_minimum_ttl",
            prefetch_minimum_ttl,
            maximum_ttl,
            "maximum_ttl",
            " seconds",
        )?;

        let ecs_send = match raw.ecs_send.as_deref() {
            None => defaults.ecs_send,
            Some("off") => None,
            Some(text) => Some(send_bits(file, text)?),
        };
        let ecs_accept = match raw.ecs_accept.as_deref() {
            None => defaults.ecs_accept,
            Some("off") => false,
            Some("trusted") => true,
            Some(other) => {
                return Err(ConfigError::invalid(
                    file,
                    "ecs_accept",
                    format!("is \"{other}\", and it takes \"off\" or \"trusted\""),
                ));
            }
        };

        let ecs_exclude = match raw.ecs_exclude {
            None => Vec::new(),
            Some(entries) => {
                if entries.len() > Self::MAX_ECS_EXCLUDE {
                    return Err(ConfigError::invalid(
                        file,
                        "ecs_exclude",
                        format!(
                            "holds {} names, and this file carries {}",
                            entries.len(),
                            Self::MAX_ECS_EXCLUDE
                        ),
                    ));
                }
                let mut excluded = Vec::with_capacity(entries.len());
                for entry in &entries {
                    let name = dns_proto::Name::from_text(entry).ok_or_else(|| {
                        ConfigError::invalid(file, "ecs_exclude", format!("{entry} is not a name"))
                    })?;
                    excluded.push(name);
                }
                excluded
            }
        };

        let ecs_network = match &raw.ecs_network {
            None => defaults.ecs_network,
            Some(entries) => declared_network(file, entries, ecs_send)?,
        };

        let lame_interval = match raw.lame_interval_minutes {
            None => defaults.lame_interval,
            Some(minutes) => {
                let minutes = check::in_range(
                    file,
                    "lame_interval_minutes",
                    minutes,
                    Self::LAME_INTERVAL,
                    " minutes",
                )?;
                Duration::from_secs(u64::from(minutes) * 60)
            }
        };

        // A name rather than an address, because it is read against the name a client asked for.
        // Checked here so a typed name that is not a name fails the revision, rather than
        // becoming an exception that silently covers nothing.
        let allowed = match raw.rebind_allow {
            None => Vec::new(),
            Some(entries) => {
                if entries.len() > Self::MAX_REBIND_ALLOW {
                    return Err(ConfigError::invalid(
                        file,
                        "rebind_allow",
                        format!(
                            "holds {} names, and this file carries {}",
                            entries.len(),
                            Self::MAX_REBIND_ALLOW
                        ),
                    ));
                }
                let mut allowed = Vec::with_capacity(entries.len());
                for entry in &entries {
                    let name = dns_proto::Name::from_text(entry).ok_or_else(|| {
                        ConfigError::invalid(file, "rebind_allow", format!("{entry} is not a name"))
                    })?;
                    allowed.push(name);
                }
                allowed
            }
        };

        // A prefix rather than a name, because it is read against the address an answer carries.
        // Checked here for the same reason `allow_recursion` is: a prefix that is not one has to
        // fail the revision rather than widen nothing.
        let inside = match raw.rebind_inside {
            None => Vec::new(),
            Some(entries) => {
                if entries.len() > Self::MAX_REBIND_INSIDE {
                    return Err(ConfigError::invalid(
                        file,
                        "rebind_inside",
                        format!(
                            "holds {} entries, and this file carries {}",
                            entries.len(),
                            Self::MAX_REBIND_INSIDE
                        ),
                    ));
                }
                let mut inside: Vec<dns_proto::IpNet> = Vec::with_capacity(entries.len());
                for entry in &entries {
                    let range = dns_proto::IpNet::parse(entry).ok_or_else(|| {
                        ConfigError::invalid(
                            file,
                            "rebind_inside",
                            format!("{entry} is not an address or a prefix"),
                        )
                    })?;
                    // A prefix of length zero holds every address of its family, so it turns every
                    // answer of that family into a refusal. That is a server that resolves nothing
                    // for half the internet, and no operator writes it on purpose.
                    if range.prefix() == 0 {
                        return Err(ConfigError::invalid(
                            file,
                            "rebind_inside",
                            format!(
                                "{range} holds every address of its family, and this server \
                                 would refuse every answer that carries one"
                            ),
                        ));
                    }
                    // An entry inside the part of IPv6 that holds an IPv4 address is refused, and
                    // the test is whether the range overlaps either of those two spaces rather
                    // than what its own address converts to. `points_inside` reads the IPv4 address
                    // out of such an answer and asks the IPv4 ranges, so an entry written that way
                    // answers one spelling of an address and not the other. Review found an entry
                    // like `::ffff:10.0.0.0/104` accepted and doing nothing, and then found the
                    // first fix reading the entry's own address, which `::fffe:0:0/95` walks past.
                    //
                    // `::` and `::1` fall in that space and are refused with the rest. Both are
                    // decided by the rule itself whatever an entry says: `::1` is loopback and
                    // always inside, and `::` is always served, so an entry for either buys
                    // nothing. The same refusal `check::not_mapped_ipv4` gives a listener, for the
                    // same reason: one spelling per rule.
                    if embeds_ipv4(&range) {
                        return Err(ConfigError::invalid(
                            file,
                            "rebind_inside",
                            format!(
                                "{range} is inside the part of IPv6 that holds an IPv4 address. \
                                 This check reads such an answer as the IPv4 address it carries, \
                                 so write that range in its IPv4 form instead"
                            ),
                        ));
                    }
                    // The rule `allow_recursion` follows. A range named twice is read twice and
                    // means once, so it is a typo rather than a list an operator meant to write.
                    if inside.contains(&range) {
                        return Err(ConfigError::invalid(
                            file,
                            "rebind_inside",
                            format!("{range} is named twice, and one prefix holds an address once"),
                        ));
                    }
                    inside.push(range);
                }
                inside
            }
        };

        // A different rule from the list above, so a different setting. An address inside one of
        // these prefixes carries an IPv4 address, and that address is what the check reads.
        let nat64 = match raw.rebind_nat64 {
            None => Vec::new(),
            Some(entries) => {
                if entries.len() > Self::MAX_REBIND_NAT64 {
                    return Err(ConfigError::invalid(
                        file,
                        "rebind_nat64",
                        format!(
                            "holds {} entries, and this file carries {}",
                            entries.len(),
                            Self::MAX_REBIND_NAT64
                        ),
                    ));
                }
                let mut nat64: Vec<dns_proto::IpNet> = Vec::with_capacity(entries.len());
                for entry in &entries {
                    let range = dns_proto::IpNet::parse(entry).ok_or_else(|| {
                        ConfigError::invalid(
                            file,
                            "rebind_nat64",
                            format!("{entry} is not a prefix"),
                        )
                    })?;
                    // RFC 6052 section 2.2 defines where the IPv4 address sits for six prefix
                    // lengths and no others. A length outside that list gives the check nowhere to
                    // read the address from, so it is refused here rather than ignored there.
                    if matches!(range.address(), std::net::IpAddr::V4(_))
                        || !NAT64_PREFIX_LENGTHS.contains(&range.prefix())
                    {
                        return Err(ConfigError::invalid(
                            file,
                            "rebind_nat64",
                            format!(
                                "{range} is not a NAT64 prefix. It has to be an IPv6 prefix of \
                                 length 32, 40, 48, 56, 64 or 96, which is where RFC 6052 puts \
                                 the IPv4 address"
                            ),
                        ));
                    }
                    if nat64.contains(&range) {
                        return Err(ConfigError::invalid(
                            file,
                            "rebind_nat64",
                            format!("{range} is named twice, and one prefix holds an address once"),
                        ));
                    }
                    // The well-known prefix is defined at one length (RFC 6052 section 2.1), and
                    // section 3.1 forbids it with a non-global IPv4 address. An entry that reaches
                    // it at another length is a prefix no translator uses. The local-use prefixes
                    // of RFC 8215 do not reach it, so this refuses none of those.
                    let well_known =
                        dns_proto::IpNet::parse(WELL_KNOWN_NAT64).ok_or_else(|| {
                            ConfigError::invalid(
                                file,
                                "rebind_nat64",
                                String::from("the well-known prefix did not read back"),
                            )
                        })?;
                    if overlapping(&range, &well_known) && range != well_known {
                        return Err(ConfigError::invalid(
                            file,
                            "rebind_nat64",
                            format!(
                                "{range} reaches the well-known prefix, which is {WELL_KNOWN_NAT64} and no other length"
                            ),
                        ));
                    }
                    // The octet RFC 6052 reserves has to be clear. At 96 it is part of the prefix,
                    // so an entry can fill it, and then no address of that prefix is one the
                    // document allows. At the shorter lengths it sits outside the prefix and the
                    // reading ignores it, which is deliberate.
                    if range.prefix() == 96 && reserved_octet_of(&range) != 0 {
                        return Err(ConfigError::invalid(
                            file,
                            "rebind_nat64",
                            format!(
                                "{range} fills the octet RFC 6052 section 2.2 reserves, which is bits 64 to 71, and no translated address carries it"
                            ),
                        ));
                    }
                    // A NAT64 prefix has to be one of the three kinds a translator can have, and
                    // this is written as a list of what is allowed rather than a list of what is
                    // not. The refused half is every other part of IPv6: multicast, link-local,
                    // unique-local, loopback and the space that already holds an IPv4 address. The
                    // NAT64 rule is read before the built-in ranges, so an entry in one of those
                    // would decide an address by what it carries and serve what the ranges refuse.
                    // Review found multicast accepted, and then the same hole under `fe80::/10`.
                    if !nat64_space(&range) {
                        return Err(ConfigError::invalid(
                            file,
                            "rebind_nat64",
                            format!(
                                "{range} is not a prefix a translator can have. It has to be {WELL_KNOWN_NAT64}, or inside {LOCAL_USE_NAT64} (RFC 8215), or a global unicast prefix inside {GLOBAL_UNICAST}"
                            ),
                        ));
                    }
                    // 6to4 (`2002::/16`) and `2001::/23`, which holds Teredo, carry an address of
                    // their own already, so a NAT64 prefix there gives one address two readings.
                    // The fetch of a list takes the worse of the two, and a prefix there is a
                    // prefix no translator uses.
                    if let Some(carrier) = CARRIERS
                        .iter()
                        .filter_map(|text| dns_proto::IpNet::parse(text))
                        .find(|carrier| overlapping(&range, carrier))
                    {
                        return Err(ConfigError::invalid(
                            file,
                            "rebind_nat64",
                            format!(
                                "{range} is inside {carrier}, whose addresses carry an IPv4 address of their own (6to4 or Teredo), so it is not a prefix a translator uses"
                            ),
                        ));
                    }
                    // Two prefixes that overlap read the address out of different octets, so the
                    // answer would depend on which entry came first in the file. Review found the
                    // order deciding whether a translated address was public or private.
                    if let Some(first) = nat64.iter().find(|held| overlapping(held, &range)) {
                        return Err(ConfigError::invalid(
                            file,
                            "rebind_nat64",
                            format!(
                                "{range} and {first} hold the same addresses, and each one reads a different address out of them"
                            ),
                        ));
                    }
                    // A NAT64 prefix that swallows a `rebind_inside` prefix turns that entry off,
                    // because the NAT64 rule is read first and decides the answer by the address it
                    // reads out. The two settings then say opposite things about one range. The
                    // other nesting is the usual one and is allowed: a network-specific NAT64 prefix
                    // sits inside the delegation an operator called their own. Review found this
                    // one.
                    if let Some(swallowed) = inside.iter().find(|held| {
                        range.contains(held.address()) && range.prefix() <= held.prefix()
                    }) {
                        return Err(ConfigError::invalid(
                            file,
                            "rebind_nat64",
                            format!(
                                "{range} holds {swallowed}, which rebind_inside names, and a translated address is read before that list. Narrow this prefix to the one your translator uses"
                            ),
                        ));
                    }
                    nat64.push(range);
                }
                nat64
            }
        };

        let (retention_mib, stats_retention_days) =
            statistics_room(raw.retention_mib, raw.stats_retention_days, file)?;

        // The keys of each forward are read in their place among the checks. The check that each
        // list holds one kind and the count of its addresses wait for the routes, in
        // `Unrouted::finish`, so a file with one of those faults and a later one is refused for
        // the later one.
        let held_forwards;
        let server = Self {
            // Both lists are given by `cross_file::routed`, which alone makes a `Server` of this.
            resolving: Resolving::Forward(Vec::new()),
            root_hints,
            minimization,
            case_randomization: raw
                .case_randomization
                .unwrap_or(defaults.case_randomization),
            dnssec_validation: raw.dnssec_validation.unwrap_or(defaults.dnssec_validation),
            dnssec_sha1,
            aggressive_nsec: raw.aggressive_nsec.unwrap_or(defaults.aggressive_nsec),
            lame_interval,
            ecs_send,
            ecs_accept,
            ecs_exclude,
            ecs_network,
            ipv6: match raw.ipv6.as_deref() {
                None => defaults.ipv6,
                Some("enabled") => Ipv6::Enabled,
                Some("disabled") => Ipv6::Disabled,
                Some("preferred") => Ipv6::Preferred,
                Some(other) => {
                    return Err(ConfigError::invalid(
                        file,
                        "ipv6",
                        format!(
                            "is \"{other}\", and it takes \"enabled\", \"disabled\" or \"preferred\""
                        ),
                    ));
                }
            },
            max_concurrent_resolutions: match raw.max_concurrent_resolutions {
                None => defaults.max_concurrent_resolutions,
                Some(count) => check::in_range(
                    file,
                    "max_concurrent_resolutions",
                    count,
                    Self::MAX_RESOLUTIONS,
                    "",
                )?,
            },
            hedge: raw.hedge.unwrap_or(defaults.hedge),
            recursion_parallel: match raw.recursion_parallel {
                None => defaults.recursion_parallel,
                Some(n) => {
                    match check::in_range(file, "recursion_parallel", n, Self::PARALLEL, "")? {
                        1 => RecursionParallel::One,
                        2 => RecursionParallel::Two,
                        // The range leaves 3 alone.
                        _ => RecursionParallel::Three,
                    }
                }
            },
            rate_queries_per_minute: match raw.rate_queries_per_minute {
                None => defaults.rate_queries_per_minute,
                Some(rate) => check::in_range(
                    file,
                    "rate_queries_per_minute",
                    rate,
                    Self::RATE_QUERIES,
                    "",
                )?,
            },
            rate_udp_queries_per_minute: match raw.rate_udp_queries_per_minute {
                None => None,
                Some(rate) => Some(check::in_range(
                    file,
                    "rate_udp_queries_per_minute",
                    rate,
                    Self::RATE_QUERIES,
                    "",
                )?),
            },
            rate_resolutions_per_minute: match raw.rate_resolutions_per_minute {
                None => defaults.rate_resolutions_per_minute,
                Some(rate) => check::in_range(
                    file,
                    "rate_resolutions_per_minute",
                    rate,
                    Self::RATE_RESOLUTIONS,
                    "",
                )?,
            },
            rate_resolutions_in_flight: match raw.rate_resolutions_in_flight {
                None => defaults.rate_resolutions_in_flight,
                Some(count) => {
                    let count = check::in_range(
                        file,
                        "rate_resolutions_in_flight",
                        count,
                        Self::RATE_IN_FLIGHT,
                        "",
                    )?;
                    u16::try_from(count).unwrap_or(u16::MAX)
                }
            },
            rate_connections: match raw.rate_connections {
                None => defaults.rate_connections,
                Some(count) => {
                    let count = check::in_range(
                        file,
                        "rate_connections",
                        count,
                        Self::RATE_CONNECTIONS,
                        "",
                    )?;
                    u16::try_from(count).unwrap_or(u16::MAX)
                }
            },
            // The raw number is checked before it narrows, so 256 is refused rather than read as 0.
            rate_window_minutes: match raw.rate_window_minutes {
                None => defaults.rate_window_minutes,
                Some(minutes) => {
                    let minutes = check::in_range(
                        file,
                        "rate_window_minutes",
                        minutes,
                        Self::RATE_WINDOW,
                        " minutes",
                    )?;
                    u8::try_from(minutes).unwrap_or(u8::MAX)
                }
            },
            rate_prefix: match raw.rate_prefix.as_deref() {
                None => defaults.rate_prefix,
                Some(text) => RatePrefix::read(file, text)?,
            },
            edns_answer_payload: match raw.edns_answer_payload {
                None => defaults.edns_answer_payload,
                Some(bytes) => {
                    let bytes = check::in_range(
                        file,
                        "edns_answer_payload",
                        bytes,
                        Self::EDNS_PAYLOAD,
                        " bytes",
                    )?;
                    u16::try_from(bytes).unwrap_or(u16::MAX)
                }
            },
            edns_upstream_payload: match raw.edns_upstream_payload {
                None => defaults.edns_upstream_payload,
                Some(bytes) => {
                    let bytes = check::in_range(
                        file,
                        "edns_upstream_payload",
                        bytes,
                        Self::EDNS_PAYLOAD,
                        " bytes",
                    )?;
                    u16::try_from(bytes).unwrap_or(u16::MAX)
                }
            },
            delegation_bytes,
            resolution_deadline: Duration::from_millis(deadline_ms),
            upstream_timeout: Duration::from_millis(timeout_ms),
            max_retries: max_retries as usize,
            forwarder_timeout,
            forwarder_retries,
            forwarder_concurrency,
            latency_alpha,
            cache_bytes,
            minimum_ttl,
            maximum_ttl,
            failure_ttl,
            denial_without_soa_ttl,
            stale_ttl,
            stale_answer_ttl,
            stale_reset_ttl,
            stale_max_wait_ms,
            prefetch_trigger_percent,
            prefetch_minimum_ttl,
            rebinding: tadoru_core::Rebinding::new(
                raw.rebind_protection
                    .unwrap_or_else(|| defaults.rebinding.is_on()),
                allowed,
                inside,
                nat64,
            ),
            local_zones: match raw.local_zones {
                None => defaults.local_zones,
                // A setting an operator turns off with a reason, so there is nothing to check
                // beyond the two values TOML gives.
                Some(true) => zone::Served::Locally,
                Some(false) => zone::Served::Upstream,
            },
            forwards: {
                held_forwards = forwards(raw.forward, file)?;
                tadoru_core::Forwards::default()
            },
            negative_anchors: negative_anchors(raw.negative_trust_anchor, file)?,
            store_names: raw.store_names.unwrap_or(defaults.store_names),
            store_clients: raw.store_clients.unwrap_or(defaults.store_clients),
            retention_days: match raw.retention_days {
                None => defaults.retention_days,
                Some(days) => {
                    check::in_range(file, "retention_days", days, Self::RETENTION, " days")?
                }
            },
            retention_mib,
            stats_retention_days,
            zone_defaults: crate::zone_defaults::ZoneDefaults::validate(raw.zones, file)?,
        };
        Ok(Unrouted {
            server,
            file: file.to_path_buf(),
            forwarders: resolving,
            forwards: held_forwards,
        })
    }
}

/// `server.toml` with every value checked but the routes of its forwarders, which need the
/// `node.toml` beside it.
///
/// The one way to a [`Server`] from it is [`Unrouted::finish`], which `cross_file::routed` calls
/// with the routes of the node, or with none for the check of one file. So no `Server` holds an
/// entry that its route did not pass, and an entry of the named form exists only where its route
/// is a SOCKS5 proxy.
#[derive(Debug)]
pub(crate) struct Unrouted {
    /// Every other value, with no forwarder and no forward yet.
    server: Server,
    /// The file that a refusal names.
    file: std::path::PathBuf,
    /// The entries of `forwarders`, or `None` for the recursive mode.
    forwarders: Option<Vec<Entry>>,
    /// The `[[forward]]` entries, with their `to` held as read.
    forwards: Vec<HeldForward>,
}

/// One entry of `forwarders` or of a `to`, as the check of one file read it.
#[derive(Debug)]
pub(crate) struct Entry {
    /// The setting of the entry, with its index, such as `forwarders[2]` or `forward[0].to[1]`.
    pub(crate) setting: String,
    /// The text of the entry, which a refusal shows by its scheme and host alone.
    pub(crate) text: String,
    /// The entry, or `None` for an encrypted entry that [`tadoru_core::Forwarder::parse`] refused
    /// for no list of addresses alone: the named form, where its route is SOCKS5.
    pub(crate) read: Option<tadoru_core::Forwarder>,
}

/// A `[[forward]]` with every key checked but its `to`, whose entries wait for their routes.
#[derive(Debug)]
struct HeldForward {
    suffix: dns_proto::Name<'static>,
    /// `forward[N].to`, which a refusal of the whole list names.
    setting: String,
    to: Vec<Entry>,
    dnssec: tadoru_core::Dnssec,
    rebind_protection: bool,
}

impl Unrouted {
    /// The `Server`, with `route` run on each entry of `forwarders` and of each `to`, in the order
    /// of the file. `route` gives the entry to keep, or the refusal. Then each list must hold one
    /// kind, and the addresses of each are counted against the limit of 8, so an entry of the
    /// named form counts as the one upstream that it makes.
    pub(crate) fn finish(
        self,
        mut route: impl FnMut(&Path, Entry) -> Result<tadoru_core::Forwarder, ConfigError>,
    ) -> Result<Server, ConfigError> {
        let Self {
            mut server,
            file,
            forwarders,
            forwards,
        } = self;
        server.resolving = match forwarders {
            None => Resolving::Recurse,
            Some(entries) => {
                let mut forwarders = Vec::with_capacity(entries.len());
                for entry in entries {
                    forwarders.push(route(&file, entry)?);
                }
                Resolving::Forward(forwarders_checked(&file, forwarders)?)
            }
        };
        let mut checked = Vec::with_capacity(forwards.len());
        for held in forwards {
            let mut to = Vec::with_capacity(held.to.len());
            for entry in held.to {
                to.push(route(&file, entry)?);
            }
            let mut to = destinations_checked(&file, &held.setting, to)?.into_iter();
            // The first destination on its own, because `Forward::new` takes it that way and an
            // entry with none cannot be built. The read refuses an empty `to`, so this is `Some`.
            let Some(first) = to.next() else {
                return Err(ConfigError::invalid(
                    &file,
                    &held.setting,
                    "holds no address, which the check above refuses",
                ));
            };
            checked.push(tadoru_core::Forward::new(
                held.suffix,
                first,
                to.collect(),
                held.dnssec,
                held.rebind_protection,
            ));
        }
        server.forwards = tadoru_core::Forwards::of(checked);
        Ok(server)
    }
}

/// `forwarders` after the routes: one kind, and at most [`Server::MAX_FORWARDERS`] addresses.
fn forwarders_checked(
    file: &Path,
    forwarders: Vec<tadoru_core::Forwarder>,
) -> Result<Vec<tadoru_core::Forwarder>, ConfigError> {
    // One list holds one kind. A mixed list falls back from encrypted to plain the moment the
    // encrypted entries fail, which is the downgrade an observer on the path wants.
    let encrypted = forwarders
        .iter()
        .filter(|entry| matches!(entry, tadoru_core::Forwarder::Encrypted(_)))
        .count();
    if encrypted > 0 && encrypted < forwarders.len() {
        return Err(ConfigError::invalid(
            file,
            "forwarders",
            "mixes plain and encrypted entries. A plain entry answers whenever the encrypted ones \
             fail, so anybody on the path can force the plain one. Make every entry encrypted, or \
             every entry plain",
        ));
    }
    // Each address is an upstream of its own, the same count `to` of a forward makes. An entry of
    // the named form is one upstream.
    let addresses = tadoru_core::Forwarder::addresses_in(&forwarders);
    if addresses > Server::MAX_FORWARDERS {
        return Err(ConfigError::invalid(
            file,
            "forwarders",
            format!(
                "holds {addresses} addresses in all, and this file carries {}, counting each \
                 address in the parentheses of an encrypted entry",
                Server::MAX_FORWARDERS
            ),
        ));
    }
    Ok(forwarders)
}

/// `retention_mib` and `stats_retention_days`, each in its range, and the counts of the days in a
/// quarter of the room.
///
/// The counts are pruned by age alone, so a room too small for them would leave the rows to give
/// way until none is left. The refusal names the key that the file writes where it writes one of
/// the two, so it points at what the operator changed, and `stats_retention_days` where it writes
/// both. It names both ways out.
fn statistics_room(
    written_mib: Option<u32>,
    written_days: Option<u32>,
    file: &Path,
) -> Result<(u32, u32), ConfigError> {
    let defaults = Server::default();
    let mib = match written_mib {
        None => defaults.retention_mib,
        Some(mib) => check::in_range(file, "retention_mib", mib, Server::RETENTION_MIB, " MiB")?,
    };
    let days = match written_days {
        None => defaults.stats_retention_days,
        Some(days) => check::in_range(
            file,
            "stats_retention_days",
            days,
            Server::STATS_RETENTION,
            " days",
        )?,
    };
    let room = state::telemetry::Retention {
        max_bytes: u64::from(mib) * MIB,
        stats_max_age: Duration::from_secs(u64::from(days) * DAY_SECONDS),
        ..state::telemetry::Retention::default()
    };
    if room.counts_fit() {
        return Ok((mib, days));
    }
    let setting = match (written_mib, written_days) {
        (Some(_), None) => "retention_mib",
        _ => "stats_retention_days",
    };
    let least_mib = room.least_bytes_for_counts().div_ceil(MIB);
    let most_days = room.most_days_of_counts();
    Err(ConfigError::invalid(
        file,
        setting,
        format!(
            "{days} days of hourly counts need a retention_mib of {least_mib} or more, because the \
             counts may take a quarter of it at 60 KiB a day, and retention_mib is {mib}. Raise \
             retention_mib to {least_mib}, or lower stats_retention_days to {most_days}"
        ),
    ))
}

/// A mebibyte, the unit of `retention_mib`.
const MIB: u64 = 1024 * 1024;

/// The seconds of a day, the unit of `stats_retention_days`.
const DAY_SECONDS: u64 = 24 * 60 * 60;

/// Check every `[[forward]]` entry but the routes of its `to`, which [`Unrouted::finish`] gives.
///
/// Its own function rather than another block inside [`Server::validate`], because one entry
/// carries three settings and every refusal names the entry by its position. A refusal says
/// `forward[1].suffix`, which is the line to open, because an entry has no id of its own.
fn forwards(raw: Option<Vec<raw::Forward>>, file: &Path) -> Result<Vec<HeldForward>, ConfigError> {
    let Some(entries) = raw else {
        return Ok(Vec::new());
    };
    if entries.len() > Server::MAX_FORWARDS {
        return Err(ConfigError::invalid(
            file,
            "forward",
            format!(
                "holds {} entries, and this file carries {}",
                entries.len(),
                Server::MAX_FORWARDS
            ),
        ));
    }

    let mut forwards: Vec<HeldForward> = Vec::with_capacity(entries.len());
    for (at, entry) in entries.iter().enumerate() {
        let suffix = suffix_of(entry, at, file)?;
        // Two entries for one suffix are two answers for one name, which is a mistake somebody
        // makes once. The earlier entry is named as well, because the file is where the pair is.
        if let Some(twin) = forwards
            .iter()
            .position(|held| held.suffix == suffix)
            .map(|position| position.to_string())
        {
            return Err(ConfigError::invalid(
                file,
                &format!("forward[{at}].suffix"),
                format!("is {suffix}, and forward[{twin}] already sends that suffix somewhere"),
            ));
        }

        let setting = format!("forward[{at}].to");
        let destinations = entry.to.as_deref().unwrap_or_default();
        if destinations.is_empty() {
            // Two words for the two mistakes, because "is missing" about a key somebody wrote as
            // an empty list sends them looking for a key that is already there. Found by review.
            let state = match entry.to.is_some() {
                true => "holds no address",
                false => "is missing",
            };
            return Err(ConfigError::invalid(
                file,
                &setting,
                format!(
                    "{state}, and a forward says where {suffix} goes. Write one address, or \
                     delete the entry to send the suffix to `forwarders`"
                ),
            ));
        }
        if destinations.len() > Server::MAX_DESTINATIONS {
            return Err(ConfigError::invalid(
                file,
                &setting,
                format!(
                    "holds {} addresses, and one forward carries {}",
                    destinations.len(),
                    Server::MAX_DESTINATIONS
                ),
            ));
        }
        let mut to = Vec::with_capacity(destinations.len());
        for (which, text) in destinations.iter().enumerate() {
            // Both indexes, because an entry holds up to eight destinations and a
            // refusal that names the entry alone leaves the operator counting.
            let one = format!("{setting}[{which}]");
            // A destination takes every form of `forwarders`: a plain address, most often the
            // router of the house, or `tls://`, `https://` and `quic://` with the certificate check
            // of `08-encrypted-transports/04-encrypted-forwarders.md`.
            to.push(unrouted_entry(file, one, text)?);
        }

        let dnssec = match entry.dnssec.as_deref() {
            None => tadoru_core::Dnssec::default(),
            Some(word) => tadoru_core::Dnssec::parse(word).ok_or_else(|| {
                ConfigError::invalid(
                    file,
                    &format!("forward[{at}].dnssec"),
                    format!(
                        "is {word:?}, and the words are {}",
                        tadoru_core::Dnssec::WORDS.join(" or ")
                    ),
                )
            })?,
        };

        let dnssec = with_note(entry, at, file, dnssec)?;
        // On unless the entry says otherwise, so a forward is as guarded as the ordinary upstream
        // list until an operator turns it off for one suffix.
        let rebind_protection = entry.rebind_protection.unwrap_or(true);
        forwards.push(HeldForward {
            suffix,
            setting,
            to,
            dnssec,
            rebind_protection,
        });
    }
    Ok(forwards)
}

/// One `to` after the routes: one kind, and at most [`Server::MAX_DESTINATIONS`] addresses.
fn destinations_checked(
    file: &Path,
    setting: &str,
    to: Vec<tadoru_core::Forwarder>,
) -> Result<Vec<tadoru_core::Forwarder>, ConfigError> {
    // One forward holds one kind, for the reason `forwarders` does: a plain destination answers
    // whenever the encrypted ones fail, so anybody on the path can force it.
    let encrypted = to
        .iter()
        .filter(|destination| matches!(destination, tadoru_core::Forwarder::Encrypted(_)))
        .count();
    if encrypted > 0 && encrypted < to.len() {
        return Err(ConfigError::invalid(
            file,
            setting,
            "mixes plain and encrypted destinations. A plain one answers whenever the encrypted \
             ones fail, so anybody on the path can force the plain one. Make every destination \
             encrypted, or every destination plain",
        ));
    }
    // Each address is an upstream of its own, so the retry floor of one attempt per upstream and
    // the sockets of one forward stay those of eight addresses. An entry of the named form is one
    // upstream.
    let addresses = tadoru_core::Forwarder::addresses_in(&to);
    if addresses > Server::MAX_DESTINATIONS {
        return Err(ConfigError::invalid(
            file,
            setting,
            format!(
                "holds {addresses} addresses in all, and one forward carries {}, counting each \
                 address in the parentheses of an encrypted destination",
                Server::MAX_DESTINATIONS
            ),
        ));
    }
    Ok(to)
}

/// The DNSSEC policy of one entry, carrying the note the entry wrote.
///
/// The note explains why validation is off, so an entry that validates has nothing for it to
/// explain, and a TOML comment is the place for anything else. [`check_note`] holds the bounds that
/// every note of this file has.
///
/// `Dnssec::with_note` is what refuses a note on a forward that validates, because the type has no
/// place to put one. This function turns that refusal into the message.
fn with_note(
    entry: &raw::Forward,
    at: usize,
    file: &Path,
    dnssec: tadoru_core::Dnssec,
) -> Result<tadoru_core::Dnssec, ConfigError> {
    let Some(note) = entry.note.as_deref() else {
        return Ok(dnssec);
    };
    let setting = format!("forward[{at}].note");
    check_note(file, &setting, note)?;
    dnssec.with_note(String::from(note)).ok_or_else(|| {
        ConfigError::invalid(
            file,
            &setting,
            "is set on a forward that validates, and a note says why validation is off. Write \
             `dnssec = \"insecure\"` beside it, or write the text as a TOML comment with `#`",
        )
    })
}

/// A note of this file, checked: [`Server::MAX_NOTE_BYTES`] at most, and no control character.
///
/// One function for the note of a `[[forward]]` and the note of a `[[negative_trust_anchor]]`, so
/// the two rules cannot drift apart. The bound keeps a log line to a sentence. A line break in a
/// note makes one log line read as two.
fn check_note(file: &Path, setting: &str, note: &str) -> Result<(), ConfigError> {
    if note.len() > Server::MAX_NOTE_BYTES {
        return Err(ConfigError::invalid(
            file,
            setting,
            format!(
                "holds {} bytes, and a note carries {} at most. Write one sentence, and put more \
                 in a TOML comment with `#`",
                note.len(),
                Server::MAX_NOTE_BYTES
            ),
        ));
    }
    if note.chars().any(char::is_control) {
        return Err(ConfigError::invalid(
            file,
            setting,
            "holds a control character. The note reaches a log line, and a line break in it makes \
             one log line read as two",
        ));
    }
    Ok(())
}

/// Check every `[[negative_trust_anchor]]` entry, and answer with the list a revision runs.
///
/// These are the refusals of the file read, which every node and every start repeat. None of them
/// reads the clock. An entry past its `until` passes here, because it does nothing, and a start
/// that refused it would take DNS down for an entry that ended yesterday. The test of `until`
/// against the clock belongs to the write path.
///
/// A suffix inside a zone of the operator's own is refused too, by `cross_file`, because this file
/// alone cannot see the zones.
fn negative_anchors(
    raw: Option<Vec<raw::NegativeTrustAnchor>>,
    file: &Path,
) -> Result<tadoru_core::NegativeAnchors, ConfigError> {
    let Some(entries) = raw else {
        return Ok(tadoru_core::NegativeAnchors::default());
    };
    if entries.len() > Server::MAX_NEGATIVE_ANCHORS {
        return Err(ConfigError::invalid(
            file,
            "negative_trust_anchor",
            format!(
                "holds {} entries, and this file carries {}",
                entries.len(),
                Server::MAX_NEGATIVE_ANCHORS
            ),
        ));
    }

    let mut anchors: Vec<tadoru_core::NegativeAnchor> = Vec::with_capacity(entries.len());
    for (at, entry) in entries.iter().enumerate() {
        let setting = format!("negative_trust_anchor[{at}].suffix");
        let Some(text) = entry.suffix.as_deref() else {
            return Err(ConfigError::invalid(
                file,
                &setting,
                "is missing, and an entry says which names it takes out of validation",
            ));
        };
        let suffix = dns_proto::Name::from_text(text).ok_or_else(|| {
            ConfigError::invalid(file, &setting, format!("{text:?} is not a name"))
        })?;
        // RFC 7646 section 2.1 keeps an entry to one domain. The root is every domain, and it is
        // also where the one trusted key of this server is.
        if suffix.is_root() {
            return Err(ConfigError::invalid(
                file,
                &setting,
                "is the root, which takes every name out of validation. An entry is for one domain \
                 whose signatures are broken. `dnssec_validation = false` is the switch for every \
                 name",
            ));
        }
        // Two end times for one name is a mistake somebody makes once. The earlier entry is named
        // as well, because the file is where the pair is.
        if let Some(twin) = anchors.iter().position(|held| held.suffix() == &suffix) {
            return Err(ConfigError::invalid(
                file,
                &setting,
                format!(
                    "is {suffix}, and negative_trust_anchor[{twin}] already names that suffix. One \
                     entry gives one end time"
                ),
            ));
        }

        let setting = format!("negative_trust_anchor[{at}].until");
        let Some(until) = entry.until.as_ref() else {
            return Err(ConfigError::invalid(
                file,
                &setting,
                "is missing. An entry ends by itself, so it says when, such as \
                 2026-10-01T18:00:00Z",
            ));
        };
        let until = moment(file, &setting, &until.0)?;

        if let Some(note) = entry.note.as_deref() {
            check_note(file, &format!("negative_trust_anchor[{at}].note"), note)?;
        }
        // On unless the entry says otherwise, so an entry ends as soon as its names validate again.
        let probe = entry.probe.unwrap_or(true);
        anchors.push(tadoru_core::NegativeAnchor::new(
            suffix,
            until,
            entry.note.clone(),
            probe,
        ));
    }
    Ok(tadoru_core::NegativeAnchors::new(anchors))
}

/// The refusals of the write path for `[[negative_trust_anchor]]`: the tests that read the clock.
///
/// Only an entry that is new or changed against `running` is read, so an entry that ended yesterday
/// does not refuse an edit of another setting. An entry with a new note is a changed entry, because
/// somebody wrote it again. A new or changed `until` is after `now`, and at most
/// [`Server::LONGEST_NEGATIVE_ANCHOR`] after it. While `clock` says the grace policy applies, each
/// new or changed entry is refused, because such a clock cannot say where a week ends. `clock` is
/// `None` where no gate was handed in, and then only the two bounds apply.
///
/// A start never runs this, because a start that refused the active generation takes DNS down. So
/// the file read above takes any `until`.
pub(crate) fn check_written_anchors(
    running: &tadoru_core::NegativeAnchors,
    written: &tadoru_core::NegativeAnchors,
    now: SystemTime,
    clock: Option<tadoru_core::Clock>,
    file: &Path,
) -> Result<(), ConfigError> {
    for (at, entry) in written.iter().enumerate() {
        if running.iter().any(|held| held == entry) {
            continue;
        }
        let setting = format!("negative_trust_anchor[{at}].until");
        if let Some(clock) = clock.filter(|clock| clock.grace()) {
            return Err(ConfigError::invalid(
                file,
                &setting,
                format!(
                    "cannot be checked, because the clock of this machine is {}. Such a clock \
                     cannot say where a week ends. A new or changed entry waits until a time \
                     client sets the clock",
                    clock.as_str()
                ),
            ));
        }
        let until = entry.until();
        if until <= now {
            return Err(ConfigError::invalid(
                file,
                &setting,
                format!(
                    "is {}, which is not in the future. An entry that already ended does nothing",
                    moment_text(until)
                ),
            ));
        }
        let Some(latest) = now.checked_add(Server::LONGEST_NEGATIVE_ANCHOR) else {
            continue;
        };
        if until > latest {
            return Err(ConfigError::invalid(
                file,
                &setting,
                format!(
                    "is {}. An entry ends at most 7 days after it is written, so by {}. Write it \
                     again when that time comes",
                    moment_text(until),
                    moment_text(latest)
                ),
            ));
        }
    }
    Ok(())
}

/// A date and time of this file as a moment. It has a date, a time of day and an offset.
///
/// Without an offset, the text names a different moment in every time zone, and each node of a
/// cluster ends the entry at a different time. A date alone has no time of day to end at.
fn moment(file: &Path, setting: &str, text: &str) -> Result<SystemTime, ConfigError> {
    let refuse = |why: &str| {
        ConfigError::invalid(
            file,
            setting,
            format!(
                "is {text:?}, and {why}. Write a date, a time and an offset, such as \
                 2026-10-01T18:00:00Z"
            ),
        )
    };
    let datetime: toml::value::Datetime = text
        .parse()
        .map_err(|_| refuse("that is not a date and time"))?;
    crate::moment::from_datetime(&datetime).map_err(|why| refuse(why.reason()))
}

/// A moment back as the text of the file, in UTC with `Z`, which [`crate::moment::to_datetime`]
/// explains.
fn moment_text(at: SystemTime) -> String {
    crate::moment::to_datetime(at).to_string()
}

/// The suffix of one entry, checked.
///
/// A name, and not one of the names this server has to answer itself. The root is refused too,
/// because a forward for the root is what `forwarders` already is, and writing it twice makes
/// two lists that both claim every name.
fn suffix_of(
    entry: &raw::Forward,
    at: usize,
    file: &Path,
) -> Result<dns_proto::Name<'static>, ConfigError> {
    let setting = format!("forward[{at}].suffix");
    let Some(text) = entry.suffix.as_deref() else {
        return Err(ConfigError::invalid(
            file,
            &setting,
            "is missing, and a forward says which names it is about",
        ));
    };
    let suffix = dns_proto::Name::from_text(text)
        .ok_or_else(|| ConfigError::invalid(file, &setting, format!("{text:?} is not a name")))?;
    if suffix.is_root() {
        return Err(ConfigError::invalid(
            file,
            &setting,
            "is the root, which is every name. `forwarders` is the list for that, and two lists \
             that both claim every name cannot both be the answer",
        ));
    }
    for (reserved, reason) in Server::NOT_FORWARDED {
        // A literal that does not parse would drop the refusal, so a test below holds both of
        // these to names this build reads.
        let Some(held) = dns_proto::Name::from_text(reserved) else {
            continue;
        };
        if suffix.is_subdomain_of(&held) {
            return Err(ConfigError::invalid(
                file,
                &setting,
                format!(
                    "is {reserved} or a name under it, and this server answers those itself. \
                     {reason}"
                ),
            ));
        }
    }
    Ok(suffix)
}

/// A `Duration` back to the milliseconds a file writes.
///
/// Saturating rather than wrapping. Every default here is a few seconds, so this
/// cannot fire; it is written this way because a panic in configuration reading
/// is the one failure that stops the server from starting to be fixed.
fn as_millis(duration: Duration) -> u64 {
    u64::try_from(duration.as_millis()).unwrap_or(u64::MAX)
}

/// The prefix a translator uses where an operator gave it none of their own (RFC 6052 section 2.1).
const WELL_KNOWN_NAT64: &str = "64:ff9b::/96";

/// The prefix RFC 8215 sets aside for a translator inside one network.
const LOCAL_USE_NAT64: &str = "64:ff9b:1::/48";

/// The part of IPv6 that addresses one machine on the internet, which IANA assigns as global
/// unicast. A network-specific NAT64 prefix comes out of the operator's own allocation, so it is in
/// here.
const GLOBAL_UNICAST: &str = "2000::/3";

/// Whether a prefix is one a translator can have.
///
/// Three kinds, and RFC 6052 section 2.1 with RFC 8215 name all of them: the well-known prefix, a
/// prefix inside the local-use one, or a prefix out of the operator's own global unicast allocation.
///
/// Written as what is allowed. The other way round is a list of what IPv6 keeps for something else,
/// and a range left off that list becomes a way to serve an address the rebinding check refuses,
/// because the NAT64 rule is read first.
/// The ranges of IPv6 whose addresses carry an IPv4 address of their own: 6to4 (RFC 3056), and
/// `2001::/23`, which holds Teredo (RFC 4380). A NAT64 prefix there is refused.
const CARRIERS: [&str; 2] = ["2002::/16", "2001::/23"];

fn nat64_space(range: &dns_proto::IpNet) -> bool {
    [WELL_KNOWN_NAT64, LOCAL_USE_NAT64, GLOBAL_UNICAST]
        .iter()
        .filter_map(|text| dns_proto::IpNet::parse(text))
        .any(|space| space.contains(range.address()) && space.prefix() <= range.prefix())
}

/// The octet an entry holds at bits 64 to 71, which RFC 6052 section 2.2 reserves.
///
/// Only meaningful for a prefix that reaches those bits, which of the six lengths is 96 alone.
fn reserved_octet_of(range: &dns_proto::IpNet) -> u8 {
    match range.address() {
        std::net::IpAddr::V4(_) => 0,
        std::net::IpAddr::V6(six) => six.octets()[8],
    }
}

/// Whether two prefixes hold any address in common.
///
/// Two prefixes either nest or stay apart, so one holds the other's first address wherever they
/// meet at all. That makes the test two containment questions rather than any arithmetic.
fn overlapping(one: &dns_proto::IpNet, other: &dns_proto::IpNet) -> bool {
    one.contains(other.address()) || other.contains(one.address())
}

/// The prefix lengths a NAT64 prefix can have.
///
/// RFC 6052 section 2.2 gives the layout of the embedded IPv4 address for each of these and for no
/// others. `tadoru_core::Rebinding` reads the four octets by the same table, so a length this list
/// does not hold is a prefix the check cannot read an address out of.
const NAT64_PREFIX_LENGTHS: [u8; 6] = [32, 40, 48, 56, 64, 96];

/// Whether an IPv6 range reaches into the part of IPv6 that holds an IPv4 address.
///
/// Two spaces: `::ffff:0:0/96` is the mapped form, and `::/96` is the deprecated compatible one.
/// `tadoru_core::Rebinding::points_inside` reads the IPv4 address out of an answer written either
/// way, so a `rebind_inside` entry that reaches one of these spaces answers one spelling of an
/// address and not the other.
///
/// Two prefixes overlap where either one holds the other's first address, which is what this asks.
/// Reading the entry's own address instead let `::fffe:0:0/95` through, and that range holds every
/// mapped IPv4 address. Review found it.
fn embeds_ipv4(range: &dns_proto::IpNet) -> bool {
    if matches!(range.address(), std::net::IpAddr::V4(_)) {
        return false;
    }
    ["::ffff:0:0/96", "::/96"]
        .iter()
        .filter_map(|text| dns_proto::IpNet::parse(text))
        .any(|space| space.contains(range.address()) || range.contains(space.address()))
}

impl Default for Server {
    /// The values the server runs on when the file says nothing.
    ///
    /// These are the numbers written into the default file, and the test in
    /// `defaults.rs` compares the two so they cannot drift apart.
    fn default() -> Self {
        Self {
            resolving: Resolving::Forward(Vec::new()),
            root_hints: None,
            minimization: Minimization::Relaxed,
            case_randomization: true,
            // On. A resolver that does not check the signatures it receives leaves every name it
            // answers to whoever can write a reply first.
            dnssec_validation: true,
            // RFC 9905: an operator treats SHA-1 signatures as unsupported.
            dnssec_sha1: Sha1::Insecure,
            // On, as RFC 8198 section 7 asks of every validator.
            aggressive_nsec: true,
            lame_interval: Duration::from_secs(30 * 60),
            hedge: true,
            recursion_parallel: RecursionParallel::One,
            rate_queries_per_minute: tadoru_core::RateLimits::DEFAULT_QUERIES_PER_MINUTE,
            rate_udp_queries_per_minute: None,
            rate_resolutions_per_minute: tadoru_core::RateLimits::DEFAULT_RESOLUTIONS_PER_MINUTE,
            rate_resolutions_in_flight: tadoru_core::RateLimits::DEFAULT_RESOLUTIONS_IN_FLIGHT,
            rate_connections: tadoru_core::RateLimits::DEFAULT_CONNECTIONS,
            // One minute, the window of the limits before the setting.
            rate_window_minutes: 1,
            // The /24 and the /56 of the limits before the setting.
            rate_prefix: RatePrefix::DEFAULT,
            // The value of DNS Flag Day 2020, which avoids IP fragmentation on most paths.
            edns_answer_payload: dns_proto::Edns::DEFAULT_PAYLOAD_SIZE,
            // The size of RFC 6891 and DNS Flag Day 2020 that `UpstreamClient` offers by default.
            edns_upstream_payload: dns_proto::Edns::DEFAULT_PAYLOAD_SIZE,
            ecs_send: None,
            ecs_accept: false,
            ecs_exclude: Vec::new(),
            ecs_network: tadoru_core::DeclaredNetwork::default(),
            max_concurrent_resolutions: 256,
            ipv6: Ipv6::Enabled,
            delegation_bytes: 8 * 1024 * 1024,
            resolution_deadline: Duration::from_millis(3000),
            upstream_timeout: Duration::from_millis(2000),
            max_retries: 2,
            // No value of their own: a forwarder takes the two above.
            forwarder_timeout: None,
            forwarder_retries: None,
            forwarder_concurrency: Concurrency::One,
            latency_alpha: 20,
            cache_bytes: 64 * 1024 * 1024,
            minimum_ttl: 0,
            maximum_ttl: 86_400,
            failure_ttl: 60,
            // None kept, as RFC 2308 section 5 advises.
            denial_without_soa_ttl: 0,
            // On by default.
            stale_ttl: 259_200,
            stale_answer_ttl: 30,
            stale_reset_ttl: 30,
            stale_max_wait_ms: 1_800,
            // Hit prefetch on by default, which is the reference server's choice and not Unbound's.
            // The budget rules of ADR-039 bound its cost.
            prefetch_trigger_percent: 10,
            prefetch_minimum_ttl: 10,
            rebinding: tadoru_core::Rebinding::default(),
            local_zones: zone::Served::Locally,
            forwards: tadoru_core::Forwards::default(),
            negative_anchors: tadoru_core::NegativeAnchors::default(),
            store_names: true,
            store_clients: true,
            retention_days: 30,
            retention_mib: 512,
            stats_retention_days: 1826,
            zone_defaults: crate::zone_defaults::ZoneDefaults::default(),
        }
    }
}

/// The root hints of the file, checked: IP addresses of hosts on a network, none twice, and at
/// least one.
///
/// An address rather than an address and a port, because a root server listens on 53 and a hint
/// is a way to reach one. The walk never asks an address that is not a host on a network, such as
/// loopback, so a hint there is one priming would ask and the walk would then refuse to use.
fn root_hints(file: &Path, entries: &[String]) -> Result<Vec<IpAddr>, ConfigError> {
    if entries.is_empty() {
        return Err(ConfigError::invalid(
            file,
            "root_hints",
            "is empty, and a recursive server with no way to reach a root answers nothing. Leave \
             it out to use the list built into the server"
                .to_string(),
        ));
    }
    if entries.len() > Server::MAX_ROOT_HINTS {
        return Err(ConfigError::invalid(
            file,
            "root_hints",
            format!(
                "holds {} addresses, and this file carries {}",
                entries.len(),
                Server::MAX_ROOT_HINTS
            ),
        ));
    }
    let mut hints: Vec<IpAddr> = Vec::with_capacity(entries.len());
    for (at, entry) in entries.iter().enumerate() {
        let setting = format!("root_hints[{at}]");
        let address: IpAddr = entry.parse().map_err(|_| {
            ConfigError::invalid(
                file,
                &setting,
                format!("{entry} is not an IP address. Write one address, with no port"),
            )
        })?;
        if !tadoru_core::destination::sendable(address) {
            return Err(ConfigError::invalid(
                file,
                &setting,
                format!(
                    "{address} is not a host on a network, such as loopback, link-local or \
                     multicast. The recursive walk never sends a query there"
                ),
            ));
        }
        if hints.contains(&address) {
            return Err(ConfigError::invalid(
                file,
                &setting,
                format!("{address} is named twice"),
            ));
        }
        hints.push(address);
    }
    Ok(hints)
}

/// The two prefix lengths of `rate_prefix`, IPv4 then IPv6, which group the clients of the rate
/// limits beside their address.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RatePrefix {
    v4: u8,
    v6: u8,
}

impl RatePrefix {
    /// A /24 and a /56, the grouping before the setting.
    pub const DEFAULT: Self = Self { v4: 24, v6: 56 };

    /// The form of the value: one to three ASCII digits, a `/`, and one to three again. The
    /// schema gives it, and [`RatePrefix::read`] takes this form alone before it checks the
    /// ranges.
    pub const PATTERN: &'static str = "^[0-9]{1,3}/[0-9]{1,3}$";

    /// The length of an IPv4 prefix, from 8 to 32.
    pub fn v4(self) -> u8 {
        self.v4
    }

    /// The length of an IPv6 prefix, from 32 to 128.
    pub fn v6(self) -> u8 {
        self.v6
    }

    /// `text` as `V4/V6`, in the form of [`RatePrefix::PATTERN`], with 8 to 32 for IPv4 and 32
    /// to 128 for IPv6. A sign, a space and a digit that is not ASCII are refused, so the read
    /// takes what the pattern takes and no more. Leading zeros are read, and the value is written
    /// back without them.
    fn read(file: &Path, text: &str) -> Result<Self, ConfigError> {
        let refuse = || {
            ConfigError::invalid(
                file,
                "rate_prefix",
                format!(
                    "is \"{text}\", and it takes two prefix lengths such as \"24/56\": 8 to 32 \
                     bits of an IPv4 address and 32 to 128 of an IPv6 one"
                ),
            )
        };
        let length = |part: &str| {
            let digits =
                !part.is_empty() && part.len() <= 3 && part.bytes().all(|b| b.is_ascii_digit());
            digits.then(|| part.parse::<u8>().ok()).flatten()
        };
        let (four, six) = text.split_once('/').ok_or_else(refuse)?;
        let (Some(v4), Some(v6)) = (length(four), length(six)) else {
            return Err(refuse());
        };
        if !(8..=32).contains(&v4) || !(32..=128).contains(&v6) {
            return Err(refuse());
        }
        Ok(Self { v4, v6 })
    }
}

impl std::fmt::Display for RatePrefix {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}/{}", self.v4, self.v6)
    }
}

/// `ecs_send` as `IPV4/IPV6`: the bits of each family, 1 to 32 and 1 to 128. Zero is refused,
/// because an option of no bits sends nothing, which `"off"` says.
fn send_bits(file: &Path, text: &str) -> Result<tadoru_core::SendBits, ConfigError> {
    let refuse = || {
        ConfigError::invalid(
            file,
            "ecs_send",
            format!(
                "is \"{text}\", and it takes \"off\" or two prefix lengths such as \"24/56\": 1 \
                 to 32 bits of an IPv4 address and 1 to 128 of an IPv6 one"
            ),
        )
    };
    let (four, six) = text.split_once('/').ok_or_else(refuse)?;
    let v4: u8 = four.parse().map_err(|_| refuse())?;
    let v6: u8 = six.parse().map_err(|_| refuse())?;
    if !(1..=32).contains(&v4) || !(1..=128).contains(&v6) {
        return Err(refuse());
    }
    Ok(tadoru_core::SendBits { v4, v6 })
}

/// `ecs_network`: at most one network of each family, each one that routes on the internet and no
/// longer than the bits that `ecs_send` sends of its family. Every refusal names `ecs_network`,
/// also the two that the value of `ecs_send` causes, so a form shows it on that field.
///
/// The routing check reads the network address, which is what the option carries and what an
/// authoritative server judges, with `tadoru_core::destination::routes_publicly`. So a wide network
/// whose first address routes, such as `172.0.0.0/8`, passes, and `172.16.0.0/12` does not.
fn declared_network(
    file: &Path,
    entries: &[String],
    send: Option<tadoru_core::SendBits>,
) -> Result<tadoru_core::DeclaredNetwork, ConfigError> {
    let refuse = |problem: String| ConfigError::invalid(file, "ecs_network", problem);
    let mut networks: Vec<dns_proto::IpNet> = Vec::with_capacity(entries.len());
    for entry in entries {
        let network = match dns_proto::IpNet::parse(entry) {
            Some(network) => network,
            None => return Err(refuse(not_a_network(entry))),
        };
        if dns_proto::ip_net::embeds_ipv4_address(network.address()) {
            return Err(refuse(format!(
                "{entry} is an IPv4 network written as IPv6. Write it as IPv4"
            )));
        }
        if !tadoru_core::destination::routes_publicly(network.address()) {
            return Err(refuse(format!(
                "{entry} does not route on the internet, so authoritative servers can ignore it. \
                 Name the public network that your clients reach the internet from"
            )));
        }
        if let Some(other) = networks
            .iter()
            .find(|other| other.address().is_ipv4() == network.address().is_ipv4())
        {
            let family = match network.address().is_ipv4() {
                true => "IPv4",
                false => "IPv6",
            };
            return Err(refuse(format!(
                "{other} and {network} are both {family} networks. Name at most one network of \
                 each family"
            )));
        }
        networks.push(network);
    }
    if networks.is_empty() {
        return Ok(tadoru_core::DeclaredNetwork::default());
    }
    let Some(send) = send else {
        return Err(refuse(String::from(
            "names a network, and ecs_send is off, so no query carries it. Empty ecs_network, or \
             turn on ecs_send",
        )));
    };
    for network in &networks {
        let (bits, family) = match network.address().is_ipv4() {
            true => (send.v4, "IPv4"),
            false => (send.v6, "IPv6"),
        };
        if network.prefix() > bits {
            return Err(refuse(format!(
                "{network} is longer than the {bits} bits of an {family} address that ecs_send \
                 sends. Shorten the network, or raise ecs_send"
            )));
        }
    }
    // The family of each was checked above, so two of one family cannot reach here.
    tadoru_core::DeclaredNetwork::of(&networks)
        .ok_or_else(|| refuse(String::from("names two networks of one family")))
}

/// Why `entry` is not a network: bits set past its length, which names the network meant, or no
/// address and length at all.
fn not_a_network(entry: &str) -> String {
    let parts = entry.split_once('/').and_then(|(address, length)| {
        let address: std::net::IpAddr = address.parse().ok()?;
        let length: u8 = length.parse().ok()?;
        let width = match address {
            std::net::IpAddr::V4(_) => 32,
            std::net::IpAddr::V6(_) => 128,
        };
        (length <= width).then_some((address, length))
    });
    match parts {
        Some((address, length)) => {
            let network = dns_proto::ClientSubnet::new(address, length).address();
            format!(
                "{entry} has bits set past its first {length}. Write the network as \
                 {network}/{length}"
            )
        }
        None => format!("{entry} is not an address or a prefix"),
    }
}

/// One entry of `forwarders`, read by [`tadoru_core::Forwarder::parse`]. An encrypted refusal
/// follows the entry it refuses, and a plain one starts with its own words. An encrypted entry is
/// shown by the scheme and the host of its part before the list of addresses, because it can hold
/// a user, a password, a path token and a query. The scheme is
/// shown only where it is one that the reader knows: any other text shows "the entry", because
/// the user and the password of `user:password@host`, or a prefix such as `secret123://`, stand
/// where a scheme would (decision 584, as the DNS client shows its target).
///
/// An encrypted entry refused for no list of addresses alone is held as its text, for the check
/// across the files to give it its route ([`Entry`]).
fn unrouted_entry(file: &Path, setting: String, text: &str) -> Result<Entry, ConfigError> {
    let read = match tadoru_core::Forwarder::parse(text) {
        Ok(read) => Some(read),
        Err(tadoru_core::ForwarderError::NoAddressList) => None,
        Err(error) => return Err(entry_refused(file, &setting, text, &error)),
    };
    Ok(Entry {
        setting,
        text: text.to_owned(),
        read,
    })
}

/// The refusal of the entry `text` of `setting` for `error`, in the words of the reader of an
/// entry.
pub(crate) fn entry_refused(
    file: &Path,
    setting: &str,
    text: &str,
    error: &tadoru_core::ForwarderError,
) -> ConfigError {
    let problem = if error.follows_entry() {
        // A `tcp://` entry has no scheme of its own to show before "names no IP address": its
        // shown host would read as the address that it names.
        let subject = match error {
            tadoru_core::ForwarderError::TcpNotAnAddress(_) => String::from("a tcp:// entry"),
            _ => shown_forwarder(text),
        };
        format!("{subject} {error}")
    } else {
        error.to_string()
    };
    ConfigError::invalid(file, setting, problem)
}

/// The scheme and the host of an entry of `forwarders` whose scheme is `tcp`, `tls`, `https`,
/// `quic` or `h3`, and "the entry" for any other text. The text is not trimmed, as
/// [`tadoru_core::Forwarder::parse`] does not trim it: a scheme with a space before it is no scheme.
pub(crate) fn shown_forwarder(text: &str) -> String {
    match text.split_once("://") {
        Some(("tcp" | "tls" | "https" | "quic" | "h3", _)) => crate::url::shown_entry(text),
        _ => String::from("the entry"),
    }
}

/// The domain value back in the shape of the file, every field written.
///
/// Used to prove the default file names every setting this type has. A setting
/// added here and not documented there shows up as a missing key.
impl From<&Server> for raw::Server {
    fn from(server: &Server) -> Self {
        Self {
            forwarders: Some(
                server
                    .forwarders()
                    .iter()
                    .map(ToString::to_string)
                    .collect(),
            ),
            resolution: Some(String::from(match server.resolving {
                Resolving::Forward(_) => "forward",
                Resolving::Recurse => "recurse",
            })),
            // Left out for the built-in list, which has no spelling in this file. Writing the 26
            // addresses here would turn a server that follows the published list into one that
            // pinned it.
            root_hints: server
                .root_hints
                .as_ref()
                .map(|hints| hints.iter().map(ToString::to_string).collect()),
            case_randomization: Some(server.case_randomization),
            dnssec_validation: Some(server.dnssec_validation),
            dnssec_sha1: Some(String::from(server.dnssec_sha1.as_str())),
            aggressive_nsec: Some(server.aggressive_nsec),
            lame_interval_minutes: Some(
                u32::try_from(server.lame_interval.as_secs() / 60).unwrap_or(u32::MAX),
            ),
            hedge: Some(server.hedge),
            recursion_parallel: Some(server.recursion_parallel.count()),
            rate_queries_per_minute: Some(server.rate_queries_per_minute),
            rate_udp_queries_per_minute: server.rate_udp_queries_per_minute,
            rate_resolutions_per_minute: Some(server.rate_resolutions_per_minute),
            rate_resolutions_in_flight: Some(u32::from(server.rate_resolutions_in_flight)),
            rate_connections: Some(u32::from(server.rate_connections)),
            rate_window_minutes: Some(u32::from(server.rate_window_minutes)),
            rate_prefix: Some(server.rate_prefix.to_string()),
            edns_answer_payload: Some(u32::from(server.edns_answer_payload)),
            edns_upstream_payload: Some(u32::from(server.edns_upstream_payload)),
            ecs_send: Some(match server.ecs_send {
                None => String::from("off"),
                Some(bits) => format!("{}/{}", bits.v4, bits.v6),
            }),
            ecs_accept: Some(String::from(match server.ecs_accept {
                true => "trusted",
                false => "off",
            })),
            ecs_exclude: Some(server.ecs_exclude.iter().map(ToString::to_string).collect()),
            ecs_network: Some(
                server
                    .ecs_network
                    .networks()
                    .map(|network| network.to_string())
                    .collect(),
            ),
            max_concurrent_resolutions: Some(server.max_concurrent_resolutions),
            ipv6: Some(String::from(server.ipv6.as_str())),
            qname_minimization: Some(String::from(server.minimization.as_str())),
            delegation_bytes: Some(server.delegation_bytes as u64),
            resolution_deadline_ms: Some(as_millis(server.resolution_deadline)),
            upstream_timeout_ms: Some(as_millis(server.upstream_timeout)),
            max_retries: Some(u32::try_from(server.max_retries).unwrap_or(u32::MAX)),
            // Written only where the file named them, as `root_hints` is, so a file that leaves
            // them to `upstream_timeout_ms` and `max_retries` reads back the same.
            forwarder_timeout_ms: server.forwarder_timeout.map(as_millis),
            forwarder_retries: server
                .forwarder_retries
                .map(|n| u32::try_from(n).unwrap_or(u32::MAX)),
            forwarder_concurrency: Some(server.forwarder_concurrency.count()),
            latency_alpha: Some(server.latency_alpha),
            cache_bytes: Some(server.cache_bytes as u64),
            minimum_ttl: Some(server.minimum_ttl),
            maximum_ttl: Some(server.maximum_ttl),
            failure_ttl: Some(server.failure_ttl),
            denial_without_soa_ttl: Some(server.denial_without_soa_ttl),
            stale_ttl: Some(server.stale_ttl),
            stale_answer_ttl: Some(server.stale_answer_ttl),
            stale_reset_ttl: Some(server.stale_reset_ttl),
            stale_max_wait_ms: Some(server.stale_max_wait_ms),
            prefetch_trigger_percent: Some(server.prefetch_trigger_percent),
            prefetch_minimum_ttl: Some(server.prefetch_minimum_ttl),
            rebind_protection: Some(server.rebinding.is_on()),
            rebind_allow: Some(
                server
                    .rebinding
                    .allowed()
                    .iter()
                    .map(ToString::to_string)
                    .collect(),
            ),
            rebind_inside: Some(
                server
                    .rebinding
                    .inside()
                    .iter()
                    .map(ToString::to_string)
                    .collect(),
            ),
            rebind_nat64: Some(
                server
                    .rebinding
                    .nat64()
                    .iter()
                    .map(ToString::to_string)
                    .collect(),
            ),
            local_zones: Some(server.local_zones == zone::Served::Locally),
            // Always written, the same as every other setting of this file. An empty list writes
            // `forward = []`, which is TOML an operator can read back. Review found the earlier
            // `None`: it made `GET /api/server` answer without a field the schema names, and
            // `tadoru config show server.forward` say there is no such setting.
            forward: Some(server.forwards.iter().map(raw::Forward::from).collect()),
            // Always written, for the reason `forward` is.
            negative_trust_anchor: Some(
                server
                    .negative_anchors
                    .iter()
                    .map(raw::NegativeTrustAnchor::from)
                    .collect(),
            ),
            store_names: Some(server.store_names),
            store_clients: Some(server.store_clients),
            retention_days: Some(server.retention_days),
            retention_mib: Some(server.retention_mib),
            stats_retention_days: Some(server.stats_retention_days),
            // Always written, so `GET /api/server` names the defaults a zone gets.
            zones: Some(raw::ZoneDefaults::from(&server.zone_defaults)),
        }
    }
}

impl raw::Forward {
    /// The rule of each key of one `[[forward]]`, with the default that the check gives a key the
    /// entry leaves out. `suffix` and `to` are required, so they have none.
    pub const RULES: &'static [Rule] = &[
        Rule::of("suffix", &[]),
        Rule::of(
            "to",
            &[
                Limit::LeastItems(1),
                Limit::MostItems(Server::MAX_DESTINATIONS),
            ],
        ),
        Rule::of("dnssec", &[Limit::Choices(&tadoru_core::Dnssec::WORDS)])
            .with_default("\"validate\""),
        Rule::of("note", &[Limit::Bytes(Server::MAX_NOTE_BYTES)]),
        Rule::of("rebind_protection", &[]).with_default("true"),
    ];
}

impl raw::NegativeTrustAnchor {
    /// The rule of each key of one `[[negative_trust_anchor]]`, with the default that the check
    /// gives a key the entry leaves out. `suffix` and `until` are required, so they have none.
    pub const RULES: &'static [Rule] = &[
        Rule::of("suffix", &[]),
        Rule::of("until", &[]),
        Rule::of("note", &[Limit::Bytes(Server::MAX_NOTE_BYTES)]),
        Rule::of("probe", &[]).with_default("true"),
    ];
}

/// One forward back in the shape of the file.
///
/// The suffix and the addresses read back as they are written, and `dnssec` is always written.
/// Writing it only where it is `insecure` would make a round trip of a validated forward lose the
/// word an operator can read. The note is written only where there is one, because a forward
/// without a note has nothing to say rather than an empty thing to say.
impl From<&tadoru_core::Forward> for raw::Forward {
    fn from(forward: &tadoru_core::Forward) -> Self {
        Self {
            suffix: Some(forward.suffix().to_string()),
            to: Some(forward.to().map(ToString::to_string).collect()),
            dnssec: Some(String::from(forward.dnssec().as_str())),
            note: forward.note().map(String::from),
            rebind_protection: Some(forward.rebind_protection()),
        }
    }
}

/// One negative trust anchor back in the shape of the file.
///
/// Every key is written, `probe` too, so a reader sees what the entry does without knowing the
/// default. `until` is written in UTC, which [`moment_text`] explains.
impl From<&tadoru_core::NegativeAnchor> for raw::NegativeTrustAnchor {
    fn from(anchor: &tadoru_core::NegativeAnchor) -> Self {
        Self {
            suffix: Some(anchor.suffix().to_string()),
            until: Some(raw::Moment(moment_text(anchor.until()))),
            note: anchor.note().map(String::from),
            probe: Some(anchor.probe()),
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use std::time::UNIX_EPOCH;

    fn parse(text: &str) -> Result<Server, ConfigError> {
        let raw: raw::Server = toml::from_str(text).expect("the test wrote valid TOML");
        Server::validate(raw, Path::new("server.toml"))
    }

    /// `ecs_send` takes off or two prefix lengths, and `ecs_accept` off or trusted. Both are off
    /// by default, which is what RFC 7871 section 11.1 asks for.
    #[test]
    fn the_client_subnet_settings_are_off_by_default_and_read_strictly() {
        let default = parse("").unwrap();
        assert_eq!(default.ecs_send(), None);
        assert!(!default.ecs_accept());
        let on = parse("ecs_send = \"24/56\"\necs_accept = \"trusted\"").unwrap();
        assert_eq!(
            on.ecs_send(),
            Some(tadoru_core::SendBits { v4: 24, v6: 56 })
        );
        assert!(on.ecs_accept());
        for bad in ["0/56", "33/56", "24/129", "24", "24/x", "on"] {
            assert!(
                parse(&format!("ecs_send = \"{bad}\"")).is_err(),
                "{bad} is refused"
            );
        }
        assert!(parse("ecs_accept = \"always\"").is_err());
        let round = Server::validate(raw::Server::from(&on), std::path::Path::new("server.toml"));
        assert_eq!(round.unwrap(), on, "the file writes back what it read");
    }

    /// `ecs_network` takes one network of each family that routes on the internet and fits in the
    /// bits of `ecs_send`, and writes it back through the shape of the file. Each refusal names
    /// `ecs_network` and says what is wrong, also where `ecs_send` causes it. Break: drop each
    /// check in turn, or read the network address without the check of routing.
    #[test]
    fn ecs_network_takes_one_public_network_of_each_family() {
        let file = |send: &str, network: &str| {
            parse(&format!("{send}ecs_network = [{network}]")).map(|read| read.ecs_network())
        };
        let on = "ecs_send = \"24/56\"\n";
        let read = file(on, r#""2a00:1450:4000::/40", "93.184.216.0/24""#).unwrap();
        assert_eq!(
            read.networks()
                .map(|net| net.to_string())
                .collect::<Vec<_>>(),
            vec!["93.184.216.0/24", "2a00:1450:4000::/40"]
        );
        // A wide network whose first address routes is taken. Its network address is what goes out.
        assert!(file(on, r#""172.0.0.0/8""#).is_ok());
        // The networks inside 2001::/23 that the IANA registry marks as globally reachable.
        for public in [
            "2001:4:112::/48",
            "2001:20::/28",
            "2001:3::/32",
            "2001::/32",
        ] {
            assert!(file(on, &format!("\"{public}\"")).is_ok(), "{public}");
        }
        assert!(file(on, "").unwrap().is_empty());
        assert!(
            file("", "").unwrap().is_empty(),
            "an empty list needs no ecs_send"
        );
        assert!(parse("").unwrap().ecs_network().is_empty());
        let shape = parse(&format!(
            "{on}ecs_network = [\"93.184.216.0/24\", \"2a00:1450:4000::/40\"]"
        ))
        .unwrap();
        let round = Server::validate(raw::Server::from(&shape), Path::new("server.toml")).unwrap();
        assert_eq!(round, shape, "the file writes back what it read");

        let refused = [
            (
                on,
                r#""93.184.216.1/24""#,
                "93.184.216.1/24 has bits set past its first 24. Write the network as 93.184.216.0/24",
            ),
            (
                on,
                r#""a network""#,
                "a network is not an address or a prefix",
            ),
            (
                on,
                r#""::ffff:93.184.216.0/120""#,
                "::ffff:93.184.216.0/120 is an IPv4 network written as IPv6. Write it as IPv4",
            ),
            (
                on,
                r#""10.1.0.0/16""#,
                "10.1.0.0/16 does not route on the internet, so authoritative servers can ignore it",
            ),
            (
                on,
                r#""172.16.0.0/12""#,
                "172.16.0.0/12 does not route on the internet",
            ),
            (
                on,
                r#""192.168.1.0/24""#,
                "192.168.1.0/24 does not route on the internet",
            ),
            (
                on,
                r#""100.64.0.0/24""#,
                "100.64.0.0/24 does not route on the internet",
            ),
            (
                on,
                r#""198.51.100.0/24""#,
                "198.51.100.0/24 does not route on the internet",
            ),
            (
                on,
                r#""fd00::/8""#,
                "fd00::/8 does not route on the internet",
            ),
            (
                on,
                r#""2001:db8:5::/48""#,
                "2001:db8:5::/48 does not route on the internet",
            ),
            (
                on,
                r#""0.0.0.0/0""#,
                "0.0.0.0/0 does not route on the internet",
            ),
            (
                on,
                r#""100:0:0:1::/64""#,
                "100:0:0:1::/64 does not route on the internet",
            ),
            (
                on,
                r#""5f00::/16""#,
                "5f00::/16 does not route on the internet",
            ),
            (
                on,
                r#""2001:2:1::/48""#,
                "2001:2:1::/48 does not route on the internet",
            ),
            (
                on,
                r#""2001:10::/28""#,
                "2001:10::/28 does not route on the internet",
            ),
            (
                on,
                r#""2001:1::/48""#,
                "2001:1::/48 does not route on the internet",
            ),
            (
                on,
                r#""192.88.99.2""#,
                "192.88.99.2 does not route on the internet",
            ),
            (
                on,
                r#""192.0.0.8""#,
                "192.0.0.8 does not route on the internet",
            ),
            (
                on,
                r#""3fff::/20""#,
                "3fff::/20 does not route on the internet",
            ),
            (
                on,
                r#""3fff:5::/48""#,
                "3fff:5::/48 does not route on the internet",
            ),
            (
                on,
                r#""2001:2::/48""#,
                "2001:2::/48 does not route on the internet",
            ),
            (
                on,
                r#""fec0::/10""#,
                "fec0::/10 does not route on the internet",
            ),
            (
                on,
                r#""64:ff9b:1::/48""#,
                "64:ff9b:1::/48 does not route on the internet",
            ),
            (
                on,
                r#""100::/64""#,
                "100::/64 does not route on the internet",
            ),
            (
                on,
                r#""93.184.216.0/24", "9.9.9.0/24""#,
                "93.184.216.0/24 and 9.9.9.0/24 are both IPv4 networks. Name at most one network of each family",
            ),
            (
                on,
                r#""2a00:1450::/32", "2a00:1451::/32""#,
                "are both IPv6 networks",
            ),
            (
                on,
                r#""93.184.216.0/24", "2a00:1450::/32", "9.9.9.0/24""#,
                "are both IPv4 networks",
            ),
            (
                "",
                r#""93.184.216.0/24""#,
                "names a network, and ecs_send is off, so no query carries it. Empty ecs_network, or turn on ecs_send",
            ),
            (
                "ecs_send = \"off\"\n",
                r#""93.184.216.0/24""#,
                "ecs_send is off",
            ),
            (
                on,
                r#""93.184.216.0/25""#,
                "93.184.216.0/25 is longer than the 24 bits of an IPv4 address that ecs_send sends. Shorten the network, or raise ecs_send",
            ),
            (
                on,
                r#""93.184.216.7""#,
                "93.184.216.7 is longer than the 24 bits of an IPv4 address",
            ),
            (
                on,
                r#""2a00:1450:4000::/57""#,
                "is longer than the 56 bits of an IPv6 address",
            ),
        ];
        for (send, network, words) in refused {
            let error = file(send, network).expect_err(network);
            assert_eq!(
                error.setting.as_deref(),
                Some("ecs_network"),
                "{network}: {error}"
            );
            assert!(error.to_string().contains(words), "{network}: {error}");
        }
    }

    #[test]
    fn an_empty_file_is_the_defaults() {
        assert_eq!(parse("").unwrap(), Server::default());
    }

    /// The mode and the list are one value. A file that asks to walk and names forwarders says two
    /// things, and an empty list beside `recurse` says the same thing twice.
    #[test]
    fn recursion_beside_forwarders_is_refused() {
        assert_eq!(
            parse("resolution = \"recurse\"").unwrap().resolving(),
            &Resolving::Recurse
        );
        assert_eq!(
            parse("resolution = \"recurse\"\nforwarders = []")
                .unwrap()
                .resolving(),
            &Resolving::Recurse
        );
        let error = parse("resolution = \"recurse\"\nforwarders = [\"9.9.9.9\"]").unwrap_err();
        assert_eq!(error.setting.as_deref(), Some("resolution"));
        let error = parse("resolution = \"iterate\"").unwrap_err();
        assert_eq!(error.setting.as_deref(), Some("resolution"));
        assert!(error.to_string().contains("forward or recurse"), "{error}");
        assert_eq!(
            parse("forwarders = [\"9.9.9.9\"]").unwrap().resolving(),
            &Resolving::Forward(vec![tadoru_core::Forwarder::Plain(
                "9.9.9.9:53".parse().unwrap()
            )]),
            "forward is the default"
        );
    }

    /// A root hint is an address of a host on a network, named once, and a list holds one at
    /// least. Left out, the server uses its own list.
    #[test]
    fn root_hints_are_held_to_what_the_walk_asks() {
        assert_eq!(parse("").unwrap().root_hints(), None);
        let hints = parse("root_hints = [\"192.0.2.53\", \"2001:db8::53\"]").unwrap();
        assert_eq!(hints.root_hints().map(<[IpAddr]>::len), Some(2));

        for (text, setting) in [
            ("root_hints = []", "root_hints"),
            ("root_hints = [\"127.0.0.1\"]", "root_hints[0]"),
            (
                "root_hints = [\"192.0.2.53\", \"192.0.2.53\"]",
                "root_hints[1]",
            ),
            ("root_hints = [\"a.root-servers.net\"]", "root_hints[0]"),
            ("root_hints = [\"192.0.2.53:53\"]", "root_hints[0]"),
        ] {
            let error = parse(text).unwrap_err();
            assert_eq!(error.setting.as_deref(), Some(setting), "{text}: {error}");
        }
    }

    #[test]
    fn aggressive_nsec_is_on_unless_turned_off() {
        assert!(parse("").unwrap().aggressive_nsec());
        assert!(!parse("aggressive_nsec = false").unwrap().aggressive_nsec());
    }

    #[test]
    fn dnssec_sha1_takes_the_forward_words() {
        assert_eq!(parse("").unwrap().dnssec_sha1(), Sha1::Insecure);
        assert_eq!(
            parse("dnssec_sha1 = \"validate\"").unwrap().dnssec_sha1(),
            Sha1::Validate
        );
        assert_eq!(
            parse("dnssec_sha1 = \"insecure\"").unwrap().dnssec_sha1(),
            Sha1::Insecure
        );
        let error = parse("dnssec_sha1 = \"off\"").unwrap_err();
        assert_eq!(error.setting.as_deref(), Some("dnssec_sha1"));
        assert!(
            error.to_string().contains("validate or insecure"),
            "{error}"
        );
    }

    #[test]
    fn minimization_is_one_of_three_modes() {
        assert_eq!(parse("").unwrap().minimization(), Minimization::Relaxed);
        assert_eq!(
            parse("qname_minimization = \"strict\"")
                .unwrap()
                .minimization(),
            Minimization::Strict
        );
        assert_eq!(
            parse("qname_minimization = \"off\"")
                .unwrap()
                .minimization(),
            Minimization::Off
        );
        let error = parse("qname_minimization = \"on\"").unwrap_err();
        assert_eq!(error.setting.as_deref(), Some("qname_minimization"));
    }

    #[test]
    fn the_delegation_store_has_a_floor() {
        assert_eq!(parse("").unwrap().delegation_bytes(), 8 * 1024 * 1024);
        let error = parse("delegation_bytes = 1024").unwrap_err();
        assert_eq!(error.setting.as_deref(), Some("delegation_bytes"));
    }

    #[test]
    fn every_value_set_reaches_the_domain_type() {
        let server = parse(
            r#"
            forwarders = ["1.1.1.1", "9.9.9.9:5353"]
            resolution_deadline_ms = 5000
            upstream_timeout_ms = 1500
            max_retries = 4
            latency_alpha = 35
            cache_bytes = 134217728
            minimum_ttl = 30
            maximum_ttl = 3600
            failure_ttl = 120
            store_names = false
            store_clients = false
            rebind_protection = false
            rebind_allow = ["nas.example.com"]
            local_zones = false
            "#,
        )
        .unwrap();

        assert_eq!(
            server.forwarders()[0],
            tadoru_core::Forwarder::Plain("1.1.1.1:53".parse().unwrap())
        );
        assert_eq!(
            server.forwarders()[1],
            tadoru_core::Forwarder::Plain("9.9.9.9:5353".parse().unwrap())
        );
        assert_eq!(server.resolution_deadline, Duration::from_millis(5000));
        assert_eq!(server.upstream_timeout, Duration::from_millis(1500));
        assert_eq!(server.max_retries, 4);
        assert_eq!(server.latency_alpha, 35);
        assert_eq!(server.cache_bytes, 134_217_728);
        assert_eq!(server.minimum_ttl, 30);
        assert_eq!(server.maximum_ttl, 3600);
        assert_eq!(server.failure_ttl, 120);
        assert!(!server.store_names);
        assert!(!server.store_clients);
        assert!(!server.rebinding.is_on());
        assert_eq!(
            server.rebinding.allowed(),
            [dns_proto::Name::from_text("nas.example.com").unwrap()]
        );
        assert_eq!(server.local_zones(), zone::Served::Upstream);
    }

    /// An entry that is not a name is refused, naming the setting and the entry.
    ///
    /// A label of seventy characters, because a name holds sixty-three per label. An empty entry
    /// is refused as well, and this one is the mistake an operator makes by pasting a URL.
    #[test]
    fn a_rebind_exception_that_is_not_a_name_is_refused() {
        let long = "x".repeat(70);
        let error = parse(&format!("rebind_allow = [\"{long}.example.com\"]")).unwrap_err();
        let message = error.to_string();
        assert!(message.contains("rebind_allow"), "{message}");
        assert!(message.contains(&long), "{message}");
        assert!(parse("rebind_allow = [\"\"]").is_err(), "an empty entry");
    }

    /// The cap is a cap. A list of exceptions this long is a list that means something else.
    #[test]
    fn too_many_rebind_exceptions_are_refused() {
        let names: Vec<String> = (0..=Server::MAX_REBIND_ALLOW)
            .map(|n| format!("\"n{n}.example.com\""))
            .collect();
        let text = format!("rebind_allow = [{}]", names.join(", "));
        let error = parse(&text).unwrap_err();
        assert!(error.to_string().contains("rebind_allow"));
        let text = format!("rebind_allow = [{}]", names[..names.len() - 1].join(", "));
        assert_eq!(
            parse(&text).unwrap().rebinding.allowed().len(),
            Server::MAX_REBIND_ALLOW,
            "the cap itself is permitted"
        );
    }

    /// The prefixes an operator calls inside, read and kept in the order they were written.
    #[test]
    fn the_prefixes_this_network_calls_inside_are_read() {
        let server = parse(
            r#"
            rebind_inside = ["2001:db8:1234::/56", "198.51.7.0/24", "198.51.100.7"]
            "#,
        )
        .unwrap();
        let written: Vec<String> = server
            .rebinding
            .inside()
            .iter()
            .map(ToString::to_string)
            .collect();
        assert_eq!(
            written,
            ["2001:db8:1234::/56", "198.51.7.0/24", "198.51.100.7"]
        );
        // A missing setting is an empty list rather than a default prefix.
        assert!(parse("").unwrap().rebinding.inside().is_empty());

        // And the list survives the way back to the file's own shape, which is what the write path
        // and `GET /api/server` both answer with. A value that reads and does not write back is a
        // setting an operator loses on their next edit.
        let text = toml::to_string(&raw::Server::from(&server)).unwrap();
        assert_eq!(parse(&text).unwrap().rebinding, server.rebinding);
        assert!(text.contains("2001:db8:1234::/56"), "{text}");
    }

    /// Every refusal, each read for the reason it gives rather than for failing.
    ///
    /// The word beside each entry is the part of the message that says which rule refused it. A
    /// test that asks only whether the parse failed passes on an entry refused for the wrong
    /// reason, and two of these entries are refused by rules that arrived later than they did.
    ///
    /// The zero-length prefix is the one worth its own line. It holds every address of its family,
    /// so a server that took it refuses every answer that carries one.
    #[test]
    fn a_rebind_prefix_that_cannot_work_is_refused() {
        for (text, because) in [
            (
                "rebind_inside = [\"not an address\"]",
                "not an address or a prefix",
            ),
            (
                "rebind_inside = [\"192.168.1.42/24\"]",
                "not an address or a prefix",
            ),
            (
                "rebind_inside = [\"0.0.0.0/0\"]",
                "every address of its family",
            ),
            ("rebind_inside = [\"::/0\"]", "every address of its family"),
            (
                "rebind_inside = [\"::ffff:10.0.0.0/104\"]",
                "holds an IPv4 address",
            ),
            // The range the first version of this rule walked past. It holds every mapped IPv4
            // address and its own base address converts to nothing, so the refusal reads the
            // overlap rather than the entry's own address.
            (
                "rebind_inside = [\"::fffe:0:0/95\"]",
                "holds an IPv4 address",
            ),
            ("rebind_inside = [\"::1\"]", "holds an IPv4 address"),
            ("rebind_inside = [\"::/64\"]", "holds an IPv4 address"),
            (
                "rebind_inside = [\"10.0.0.0/8\", \"10.0.0.0/8\"]",
                "named twice",
            ),
        ] {
            let error = parse(text).unwrap_err().to_string();
            assert!(error.contains("rebind_inside"), "{text}: {error}");
            assert!(error.contains(because), "{text}: {error}");
        }
        let many: Vec<String> = (0..=Server::MAX_REBIND_INSIDE)
            .map(|n| format!("\"2001:db8:{n:x}::/64\""))
            .collect();
        let error = parse(&format!("rebind_inside = [{}]", many.join(", ")))
            .unwrap_err()
            .to_string();
        assert!(error.contains("rebind_inside"), "{error}");
        let text = format!("rebind_inside = [{}]", many[..many.len() - 1].join(", "));
        assert_eq!(
            parse(&text).unwrap().rebinding.inside().len(),
            Server::MAX_REBIND_INSIDE,
            "the cap itself is permitted"
        );
    }

    /// The NAT64 prefixes, read and held to the six lengths RFC 6052 defines.
    #[test]
    fn the_nat64_prefixes_are_read() {
        let server = parse(r#"rebind_nat64 = ["64:ff9b::/96", "2001:db8:122:300::/56"]"#).unwrap();
        let written: Vec<String> = server
            .rebinding
            .nat64()
            .iter()
            .map(ToString::to_string)
            .collect();
        assert_eq!(written, ["64:ff9b::/96", "2001:db8:122:300::/56"]);
        assert!(parse("").unwrap().rebinding.nat64().is_empty());

        // And it survives the way back to the file's own shape.
        let text = toml::to_string(&raw::Server::from(&server)).unwrap();
        assert_eq!(parse(&text).unwrap().rebinding, server.rebinding);
    }

    /// A prefix the check cannot read an address out of is refused, with the reason.
    ///
    /// Every length RFC 6052 section 2.2 does not define, because the embedded octets are defined
    /// for six lengths and nowhere else. An IPv4 entry is refused for the same reason: there is
    /// nothing to translate.
    #[test]
    fn a_nat64_prefix_of_another_length_is_refused() {
        for text in [
            "rebind_nat64 = [\"64:ff9b::/95\"]",
            "rebind_nat64 = [\"64:ff9b::/97\"]",
            "rebind_nat64 = [\"64:ff9b::/128\"]",
            "rebind_nat64 = [\"::/0\"]",
            "rebind_nat64 = [\"10.0.0.0/8\"]",
        ] {
            let error = parse(text).unwrap_err().to_string();
            assert!(error.contains("rebind_nat64"), "{text}: {error}");
            assert!(error.contains("RFC 6052"), "{text}: {error}");
        }
        // Each of the six is accepted, at a prefix that masks clean for that length.
        for text in [
            "2001:db8::/32",
            "2001:db8:100::/40",
            "2001:db8:122::/48",
            "2001:db8:122:300::/56",
            "2001:db8:122:344::/64",
            "64:ff9b::/96",
        ] {
            let server = parse(&format!("rebind_nat64 = [\"{text}\"]")).unwrap();
            assert_eq!(server.rebinding.nat64().len(), 1, "{text}");
        }
        // A name given twice, and one more than the file carries.
        let twice = parse(r#"rebind_nat64 = ["64:ff9b::/96", "64:ff9b::/96"]"#)
            .unwrap_err()
            .to_string();
        assert!(twice.contains("named twice"), "{twice}");

        // Every other length is refused, rather than the four a list of examples would cover. A
        // seventh length added to the code with nothing added here passed the earlier version of
        // this test, and the reading ignores a length it does not know.
        for prefix in (0..=128u8).filter(|prefix| !NAT64_PREFIX_LENGTHS.contains(prefix)) {
            let text = format!("rebind_nat64 = [\"2000::/{prefix}\"]");
            assert!(parse(&text).is_err(), "{text} was accepted");
        }

        // The rest of the refusals, each with the reason it gives. Review found every one of them.
        for (text, because) in [
            // The well-known prefix at another length, which no translator uses.
            (r#"rebind_nat64 = ["64:ff9b::/32"]"#, "well-known prefix"),
            // The reserved octet filled, at the one length that reaches it.
            (r#"rebind_nat64 = ["64:ff9b:0:0:ff00::/96"]"#, "reserves"),
            // Every part of IPv6 that is not a translator's to use. The IPv4-in-IPv6 space, a
            // multicast group, link-local, unique-local and loopback. The NAT64 rule is read first,
            // so an entry in one of these serves an address the built-in ranges refuse.
            (r#"rebind_nat64 = ["::ffff:0:0/96"]"#, "translator can have"),
            (r#"rebind_nat64 = ["ff0e::/32"]"#, "translator can have"),
            (r#"rebind_nat64 = ["fe80::/64"]"#, "translator can have"),
            (r#"rebind_nat64 = ["fc00::/32"]"#, "translator can have"),
            (r#"rebind_nat64 = ["::/96"]"#, "translator can have"),
            // Prefixes whose addresses carry an IPv4 address already.
            (
                r#"rebind_nat64 = ["2002:a9fe:a9fe::/96"]"#,
                "6to4 or Teredo",
            ),
            (r#"rebind_nat64 = ["2001::/32"]"#, "6to4 or Teredo"),
            (r#"rebind_nat64 = ["2001:2::/48"]"#, "6to4 or Teredo"),
            // Two that nest, where the answer would follow the file order. Both ways round, because
            // the check reads the list as it grows.
            (
                r#"rebind_nat64 = ["2001:db8:122::/48", "2001:db8:122:344::/64"]"#,
                "the same addresses",
            ),
            (
                r#"rebind_nat64 = ["2001:db8:122:344::/64", "2001:db8:122::/48"]"#,
                "the same addresses",
            ),
            // A NAT64 prefix that swallows a `rebind_inside` entry turns that entry off.
            (
                "rebind_inside = [\"2001:db8:122:344::/64\"]\nrebind_nat64 = [\"2001:db8:122::/48\"]",
                "which rebind_inside names",
            ),
        ] {
            let error = parse(text).unwrap_err().to_string();
            assert!(error.contains("rebind_nat64"), "{text}: {error}");
            assert!(error.contains(because), "{text}: {error}");
        }

        // The local-use prefix of RFC 8215 is accepted, and so is a NAT64 prefix inside a
        // `rebind_inside` one, which is where a network-specific prefix lives.
        for text in [
            r#"rebind_nat64 = ["64:ff9b:1::/48"]"#,
            "rebind_inside = [\"2001:db8:1234::/56\"]\nrebind_nat64 = [\"2001:db8:1234:5::/96\"]",
        ] {
            assert_eq!(parse(text).unwrap().rebinding.nat64().len(), 1, "{text}");
        }

        // The cap itself is permitted, and one past it is not.
        let many: Vec<String> = (0..=Server::MAX_REBIND_NAT64)
            .map(|n| format!("\"2001:db8:{n:x}::/48\""))
            .collect();
        let error = parse(&format!("rebind_nat64 = [{}]", many.join(", ")))
            .unwrap_err()
            .to_string();
        assert!(error.contains("rebind_nat64"), "{error}");
        let text = format!("rebind_nat64 = [{}]", many[..many.len() - 1].join(", "));
        assert_eq!(
            parse(&text).unwrap().rebinding.nat64().len(),
            Server::MAX_REBIND_NAT64,
            "the cap itself is permitted"
        );
    }

    /// Every range, at the last permitted value and the first value past it.
    ///
    /// `context` holds the companion setting where a cross-field rule would
    /// otherwise decide the outcome: the default `upstream_timeout_ms` is 2000,
    /// so a deadline of 100 is refused by that rule rather than by its range,
    /// and the test would pass while proving nothing about the range.
    #[test]
    fn every_range_is_tested_at_both_ends() {
        struct Case {
            setting: &'static str,
            inside: &'static str,
            outside: Option<&'static str>,
            context: &'static str,
        }
        let case = |setting, inside, outside, context| Case {
            setting,
            inside,
            outside,
            context,
        };

        let cases = [
            case(
                "resolution_deadline_ms",
                "100",
                Some("99"),
                "upstream_timeout_ms = 100",
            ),
            case(
                "resolution_deadline_ms",
                "10000",
                Some("10001"),
                "upstream_timeout_ms = 100",
            ),
            case(
                "upstream_timeout_ms",
                "100",
                Some("99"),
                "resolution_deadline_ms = 10000",
            ),
            // No case past the top of upstream_timeout_ms. The deadline's own
            // ceiling is 10000 and the timeout must not outlive it, so a
            // timeout of 10001 is refused by the cross-field rule first. The
            // range's top end is unreachable, and a case here would assert the
            // other rule while looking like it asserted this one.
            case("max_retries", "10", Some("11"), ""),
            case("max_retries", "0", None, ""),
            case(
                "forwarder_timeout_ms",
                "100",
                Some("99"),
                "resolution_deadline_ms = 10000",
            ),
            // No case past the top of forwarder_timeout_ms, for the reason of upstream_timeout_ms:
            // the deadline's ceiling refuses 10001 first.
            case("forwarder_retries", "10", Some("11"), ""),
            case("forwarder_retries", "0", None, ""),
            case("forwarder_concurrency", "1", Some("0"), ""),
            case("forwarder_concurrency", "2", Some("3"), ""),
            case("recursion_parallel", "1", Some("0"), ""),
            case("recursion_parallel", "3", Some("4"), ""),
            case("latency_alpha", "1", Some("0"), ""),
            case("latency_alpha", "100", Some("101"), ""),
            // Zero is the smallest a count can be, so there is nothing below it
            // to write down. The type is the check.
            case("minimum_ttl", "0", None, ""),
            case(
                "minimum_ttl",
                "86400",
                Some("86401"),
                "maximum_ttl = 604800",
            ),
            case("maximum_ttl", "60", Some("59"), ""),
            case("maximum_ttl", "604800", Some("604801"), ""),
            case("failure_ttl", "1", Some("0"), ""),
            case("failure_ttl", "300", Some("301"), ""),
            // Zero is the default and keeps none, so there is nothing below it to refuse.
            case("denial_without_soa_ttl", "0", None, ""),
            case("denial_without_soa_ttl", "300", Some("301"), ""),
            case("stale_ttl", "604800", Some("604801"), ""),
            case("stale_answer_ttl", "1", Some("0"), ""),
            case("stale_answer_ttl", "300", Some("301"), ""),
            case("stale_reset_ttl", "1", Some("0"), ""),
            case("stale_reset_ttl", "300", Some("301"), ""),
            case("stale_max_wait_ms", "1800", Some("1801"), ""),
            case("prefetch_trigger_percent", "50", Some("51"), ""),
            case("prefetch_minimum_ttl", "1", Some("0"), ""),
            case(
                "prefetch_minimum_ttl",
                "86400",
                Some("86401"),
                "maximum_ttl = 604800",
            ),
            case("lame_interval_minutes", "30", Some("29"), ""),
            case("lame_interval_minutes", "1440", Some("1441"), ""),
            case("rate_queries_per_minute", "1000000", Some("1000001"), ""),
            case(
                "rate_udp_queries_per_minute",
                "1000000",
                Some("1000001"),
                "",
            ),
            case("rate_udp_queries_per_minute", "0", None, ""),
            case("rate_resolutions_per_minute", "100000", Some("100001"), ""),
            case("rate_resolutions_in_flight", "1000", Some("1001"), ""),
            case("rate_connections", "1000", Some("1001"), ""),
            case("rate_window_minutes", "1", Some("0"), ""),
            case("rate_window_minutes", "60", Some("61"), ""),
            case("rate_window_minutes", "60", Some("256"), ""),
            case("rate_prefix", "\"8/32\"", Some("\"7/32\""), ""),
            case("rate_prefix", "\"32/128\"", Some("\"33/128\""), ""),
            case("rate_prefix", "\"24/32\"", Some("\"24/31\""), ""),
            case("rate_prefix", "\"24/128\"", Some("\"24/129\""), ""),
            case("edns_answer_payload", "512", Some("511"), ""),
            case("edns_answer_payload", "4096", Some("4097"), ""),
            case("edns_upstream_payload", "512", Some("511"), ""),
            case("edns_upstream_payload", "4096", Some("4097"), ""),
            case("max_concurrent_resolutions", "1", Some("0"), ""),
            case("max_concurrent_resolutions", "1024", Some("1025"), ""),
            case("cache_bytes", "32768", Some("32767"), ""),
        ];

        for Case {
            setting,
            inside,
            outside,
            context,
        } in cases
        {
            let permitted = format!("{context}\n{setting} = {inside}");
            assert!(
                parse(&permitted).is_ok(),
                "{setting} = {inside} was refused with {context:?}"
            );

            let Some(outside) = outside else { continue };
            let refused = format!("{context}\n{setting} = {outside}");
            let error =
                parse(&refused).expect_err("a value past the end of the range was permitted");
            assert!(
                error.to_string().contains(setting),
                "the message did not name {setting}: {error}"
            );
        }
    }

    /// `rate_window_minutes` reads 1 to 60, 1 where it is absent, and refuses the rest with the
    /// words of the other ranges. 256 does not fit the byte that holds the value, so it is checked
    /// before it narrows. Break: narrow before the check, and 256 reads as 0.
    #[test]
    fn the_window_of_the_rate_limits_is_one_to_sixty_minutes() {
        assert_eq!(parse("").unwrap().rate_window_minutes(), 1);
        assert_eq!(
            parse("rate_window_minutes = 5")
                .unwrap()
                .rate_window_minutes(),
            5
        );
        assert_eq!(
            parse("rate_window_minutes = 60")
                .unwrap()
                .rate_window_minutes(),
            60
        );
        for outside in [0, 61, 256] {
            let error = parse(&format!("rate_window_minutes = {outside}"))
                .expect_err("a window outside its range");
            assert_eq!(error.setting.as_deref(), Some("rate_window_minutes"));
            let text = error.to_string();
            assert!(
                text.contains(&format!("{outside} minutes is outside 1 to 60 minutes")),
                "{text}"
            );
        }
    }

    /// `rate_udp_queries_per_minute` reads 0 to 1000000. Without it, the bar of UDP is the value of
    /// `rate_queries_per_minute`, whatever that one says, and the shape of the file names no key,
    /// so a later change of `rate_queries_per_minute` still reaches it. A value written is kept
    /// and written back, 0 included. Breaks: a fixed default of 1000; `Some` in the shape of the
    /// file where the file names none.
    #[test]
    fn the_bar_of_udp_takes_the_other_bar_unless_it_is_written() {
        assert_eq!(parse("").unwrap().rate_udp_queries_per_minute(), 1000);
        let other = parse("rate_queries_per_minute = 300").unwrap();
        assert_eq!(other.rate_udp_queries_per_minute(), 300);
        let shape = raw::Server::from(&other);
        assert_eq!(shape.rate_udp_queries_per_minute, None);
        let text = toml::to_string(&shape).unwrap();
        assert!(!text.contains("rate_udp_queries_per_minute"), "{text}");
        assert_eq!(
            parse("rate_queries_per_minute = 0")
                .unwrap()
                .rate_udp_queries_per_minute(),
            0
        );
        for written in [0, 100, 1_000_000] {
            let server = parse(&format!(
                "rate_queries_per_minute = 300\nrate_udp_queries_per_minute = {written}"
            ))
            .unwrap();
            assert_eq!(server.rate_udp_queries_per_minute(), written);
            assert_eq!(server.rate_queries_per_minute(), 300);
            let shape = raw::Server::from(&server);
            assert_eq!(shape.rate_udp_queries_per_minute, Some(written));
        }
        // `tadoru config show` prints the bar in use, written or not. Break: drop its case in
        // `setting_value_of`, and the read of a file without it is refused.
        let shown = |text: &str| {
            crate::setting_value_of(FILE, text, "rate_udp_queries_per_minute")
                .unwrap()
                .and_then(|value| value.as_integer())
        };
        assert_eq!(shown("rate_queries_per_minute = 300\n"), Some(300));
        assert_eq!(shown(""), Some(1000));
        assert_eq!(shown("rate_udp_queries_per_minute = 50\n"), Some(50));
        let error = parse("rate_udp_queries_per_minute = 1000001").expect_err("past its range");
        assert_eq!(
            error.setting.as_deref(),
            Some("rate_udp_queries_per_minute")
        );
        assert!(
            error
                .to_string()
                .contains("1000001 is outside 0 to 1000000"),
            "{error}"
        );
    }

    /// `rate_prefix` reads two lengths in the form of its pattern, 24/56 where it is absent, and
    /// writes them back without leading zeros. It refuses each value outside the form or the ranges
    /// with the setting named and the words of both ranges. Breaks: `1..=32` for
    /// `8..=32`; a read by `u8::from_str` alone, which takes `+24` and ` 24`.
    #[test]
    fn the_rate_prefix_reads_two_lengths() {
        let read = |value: &str| {
            parse(&format!("rate_prefix = \"{value}\""))
                .map(|server| (server.rate_prefix().v4(), server.rate_prefix().v6()))
        };
        assert_eq!(parse("").unwrap().rate_prefix(), RatePrefix::DEFAULT);
        assert_eq!(read("32/128").unwrap(), (32, 128));
        assert_eq!(read("8/32").unwrap(), (8, 32));
        assert_eq!(read("20/44").unwrap(), (20, 44));
        assert_eq!(read("024/056").unwrap(), (24, 56));
        let written = |value: &str| {
            parse(&format!("rate_prefix = \"{value}\""))
                .unwrap()
                .rate_prefix()
                .to_string()
        };
        assert_eq!(written("024/056"), "24/56");
        assert_eq!(written("32/128"), "32/128");
        for refused in [
            "7/56",
            "33/56",
            "24/31",
            "24/129",
            "256/56",
            "24",
            "24/",
            "/56",
            "a/56",
            "+24/56",
            " 24/56",
            "24/56 ",
            "24 /56",
            "24/56/1",
            "",
            "0024/56",
            "24/0056",
            "\u{ff12}4/56",
            "24/\u{0665}6",
        ] {
            let error = read(refused).expect_err(refused);
            assert_eq!(error.setting.as_deref(), Some("rate_prefix"), "{refused:?}");
            let text = error.to_string();
            assert!(
                text.contains(&format!(
                    "is \"{refused}\", and it takes two prefix lengths such as \"24/56\": 8 to 32 \
                     bits of an IPv4 address and 32 to 128 of an IPv6 one"
                )),
                "{refused:?}: {text}"
            );
        }
    }

    /// A timeout longer than the deadline never fires, so the second upstream
    /// is never tried.
    #[test]
    fn a_timeout_longer_than_the_deadline_is_refused() {
        let error = parse("resolution_deadline_ms = 1000\nupstream_timeout_ms = 2000")
            .expect_err("the timeout outlives the deadline");
        let text = error.to_string();
        assert!(text.contains("upstream_timeout_ms"), "{text}");
        assert!(text.contains("resolution_deadline_ms"), "{text}");
    }

    /// A wait of a forwarder past the deadline never ends, so the next forwarder is never asked.
    /// It is refused as `upstream_timeout_ms` is, and a wait equal to the deadline passes. Break:
    /// drop the check, and 1001 under a deadline of 1000 passes.
    #[test]
    fn a_forwarder_timeout_longer_than_the_deadline_is_refused() {
        for (text, deadline) in [
            (
                "resolution_deadline_ms = 1000\nupstream_timeout_ms = 500\nforwarder_timeout_ms = 1001",
                "1000",
            ),
            ("forwarder_timeout_ms = 3001", "3000"),
        ] {
            let error = parse(text).expect_err("the wait outlives the deadline");
            assert_eq!(
                error.setting.as_deref(),
                Some("forwarder_timeout_ms"),
                "{error}"
            );
            let message = error.to_string();
            assert!(message.contains("resolution_deadline_ms"), "{message}");
            assert!(message.contains(deadline), "{message}");
        }
        // The control: at the deadline, each passes.
        for text in [
            "resolution_deadline_ms = 1000\nupstream_timeout_ms = 500\nforwarder_timeout_ms = 1000",
            "forwarder_timeout_ms = 3000",
        ] {
            let server = parse(text).unwrap_or_else(|error| panic!("{text:?}: {error}"));
            assert_eq!(server.forwarder_timeout(), server.resolution_deadline());
        }
    }

    /// Without its keys, a forwarder waits `upstream_timeout_ms` and takes `max_retries`, and the
    /// shape of the file names neither key, so a later change of the two reaches the forwarder.
    /// Breaks: a fixed default of 2000 and 2, or `Some` in the shape of the file.
    #[test]
    fn without_its_keys_a_forwarder_takes_the_timeout_and_the_retries_of_today() {
        let server = parse("upstream_timeout_ms = 1500\nmax_retries = 4").unwrap();
        assert_eq!(server.forwarder_timeout(), Duration::from_millis(1500));
        assert_eq!(server.forwarder_retries(), 4);
        let shape = raw::Server::from(&server);
        assert_eq!(
            (shape.forwarder_timeout_ms, shape.forwarder_retries),
            (None, None)
        );
        let text = toml::to_string(&shape).unwrap();
        assert!(
            !text.contains("forwarder_timeout_ms") && !text.contains("forwarder_retries"),
            "{text}"
        );
        let fresh = parse("").unwrap();
        assert_eq!(
            (fresh.forwarder_timeout(), fresh.forwarder_retries()),
            (Duration::from_millis(2000), 2)
        );
    }

    /// `forwarder_concurrency` reads 1 where the file names none and 2 where it says so, and the
    /// shape of the file writes the value back, so a file with the key parses, writes back and
    /// parses to the same value (RACE-11). 0 and 3 are refused by the test of every range. Break:
    /// read 2 as one at a time.
    #[test]
    fn forwarder_concurrency_is_one_by_default_and_two_where_set() {
        let fresh = parse("").unwrap();
        assert_eq!(fresh.forwarder_concurrency(), Concurrency::One);
        assert_eq!(raw::Server::from(&fresh).forwarder_concurrency, Some(1));
        let two = parse("forwarder_concurrency = 2").unwrap();
        assert_eq!(two.forwarder_concurrency(), Concurrency::Two);
        let shape = raw::Server::from(&two);
        assert_eq!(shape.forwarder_concurrency, Some(2));
        let again = parse(&toml::to_string(&shape).unwrap()).unwrap();
        assert_eq!(again.forwarder_concurrency(), Concurrency::Two);
    }

    /// `denial_without_soa_ttl` reads 0 where the file names none, which keeps no bare denial, and
    /// the value the file names from 0 to 300. The shape of the file writes it back, so it parses to
    /// the same value again. 301 is refused by the test of every range. Break: a default of 30.
    #[test]
    fn denial_without_soa_ttl_is_0_by_default_and_reads_its_value() {
        let fresh = parse("").unwrap();
        assert_eq!(fresh.denial_without_soa_ttl(), 0);
        assert_eq!(raw::Server::from(&fresh).denial_without_soa_ttl, Some(0));
        for seconds in [0, 60, 300] {
            let read = parse(&format!("denial_without_soa_ttl = {seconds}")).unwrap();
            assert_eq!(read.denial_without_soa_ttl(), seconds);
            let shape = raw::Server::from(&read);
            assert_eq!(shape.denial_without_soa_ttl, Some(seconds));
            let again = parse(&toml::to_string(&shape).unwrap()).unwrap();
            assert_eq!(again.denial_without_soa_ttl(), seconds);
        }
    }

    /// `recursion_parallel` reads 1 where the file names none, and 2 and 3 where it says so. The
    /// shape of the file writes the value back, so a file with the key parses, writes back and
    /// parses to the same value. 0 and 4 are refused by the test of every range. Break: read 3 as 2.
    #[test]
    fn recursion_parallel_is_one_by_default_and_reads_its_value() {
        let fresh = parse("").unwrap();
        assert_eq!(fresh.recursion_parallel(), RecursionParallel::One);
        assert_eq!(raw::Server::from(&fresh).recursion_parallel, Some(1));
        for (text, parallel) in [
            ("1", RecursionParallel::One),
            ("2", RecursionParallel::Two),
            ("3", RecursionParallel::Three),
        ] {
            let read = parse(&format!("recursion_parallel = {text}")).unwrap();
            assert_eq!(read.recursion_parallel(), parallel, "{text}");
            let shape = raw::Server::from(&read);
            assert_eq!(shape.recursion_parallel, Some(parallel.count()));
            let again = parse(&toml::to_string(&shape).unwrap()).unwrap();
            assert_eq!(again.recursion_parallel(), parallel, "{text}");
        }
    }

    /// With its keys, a forwarder takes them, and `upstream_timeout_ms` and `max_retries` keep
    /// their own values. The shape of the file names both keys. Break: read the old pair in the
    /// accessors.
    #[test]
    fn a_forwarder_takes_its_own_keys_and_the_others_keep_their_values() {
        let server = parse(
            "upstream_timeout_ms = 1500\nmax_retries = 4\n\
             forwarder_timeout_ms = 700\nforwarder_retries = 0",
        )
        .unwrap();
        assert_eq!(server.forwarder_timeout(), Duration::from_millis(700));
        assert_eq!(server.forwarder_retries(), 0);
        assert_eq!(server.upstream_timeout(), Duration::from_millis(1500));
        assert_eq!(server.max_retries(), 4);
        let shape = raw::Server::from(&server);
        assert_eq!(
            (shape.forwarder_timeout_ms, shape.forwarder_retries),
            (Some(700), Some(0))
        );
    }

    /// A floor above the ceiling is two rules that cannot both hold.
    #[test]
    fn a_ttl_floor_above_the_ceiling_is_refused() {
        let error = parse("minimum_ttl = 3600\nmaximum_ttl = 300")
            .expect_err("the floor is above the ceiling");
        let text = error.to_string();
        assert!(text.contains("minimum_ttl"), "{text}");
        assert!(text.contains("maximum_ttl"), "{text}");
        // Equal is a policy, not a mistake: every answer keeps one lifetime.
        assert!(parse("minimum_ttl = 300\nmaximum_ttl = 300").is_ok());
    }

    /// A name in the test's own words, so a failure reads as the name rather than as an unwrap.
    fn name(text: &str) -> dns_proto::Name<'static> {
        dns_proto::Name::from_text(text).unwrap_or_else(|| panic!("{text} is a name"))
    }

    /// Every part of a `[[forward]]` reaches the domain type, and `dnssec` defaults to `validate`.
    ///
    /// Two entries, in the order the file wrote them, and the shorter suffix is written first. The
    /// set keeps that order, because a refusal about an entry names its place in the file. The
    /// longest suffix wins at the lookup instead, which the last assertion reads.
    #[test]
    fn a_forward_reaches_the_domain_type() {
        let server = parse(
            r#"
            [[forward]]
            suffix = "lan"
            to = ["10.0.0.1"]

            [[forward]]
            suffix = "home.lan"
            to = ["192.168.1.1", "192.168.1.2:5353"]
            dnssec = "insecure"
            note = "the router holds these names"
            "#,
        )
        .unwrap();

        let forwards: Vec<&tadoru_core::Forward> = server.forwards().iter().collect();
        assert_eq!(forwards.len(), 2);
        assert_eq!(forwards[0].suffix(), &name("lan"), "the file order");
        assert_eq!(forwards[0].note(), None, "an entry with no note has none");
        assert_eq!(
            forwards[0].dnssec(),
            &tadoru_core::Dnssec::Validate,
            "the default where the entry names no word"
        );
        assert_eq!(forwards[1].suffix(), &name("home.lan"));
        let to: Vec<String> = forwards[1].to().map(ToString::to_string).collect();
        assert_eq!(to.len(), 2);
        assert!(to[0].ends_with(":53"), "the default port: {to:?}");
        assert!(to[1].ends_with(":5353"), "{to:?}");
        assert_eq!(forwards[1].dnssec().as_str(), "insecure");
        assert_eq!(forwards[1].note(), Some("the router holds these names"));
        // The deeper suffix answers for a name inside both, whichever order the file used, and it
        // comes back with its place in the file.
        assert_eq!(
            server
                .forwards()
                .for_name(&name("tablet.home.lan"))
                .map(|(at, forward)| (at, forward.suffix().clone())),
            Some((1, name("home.lan")))
        );
    }

    /// A file with no `[[forward]]` forwards no suffix, which is what the default is.
    ///
    /// The file shape still names the key, with an empty list. `GET /api/server` answers with that
    /// shape, so a field that disappeared would be a field the schema names and the answer omits.
    /// Review found the earlier `None`, and this is the assertion that keeps it gone.
    #[test]
    fn no_forward_is_permitted_and_means_no_suffix_forwarding() {
        let server = parse("").unwrap();
        assert!(server.forwards().is_empty());
        assert_eq!(
            raw::Server::from(&server).forward.map(|held| held.len()),
            Some(0),
            "the answer names the setting with an empty list"
        );
        assert!(
            toml::to_string(&raw::Server::from(&server))
                .expect("the file shape writes")
                .contains("forward = []"),
            "an empty list is TOML an operator can read back"
        );
    }

    /// Every refusal one `[[forward]]` can earn, each naming the entry and the key.
    ///
    /// The setting is asserted rather than the rendered line, so moving a name into the problem
    /// text cannot keep this green. The position is in the setting, because an entry has no id and
    /// its place in the file is the only way to point at it.
    #[test]
    fn every_forward_refusal_names_the_entry_and_the_key() {
        struct Case {
            text: &'static str,
            setting: &'static str,
            says: &'static str,
        }
        let case = |text, setting, says| Case {
            text,
            setting,
            says,
        };

        let cases = [
            case(
                "[[forward]]\nto = [\"10.0.0.1\"]\n",
                "forward[0].suffix",
                "is missing",
            ),
            case(
                "[[forward]]\nsuffix = \"\"\nto = [\"10.0.0.1\"]\n",
                "forward[0].suffix",
                "is not a name",
            ),
            case(
                "[[forward]]\nsuffix = \".\"\nto = [\"10.0.0.1\"]\n",
                "forward[0].suffix",
                "forwarders",
            ),
            case(
                "[[forward]]\nsuffix = \"localhost\"\nto = [\"10.0.0.1\"]\n",
                "forward[0].suffix",
                "loopback",
            ),
            case(
                "[[forward]]\nsuffix = \"db.LOCALHOST\"\nto = [\"10.0.0.1\"]\n",
                "forward[0].suffix",
                "loopback",
            ),
            case(
                "[[forward]]\nsuffix = \"invalid\"\nto = [\"10.0.0.1\"]\n",
                "forward[0].suffix",
                "NXDOMAIN",
            ),
            case(
                "[[forward]]\nsuffix = \"nope.invalid\"\nto = [\"10.0.0.1\"]\n",
                "forward[0].suffix",
                "NXDOMAIN",
            ),
            case(
                "[[forward]]\nsuffix = \"home.lan\"\nto = [\"10.0.0.1\"]\n\
                 [[forward]]\nsuffix = \"home.lan\"\nto = [\"10.0.0.2\"]\n",
                "forward[1].suffix",
                "forward[0]",
            ),
            case(
                "[[forward]]\nsuffix = \"home.lan\"\n",
                "forward[0].to",
                "is missing",
            ),
            case(
                "[[forward]]\nsuffix = \"home.lan\"\nto = []\n",
                "forward[0].to",
                "holds no address",
            ),
            // The index of the address, because this refusal is about one of up to eight
            // rather than about the list. The three above are about the list itself.
            case(
                "[[forward]]\nsuffix = \"home.lan\"\nto = [\"router.example.com\"]\n",
                "forward[0].to[0]",
                "is not an address",
            ),
            case(
                "[[forward]]\nsuffix = \"home.lan\"\nto = [\"10.0.0.1\"]\ndnssec = \"off\"\n",
                "forward[0].dnssec",
                "validate or insecure",
            ),
            // A note says why validation is off, so an entry that validates has nothing for it to
            // explain. Both spellings of validating: the default, and the word written out.
            case(
                "[[forward]]\nsuffix = \"home.lan\"\nto = [\"10.0.0.1\"]\nnote = \"why\"\n",
                "forward[0].note",
                "a forward that validates",
            ),
            case(
                "[[forward]]\nsuffix = \"home.lan\"\nto = [\"10.0.0.1\"]\n\
                 dnssec = \"validate\"\nnote = \"why\"\n",
                "forward[0].note",
                "a forward that validates",
            ),
        ];

        for Case {
            text,
            setting,
            says,
        } in cases
        {
            let Err(error) = parse(text) else {
                panic!("{text} was permitted");
            };
            assert_eq!(error.setting.as_deref(), Some(setting), "{text}");
            let said = error.to_string();
            assert!(said.contains(says), "{said} does not say {says:?}");
        }
    }

    /// `test` is forwardable, and the two reserved names are not.
    ///
    /// RFC 6761 section 6.2 lets an administrator configure `test` otherwise, and a `[[forward]]`
    /// for it is how they do so. Sections 6.3 and 6.4 leave no such room for the other two.
    #[test]
    fn the_test_name_can_be_forwarded_and_the_reserved_ones_cannot() {
        let server = parse("[[forward]]\nsuffix = \"test\"\nto = [\"10.0.0.1\"]\n").unwrap();
        assert_eq!(server.forwards().len(), 1);
        for reserved in Server::NOT_FORWARDED.map(|(name, _)| name) {
            let text = format!("[[forward]]\nsuffix = \"{reserved}\"\nto = [\"10.0.0.1\"]\n");
            assert!(parse(&text).is_err(), "{reserved} was permitted");
        }
    }

    /// A forward at `resolver.arpa` or under it is refused in any case, and one for the wider
    /// `arpa` is accepted, because `resolver.arpa` still wins over it on the query path.
    #[test]
    fn a_forward_under_resolver_arpa_is_refused_and_one_for_arpa_is_not() {
        for suffix in ["resolver.arpa", "_dns.resolver.arpa", "Resolver.ARPA"] {
            let text = format!("[[forward]]\nsuffix = \"{suffix}\"\nto = [\"10.0.0.1\"]\n");
            let refused = parse(&text).expect_err("resolver.arpa stays here");
            assert_eq!(
                refused.setting.as_deref(),
                Some("forward[0].suffix"),
                "{suffix}"
            );
            assert!(
                refused.to_string().contains("encrypted endpoints"),
                "{refused}"
            );
        }
        let server = parse("[[forward]]\nsuffix = \"arpa\"\nto = [\"10.0.0.1\"]\n").unwrap();
        assert_eq!(server.forwards().len(), 1);
    }

    /// Every reserved name is a name this build reads.
    ///
    /// [`suffix_of`] skips a literal it cannot parse, so a typo in that table would drop the
    /// refusal instead of failing. This is the test that holds the table to real names.
    #[test]
    fn every_name_that_cannot_be_forwarded_is_a_name() {
        for (reserved, _) in Server::NOT_FORWARDED {
            assert!(
                dns_proto::Name::from_text(reserved).is_some(),
                "{reserved} is not a name this build reads"
            );
        }
    }

    /// A note is bounded in bytes, and the bound itself is permitted.
    ///
    /// Bytes rather than characters, because what has to fit an answer is bytes. So the case past
    /// the bound is written in characters that take two bytes each, which a count of characters
    /// would let through.
    #[test]
    fn a_note_past_the_bound_or_holding_a_control_character_is_refused() {
        // Every case carries `insecure`, because a note on a forward that validates is its own
        // refusal and would stand in for the one each case is about.
        let entry = |note: &str| {
            format!(
                "[[forward]]\nsuffix = \"home.lan\"\nto = [\"10.0.0.1\"]\n\
                 dnssec = \"insecure\"\nnote = \"{note}\"\n"
            )
        };
        let inside = "n".repeat(Server::MAX_NOTE_BYTES);
        assert_eq!(
            parse(&entry(&inside))
                .unwrap()
                .forwards()
                .iter()
                .next()
                .unwrap()
                .note(),
            Some(inside.as_str()),
            "the bound itself is permitted"
        );

        let outside = "é".repeat(Server::MAX_NOTE_BYTES / 2 + 1);
        assert_eq!(outside.chars().count(), Server::MAX_NOTE_BYTES / 2 + 1);
        assert!(outside.len() > Server::MAX_NOTE_BYTES, "two bytes each");
        let error = parse(&entry(&outside)).expect_err("a note past the bound");
        assert_eq!(error.setting.as_deref(), Some("forward[0].note"));
        assert!(error.to_string().contains("bytes"), "{error}");

        let error = parse(&entry("one\\ntwo")).expect_err("a line break in published text");
        assert_eq!(error.setting.as_deref(), Some("forward[0].note"));
        assert!(error.to_string().contains("control character"), "{error}");
    }

    /// The one entry of a negative trust anchor, with `until` as the test writes it.
    fn anchor(suffix: &str, until: &str) -> String {
        format!("[[negative_trust_anchor]]\nsuffix = \"{suffix}\"\nuntil = {until}\n")
    }

    /// `until` is a TOML date and time in the file and a string in JSON, and both name one moment.
    /// The offset counts: 20:00 at +02:00 is 18:00 in UTC.
    #[test]
    fn a_negative_anchor_reaches_the_domain_type() {
        let at = UNIX_EPOCH + Duration::from_secs(1_790_877_600); // 2026-10-01T18:00:00Z
        for until in [
            "2026-10-01T18:00:00Z",
            "\"2026-10-01T18:00:00Z\"",
            "2026-10-01T20:00:00+02:00",
            "2026-10-01 18:00:00z",
        ] {
            let server = parse(&anchor("broken.example", until)).unwrap();
            let entry = server.negative_anchors().iter().next().unwrap();
            assert_eq!(entry.suffix(), &name("broken.example"), "{until}");
            assert_eq!(entry.until(), at, "{until}");
            assert_eq!(entry.note(), None);
            assert!(
                entry.probe(),
                "the probe is on unless the entry says otherwise"
            );
        }

        let text = format!(
            "{}note = \"their key rollover failed\"\nprobe = false\n",
            anchor("broken.example", "2026-10-01T18:00:00.5Z")
        );
        let server = parse(&text).unwrap();
        let entry = server.negative_anchors().iter().next().unwrap();
        assert_eq!(entry.until(), at + Duration::from_millis(500));
        assert_eq!(entry.note(), Some("their key rollover failed"));
        assert!(!entry.probe());
    }

    #[test]
    fn no_negative_anchor_is_permitted_and_means_every_name_validates() {
        assert!(parse("").unwrap().negative_anchors().is_empty());
        assert!(
            parse("negative_trust_anchor = []")
                .unwrap()
                .negative_anchors()
                .is_empty()
        );
    }

    /// Each refusal of the file read names the entry and the key, so the operator finds the line.
    #[test]
    fn every_negative_anchor_refusal_names_the_entry_and_the_key() {
        let good = anchor("good.example", "2026-10-01T18:00:00Z");
        let cases = [
            (
                "[[negative_trust_anchor]]\nuntil = 2026-10-01T18:00:00Z\n".to_owned(),
                "negative_trust_anchor[1].suffix",
                "is missing",
            ),
            (
                anchor("bad..name", "2026-10-01T18:00:00Z"),
                "negative_trust_anchor[1].suffix",
                "is not a name",
            ),
            (
                anchor(".", "2026-10-01T18:00:00Z"),
                "negative_trust_anchor[1].suffix",
                "dnssec_validation = false",
            ),
            (
                anchor("GOOD.example.", "2026-11-01T18:00:00Z"),
                "negative_trust_anchor[1].suffix",
                "negative_trust_anchor[0] already names",
            ),
            (
                "[[negative_trust_anchor]]\nsuffix = \"x.example\"\n".to_owned(),
                "negative_trust_anchor[1].until",
                "is missing",
            ),
            (
                anchor("x.example", "2026-10-01T18:00:00"),
                "negative_trust_anchor[1].until",
                "no offset",
            ),
            (
                anchor("x.example", "2026-10-01"),
                "negative_trust_anchor[1].until",
                "both a date and a time",
            ),
            (
                anchor("x.example", "18:00:00"),
                "negative_trust_anchor[1].until",
                "both a date and a time",
            ),
            (
                anchor("x.example", "\"tomorrow\""),
                "negative_trust_anchor[1].until",
                "not a date and time",
            ),
            (
                anchor("x.example", "1969-12-31T23:59:59Z"),
                "negative_trust_anchor[1].until",
                "before 1970",
            ),
            (
                anchor("x.example", "\"2026-02-30T18:00:00Z\""),
                "negative_trust_anchor[1].until",
                "not a date and time",
            ),
            (
                format!(
                    "{}note = \"one\\ntwo\"\n",
                    anchor("x.example", "2026-10-01T18:00:00Z")
                ),
                "negative_trust_anchor[1].note",
                "control character",
            ),
        ];
        for (entry, setting, says) in cases {
            let error = parse(&format!("{good}{entry}")).expect_err(&entry);
            assert_eq!(error.setting.as_deref(), Some(setting), "{entry}");
            assert!(error.to_string().contains(says), "{entry}: {error}");
        }

        // A key the entry does not have is refused by the file read, with its name.
        let text = format!("{good}probes = true\n");
        let error = toml::from_str::<raw::Server>(&text).expect_err("a misspelled key");
        assert!(error.to_string().contains("probes"), "{error}");
    }

    /// The first and the last moment the file can name read, and one past either end is refused.
    #[test]
    fn until_is_held_to_what_the_file_can_write_back() {
        for (until, kept) in [
            ("1970-01-01T00:00:00Z", true),
            ("1970-01-01T00:30:00+01:00", false),
            ("9999-12-31T23:59:59.999999999Z", true),
            ("9999-12-31T23:30:00-01:00", false),
        ] {
            let result = parse(&anchor("x.example", until));
            assert_eq!(result.is_ok(), kept, "{until}: {result:?}");
        }
    }

    /// The cap is a cap, and the cap itself is permitted.
    #[test]
    fn too_many_negative_anchors_are_refused() {
        let entry = |at: usize| anchor(&format!("s{at}.example"), "2026-10-01T18:00:00Z");
        let text: String = (0..=Server::MAX_NEGATIVE_ANCHORS).map(entry).collect();
        let error = parse(&text).expect_err("one entry past the cap");
        assert_eq!(error.setting.as_deref(), Some("negative_trust_anchor"));
        let text: String = (0..Server::MAX_NEGATIVE_ANCHORS).map(entry).collect();
        assert_eq!(
            parse(&text).unwrap().negative_anchors().len(),
            Server::MAX_NEGATIVE_ANCHORS
        );
    }

    /// The write path takes an `until` 7 days ahead and refuses one a second later, and 8 days. It
    /// refuses a new entry that already ended. An unchanged entry that ended does not refuse an edit
    /// of another setting, and a new note is a changed entry. While the grace policy applies, each
    /// new or changed entry is refused, and an unchanged one is not.
    #[test]
    fn the_write_path_holds_until_to_a_week_ahead() {
        use tadoru_core::{Clock, NegativeAnchor, NegativeAnchors};
        let file = Path::new("server.toml");
        let now = UNIX_EPOCH + Duration::from_secs(1_790_877_600);
        let week = Server::LONGEST_NEGATIVE_ANCHOR;
        let entry = |suffix: &str, until: SystemTime, note: Option<&str>| {
            NegativeAnchor::new(name(suffix), until, note.map(str::to_owned), true)
        };
        let ended = entry("old.example", now - Duration::from_secs(86_400), None);
        let running = NegativeAnchors::new(vec![ended.clone()]);
        let check = |written: Vec<NegativeAnchor>, clock: Option<Clock>| {
            check_written_anchors(&running, &NegativeAnchors::new(written), now, clock, file)
        };
        let refused = |written: Vec<NegativeAnchor>, clock: Option<Clock>, says: &str| {
            let error = check(written, clock).expect_err(says);
            assert_eq!(
                error.setting.as_deref(),
                Some("negative_trust_anchor[1].until")
            );
            assert!(error.problem.contains(says), "{}", error.problem);
        };

        assert!(
            check(
                vec![ended.clone(), entry("x.example", now + week, None)],
                None
            )
            .is_ok()
        );
        refused(
            vec![
                ended.clone(),
                entry("x.example", now + week + Duration::from_secs(1), None),
            ],
            None,
            "at most 7 days after it is written",
        );
        refused(
            vec![
                ended.clone(),
                entry("x.example", now + 8 * Duration::from_secs(86_400), None),
            ],
            None,
            "so by 2026-10-08T18:00:00Z",
        );
        refused(
            vec![ended.clone(), entry("x.example", now, None)],
            None,
            "is 2026-10-01T18:00:00Z, which is not in the future",
        );
        assert!(
            check(vec![ended.clone()], None).is_ok(),
            "an unchanged entry that ended refuses nothing"
        );
        let noted = entry("old.example", ended.until(), Some("written again"));
        let error = check(vec![noted], None).expect_err("a new note is a changed entry");
        assert_eq!(
            error.setting.as_deref(),
            Some("negative_trust_anchor[0].until")
        );

        let fresh = entry("x.example", now + Duration::from_secs(3_600), None);
        for clock in [Clock::Wrong, Clock::Unconfirmed] {
            refused(
                vec![ended.clone(), fresh.clone()],
                Some(clock),
                &format!("the clock of this machine is {}", clock.as_str()),
            );
            assert!(check(vec![ended.clone()], Some(clock)).is_ok());
        }
        for clock in [Clock::Synchronized, Clock::Assumed] {
            assert!(check(vec![ended.clone(), fresh.clone()], Some(clock)).is_ok());
        }
    }

    /// A moment writes back in UTC, and what it writes reads as the same moment.
    #[test]
    fn a_moment_writes_back_as_the_same_moment_in_utc() {
        for (written, back) in [
            ("2026-10-01T20:00:00+02:00", "2026-10-01T18:00:00Z"),
            ("2028-02-29T23:59:60Z", "2028-03-01T00:00:00Z"),
            ("2026-10-01T18:00:00.25Z", "2026-10-01T18:00:00.25Z"),
            ("1970-01-01T00:00:00Z", "1970-01-01T00:00:00Z"),
            ("9999-12-31T23:59:59Z", "9999-12-31T23:59:59Z"),
        ] {
            let at = moment(Path::new("server.toml"), "until", written).unwrap();
            assert_eq!(moment_text(at), back, "{written}");
            assert_eq!(moment(Path::new("server.toml"), "until", back).unwrap(), at);
        }
    }

    #[test]
    fn too_many_forwards_and_too_many_destinations_are_refused() {
        let entry =
            |at: usize| format!("[[forward]]\nsuffix = \"s{at}.lan\"\nto = [\"10.0.0.1\"]\n");
        let text: String = (0..=Server::MAX_FORWARDS).map(entry).collect();
        let error = parse(&text).expect_err("one entry past the cap");
        assert_eq!(error.setting.as_deref(), Some("forward"));
        let text: String = (0..Server::MAX_FORWARDS).map(entry).collect();
        assert_eq!(parse(&text).unwrap().forwards().len(), Server::MAX_FORWARDS);

        let destination = |at: usize| format!("\"10.0.0.{at}\"");
        let to: Vec<String> = (1..=Server::MAX_DESTINATIONS + 1)
            .map(destination)
            .collect();
        let text = format!(
            "[[forward]]\nsuffix = \"home.lan\"\nto = [{}]\n",
            to.join(", ")
        );
        let error = parse(&text).expect_err("one address past the cap");
        assert_eq!(error.setting.as_deref(), Some("forward[0].to"));
        let text = format!(
            "[[forward]]\nsuffix = \"home.lan\"\nto = [{}]\n",
            to[..to.len() - 1].join(", ")
        );
        assert_eq!(
            parse(&text)
                .unwrap()
                .forwards()
                .iter()
                .next()
                .unwrap()
                .to()
                .count(),
            Server::MAX_DESTINATIONS
        );
    }

    /// The list is bounded by entries and by addresses, and a refusal says which count it read.
    #[test]
    fn forwarders_hold_at_most_the_bound() {
        let list = |count: usize| {
            let entries: Vec<String> = (1..=count).map(|at| format!("\"192.0.2.{at}\"")).collect();
            format!("forwarders = [{}]", entries.join(", "))
        };
        let most = Server::MAX_FORWARDERS;
        assert_eq!(parse(&list(most)).unwrap().forwarders().len(), most);
        let error = parse(&list(most + 1)).unwrap_err().to_string();
        assert!(error.contains("forwarders"), "{error}");
        assert!(
            error.contains(&format!("holds {} entries", most + 1)),
            "{error}"
        );

        // Few entries, many addresses: encrypted entries of `first` and `second` addresses.
        let pair = |first: usize, second: usize| {
            let entry = |from: usize, count: usize| {
                let addresses: Vec<String> = (from..from + count)
                    .map(|at| format!("192.0.2.{at}"))
                    .collect();
                format!("\"tls://dns{from}.example.net ({})\"", addresses.join(", "))
            };
            format!("forwarders = [{}, {}]", entry(1, first), entry(100, second))
        };
        assert_eq!(parse(&pair(4, 4)).unwrap().forwarders().len(), 2);
        let error = parse(&pair(4, 5)).unwrap_err().to_string();
        assert!(error.contains("holds 9 addresses in all"), "{error}");
    }

    #[test]
    fn no_forwarders_is_permitted_and_means_no_forwarding() {
        assert!(parse("forwarders = []").unwrap().forwarders().is_empty());
    }

    #[test]
    fn a_forwarder_that_is_a_name_is_refused() {
        let error =
            parse(r#"forwarders = ["dns.example.com"]"#).expect_err("a name is not an address");
        assert!(error.to_string().contains("forwarders"), "{error}");
    }

    /// The encrypted forms read into their entries, with the port of each transport where the
    /// entry names none.
    #[test]
    fn the_encrypted_forms_of_a_forwarder_are_read() {
        let server = parse(
            r#"forwarders = [
                "tls://dns.quad9.net (9.9.9.9, 149.112.112.112)",
                "https://cloudflare-dns.com/dns-query (1.1.1.1, 1.0.0.1)",
                "quic://dns.adguard-dns.com:8853 (94.140.14.14)",
                "https://dns.google/dns-query{?dns} (8.8.8.8)",
                "tls://[2606:4700:4700::1111]:8853 (2606:4700:4700::1111)",
                "https://dns.example/a(b) (192.0.2.1)",
            ]"#,
        )
        .unwrap();
        let written: Vec<String> = server
            .forwarders()
            .iter()
            .map(ToString::to_string)
            .collect();
        assert_eq!(
            written,
            [
                "tls://dns.quad9.net (9.9.9.9, 149.112.112.112)",
                "https://cloudflare-dns.com/dns-query (1.1.1.1, 1.0.0.1)",
                "quic://dns.adguard-dns.com:8853 (94.140.14.14)",
                "https://dns.google/dns-query (8.8.8.8)",
                "tls://[2606:4700:4700::1111]:8853 (2606:4700:4700::1111)",
                "https://dns.example/a(b) (192.0.2.1)",
            ]
        );
        // An HTTPS entry can name port 53, and TLS and QUIC cannot.
        assert!(
            parse(r#"forwarders = ["https://dns.example.net:53/dns-query (192.0.2.1)"]"#).is_ok()
        );
    }

    /// Each of the eight refusals of the design, by the words its message carries, and naming the
    /// entry.
    #[test]
    fn each_refusal_of_an_encrypted_forwarder_names_the_entry() {
        let refused = |entry: &str, words: &str| {
            let text = format!("forwarders = [{entry:?}]");
            let error = parse(&text).expect_err(entry);
            let message = error.to_string();
            assert!(message.contains(words), "{entry}: {message}");
            assert!(message.contains("forwarders[0]"), "{entry}: {message}");
        };
        // 1. A scheme that is not tcp, tls, https, quic or h3.
        refused(
            "udp://dns.example.net (192.0.2.1)",
            "other than tcp, tls, https, quic and h3",
        );
        // 2. A name with no parentheses after it.
        refused("tls://dns.example.net", "never looks a forwarder up");
        // 3. An https entry with no path.
        refused("https://dns.example.net (192.0.2.1)", "/dns-query");
        // 4. An https entry with a query string. `{?dns}` is the exception, read above.
        refused(
            "https://dns.example.net/dns-query?dns=x (192.0.2.1)",
            "has a query",
        );
        // 5. A name that is not a host name and not an address.
        refused("tls://dns_example.net (192.0.2.1)", "neither a host name");
        refused(
            "tls://resolver.123 (192.0.2.1)",
            "last label is not digits alone",
        );
        // 6. A wildcard address, or a port of zero. The address of this machine is the cross-file
        // check, which `cross_file.rs` holds.
        refused("tls://dns.example.net (0.0.0.0)", "every address");
        refused("tls://dns.example.net (::ffff:0.0.0.0)", "every address");
        refused("tls://dns.example.net:0 (192.0.2.1)", "port 0");
        // 7. A list that mixes plain and encrypted entries.
        let mixed = parse(r#"forwarders = ["9.9.9.9", "tls://dns.quad9.net (9.9.9.9)"]"#)
            .expect_err("a mixed list");
        assert!(
            mixed.to_string().contains("mixes plain and encrypted"),
            "{mixed}"
        );
        // 8. Port 53 for tls and quic.
        refused("tls://dns.example.net:53 (192.0.2.1)", "port 53");
        refused("quic://dns.example.net:53 (192.0.2.1)", "port 53");
        // And the shapes around them: an address with a port, no closing parenthesis, a port that
        // is not a number, a path on a tls entry.
        refused("tls://dns.example.net (192.0.2.1:853)", "with no port");
        refused("tls://dns.example.net (192.0.2.1", "does not close it");
        refused("tls://dns.example.net:x (192.0.2.1)", "is a number");
        refused("tls://dns.example.net/dns-query (192.0.2.1)", "has a path");
        refused("tls:// dns.example.net (192.0.2.1)", "where the name goes");
        refused("tls:// (192.0.2.1)", "where the name goes");
    }

    /// An encrypted refusal follows the entry, and a plain one starts with its own words, with no
    /// doubled address. The full message is held, so the split cannot move quietly.
    #[test]
    fn the_message_of_a_forwarder_refusal_follows_the_entry_only_where_it_should() {
        let message = |entry: &str| {
            parse(&format!("forwarders = [{entry:?}]"))
                .expect_err(entry)
                .to_string()
        };
        let encrypted = message("udp://x (192.0.2.1)");
        assert!(
            encrypted.ends_with(
                "the entry has a scheme other than tcp, tls, https, quic and h3. tcp:// asks over \
                 plain TCP, which is not encrypted, and tls://, https://, quic:// and h3:// are the \
                 encrypted forms"
            ),
            "{encrypted}"
        );
        let wildcard = message("0.0.0.0");
        assert!(
            wildcard.ends_with(
                ": 0.0.0.0:53 is every address rather than one. As a destination it means this \
                 machine, so a query sent there comes back here and waits for itself. Name the \
                 resolver to ask"
            ),
            "{wildcard}"
        );
        let zero = message("9.9.9.9:0");
        assert!(
            zero.ends_with(
                ": 9.9.9.9:0 asks for port zero, which nothing listens on. Write the port the \
                 resolver holds, or leave the port out to use 53"
            ),
            "{zero}"
        );
    }

    /// A refused encrypted entry of `forwarders` and of `[[forward]] to` shows its scheme and its
    /// host alone, never a user, a password, a path token, a query or a percent-encoded form of
    /// one, each with its own sentinel, whatever the rule that refuses it, a scheme that does not
    /// read included (decision 478, reviews LS1-A-003 and LS1F-002). Breaks: the entry quoted
    /// whole before the rule; the scheme, the name, the port or the path quoted in the rule.
    #[test]
    fn a_refused_forwarder_shows_its_scheme_and_host_alone() {
        let entries = [
            (
                "tls://user:hunter2-a@dns.example (192.0.2.1)",
                "tls://dns.example",
            ),
            (
                "tls://user:hunter2-b@dns.example:x (192.0.2.1)",
                "a URL that does not read",
            ),
            (
                "https://dns.example/hunter2-c?t=hunter2-d (192.0.2.1)",
                "https://dns.example",
            ),
            (
                "https://dns.example:0/%68unter2-e (192.0.2.1)",
                "https://dns.example:0",
            ),
            (
                "https://dns.example/hunter2-f (hunter2-g)",
                "https://dns.example",
            ),
            (
                "tls://hunter2-h_bad (192.0.2.1)",
                "a URL that does not read",
            ),
            (
                "https://dns.example/a b%68unter2-i (192.0.2.1)",
                "https://dns.example",
            ),
            // A `(` in the userinfo, which does not start the list. With no list,
            // a cut at the last `(` shows `https://admin:1234`.
            (
                "https://admin:1234(@dns.example/dns-query",
                "https://dns.example",
            ),
            (
                "https://admin:hunter2-m(@dns.example/dns-query (192.0.2.1)",
                "https://dns.example",
            ),
            (
                "tls://user(hunter2-n:x@dns.example:0 (192.0.2.1)",
                "tls://dns.example:0",
            ),
            // A scheme that holds a credential or a control character (review LS1F-002).
            ("user:hunter2-j@://dns.example (192.0.2.1)", "the entry"),
            ("hunter2-k\t://dns.example (192.0.2.1)", "the entry"),
            (
                "hunter2-l\nINFO forged://dns.example (192.0.2.1)",
                "the entry",
            ),
            // A scheme that reads but is not known: its text is a secret.
            ("hunter2-o://dns.example (192.0.2.1)", "the entry"),
            ("udp://dns.example (192.0.2.1)", "the entry"),
            // The known schemes still show. The text is not trimmed, as the reader does not trim.
            ("tcp://192.0.2.1:x", "a tcp:// entry"),
            (
                "quic://user:hunter2-p@dns.example:53 (192.0.2.1)",
                "quic://dns.example:53",
            ),
            (" tls://dns.example (192.0.2.1)", "the entry"),
            ("tcp://user:hunter2-s@192.0.2.1", "a tcp:// entry"),
            // A plain text that is no address, or that mimics a scheme.
            ("admin:hunter2-q@dns.example", "the entry"),
            (
                "https:/admin:hunter2-r@dns.example/tok3n (192.0.2.1)",
                "the entry",
            ),
        ];
        let forward_of =
            |to: &str| format!("[[forward]]\nsuffix = \"corp.example\"\nto = [{to:?}]\n");
        for (entry, shown) in entries {
            for text in [format!("forwarders = [{entry:?}]"), forward_of(entry)] {
                let refused = parse(&text).expect_err(entry).to_string();
                assert!(refused.contains(&format!("{shown} ")), "{entry}: {refused}");
                assert!(!refused.contains("hunter2"), "{entry}: {refused}");
                assert!(!refused.contains("%68"), "{entry}: {refused}");
                assert!(
                    !refused.contains("tcp://192.0.2.1 names"),
                    "{entry}: {refused}"
                );
            }
        }
    }

    /// A `[[forward]]` reads every form of `forwarders` in `to`, and a revision writes each back as
    /// it read it. A `to` that mixes plain and encrypted destinations is refused, and so is one of
    /// more than 8 addresses in all. The refusals of an encrypted form name the destination.
    #[test]
    fn a_forward_reads_the_encrypted_forms() {
        let forward_of = |to: &str| format!("[[forward]]\nsuffix = \"corp.example\"\nto = {to}\n");
        for destination in [
            "tls://dns.quad9.net (9.9.9.9)",
            "https://dns.google/dns-query (8.8.8.8, 8.8.4.4)",
            "quic://dns.adguard-dns.com:8853 (94.140.14.14)",
            "https://dns.example/a(b (192.0.2.1)",
        ] {
            let server = parse(&forward_of(&format!("[{destination:?}]"))).expect(destination);
            let forward = server.forwards().iter().next().expect("one forward");
            assert!(
                matches!(forward.first(), tadoru_core::Forwarder::Encrypted(_)),
                "{destination}"
            );
            assert_eq!(forward.first().to_string(), destination);
            let written = toml::to_string(&raw::Server::from(&server)).unwrap();
            let again = parse(&written).expect("the written file reads");
            assert_eq!(again.forwards(), server.forwards(), "{destination}");
        }

        let refused = |to: &str, setting: &str, said: &str| {
            let error = parse(&forward_of(to)).expect_err(to);
            assert_eq!(error.setting.as_deref(), Some(setting), "{to}: {error}");
            assert!(error.to_string().contains(said), "{to}: {error}");
        };
        refused(
            "[\"192.168.1.1\", \"tls://dns.quad9.net (9.9.9.9)\"]",
            "forward[0].to",
            "mixes plain and encrypted",
        );
        let addresses = |from: u8, to: u8| -> String {
            (from..=to)
                .map(|last| format!("192.0.2.{last}"))
                .collect::<Vec<_>>()
                .join(", ")
        };
        let nine = format!(
            "[\"tls://a.example ({})\", \"tls://b.example ({})\"]",
            addresses(1, 5),
            addresses(6, 9)
        );
        refused(&nine, "forward[0].to", "holds 9 addresses in all");
        let eight = format!(
            "[\"tls://a.example ({})\", \"tls://b.example ({})\"]",
            addresses(1, 5),
            addresses(6, 8)
        );
        assert!(parse(&forward_of(&eight)).is_ok());
        refused(
            "[\"tls://dns.example.net/dns-query (192.0.2.1)\"]",
            "forward[0].to[0]",
            "has a path",
        );
        refused(
            "[\"ldap://resolver (192.0.2.1)\"]",
            "forward[0].to[0]",
            "the entry has a scheme other than",
        );
        // A name rustls refuses, and the IPv4 wildcard written as an IPv6 address.
        refused(
            "[\"tls://resolver.123 (192.0.2.1)\"]",
            "forward[0].to[0]",
            "last label is not digits alone",
        );
        refused(
            "[\"tls://dns.example.net (::ffff:0.0.0.0)\"]",
            "forward[0].to[0]",
            "every address",
        );
    }

    /// A `tcp://` entry is a plain entry of its own form, in `forwarders` and in the `to` of a
    /// `[[forward]]`: it reads, a revision writes it back with its port, and it reads back the
    /// same. It counts as one of the 8 of a list, a list of it and plain entries is one list, and
    /// a list of it and an encrypted entry of any scheme is refused as mixed, under the name of
    /// the list.
    #[test]
    fn a_tcp_entry_is_plain_in_both_lists() {
        let in_forwarders = |entries: &[String]| format!("forwarders = {entries:?}\n");
        let in_forward = |entries: &[String]| {
            format!("[[forward]]\nsuffix = \"corp.example\"\nto = {entries:?}\n")
        };
        let tcp = |count: u8| -> Vec<String> {
            (1..=count)
                .map(|last| format!("tcp://192.0.2.{last}"))
                .collect()
        };
        for (file, list) in [
            (&in_forwarders as &dyn Fn(&[String]) -> String, "forwarders"),
            (&in_forward, "forward[0].to"),
        ] {
            let eight = parse(&file(&tcp(8))).expect("eight tcp entries");
            let written = toml::to_string(&raw::Server::from(&eight)).unwrap();
            assert!(written.contains("tcp://192.0.2.1:53"), "{written}");
            let again = parse(&written).expect("the written file reads");
            assert_eq!(again.forwarders(), eight.forwarders());
            assert_eq!(again.forwards(), eight.forwards());
            let nine = parse(&file(&tcp(9))).expect_err("nine");
            assert_eq!(nine.setting.as_deref(), Some(list), "{nine}");
            assert!(nine.to_string().contains('9'), "{nine}");
            let with_plain = vec!["tcp://192.0.2.1".to_owned(), "192.0.2.2".to_owned()];
            assert!(parse(&file(&with_plain)).is_ok(), "{list}: tcp and plain");
            for encrypted in [
                "tls://dns.example (192.0.2.9)",
                "https://dns.example/dns-query (192.0.2.9)",
                "quic://dns.example (192.0.2.9)",
            ] {
                let mixed = vec!["tcp://192.0.2.1".to_owned(), encrypted.to_owned()];
                let error = parse(&file(&mixed)).expect_err(encrypted);
                assert_eq!(error.setting.as_deref(), Some(list), "{encrypted}");
                assert!(
                    error.to_string().contains("mixes plain and encrypted"),
                    "{error}"
                );
            }
        }
        assert_eq!(
            parse(&in_forwarders(&tcp(1))).unwrap().forwarders(),
            [tadoru_core::Forwarder::Tcp("192.0.2.1:53".parse().unwrap())]
        );
    }

    /// A refused `tcp://` entry is named by its index, follows the entry as "a tcp:// entry",
    /// and shows no user or password that the text held.
    #[test]
    fn a_refused_tcp_entry_names_its_place_and_no_secret() {
        let error = parse("forwarders = [\"192.0.2.1\", \"tcp://user:hunter2@192.0.2.1\"]\n")
            .expect_err("a user");
        assert_eq!(error.setting.as_deref(), Some("forwarders[1]"));
        let said = error.to_string();
        assert!(
            said.contains("a tcp:// entry names no IP address. A tcp entry is tcp://"),
            "{said}"
        );
        assert!(!said.contains("hunter2"), "{said}");
        let wildcard = parse("forwarders = [\"tcp://0.0.0.0\"]\n").expect_err("a wildcard");
        assert!(
            wildcard
                .to_string()
                .contains("0.0.0.0:53 is every address rather than one"),
            "{wildcard}"
        );
    }

    /// An `h3://` entry is taken in `forwarders` and in the `to` of a `[[forward]]`, as DNS over
    /// HTTPS on HTTP/3, and the file writes it back as it read it. A wrong `h3://`
    /// entry gets the refusal of its rule, which starts with the scheme and the host and shows no
    /// user or password. Break: read `h3` as `https` in `Forwarder::parse`.
    #[test]
    fn an_h3_entry_is_taken_in_both_lists() {
        let server = parse(
            "forwarders = [\"h3://dns.example/tok3n (192.0.2.1)\"]\n\
             [[forward]]\nsuffix = \"corp.example\"\n\
             to = [\"h3://dns.example:8443/dns-query (192.0.2.2)\"]\n",
        )
        .expect("an h3 entry");
        let [tadoru_core::Forwarder::Encrypted(entry)] = server.forwarders() else {
            panic!("{:?}", server.forwarders());
        };
        assert_eq!(
            entry.protocol(),
            &tadoru_core::Encryption::http3("/tok3n").unwrap()
        );
        assert_eq!(entry.name().to_string(), "dns.example");
        assert_eq!(entry.port(), 443);
        assert_eq!(
            entry.addresses().listed(),
            ["192.0.2.1".parse::<std::net::IpAddr>().unwrap()]
        );
        let to: Vec<_> = server
            .forwards()
            .iter()
            .flat_map(|forward| forward.to())
            .collect();
        assert_eq!(
            to.iter().map(ToString::to_string).collect::<Vec<_>>(),
            ["h3://dns.example:8443/dns-query (192.0.2.2)"]
        );
        let round = Server::validate(raw::Server::from(&server), Path::new("server.toml")).unwrap();
        assert_eq!(round, server, "the file writes back what it read");
        let said = |file: &str| {
            let error = parse(file).expect_err(file);
            assert_eq!(error.setting.as_deref(), Some("forwarders[0]"), "{error}");
            error.to_string()
        };
        let user = said("forwarders = [\"h3://user:hunter2@dns.example/dns-query (192.0.2.1)\"]\n");
        assert!(user.contains("names a port that does not read"), "{user}");
        assert!(!user.contains("hunter2"), "{user}");
        let no_path = said("forwarders = [\"h3://dns.example (192.0.2.1)\"]\n");
        assert!(
            no_path.contains("h3://dns.example has no path"),
            "{no_path}"
        );
    }

    /// Every plain entry of phase 02 reads as before, and a plain list holds no encrypted entry.
    #[test]
    fn a_plain_list_reads_as_before() {
        let server =
            parse(r#"forwarders = ["1.1.1.1", "9.9.9.9:5353", "[2620:fe::fe]:53"]"#).unwrap();
        assert_eq!(
            server.forwarders(),
            [
                tadoru_core::Forwarder::Plain("1.1.1.1:53".parse().unwrap()),
                tadoru_core::Forwarder::Plain("9.9.9.9:5353".parse().unwrap()),
                tadoru_core::Forwarder::Plain("[2620:fe::fe]:53".parse().unwrap()),
            ]
        );
    }

    /// Anything this crate can turn into the shape of a file, it reads back
    /// unchanged.
    ///
    /// Both values come through `parse`, so neither is a struct literal that
    /// skipped the checks. A `Duration` assigned directly could hold
    /// microseconds and lose them on the way out; one that came from a file
    /// cannot, because the file writes milliseconds.
    #[test]
    fn a_server_survives_a_round_trip_through_the_file_shape() {
        let far_end = "
            forwarders = [\"1.1.1.1\", \"[2001:db8::1]:5353\"]
            resolution_deadline_ms = 10000
            upstream_timeout_ms = 100
            max_retries = 0
            forwarder_timeout_ms = 10000
            forwarder_retries = 10
            forwarder_concurrency = 2
            recursion_parallel = 3
            latency_alpha = 100
            cache_bytes = 32768
            minimum_ttl = 300
            maximum_ttl = 300
            failure_ttl = 300
            denial_without_soa_ttl = 300
            stale_ttl = 7200
            stale_answer_ttl = 11
            stale_reset_ttl = 13
            stale_max_wait_ms = 17
            prefetch_trigger_percent = 19
            prefetch_minimum_ttl = 23
            store_names = false
            store_clients = false
            dnssec_sha1 = \"validate\"
            aggressive_nsec = false

            [[forward]]
            suffix = \"home.lan\"
            to = [\"192.168.1.1\", \"[2001:db8::1]:5353\"]
            dnssec = \"insecure\"
            note = \"the vendor's chain is broken: touché, and a space or two\"

            [[forward]]
            suffix = \"1.168.192.in-addr.arpa\"
            to = [\"192.168.1.1\"]

            [[negative_trust_anchor]]
            suffix = \"broken.example\"
            until = 2026-10-01T20:00:00.125+02:00
            note = \"their key rollover failed\"
            probe = false

            [[negative_trust_anchor]]
            suffix = \"other.example\"
            until = \"2026-10-02T18:00:00Z\"
        ";

        for server in [Server::default(), parse(far_end).unwrap()] {
            let text = toml::to_string(&raw::Server::from(&server)).unwrap();
            let back = parse(&text).unwrap();
            assert_eq!(back, server, "round trip changed it\n{text}");
        }
    }

    #[test]
    fn a_misspelled_key_is_an_error_naming_the_key() {
        let text = "forwarder = []";
        let source = toml::from_str::<raw::Server>(text).expect_err("a typo");
        let error = ConfigError::unparsable(Path::new("server.toml"), &source, text);
        assert!(error.to_string().contains("forwarder"), "{error}");
    }

    /// The counts of `stats_retention_days`, at 60 KiB a day, must fit a quarter of
    /// `retention_mib`. Worked by hand: a quarter of 512 MiB is 134 217 728 bytes, and 2184 days
    /// take 134 184 960 and 2185 take 134 246 400. A quarter of 64 MiB holds 273 days (16 773 120
    /// of 16 777 216) and not 274. A quarter of 855 MiB is 224 133 120 bytes, exactly 3648 days,
    /// and 3650 need 856. A quarter of 427 MiB is short of the 112 189 440 bytes of the default
    /// 1826 days, and 428 holds them. The refusal names the one key the file writes, and
    /// `stats_retention_days` where it writes both, and it gives both ways out. Breaks: `<` for
    /// `<=`, and 3648 days in 855 MiB are refused; 61 KiB a day, and 2184 days in 512 MiB are
    /// refused; name `stats_retention_days` always, and the file of `retention_mib = 427` names a
    /// key it does not hold.
    #[test]
    fn the_counts_of_the_days_must_fit_a_quarter_of_the_room() {
        for fits in [
            "stats_retention_days = 2184",
            "retention_mib = 64\nstats_retention_days = 273",
            "retention_mib = 855\nstats_retention_days = 3648",
            "retention_mib = 856\nstats_retention_days = 3650",
            "retention_mib = 428",
        ] {
            if let Err(error) = parse(fits) {
                panic!("{fits:?} is refused: {error}");
            }
        }
        for (text, setting, least, most) in [
            (
                "stats_retention_days = 2185",
                "stats_retention_days",
                513,
                2184,
            ),
            (
                "retention_mib = 64\nstats_retention_days = 274",
                "stats_retention_days",
                65,
                273,
            ),
            (
                "retention_mib = 855\nstats_retention_days = 3650",
                "stats_retention_days",
                856,
                3648,
            ),
            ("retention_mib = 427", "retention_mib", 428, 1821),
        ] {
            let error = parse(text).expect_err(text);
            assert_eq!(error.setting.as_deref(), Some(setting), "{text:?}");
            let problem = &error.problem;
            assert!(
                problem.contains(&format!("Raise retention_mib to {least},"))
                    && problem.contains(&format!("lower stats_retention_days to {most}")),
                "{text:?}: {problem}"
            );
        }
    }

    /// Each value reaches its own setting, and goes back out under its own key. Two different
    /// numbers, so a swap of the two shows. Break: swap the fields in `validate`.
    #[test]
    fn the_room_and_the_days_of_the_counts_reach_their_own_settings() {
        let server = parse("retention_mib = 300\nstats_retention_days = 1000").unwrap();
        assert_eq!(
            (server.retention_mib(), server.stats_retention_days()),
            (300, 1000)
        );
        let written = raw::Server::from(&server);
        assert_eq!(
            (written.retention_mib, written.stats_retention_days),
            (Some(300), Some(1000))
        );
    }
}
