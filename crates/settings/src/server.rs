//! `server.toml`: how this server resolves.
//!
//! Shared. In a cluster every node runs the same copy of this file, because
//! nothing in it is about one machine.
//!
//! The numbers here were constants before they were settings. Each was chosen with a reason written
//! next to it, and each is now a value an operator can disagree with.

use std::net::IpAddr;
use std::path::Path;
use std::time::{Duration, SystemTime};
use tadoru_core::redact;

use crate::check;
use crate::error::ConfigError;
use crate::raw;
use crate::rules::{Applies, Limit, Rule, between, between_u64};

/// The name of this file inside the config root.
pub const FILE: &str = "server.toml";

/// How this server resolves, with every value checked.
///
/// The fields are private and the accessors return what is inside. `validate` is the only way to
/// make one, so a value of this type has been through every check: an invariant is enforced at
/// construction, and a public field is a way around it. That matters most for the pairs, because a
/// `minimum_ttl` written over a valid value can leave a floor above its ceiling, and nothing
/// downstream checks again.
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
    rate_stranger_answers_per_minute: u32,
    rate_stranger_answers_per_second: u32,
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
    keep_one_row_in: u32,
    zone_defaults: crate::zone_defaults::ZoneDefaults,
    audit: crate::audit::Audit,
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
/// depend on the resolver.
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
/// The pipeline's own type runs the race. This one is the setting, because `config` does not depend
/// on the pipeline.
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
/// depend on the resolver.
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
/// [`Minimization`] gives.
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

    /// Whether proven denials answer the other names they cover (RFC 8198). It moves no cache
    /// generation, because no answer in the cache depends on it.
    pub fn aggressive_nsec(&self) -> bool {
        self.aggressive_nsec
    }

    /// How long the recursive mode leaves a lame name server alone for the zone it failed
    /// (RFC 4697 section 2.2.1).
    pub fn lame_interval(&self) -> Duration {
        self.lame_interval
    }

    /// The largest answer over UDP that this server sends to a client, and the size that the OPT
    /// record of each answer offers (RFC 6891 section 6.2.5).
    pub fn edns_answer_payload(&self) -> u16 {
        self.edns_answer_payload
    }

    /// The size that this server offers in the OPT record of each query that it sends: to a
    /// forwarder, and to each server of the walk (RFC 6891 section 6.2.3).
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

    /// Zones whose servers never hear part of a client's address, beside the ones this build knows.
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

    /// The values a zone gets where nobody wrote one (`[zones]`).
    pub fn zone_defaults(&self) -> &crate::zone_defaults::ZoneDefaults {
        &self.zone_defaults
    }

    /// How long the server keeps who did what (`[audit]`).
    pub fn audit(&self) -> crate::audit::Audit {
        self.audit
    }

    /// Milliseconds a resolution can be given. Below 100 nothing finishes, and
    /// above 10000 every client has given up first.
    const DEADLINE_MS: (u64, u64) = (100, 10_000);
    /// RFC 9520 section 3.1 wants a bound per server. Ten is past any use.
    const RETRIES: (u32, u32) = (0, 10);
    /// Forwarders asked at once. A third doubles the queries again and seldom wins.
    const CONCURRENCY: (u32, u32) = (1, 2);
    /// Addresses of a zone asked at once by the walk. Three is the bound.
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
    /// Zero keeps none. Five minutes bounds what one copy of a bare denial adds.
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
    /// Answers a second to every stranger together, the bound of a typo as for queries a minute.
    const RATE_STRANGER_SECOND: (u32, u32) = (0, 1_000_000);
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

    /// The room of the segments of the query log, in MiB. 64 at the bottom holds the reserve of
    /// five segments and a few days of rows. 256 GiB at the top holds five years of rows at 5
    /// million queries a day.
    const RETENTION_MIB: (u32, u32) = (64, 262_144);

    /// How long the hourly counts are kept, in days. A month at the bottom, which is the longest
    /// range the console draws, and ten years at the top, as for the rows.
    const STATS_RETENTION: (u32, u32) = (30, 3650);

    /// Keep one question in this many as a row. Past 1,000 the lists of a quiet hour hold almost
    /// nothing.
    const KEEP_ONE_ROW_IN: (u32, u32) = (1, 1000);

    /// The rule of each setting of this file, for the schema and for the test of the default file.
    ///
    /// Each limit names the const its check reads, so the two cannot hold two numbers. The test in
    /// `rules.rs` holds each limit to [`Server::validate`]. A bound that another setting moves, such
    /// as `upstream_timeout_ms` at most `resolution_deadline_ms`, has its fixed part here alone, and
    /// the description says the rest. `zones` and `audit` are tables, and their keys have rules of their own.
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
            "rate_stranger_answers_per_minute",
            &[between(Self::RATE_QUERIES)],
        ),
        Rule::of(
            "rate_stranger_answers_per_second",
            &[between(Self::RATE_STRANGER_SECOND)],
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
        Rule::of("retention_days", &[between(Self::RETENTION)])
            .with_applies(Applies::SometimesAfterRestart),
        Rule::of("retention_mib", &[between(Self::RETENTION_MIB)])
            .with_applies(Applies::SometimesAfterRestart),
        Rule::of("stats_retention_days", &[between(Self::STATS_RETENTION)])
            .with_applies(Applies::SometimesAfterRestart),
        Rule::of("keep_one_row_in", &[between(Self::KEEP_ONE_ROW_IN)]),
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
    pub fn read_unrouted(path: &Path) -> Result<Unrouted, ConfigError> {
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

    /// [`Server::validate`] with the routes of `routing`, for the generation that `judged` names. A
    /// generation of the history, and the one that a restore makes active, are not refused for a
    /// forwarder under `onion` with addresses, which a build before this one took.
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
    pub fn validate_deferred(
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
    pub fn validate_unrouted(raw: raw::Server, file: &Path) -> Result<Unrouted, ConfigError> {
        let defaults = Self::default();

        let forwarders = unrouted::forwarders(raw.forwarders, file, &defaults)?;
        let resolving = unrouted::resolving(raw.resolution.as_deref(), forwarders, file)?;
        let minimization =
            unrouted::minimization(raw.qname_minimization.as_deref(), file, &defaults)?;
        let dnssec_sha1 = unrouted::dnssec_sha1(raw.dnssec_sha1.as_deref(), file, &defaults)?;
        let root_hints = match raw.root_hints {
            None => None,
            Some(entries) => Some(root_hints(file, &entries)?),
        };
        let delegation_bytes = unrouted::delegation_bytes(raw.delegation_bytes, file, &defaults)?;
        let deadline_ms =
            unrouted::resolution_deadline_ms(raw.resolution_deadline_ms, file, &defaults)?;
        let timeout_ms = unrouted::upstream_timeout_ms(raw.upstream_timeout_ms, file, &defaults)?;
        unrouted::upstream_timeout_within_deadline(file, timeout_ms, deadline_ms)?;
        let max_retries = unrouted::max_retries(raw.max_retries, file, &defaults)?;
        let forwarder_timeout =
            unrouted::forwarder_timeout(raw.forwarder_timeout_ms, file, deadline_ms)?;
        let forwarder_retries = unrouted::forwarder_retries(raw.forwarder_retries, file)?;
        let forwarder_concurrency =
            unrouted::forwarder_concurrency(raw.forwarder_concurrency, file, &defaults)?;
        let latency_alpha = unrouted::latency_alpha(raw.latency_alpha, file, &defaults)?;
        let cache_bytes = unrouted::cache_bytes(raw.cache_bytes, file, &defaults)?;
        let minimum_ttl = unrouted::minimum_ttl(raw.minimum_ttl, file, &defaults)?;
        let maximum_ttl = unrouted::maximum_ttl(raw.maximum_ttl, file, &defaults)?;
        unrouted::minimum_ttl_within_maximum(file, minimum_ttl, maximum_ttl)?;
        let failure_ttl = unrouted::failure_ttl(raw.failure_ttl, file, &defaults)?;
        let denial_without_soa_ttl =
            unrouted::denial_without_soa_ttl(raw.denial_without_soa_ttl, file, &defaults)?;
        let stale_ttl = unrouted::stale_ttl(raw.stale_ttl, file, &defaults)?;
        let stale_answer_ttl = unrouted::stale_answer_ttl(raw.stale_answer_ttl, file, &defaults)?;
        let stale_reset_ttl = unrouted::stale_reset_ttl(raw.stale_reset_ttl, file, &defaults)?;
        let stale_max_wait_ms =
            unrouted::stale_max_wait_ms(raw.stale_max_wait_ms, file, &defaults)?;
        let prefetch_trigger_percent =
            unrouted::prefetch_trigger_percent(raw.prefetch_trigger_percent, file, &defaults)?;
        let prefetch_minimum_ttl =
            unrouted::prefetch_minimum_ttl(raw.prefetch_minimum_ttl, file, &defaults)?;
        unrouted::prefetch_minimum_within_maximum(file, prefetch_minimum_ttl, maximum_ttl)?;
        let ecs_send = unrouted::ecs_send(raw.ecs_send.as_deref(), file, &defaults)?;
        let ecs_accept = unrouted::ecs_accept(raw.ecs_accept.as_deref(), file, &defaults)?;
        let ecs_exclude = unrouted::ecs_exclude(raw.ecs_exclude, file)?;
        let ecs_network =
            unrouted::ecs_network(raw.ecs_network.as_ref(), file, &defaults, ecs_send)?;
        let lame_interval = unrouted::lame_interval(raw.lame_interval_minutes, file, &defaults)?;
        let allowed = unrouted::rebind_allow(raw.rebind_allow, file)?;
        let inside = unrouted::rebind_inside(raw.rebind_inside, file)?;
        let nat64 = unrouted::rebind_nat64(raw.rebind_nat64, file, &inside)?;
        let (retention_mib, stats_retention_days) =
            log_room(raw.retention_mib, raw.stats_retention_days, file)?;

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
            ipv6: unrouted::ipv6(raw.ipv6.as_deref(), file, &defaults)?,
            max_concurrent_resolutions: unrouted::max_concurrent_resolutions(
                raw.max_concurrent_resolutions,
                file,
                &defaults,
            )?,
            hedge: raw.hedge.unwrap_or(defaults.hedge),
            recursion_parallel: unrouted::recursion_parallel(
                raw.recursion_parallel,
                file,
                &defaults,
            )?,
            rate_queries_per_minute: unrouted::rate_queries_per_minute(
                raw.rate_queries_per_minute,
                file,
                &defaults,
            )?,
            rate_udp_queries_per_minute: unrouted::rate_udp_queries_per_minute(
                raw.rate_udp_queries_per_minute,
                file,
            )?,
            rate_stranger_answers_per_minute: unrouted::rate_stranger_answers_per_minute(
                raw.rate_stranger_answers_per_minute,
                file,
                &defaults,
            )?,
            rate_stranger_answers_per_second: unrouted::rate_stranger_answers_per_second(
                raw.rate_stranger_answers_per_second,
                file,
                &defaults,
            )?,
            rate_resolutions_per_minute: unrouted::rate_resolutions_per_minute(
                raw.rate_resolutions_per_minute,
                file,
                &defaults,
            )?,
            rate_resolutions_in_flight: unrouted::rate_resolutions_in_flight(
                raw.rate_resolutions_in_flight,
                file,
                &defaults,
            )?,
            rate_connections: unrouted::rate_connections(raw.rate_connections, file, &defaults)?,
            rate_window_minutes: unrouted::rate_window_minutes(
                raw.rate_window_minutes,
                file,
                &defaults,
            )?,
            rate_prefix: unrouted::rate_prefix(raw.rate_prefix.as_deref(), file, &defaults)?,
            edns_answer_payload: unrouted::edns_answer_payload(
                raw.edns_answer_payload,
                file,
                &defaults,
            )?,
            edns_upstream_payload: unrouted::edns_upstream_payload(
                raw.edns_upstream_payload,
                file,
                &defaults,
            )?,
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
            retention_days: unrouted::retention_days(raw.retention_days, file, &defaults)?,
            retention_mib,
            stats_retention_days,
            keep_one_row_in: unrouted::keep_one_row_in(raw.keep_one_row_in, file, &defaults)?,
            zone_defaults: crate::zone_defaults::ZoneDefaults::validate(raw.zones, file)?,
            audit: crate::audit::Audit::validate(raw.audit, file)?,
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
pub struct Unrouted {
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

/// `retention_mib` and `stats_retention_days`, each in its range alone.
///
/// The rows and the counts have bounds of their own: `retention_mib` holds the segments of the
/// rows, and the month files of the counts are kept by `stats_retention_days`. So any days of
/// counts go with any room of the rows.
fn log_room(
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
    Ok((mib, days))
}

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
            // router of the house, or `tls://`, `https://` and `quic://` with the certificate
            // check.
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
pub fn check_written_anchors(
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
    file_io::moment::from_datetime(&datetime).map_err(|why| refuse(why.reason()))
}

/// A moment back as the text of the file, in UTC with `Z`, which [`file_io::moment::to_datetime`]
/// explains.
fn moment_text(at: SystemTime) -> String {
    file_io::moment::to_datetime(at).to_string()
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
            rate_stranger_answers_per_minute:
                tadoru_core::RateLimits::DEFAULT_STRANGER_ANSWERS_PER_MINUTE,
            rate_stranger_answers_per_second:
                tadoru_core::RateLimits::DEFAULT_STRANGER_ANSWERS_PER_SECOND,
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
            // The rule that background resolution spends at most the first half of any budget
            // bounds its cost.
            prefetch_trigger_percent: 10,
            prefetch_minimum_ttl: 10,
            rebinding: tadoru_core::Rebinding::default(),
            local_zones: zone::Served::Locally,
            forwards: tadoru_core::Forwards::default(),
            negative_anchors: tadoru_core::NegativeAnchors::default(),
            store_names: true,
            store_clients: true,
            retention_days: 30,
            retention_mib: 1024,
            stats_retention_days: 1826,
            keep_one_row_in: 1,
            zone_defaults: crate::zone_defaults::ZoneDefaults::default(),
            audit: crate::audit::Audit::default(),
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
/// shown by the scheme and the host of its part before the list of addresses, because it can hold a
/// user, a password, a path token and a query. The scheme is shown only where it is one that the
/// reader knows: any other text shows "the entry", because the user and the password of
/// `user:password@host`, or a prefix such as `secret123://`, stand where a scheme would (as the DNS
/// client shows its target).
///
/// An encrypted entry refused for no list of addresses alone is held as its text, for the check
/// across the files to give it its route ([`Entry`]).
pub(crate) fn unrouted_entry(
    file: &Path,
    setting: String,
    text: &str,
) -> Result<Entry, ConfigError> {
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
        Some(("tcp" | "tls" | "https" | "quic" | "h3", _)) => redact::shown_entry(text),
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
            rate_stranger_answers_per_minute: Some(server.rate_stranger_answers_per_minute),
            rate_stranger_answers_per_second: Some(server.rate_stranger_answers_per_second),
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
            keep_one_row_in: Some(server.keep_one_row_in),
            // Always written, so `GET /api/server` names the defaults a zone gets.
            zones: Some(raw::ZoneDefaults::from(&server.zone_defaults)),
            audit: Some(raw::Audit::from(server.audit)),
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

mod log_settings;
mod rate_settings;
mod unrouted;

#[cfg(test)]
mod tests;
