//! The settings a generation gives the query path, and their defaults.

use std::sync::Arc;
use std::time::Duration;

use dns_proto::{Edns, Ttl};
use tadoru_core::Transport;

use crate::forward::Forwarding;
use crate::policy::{Blocking, Group, Groups, WalkBase};
use crate::transfer::Ixfr;
use crate::{DnsService, designation, rate};
#[cfg(doc)]
use crate::{context::QueryContext, policy::Policy};

/// The settings a generation gives the query path.
///
/// Plain data, so it can be compared and carried. What is **built** from it, the
/// forwarder and its latency history, lives in [`Policy`] beside it.
#[derive(Debug, Clone)]
pub struct Settings {
    /// How long one query gets before the server gives up and answers SERVFAIL.
    pub deadline: Duration,
    /// The walk of the server: from the root where it recurses, or for its stub zones alone where
    /// it forwards. [`Settings::recurse`] and [`Settings::stub_base`] read it.
    pub walk: Option<WalkBase>,
    /// How long a resolution failure is remembered, so an upstream outage does
    /// not become a flood this server aims at itself.
    pub failure_ttl: Ttl,
    /// How long a query with stale data behind it waits for a refresh before the stale answer goes
    /// out (RFC 8767). The window itself lives on the cache, which the sweep reads it from.
    pub stale_wait: Duration,
    /// How long a failed refresh with stale data behind it is remembered. While it lives, the
    /// stale answer goes out at once with no refresh, which is the failure recheck timer of RFC
    /// 8767 section 5.
    pub stale_reset_ttl: Ttl,
    /// When a hit refreshes a cached answer before it expires, or `None` where prefetch is off.
    /// Off in the default here, so a test that counts
    /// upstream queries counts the ones it caused. The server builds it from `server.toml`, where
    /// it is on by default.
    pub prefetch: Option<tadoru_core::Prefetch>,
    pub forwarding: Forwarding,
    /// What a query log row may carry: the name that was asked for, and who asked. The cache
    /// snapshot and some log lines follow `store_names` too.
    ///
    /// Applied where the row is made, because what is not written cannot leak.
    pub privacy: query_log::Privacy,
    /// Keep one question in this many as a row of the query log (`keep_one_row_in`), and count the
    /// others in the statistics alone.
    pub sample: query_log::OneIn,
    /// What this revision blocks.
    pub blocking: Blocking,
    /// Which clients this server does work for.
    ///
    /// Read once per query, before anything is awaited. A query that needs the cache or an
    /// upstream is answered REFUSED for a client outside it, and a name a local zone holds is
    /// answered anyway: this server holds that data, so answering it does no work for anybody.
    ///
    /// Not behind an `Arc`, unlike the three tables below. It is a handful of ranges, so a
    /// revision copies less than a pointer's worth of indirection saves.
    ///
    /// A query over an encrypted transport reads [`Settings::encrypted_recursion`] instead.
    /// [`Settings::recursion_for`] picks between the two.
    pub recursion: tadoru_core::Recursion,
    /// Which clients this server does work for over TLS, HTTPS and QUIC.
    ///
    /// A separate list, so that opening it to a phone outside the house leaves UDP closed. An
    /// encrypted transport needs the TCP or QUIC handshake first, which proves that the client
    /// owns its address, so nobody can forge a source and use the answer as a reflection.
    pub encrypted_recursion: tadoru_core::Recursion,
    /// Whether this node listens on a transport that reads [`Settings::encrypted_recursion`]: DNS
    /// over TLS, over HTTPS, over QUIC or over HTTP/3, or plain HTTP from a reverse proxy. The
    /// lookup of an ANAME reads it, because a target behind a `[[forward]]` or a stub goes only to
    /// the clients of each list that a listener of this node reads.
    pub encrypted_listener: bool,
    /// How much one client inside that list can ask, and who is exempt.
    pub rates: tadoru_core::RateLimits,
    /// How many minutes one count of a client runs over, from `rate_window_minutes` in
    /// `server.toml`. Each limit of a minute in [`Settings::rates`] counts that many times over it.
    /// One minute by default. A reload
    /// puts it in the rate table, which every reader of the window reads.
    pub rate_window: rate::Window,
    /// The two prefix lengths that group clients beside their address, from `rate_prefix` in
    /// `server.toml`: a `/24` and a `/56` by default. A reload that changes it regroups the rate
    /// table and the suppression, under the write guard of the table.
    pub rate_prefix: rate::Grouping,
    /// The largest answer over UDP that this server sends, and the size that the OPT record of
    /// each answer offers, from `edns_answer_payload` in `server.toml`. [`DnsService::handle`] and
    /// [`DnsService::handle_stream`] fold it into [`QueryContext::max_udp_payload`], under the cap
    /// of the listener. 1232 by default.
    pub edns_answer_payload: u16,
    /// What this server does with the EDNS Client Subnet option, in both directions.
    /// Off by default.
    pub subnets: tadoru_core::SubnetPolicy,
    /// How many resolutions run at once across every client, forwarded or walked. A query past it
    /// is answered SERVFAIL.
    pub max_resolutions: usize,
    /// The suffixes that go to a resolver the operator chose, rather than to the ordinary upstream
    /// list.
    ///
    /// A name inside one of these beats a zone this build serves itself, and loses to a zone an
    /// operator wrote. Empty in a revision that names none, which is the default.
    pub forwards: tadoru_core::Forwards,
    /// Whether an answer from outside may point at a private address, and which names may.
    ///
    /// Read once per answer that arrived from an upstream, before the answer reaches the cache.
    /// Not once per query: a query the cache answers is reading an answer this already passed.
    ///
    /// Not behind an `Arc`, for the reason `recursion` is not: a handful of names an operator
    /// wrote by hand copies less than the indirection saves.
    pub rebinding: tadoru_core::Rebinding,
    /// Who each query is, by the address it came from and the address it arrived on.
    ///
    /// One lookup per row the query log takes, and the name that comes back is what
    /// the row holds. Not one per query: a query nothing logs
    /// asks nobody who it was.
    ///
    /// Behind an `Arc` so a query reads the table and never copies it. The copy happens
    /// once, where the binary builds these settings for a revision.
    pub clients: Arc<tadoru_core::Clients>,
    /// What each group blocks, numbered the way the client table's group ids count.
    ///
    /// Behind an `Arc` for the reason the table is: a query reads it and copies nothing.
    pub groups: Arc<Groups>,
    /// The names this server answers for itself.
    ///
    /// Compiled where the revision was validated, so a lookup here is a map read and has no
    /// error case. Behind an `Arc` for the reason the two above are: every clone of the service
    /// and every query under this revision read one copy of the table.
    pub zones: Arc<zone::Zones>,
    /// The stub zones of the revision, beside its zones.
    /// A name under a stub that is on goes to the walk from its servers, for a client that has
    /// recursion and sets RD. Checked against `zones` where the revision was. Empty by default.
    pub stubs: Arc<zone::Stubs>,
    /// What each stub says about the answers of its route, its `rebind_protection` and its
    /// `dnssec`, matched to the stub by apex. A stub with no rule takes the defaults of a
    /// `[[forward]]`: protection on, and validated.
    pub stub_rules: Vec<tadoru_core::StubRule>,
    /// The networks whose clients get answers from a zone an operator wrote, from `query_from` of
    /// `[zones]` in `server.toml`. Every other
    /// client gets REFUSED for the names of such a zone. The zones that this build serves itself
    /// answer everybody. The default holds the ranges of [`tadoru_core::Recursion::DEFAULTS`], as
    /// the default of `config` does.
    pub zone_query_from: Vec<dns_proto::IpNet>,
    /// Who can transfer a zone whose `zone.toml` names no `[[transfer.allow]]` of its own, from
    /// `[[zones.transfer.allow]]` of `server.toml`. A
    /// zone that names rules of its own carries them in its `Overrides`, and they replace these
    /// whole. No rule by default, so no client can transfer any zone, loopback included.
    pub zone_transfer: zone::TransferRules,
    /// How an IXFR is answered. `Whole` by default, the answers of an AXFR; a server of one node
    /// opens `Incremental`.
    pub ixfr: Ixfr,
    /// The zones this build serves itself, alone: [`zone::Zones::new`] of no zone, under the
    /// `local_zones` of the revision. [`Settings::zones`] leaves out a built-in zone whose apex a
    /// zone of an operator holds, and a client outside `query_from` of that zone is answered from
    /// this one instead, as it would be where the operator wrote no zone there.
    /// Empty by default.
    pub built_in_zones: Arc<zone::Zones>,
    /// What answers are validated with, where DNSSEC validation is on. `None` leaves it off, and
    /// the server answers without validation. Its chain store is the ordinary route's. Each
    /// `[[forward]]` gets a store of its own, because a link one route proved says nothing true
    /// about another route's zone.
    pub dnssec: Option<Arc<resolver::Validator>>,
    /// Every `[[negative_trust_anchor]]` of the file, active or not. The validator reads the active
    /// entries from its own list, which the NTA task publishes. The snapshot load reads this one,
    /// and drops every name at or below a suffix of it.
    pub negative_anchors: tadoru_core::NegativeAnchors,
    /// The load balancers that must send a PROXY protocol header, from `proxy_protocol_from` in
    /// `node.toml`. A transport reads it through
    /// [`DnsService::expects_proxy_header`], for each connection and for each datagram.
    pub proxy_protocol_from: Vec<dns_proto::IpNet>,
    /// The reverse proxies whose HTTP client header names the client, from `http_trust` in
    /// `node.toml`. `handle` checks the claim of each DoH
    /// request against it, beside the list the transport read. A sender is in it where
    /// [`tadoru_core::AccessList::allows`] says so, so a deny entry takes a proxy out.
    pub http_trust: tadoru_core::AccessList,
    /// The name of that header, `http_client_header`, compared without case.
    pub http_client_header: Box<str>,
    /// The SVCB records this node answers for `_dns.resolver.arpa`, or `None` where it advertises
    /// no encrypted endpoint.
    pub designation: Option<designation::Designation>,
    /// Whether a certificate serves the encrypted listeners now, which the listener set keeps
    /// current between revisions. `None` asks nothing. The designation names no listener while
    /// this reads false, because a client that moves then fails its handshake: the first start
    /// under ACME serves no certificate until the first order finishes.
    pub certificate_serves: Option<Arc<std::sync::atomic::AtomicBool>>,
}

impl Settings {
    /// The policy this query runs under.
    ///
    /// Two array reads after the address lookup: the client's group, and the group itself.
    ///
    /// The `default` group where the table and the group list disagree about how many
    /// groups there are. Both come from one file, checked together, so a snapshot cannot
    /// disagree with itself. A caller that builds `Settings` by hand can, and the group
    /// every unnamed client is in is the answer that surprises an operator least.
    pub fn group_of(&self, client: tadoru_core::ClientId) -> &Group {
        let id = self.clients.group_of(client).unwrap_or_default();
        self.groups.at(id)
    }

    /// The recursion access list of a query that arrived over `transport`.
    ///
    /// Plain UDP and TCP read [`Settings::recursion`], and the encrypted transports read
    /// [`Settings::encrypted_recursion`]. Every reader of the list asks here, so the rate limits
    /// and the refusal cannot disagree about which list a query is under.
    pub fn recursion_for(&self, transport: Transport) -> &tadoru_core::Recursion {
        match transport {
            Transport::Udp | Transport::Tcp => &self.recursion,
            Transport::Tls | Transport::Https | Transport::Quic | Transport::Http3 => {
                &self.encrypted_recursion
            }
        }
    }

    /// The walk from the root, where the server recurses rather than forwards.
    ///
    /// `Some` means every name no zone and no `[[forward]]` covers is walked to, and
    /// `forwarding.upstreams` is then empty: the configuration reader refuses a file that asks for
    /// both. The rest of `forwarding` still
    /// applies, because its deadline bounds a walk as it bounds a forward, and the `[[forward]]`
    /// entries use its timeout and retries.
    pub fn recurse(&self) -> Option<&resolver::Iteration> {
        match &self.walk {
            Some(WalkBase::Root(walk)) => Some(walk),
            Some(WalkBase::Stubs(_)) | None => None,
        }
    }

    /// The walk that the walk of each stub zone is made from: the walk from the root where the
    /// server recurses, and the walk for the stub zones alone where it forwards. `None` for
    /// settings that have neither.
    pub fn stub_base(&self) -> Option<&resolver::Iteration> {
        match &self.walk {
            Some(WalkBase::Root(walk) | WalkBase::Stubs(walk)) => Some(walk),
            None => None,
        }
    }
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            deadline: DnsService::DEFAULT_DEADLINE,
            walk: None,
            failure_ttl: DnsService::DEFAULT_FAILURE_TTL,
            stale_wait: DnsService::DEFAULT_STALE_WAIT,
            stale_reset_ttl: DnsService::DEFAULT_STALE_RESET_TTL,
            prefetch: None,
            forwarding: Forwarding::to(Vec::new()),
            privacy: query_log::Privacy::STORE_ALL,
            sample: query_log::OneIn::EVERY,
            blocking: Blocking::default(),
            recursion: tadoru_core::Recursion::default(),
            encrypted_recursion: tadoru_core::Recursion::default(),
            encrypted_listener: false,
            rates: tadoru_core::RateLimits::default(),
            rate_window: rate::Window::ONE_MINUTE,
            rate_prefix: rate::Grouping::DEFAULT,
            edns_answer_payload: Edns::DEFAULT_PAYLOAD_SIZE,
            subnets: tadoru_core::SubnetPolicy::default(),
            max_resolutions: DnsService::DEFAULT_MAX_RESOLUTIONS,
            forwards: tadoru_core::Forwards::default(),
            rebinding: tadoru_core::Rebinding::default(),
            clients: Arc::default(),
            groups: Arc::default(),
            zones: Arc::default(),
            stubs: Arc::default(),
            stub_rules: Vec::new(),
            zone_query_from: tadoru_core::Recursion::DEFAULTS
                .iter()
                .filter_map(|range| dns_proto::IpNet::parse(range))
                .collect(),
            zone_transfer: zone::TransferRules::default(),
            ixfr: Ixfr::Whole,
            built_in_zones: Arc::default(),
            dnssec: None,
            negative_anchors: tadoru_core::NegativeAnchors::default(),
            proxy_protocol_from: Vec::new(),
            http_trust: tadoru_core::AccessList::default(),
            http_client_header: Box::from("X-Forwarded-For"),
            designation: None,
            certificate_serves: None,
        }
    }
}
