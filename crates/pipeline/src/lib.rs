//! The transport-neutral request pipeline: query bytes in, response bytes out.
//!
//! Every transport calls [`DnsService::handle`]. The transport reads bytes from
//! a socket and writes bytes back. It decides nothing about DNS. Everything that
//! decides what a query means lives here.
//!
//! The stages run as plain sequential code inside `handle`: decode, policy,
//! route, answer, finalize. They are not a chain of handler objects.
//!
//! New work goes into a stage rather than into a layer of a stack. The cache and the forwarder are
//! in `route`, and blocking is in `policy`.

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod capture;
pub mod designation;
pub mod flattened;
mod gate;
mod identity;
mod meters;
mod path_text;
pub mod rate;
pub mod scoped;
mod search;
/// The stranger mode of the fuzz target `pipeline`.
#[cfg(any(test, fuzzing))]
mod stranger_fuzzing;
pub mod telemetry;
mod transfer;
mod update;

pub use update::{
    Reply, UPDATES_PER_ZONE, UpdateAnswer, UpdateExtended, UpdateQueue, UpdateRequest, UpdateResult,
};

use std::net::SocketAddr;
use std::sync::{Arc, Mutex, PoisonError, Weak};

use arc_swap::ArcSwap;
use std::time::{Duration, Instant};

use cache::{Cache, TtlLimits};
use metrics::{counter, gauge};
use query_log::Source;
use resolver::{
    Admitted, InFlight, RESOLUTION_TARGET, Request, Resolution, UpstreamHealth, assemble, cacheable,
};
use tadoru_core::cached;
use tadoru_core::{ClientName, Generation, NegativeAnswer, Observed, RecordSet, Via};

// `with_upstreams` takes this type, so a caller that cannot name it cannot call
// the function. Re-exported rather than duplicated, so there stays one
// definition of an upstream in the workspace.
pub use resolver::Upstream;

use dns_proto::{
    Ceiling, Class, ClientSubnet, Edns, ExtendedError, InfoCode, MAX_MESSAGE_LEN, Message,
    MessageKind, Name, Opcode, Padded, Padding, ProtoError, Question, RData, Rcode, Record,
    RecordType, Ttl, TxtData, Written,
};

// `QueryContext` carries this type, so a transport that cannot name it cannot
// call `handle`. It moved to `core` because `Observed` holds one, and a crate
// below this one cannot name a type inside it. Re-exported rather than
// duplicated, so there stays one definition of a transport in the workspace.
pub use tadoru_core::Transport;

// `QueryContext` carries this type, so a transport reads its peer through it once, and no rule can
// meet an address in the mapped form.
pub use tadoru_core::PeerAddress;

pub use gate::ConnectionGate;
pub use search::{
    Bypass, Decision, Search, SearchAsk, SearchClient, SearchMatch, SearchRule, Searched,
};
#[cfg(fuzzing)]
pub use stranger_fuzzing::stranger_for_fuzzing;
#[doc(hidden)]
pub use transfer::fuzz_control;
#[cfg(fuzzing)]
pub use transfer::fuzzing::{answer_for_fuzzing, padding_for_fuzzing, stream_for_fuzzing};
pub use transfer::{
    CutReason, Ended, Ixfr, Stop, Transfer, TransferKind, TransferPlaces, WholeReason,
};

/// What a transport knows about a query before anything parses it.
#[derive(Debug, Clone)]
pub struct QueryContext {
    /// The peer, as the socket reported it. The transport reads it through [`PeerAddress::new`]
    /// and drops a peer in the mapped form, which no socket of this server gives for a real
    /// client. The address a datagram is answered to stays with the transport, outside this type.
    pub client: PeerAddress,
    /// The local address the query was sent to, which names the listener.
    ///
    /// Every transport knows it: a UDP worker reads it from its own socket, and
    /// a TCP transport reads it from the accepted connection.
    pub arrived_on: SocketAddr,
    pub transport: Transport,
    /// The largest UDP response this server will send, before the peer's own
    /// limit is taken into account. Ignored on a stream transport. A listener sets its cap, and
    /// [`DnsService::handle`] lowers it to `edns_answer_payload` of the policy that answers, which
    /// is also the size that the OPT record of the answer offers.
    pub max_udp_payload: u16,
    pub received_at: Instant,
    /// The address of the client behind a trusted proxy, which the proxy named in a header.
    /// `None` where nobody claimed one, and then `client` is
    /// the client. Set through [`QueryContext::with_client_address`].
    pub client_address: Option<std::net::IpAddr>,
    /// The claims the transport acted on, so that `handle` can check them against the policy that
    /// admits this query.
    pub relays: Relays,
    /// The gate of the connection this query came on, or `None` for a datagram.
    pub gate: Option<Arc<ConnectionGate>>,
}

/// The claims a transport acted on, so that `handle` can check them against its own policy.
///
/// A revision can change `proxy_protocol_from`, `http_trust` or `http_client_header` while a
/// connection is open. The transport decided under the policy it read, and `handle` reads the
/// policy that admits the query. Where the two disagree, the query is refused with
/// [`Response::Close`], so no rule ever reads a claim that the running policy does not trust.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Relays {
    /// A peer on an IP socket of a TCP or UDP listener, which can send a PROXY header.
    Ip {
        /// The transport read a PROXY header from the peer.
        proxy_header: bool,
        /// The HTTP sender and what the transport did with its header. `None` for plain DNS.
        http: Option<HttpClaim>,
    },
    /// A peer of a QUIC listener. A header in front of a QUIC packet breaks QUIC, so this peer
    /// never sends one, and `proxy_protocol_from` is not read for it.
    Quic {
        /// The HTTP sender of a request over HTTP/3. `None` for DNS over QUIC.
        http: Option<HttpClaim>,
    },
    /// A peer on `doh.sock`. The file mode trusts it, and it never sends a PROXY header.
    UnixSocket {
        /// The name of the HTTP header that named the client.
        header: Box<str>,
    },
}

impl Relays {
    /// A peer that sent no PROXY header and spoke plain DNS.
    pub const PLAIN: Self = Self::Ip {
        proxy_header: false,
        http: None,
    };
}

/// The HTTP sender of a DoH request on an IP socket, with the header decision of the transport.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpClaim {
    /// The machine that spoke HTTP: the peer, or the source that a PROXY header named.
    pub sender: std::net::IpAddr,
    /// The name of the header that named the client. `None` where the transport did not trust the
    /// sender and so read no header.
    pub header: Option<Box<str>>,
}

impl Relays {
    /// Whether `settings` still trusts every claim the transport acted on for a query from `peer`.
    ///
    /// The PROXY header: the peer must be in `proxy_protocol_from` exactly where the transport read
    /// a header. The HTTP header: the sender must be in `http_trust` exactly where the transport
    /// read the header, and the header the transport read must be `http_client_header`, compared
    /// without case as HTTP does. So a revision that removes a trusted sender refuses a claim
    /// made under the old policy, and a revision that adds one refuses a request that the
    /// transport answered as the sender's own.
    fn trusted_by(&self, peer: std::net::IpAddr, settings: &Settings) -> bool {
        let header_matches =
            |header: &str| header.eq_ignore_ascii_case(&settings.http_client_header);
        let http_matches = |claim: &HttpClaim| {
            // `allows` reads the sender in its canonical form, so a claim in the IPv4-mapped
            // form meets the deny entries of its IPv4 address.
            let trusted = settings.http_trust.allows(claim.sender);
            match &claim.header {
                Some(header) => trusted && header_matches(header),
                None => !trusted,
            }
        };
        match self {
            Self::Ip { proxy_header, http } => {
                let peer = peer.to_canonical();
                let listed = settings
                    .proxy_protocol_from
                    .iter()
                    .any(|range| range.contains(peer));
                listed == *proxy_header && http.as_ref().is_none_or(http_matches)
            }
            Self::Quic { http } => http.as_ref().is_none_or(http_matches),
            Self::UnixSocket { header } => header_matches(header),
        }
    }
}

/// Admit one request of `ctx` under `settings`, and give its deadline. `None` where the request
/// gets [`Response::Close`].
///
/// First the claims the transport acted on, against the policy that admits this request, before
/// anything reads a claim. A revision between the
/// transport's read of the lists and this one would otherwise let a revoked claim pass under the
/// new policy. The connection stops admitting, and the queries it admitted before finish under the
/// policy they started with.
///
/// Then the deadline, from the same policy. A connection admits the request through its gate,
/// which keeps the latest deadline it gave, so the drain of the connection knows when the last
/// admitted query can still answer. A gate that drains admits nothing.
fn admit_under(ctx: &QueryContext, settings: &Settings) -> Option<tokio::time::Instant> {
    if !ctx.relays.trusted_by(ctx.client.ip(), settings) {
        if let Some(gate) = &ctx.gate {
            gate.close();
        }
        tracing::debug!(
            client = %ctx.client,
            "refused a request: its transport acted on a claim the policy no longer trusts"
        );
        return None;
    }
    match &ctx.gate {
        Some(gate) => gate.admit(settings.deadline),
        None => Some(tokio::time::Instant::now() + settings.deadline),
    }
}

impl QueryContext {
    /// The same, with the client that a trusted proxy or a load balancer named, or `None` where
    /// no client rule can name that address.
    ///
    /// The field holds one form of each address. An IPv4 address written as IPv6
    /// (`::ffff:192.0.2.1`) is kept as the IPv4 address, which is what the access list and the
    /// client table hold. The deprecated compatible form, `::192.0.2.1`, is refused, because the
    /// configuration refuses it in every list, so no rule could name the client.
    /// `::` and `::1` mean themselves.
    #[must_use]
    pub fn with_client_address(mut self, address: std::net::IpAddr) -> Option<Self> {
        let address = address.to_canonical();
        if dns_proto::ip_net::embeds_ipv4_address(address) {
            return None;
        }
        self.client_address = Some(address);
        Some(self)
    }

    /// The client a trusted proxy named, where one did, in the form of
    /// [`QueryContext::with_client_address`]. The field is public, so a caller can set it without
    /// the builder: the mapped form is read as IPv4 here too, and the compatible form is read as
    /// no claim, so the peer answers for it. Found by review.
    pub fn claimed_address(&self) -> Option<std::net::IpAddr> {
        self.client_address
            .map(|address| address.to_canonical())
            .filter(|address| !dns_proto::ip_net::embeds_ipv4_address(*address))
    }

    /// The address this query is answered for: the client a trusted proxy named, or the sender.
    ///
    /// The access list, the rate limits, the client table, the trust of a client subnet option,
    /// the bypass list and the query log all read this one. The connection cap does not, because a
    /// connection belongs to the sender.
    pub fn client_ip(&self) -> std::net::IpAddr {
        self.claimed_address().unwrap_or_else(|| self.client.ip())
    }

    /// What this server saw, as the observed part of an identity.
    ///
    /// The whole context is not that part: the payload limit and the arrival
    /// moment are about answering the query rather than about who asked.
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
    /// its own timeout. A datagram transport never
    /// gets this, because a limited datagram is dropped.
    AnsweredThenClose,
    /// Nothing was written. Send nothing, stop reading the connection, and let the queries it
    /// admitted before finish.
    ///
    /// For a query whose transport acted on a claim that the running policy no longer trusts, or
    /// that reached a connection whose gate drains.
    /// Over HTTP/2 the stream gets a reset, and a datagram is dropped.
    Close,
}

/// What a stream transport does with a query: write one message, as [`DnsService::handle`]
/// answers, or write the messages of a zone transfer.
///
/// A separate type rather than a variant of [`Response`], so a transport that never carries a
/// transfer never matches one.
#[derive(Debug)]
pub enum Streamed {
    /// One message, or none, exactly as `handle` answers. The bytes are in the buffer.
    Once(Response),
    /// A transfer. The transport writes each message that [`Transfer::messages`] gives, in order,
    /// and the buffer holds nothing.
    Transfer(Transfer),
}

/// Which entry point a query came through. Only a stream entry can carry a transfer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Entry {
    /// [`DnsService::handle`]: one message.
    Single,
    /// [`DnsService::handle_stream`]: one message, or the messages of a transfer.
    Stream,
}

/// The pipeline.
///
/// A clone is one count of one shared value, so each transport worker holds its own clone, and so
/// does each query that a worker spawns. A clone shares every store with the service it came from:
/// the cache, the rate tables, the policy that [`DnsService::reload`] swaps, and the rest. A
/// builder, a `with_` method, gives the service that it returns fields of its own, and leaves the
/// clones as they were.
#[derive(Debug, Clone)]
pub struct DnsService {
    inner: Arc<Inner>,
}

/// What a [`DnsService`] holds. Each field is a pointer to something shared, or a small value, so a
/// builder that changes a field of a shared one copies it cheaply first.
#[derive(Debug, Clone)]
struct Inner {
    /// Answers already known, so the same question is not asked upstream twice.
    ///
    /// Shared by every clone, because a cache per transport worker would divide
    /// the hit ratio by the number of workers.
    cache: Arc<Cache>,
    /// What the running generation says, and what was built from it.
    ///
    /// One pointer, read once per query and swapped whole when a generation
    /// activates. Whole is the point: a query that read the
    /// deadline from one generation and the upstream list from another would be
    /// answered under a configuration that never existed.
    policy: Arc<ArcSwap<Policy>>,
    /// Where a row per answered query goes, when there is a query log.
    ///
    /// `None` means the log is off or its database could not be opened, and the
    /// server answers either way: losing the log is not worth losing DNS.
    queries: Option<query_log::QueryLog>,
    /// The compiled blocklists, which the refresh task owns and swaps.
    ///
    /// Its own pointer rather than part of the policy, because the two change for different
    /// reasons: the policy changes when a revision does, and this changes when a source is
    /// fetched. A request reads both once.
    sources: Arc<ArcSwap<blocklist::Sources>>,
    /// Whether blocking is on, read once per query beside the policy.
    ///
    /// Its own pointer rather than part of the policy: it is runtime state that a restart
    /// forgets, not a generation, and `api` writes it directly without depending on this crate.
    switch: Arc<ArcSwap<tadoru_core::Switch>>,
    /// How much each client has asked in its window.
    ///
    /// Shared by every clone and kept across a reload. A generation changes the limits, the window
    /// and the grouping, and a client that was over them stays counted. A builder gives the service it builds
    /// a table of its own, as it gives it a policy of its own, so it never changes the window of
    /// the service it was cloned from.
    rates: Arc<rate::RateTable>,
    /// How much each client outside the recursion list has been answered from a zone over plain UDP
    /// in its window. A table of its own, with the bound, the window and the grouping of
    /// [`Inner::rates`], so a flood of forged strangers fills, evicts and pins this table
    /// alone, and a client this server resolves for keeps its own count, in a prefix that the
    /// recursion list covers in part too. Only [`DnsService::charge_stranger`] charges it. Shared
    /// by every clone and kept across a reload, as `rates` is.
    strangers: Arc<rate::RateTable>,
    /// The costly failures each client prefix met a moment ago, which hold it off the same name
    /// for a second. Shared by every clone. It holds
    /// the grouping of its prefixes, so a builder gives the service it builds one of its own.
    suppressed: Arc<rate::Suppressed>,
    /// The failures of chases across routes, held for the question that met them.
    holds: Arc<ChaseHolds>,
    /// Answers that are true for part of the internet only, which a client subnet option earned.
    /// Shared by every clone, beside the plain cache.
    scoped: Arc<scoped::Scoped>,
    /// How many resolutions run at once, kept across a reload.
    capacity: Arc<rate::Capacity>,
    /// What a cache snapshot needs to know about `store_names`.
    /// `reload` holds the lock across its swap, and
    /// `cache_snapshot` holds it across its read of the policy.
    names: Arc<Mutex<NamesKept>>,
    /// How many flushes ran, outside the policy so a reload keeps it. Each resolution reads it at
    /// its start, and the walk of the recursive mode reads the same one.
    flushes: Arc<tadoru_core::Flushes>,
    /// The address set of each ANAME owner, which the flattening task of the binary writes and a
    /// query at an owner reads. Shared by every clone and
    /// kept across a reload.
    flattened: Arc<flattened::Flattened>,
    /// The channel to the command applier that takes an update, with the queue of each zone, where
    /// the binary set one. `None` answers an
    /// update that the policy lets in with NOTIMP.
    updates: Option<update::Updates>,
    /// The servers that each stub zone that learns them learned last, which the refresh task of the
    /// binary writes. Shared by every clone and kept across a reload, because a revision does not
    /// hold them.
    learned: Arc<LearnedStubs>,
    /// The stub routes of the policy in force, published with each policy that is put in force
    /// ([`DnsService::stubs_in_force`]), for the zone routes of the API. A builder gets one of its
    /// own, as it gets a policy of its own.
    in_force: Arc<ArcSwap<zone::StubsInForce>>,
    /// The servers known to refuse the OPT record, by address and transport, for the life of this
    /// service. Every policy it builds puts the table in the client of its forwarders, so a reload
    /// of any setting keeps what was learned, and a change of the latency settings, which starts
    /// the health of a route again, keeps it too.
    edns_marks: Arc<resolver::EdnsMarks>,
    /// The servers that lost a datagram of more than 1232 bytes, by address and port, each offered
    /// 1232 at most for a minute. Every policy it builds puts the table in the client of its
    /// forwarders and of its walk, so the two share it and a reload keeps it. A change of
    /// `edns_upstream_payload` clears it.
    payload_marks: Arc<resolver::PayloadMarks>,
    /// The counts of the zone transfers: the starts, the places, the octets and the versions they
    /// hold. Shared by every clone and kept across a reload, so
    /// a revision resets none of them.
    transfers: Arc<transfer::Transfers>,
    /// The handles of the counters that every query moves, made once for each recorder. Shared by
    /// every clone, because the handles belong to the recorder and not to a revision.
    meters: Arc<meters::Meters>,
}

/// The servers that each stub zone that learns them learned at its last refresh, by the id of its
/// zone.
///
/// The refresh task of the binary puts each stub here after it wrote its `stub.zone`, and then
/// calls [`DnsService::reload_learned_stubs`]. Each build of the stub routes reads it. A stub with
/// no entry has no servers to start at, so its walk answers SERVFAIL until a refresh succeeds.
#[derive(Debug, Default)]
pub struct LearnedStubs(ArcSwap<std::collections::BTreeMap<zone::ZoneId, Arc<zone::LearnedStub>>>);

impl LearnedStubs {
    /// Hold `stub` as what the stub zone `id` learned, in place of what it held.
    pub fn put(&self, id: zone::ZoneId, stub: zone::LearnedStub) {
        let stub = Arc::new(stub);
        self.0.rcu(|held| {
            let mut held = std::collections::BTreeMap::clone(held);
            held.insert(id.clone(), Arc::clone(&stub));
            held
        });
    }

    /// Forget what the stub zone `id` learned, where it left the revision or its primaries
    /// changed.
    pub fn remove(&self, id: &zone::ZoneId) {
        self.0.rcu(|held| {
            let mut held = std::collections::BTreeMap::clone(held);
            held.remove(id);
            held
        });
    }

    /// What the stub zone `id` learned last, or `None` before its first refresh.
    pub fn get(&self, id: &zone::ZoneId) -> Option<Arc<zone::LearnedStub>> {
        self.0.load().get(id).cloned()
    }
}

/// Which answers a cache snapshot may hold, as `store_names` goes off and on.
#[derive(Debug, Default)]
struct NamesKept {
    /// The token of each policy that runs or ran with `store_names` off, while something still
    /// holds it: the one in force where the switch is off, the one in force of a clone that a
    /// builder split off, and each one replaced since. A fetch task holds the policy it started
    /// under until it ends, and it can store its answer long after the query that started it gave
    /// up. The clones of a builder share the cache. So while one of these lives, an answer to a
    /// name asked with the switch off can still arrive, and no snapshot is written. A token rather
    /// than the policy, because `reload_zones` replaces the policy and keeps its settings: the
    /// policy it makes shares the token, so a fetch under the one before still holds it. Review
    /// found the policy itself recorded, which let such a fetch go unseen, and then only replaced
    /// policies recorded, which let a clone with the switch off go unseen.
    off: Vec<Weak<()>>,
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
    /// Note that `running` gives way to a policy of `settings` whose token is `epoch`: keep the
    /// token of each of the two in view where it runs with `store_names` off, and count a change
    /// that turns the switch off. [`DnsService::reload`] and every builder call it, under the lock
    /// of this value. A service that runs with the switch off loses nothing by it, because
    /// [`DnsService::cache_snapshot`] writes nothing while the switch is off.
    fn replaced(&mut self, running: &Policy, settings: &Settings, epoch: &Arc<()>, now: Instant) {
        self.settle(now);
        if !running.settings.privacy.store_names {
            self.off.push(Arc::downgrade(&running.names_epoch));
        } else if !settings.privacy.store_names {
            self.turned_off += 1;
        }
        if !settings.privacy.store_names {
            self.off.push(Arc::downgrade(epoch));
        }
    }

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

/// The walk of a server, by where it starts.
///
/// One value rather than two, because a server either recurses or forwards: its walk starts at the
/// root, or it serves the stub zones alone. Review found two fields that a caller could fill both.
#[derive(Debug, Clone)]
pub enum WalkBase {
    /// The walk from the root, where the server recurses.
    Root(resolver::Iteration),
    /// The walk that the stub zones are bound to where the server forwards, and so has no walk
    /// from the root. It has no root hints, and every
    /// walk made from it starts at the servers of a stub and never goes above its apex.
    Stubs(resolver::Iteration),
}

impl WalkBase {
    /// The walk itself.
    pub fn iteration(&self) -> &resolver::Iteration {
        match self {
            Self::Root(walk) | Self::Stubs(walk) => walk,
        }
    }
}

/// Every group of one revision, as a request reads them.
///
/// The default group is its own field rather than the first element of the vector. Every
/// revision has that group, and a `Groups` with an empty vector would make
/// [`GroupId::DEFAULT`](tadoru_core::GroupId::DEFAULT) name nothing. So the type carries
/// the invariant instead of a comment asking a builder to keep it.
///
/// A `default: GroupId` field beside the vector would always be zero, so it would say nothing the
/// constant does not.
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
    pub fn at(&self, id: tadoru_core::GroupId) -> &Group {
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
/// source added tomorrow is a new revision that builds this again.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Group {
    /// What the group is called, which is what a log row carries.
    pub name: tadoru_core::GroupName,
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
    /// refuse a revision that is already current. Two groups whose rules
    /// are the same list hold the same two lists, and every group of the revision holds the one
    /// program.
    pub patterns: blocklist::GroupPatterns,
    /// What a blocked answer is for this group.
    ///
    /// Resolved, unlike the `Option` in `config`: the group's own three keys where it wrote
    /// them, and the `blocking.toml` answer where it did not. One file cannot read the
    /// other, and the binary reads both.
    pub blocked: tadoru_core::Blocked,
    /// Whether the names inside an answer are tested as well as the name asked for.
    ///
    /// Resolved the same way as `blocked`: the group's own key where it wrote one, and the
    /// `blocking.toml` answer where it did not. Per group rather than per server, because the
    /// setting changes what this server protects and what it refuses: a group that keeps its
    /// lists can still tolerate one vendor's alias behavior, and turning the group's blocking
    /// off instead would take every rule away from it. Review found
    /// the first version, which was one switch for everybody.
    pub cname_blocking: bool,
    /// Whether `use-application-dns.net` is answered NXDOMAIN for this group.
    ///
    /// Resolved the same way as `blocked`. On by default, because a resolver that filters names
    /// and lets Firefox switch to another resolver filters nothing after the next update.
    pub canary: bool,
    /// Whether the two Private Relay start-up names are answered NXDOMAIN for this group.
    ///
    /// Off by default, and resolved the same way. Private Relay is a feature people pay for, so
    /// the operator asks for this rather than finding it.
    pub private_relay_blocked: bool,
}

impl Default for Group {
    /// The `default` group as a file that declares nothing gives it.
    ///
    /// No sources, so a caller that builds `Settings` by hand blocks the entries it wrote
    /// and no list. The binary fills the real key list in from the revision.
    fn default() -> Self {
        Self {
            name: tadoru_core::GroupName::default_group(),
            sources: Vec::new(),
            blocking: true,
            entries: Arc::default(),
            patterns: blocklist::GroupPatterns::default(),
            blocked: tadoru_core::Blocked::default(),
            cname_blocking: true,
            canary: true,
            private_relay_blocked: false,
        }
    }
}

/// What a revision says about blocking, for every group.
///
/// The operator's own entries travel here, compiled, because they are configuration.
/// Which sources a query tests is not here: a group names those,
/// and [`Group`] carries the keys. The first version held one source
/// list beside the entries, which was the list of the one group there was.
///
/// What a blocked answer is is not here either, for the same reason. It was, and then a
/// group could write its own, so [`Group::blocked`] holds the resolved value and nothing
/// read the copy here. Found by review: one fact in two fields is one fact that can
/// disagree with itself. Whether the names inside an answer are tested went the same way, to
/// [`Group::cname_blocking`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Blocking {
    /// The setting `enabled` of `blocking.toml`: false turns blocking off for every client, as a
    /// revision. Blocking is in force where this is true and the switch in memory is on. Each path
    /// reads the two together, through `DnsService::blocking_off` or `blocking_off_at`, so no path
    /// reads one state alone.
    pub enabled: bool,
    /// How long a blocked answer lives.
    pub ttl: Ttl,
    /// Whether a TXT question about a blocked name answers with the list and the rule.
    pub report: bool,
    /// A client address or subnet no rule ever blocks.
    pub bypass: Vec<dns_proto::IpNet>,
    /// The operator's own block and allow entries. The allow entries beat every list, and the
    /// block entries beat every block list. An allow source and the allow rules of a source with
    /// global exceptions answer before them, in the first allow tier.
    ///
    /// The baseline tier: it applies to every group that tests anything, and a group's own
    /// entries are read before it. The word baseline rather than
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
            enabled: true,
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
            walk: None,
            failure_ttl: DnsService::DEFAULT_FAILURE_TTL,
            stale_wait: DnsService::DEFAULT_STALE_WAIT,
            stale_reset_ttl: DnsService::DEFAULT_STALE_RESET_TTL,
            prefetch: None,
            forwarding: Forwarding::to(Vec::new()),
            privacy: query_log::Privacy::STORE_ALL,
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
    /// slow, and a shared value averages the two.
    ///
    /// The entry and its client are one value rather than two lists read by the same index. Review
    /// found the pair drifting apart without a sound: a missing client answered `None`, and the
    /// query then fell through to a route the operator did not ask for.
    by_suffix: Vec<(tadoru_core::Forward, Arc<Forwarder>)>,
    /// Each stub zone that is on, with the client that walks from its servers, in the order of
    /// `settings.stubs`. A reload keeps the store of a walk whose servers are the same.
    stubs: Vec<StubRoute>,
    /// What the cache keys entries under, from the settings that decide what an
    /// answer **is** rather than how it was fetched.
    ///
    /// The upstream list is one of those: two upstreams can answer one name
    /// differently, which is what split horizon means. An answer fetched from
    /// the old list is not an answer under the new one, so the key changes and
    /// the old entries stop being found. Everything else here is about timing
    /// and retries, and changing those does not make a stored answer wrong, so
    /// the key does not move and the cache survives.
    cache_generation: Generation,
    /// The questions being asked upstream right now, for this generation.
    ///
    /// Per generation rather than per server, so a waiter never receives an
    /// answer that a different upstream list produced. Review found that: with
    /// one map, a query under the new list could join a query in flight under
    /// the old one and be answered from the upstream the operator had just
    /// replaced.
    asking: Arc<InFlight<Arc<Answer<'static>>>>,
    /// What [`NamesKept`] watches: one token for each policy that [`DnsService::reload`] or a
    /// builder makes, and the same one for each policy that [`DnsService::reload_zones`] makes from
    /// it.
    names_epoch: Arc<()>,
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
    /// less than a rule that has to be right about which way it went. The whole map from suffix to
    /// destination is part of that identity, not only the ordinary list. Two destinations can
    /// answer one name differently, which is what a router answering for `home.lan` means, so an
    /// answer fetched under the old map is not an answer under the new one. A change to one entry
    /// therefore moves the generation and the answers cached under the old map stop being found,
    /// which is the property that the generation gives.
    fn cache_generation_after(running: &Self, settings: &Settings) -> Generation {
        // The settings an answer depends on are one value, `AnswerIdentity`, which a snapshot
        // carries as well, so the live rule and the snapshot read one list. Two rules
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
                .recurse()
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
    /// One question: is the route that covers this name the one that answered? `answering` is the
    /// suffix of the forward, or the apex of the stub, that the answer came from, and it is `Some`
    /// only where that route turned its protection off. So a match means the answer came from the
    /// route this very name would have been asked of, and that route is one an operator declared
    /// answers private addresses.
    ///
    /// Everything else follows. A name outside the suffix or the apex cannot match, so an answer
    /// from anywhere else carries no exemption. And [`Policy::elsewhere`] takes the longest apex
    /// between the forwards and the stubs, so a nested route keeps its own names: an unprotected
    /// parent for `home.lan` above a child for `secure.home.lan` does not cover a name under the
    /// child, whatever the child's own setting is, and a stub and a forward nest the same way.
    ///
    /// Two versions of this were wrong, and review found both. Reading the suffix alone exempted a
    /// name a protected child covered, and the cache kept a private address the child refuses. Adding
    /// "and the covering forward is unprotected" fixed that one and left another: an unprotected
    /// parent could still inject a cached address for an unprotected child's names, which is a second
    /// destination's business.
    fn exempts(&self, answering: Option<&Name<'_>>, name: &Name<'_>) -> bool {
        let Some(suffix) = answering else {
            return false;
        };
        // The route of the record's own name: the stub or the forward of the longest apex that
        // covers it. So a stub exempts the names under its apex, and a stub or a forward nested in
        // it keeps its own setting.
        match self.elsewhere(name) {
            Route::Stub(stub) => stub.apex == *suffix,
            Route::Forwarded(forwarder) => {
                forwarder.suffix.as_ref().is_some_and(|own| own == suffix)
            }
            Route::Zone(_) | Route::Upstream => false,
        }
    }

    /// Whether this server leads `name` into this network with no rebinding check on the way.
    ///
    /// The question an alias from outside has to be read against. A zone answer never reaches
    /// [`DnsService::rebound`], which runs on the upstream path alone, and neither does an answer
    /// from a `[[forward]]` whose `rebind_protection` is off. So an alias into either of those hands
    /// a client a private address that no rule here ever sees.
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
    ///
    /// `flattened` holds the sets of the ANAME owners, whose addresses an owner answers with. `None`
    /// reads every ANAME owner as leading inside, which is how the targets of an owner are read.
    fn leads_into_this_network(
        &self,
        name: &Name<'_>,
        qtype: RecordType,
        flattened: Option<&flattened::Flattened>,
    ) -> bool {
        let mut at = name.clone().into_owned();
        for _ in 0..zone::MAX_CHAIN {
            match self.local_answer(&at, qtype, flattened) {
                LeadsTo::Inside => return true,
                LeadsTo::Outside => return false,
                LeadsTo::Alias(target) => at = target,
                // An address record never names an endpoint, so this goes one level deep.
                LeadsTo::Endpoints(hosts) => return self.hosts_lead_inside(&hosts, flattened),
            }
        }
        true
    }

    /// Whether the target of an ANAME leads into this network for `family`, read as the flattening
    /// task asks it: A or AAAA, so no other type walks from it, and with no map of sets.
    ///
    /// Each name of the walk is tested against the allow list as well. The task asks for each name
    /// a local alias leads it to, and an answer for a name in the allow list can carry an address
    /// of this network into the set. So a name in the list on the way leads inside here.
    fn target_leads_inside(&self, target: &Name<'_>, family: RecordType) -> bool {
        let mut at = target.clone().into_owned();
        for _ in 0..zone::MAX_CHAIN {
            if self.settings.rebinding.allows(&at) {
                return true;
            }
            match self.local_answer(&at, family, None) {
                LeadsTo::Inside => return true,
                LeadsTo::Outside => return false,
                LeadsTo::Alias(next) => at = next,
                // An address question never meets an endpoint, which only SVCB and HTTPS give.
                LeadsTo::Endpoints(hosts) => return self.hosts_lead_inside(&hosts, None),
            }
        }
        true
    }

    /// Whether the A or AAAA records of any of `hosts` lead into this network, as the endpoints of
    /// an SVCB or HTTPS record do.
    fn hosts_lead_inside(
        &self,
        hosts: &[Name<'_>],
        flattened: Option<&flattened::Flattened>,
    ) -> bool {
        hosts.iter().any(|host| {
            [RecordType::A, RecordType::AAAA]
                .into_iter()
                .any(|rtype| self.leads_into_this_network(host, rtype, flattened))
        })
    }

    /// What this server's own data says about one name, for the rule above.
    ///
    /// A name at or below a cut is not data of the zone. A client that asks for it with recursion
    /// gets the answer of the route that a name of no zone takes, so the rule reads that
    /// route: a `[[forward]]` that covers the name, at, below or above the cut, decides as it does
    /// for any name it covers. With no forward, the query goes to the ordinary route, and the check
    /// of addresses reads its answer, so the name leads nowhere here.
    ///
    /// An ANAME owner leads where the addresses of its set lead, as a client that asks it gets them.
    fn local_answer(
        &self,
        name: &Name<'_>,
        qtype: RecordType,
        flattened: Option<&flattened::Flattened>,
    ) -> LeadsTo {
        // What one zone answers, with an ANAME owner read through its targets and its set. Each
        // class of zone reads it the same way, so neither rests on the other holding no ANAME.
        let read = |zone: &zone::Zone, found: zone::Found<'_>| match found {
            zone::Found::Flattened { owner, data } => {
                let rebinding = &self.settings.rebinding;
                // The targets of another owner are read with no map, and the zones refuse a target
                // that leads to an owner. An owner met there is a shape that changed, and refusing
                // is the safe answer. It also ends every walk at the first owner.
                let Some(flattened) = flattened else {
                    return LeadsTo::Inside;
                };
                // The targets come first. A set changes without a revision, and an answer that
                // read it is read again only as it leaves (`DnsService::guarded`), with the set of
                // that moment. A target that can lead inside makes the owner one that can, set or
                // no set, so the decision waits on no lookup of the flattening task.
                let families: &[RecordType] = match qtype {
                    RecordType::A => &[RecordType::A],
                    RecordType::AAAA => &[RecordType::AAAA],
                    _ => &[RecordType::A, RecordType::AAAA],
                };
                let targets_inside = zone.aname(owner).is_some_and(|aname| {
                    aname.targets().iter().any(|target| {
                        families
                            .iter()
                            .any(|family| self.target_leads_inside(target, *family))
                    })
                });
                if targets_inside {
                    return LeadsTo::Inside;
                }
                // A set past its stale limit answers nothing, so it decides nothing either.
                let key = flattened::OwnerKey::new(zone.id().clone(), owner.clone());
                let now = Instant::now();
                let set = flattened.get(&key).filter(|set| now < set.stale_until());
                LeadsTo::of_set(set.as_deref(), &data, qtype, rebinding)
            }
            found => LeadsTo::of(found, &self.settings.rebinding),
        };
        // The built-in zone answers every name under `resolver.arpa`, ahead of a zone of an
        // operator's at `arpa`, as `route` reads it. So that zone decides nothing here. Review
        // found a stopped zone at `arpa` refusing an alias into `resolver.arpa`.
        if zone::under_resolver_arpa(name)
            && let Some(zone) = self.settings.zones.covering_in(name, zone::Origin::BuiltIn)
        {
            return read(zone, zone.look_up(name, qtype));
        }
        if let Some(zone) = self
            .settings
            .zones
            .covering_in(name, zone::Origin::Operator)
        {
            // A stopped zone answers SERVFAIL, and its files can lack a record an update added.
            // What it holds is not known, and refusing is the safe answer.
            if zone.stopped().is_some() {
                return LeadsTo::Inside;
            }
            return match zone.look_up(name, qtype) {
                zone::Found::Referral(_) => self.route_leads(name).unwrap_or(LeadsTo::Outside),
                found => read(zone, found),
            };
        }
        // A forward beats a zone this build serves, which is what `route` does. An operator who sends
        // `home.arpa` to their router has a router answering it, and the empty zone behind that
        // forward answers nobody.
        if let Some(leads) = self.route_leads(name) {
            return leads;
        }
        if let Some(zone) = self.settings.zones.covering_in(name, zone::Origin::BuiltIn) {
            return read(zone, zone.look_up(name, qtype));
        }
        LeadsTo::Outside
    }

    /// What the route that covers `name` means for the rule above: the stub or the `[[forward]]` of
    /// the longest apex, read by its protection, or `None` where neither covers it. A stub reads as
    /// a forwarded suffix does, so an alias from outside into an unprotected stub leads into this
    /// network. Review found the stubs left out.
    fn route_leads(&self, name: &Name<'_>) -> Option<LeadsTo> {
        let protected = match self.elsewhere(name) {
            Route::Stub(stub) => stub.protected,
            Route::Forwarded(forwarder) => forwarder.exempt.is_none(),
            Route::Zone(_) | Route::Upstream => return None,
        };
        Some(match protected {
            // The answer from there is read like any other, so a client asking for this name gets
            // a private address refused at that point. Nothing to do here.
            true => LeadsTo::Outside,
            false => LeadsTo::Inside,
        })
    }

    /// The forward for this name, and the client that spends its destinations.
    ///
    /// `None` for a name no suffix covers, which is every name in a revision that writes no
    /// `[[forward]]`. The two come from one place in the file, so a set and its clients cannot
    /// drift apart without this answering `None` and the name going to the ordinary list.
    fn forward_for(&self, name: &Name<'_>) -> Option<(&tadoru_core::Forward, &Arc<Forwarder>)> {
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
    /// list alone. Named for what it answers rather than for
    /// forwarding, which stopped being the only way once the walk existed.
    ///
    /// A stub zone is such a route too, so a server whose only route is a stub sets the bit.
    fn offers_recursion(&self) -> bool {
        self.forwarder.is_some() || !self.by_suffix.is_empty() || !self.stubs.is_empty()
    }

    /// The stub zone that covers `name`, the one of the longest apex that is on, where one does.
    fn stub_for(&self, name: &Name<'_>) -> Option<&StubRoute> {
        let zone = self.settings.stubs.covering(name)?;
        self.stubs.iter().find(|stub| stub.apex == *zone.apex())
    }

    /// Whether an answer of `forwarder` may put what it says about `owner` in the cache: the route
    /// of a stub keeps the names of that stub, and every other route keeps no name of a stub. The
    /// route of a stub is part of the cache key ([`Forwarder::partition`]), so the sets of two
    /// routes for one name never meet there. This keeps what another route says about a name of a
    /// stub out of the cache all the same, and out of the scoped store, because no question of
    /// that route reads it back. Found by review.
    fn caches_at(&self, forwarder: &Forwarder, owner: &Name<'_>) -> bool {
        let route = match &forwarder.walk {
            Some(RouteWalk::Stub(walk)) => Some(walk.start().apex()),
            _ => None,
        };
        let owner = match self.elsewhere(owner) {
            Route::Stub(stub) => Some(&stub.apex),
            Route::Zone(_) | Route::Forwarded(_) | Route::Upstream => None,
        };
        route == owner
    }

    /// The kind of route that answers `name` for a question of `qtype`, as the chase of an alias
    /// reads it: a name below a cut of a zone takes the route of a name that no zone holds.
    fn route_kind(&self, name: &Name<'_>, qtype: RecordType, dnssec_ok: bool) -> RouteKind {
        let question = Question {
            name: name.clone(),
            qtype,
            qclass: Class::IN,
        };
        let kind = |route: Route<'_>| match route {
            Route::Zone(_) => RouteKind::Zone,
            Route::Forwarded(forwarder) => {
                RouteKind::Forward(forwarder.suffix.clone().unwrap_or_else(Name::root))
            }
            Route::Stub(stub) => RouteKind::Stub(stub.apex.clone()),
            Route::Upstream => RouteKind::Ordinary,
        };
        match self.route(&question, dnssec_ok) {
            Route::Zone(zone) if matches!(zone.look_up(name, qtype), zone::Found::Referral(_)) => {
                kind(self.elsewhere(name))
            }
            route => kind(route),
        }
    }

    /// The trust epoch of every route: the ordinary route, each `[[forward]]` and each stub, in the
    /// order of the policy. A hold of a chase across routes rests on all of them ([`ChaseHolds`]).
    fn trust_epochs(&self) -> Vec<u64> {
        let ordinary = self.forwarder.as_ref().map(|forwarder| forwarder.epoch);
        ordinary
            .into_iter()
            .chain(self.by_suffix.iter().map(|(_, forwarder)| forwarder.epoch))
            .chain(self.stubs.iter().map(|stub| stub.epoch))
            .collect()
    }

    /// Whether `name` belongs to another route than `answering`, for a question of `qtype`, as the
    /// chase of an alias reads it: a name outside the stub that answered, and a name of a stub or a
    /// forward that it does not serve. Review found the forwards crossed without a cut. A name of a
    /// zone of this server in an answer from outside is left to the guards that read such an
    /// answer, the stopped zones and the check of rebinding, as before. A stub stops at it, and the
    /// zone answers it.
    fn crosses(
        &self,
        name: &Name<'_>,
        qtype: RecordType,
        dnssec_ok: bool,
        answering: &RouteKind,
    ) -> bool {
        let kind = self.route_kind(name, qtype, dnssec_ok);
        kind != *answering && (kind != RouteKind::Zone || matches!(answering, RouteKind::Stub(_)))
    }

    /// Where an answer of the route `answering` to `question` holds an alias and not its target,
    /// and the chain reaches a name of another route: that name, and the places of the aliases
    /// before it. The answer is NOERROR with nothing of the type asked at the end of its
    /// chain and no SOA, so it denies nothing. Such an answer is judged as its aliases, and the
    /// chase asks the target on its own route. The
    /// upstream proved nothing at the target, and the target is not its route's to answer.
    ///
    /// The ordinary route's denial counts too: NXDOMAIN, or NODATA with its SOA. A public resolver
    /// that follows an alias into the suffix of a forward or the apex of a stub cannot see the zone
    /// there, so it denies a name that the other route answers, with a signed proof of the public
    /// tree. A forward's denial of a public name stays the forward's answer.
    ///
    /// `None` for a question for the alias itself or for every type, whose answer is the alias, and
    /// for an RRSIG question, which judges nothing. `None` too where the chain loops, runs past the
    /// bound or cannot be read: such an answer is judged whole, as before.
    fn exit_of(
        &self,
        records: &[Record<'_>],
        authorities: &[Record<'_>],
        rcode: Rcode,
        question: &Question<'_>,
        dnssec_ok: bool,
        answering: &RouteKind,
    ) -> Option<AliasExit> {
        let denies = rcode == Rcode::NXDOMAIN
            || authorities
                .iter()
                .any(|record| record.record_type() == RecordType::SOA);
        if !matches!(rcode, Rcode::NOERROR | Rcode::NXDOMAIN)
            || matches!(
                question.qtype,
                RecordType::CNAME | RecordType::ANY | RecordType::RRSIG
            )
            || (denies && *answering != RouteKind::Ordinary)
        {
            return None;
        }
        let end = resolver::ChainEnd::of(records, question);
        if !matches!(end, resolver::ChainEnd::Terminal(_)) || end.is_answered_in(records, question)
        {
            return None;
        }
        let mut name = question.name.clone().into_owned();
        let mut used = Vec::new();
        // A terminal end holds no loop, and the reader bounds the chain, so this ends. The bound is
        // there for a reader that changes.
        for _ in 0..=zone::MAX_CHAIN * 2 {
            let (next, at) = alias_step(records, &name, question.qclass)?;
            used.extend(at);
            if self.crosses(&next, question.qtype, dnssec_ok, answering) {
                return Some(AliasExit { target: next, used });
            }
            name = next;
        }
        None
    }

    /// The stub whose part of the cache a query of `qtype` for `name` reads, as the query path
    /// routes it: a name at or below a cut of a zone of this server goes on past the cut, as
    /// `route_kind` reads it. `None` for every other route.
    fn stub_of(&self, name: &Name<'_>, qtype: RecordType) -> Option<&StubRoute> {
        let question = Question {
            name: name.clone().into_owned(),
            qtype,
            qclass: Class::IN,
        };
        let route = match self.route(&question, false) {
            Route::Zone(zone) if matches!(zone.look_up(name, qtype), zone::Found::Referral(_)) => {
                self.elsewhere(name)
            }
            route => route,
        };
        match route {
            Route::Stub(stub) => Some(stub),
            Route::Zone(_) | Route::Forwarded(_) | Route::Upstream => None,
        }
    }

    /// The part of the cache that a query of `qtype` for `name` reads, as the query path routes it:
    /// the part of its stub, or of its `[[forward]]`, at the trust epoch of the route,
    /// and the shared part for every other route. A name at or below a cut of a zone of this server
    /// goes on past the cut, as [`Policy::stub_of`] reads it.
    fn part_of(&self, name: &Name<'_>, qtype: RecordType) -> tadoru_core::Partition<'_> {
        let generation = self.cache_generation;
        let question = Question {
            name: name.clone().into_owned(),
            qtype,
            qclass: Class::IN,
        };
        let route = match self.route(&question, false) {
            Route::Zone(zone) if matches!(zone.look_up(name, qtype), zone::Found::Referral(_)) => {
                self.elsewhere(name)
            }
            route => route,
        };
        match route {
            Route::Stub(stub) => stub.partition(generation),
            Route::Forwarded(forwarder) => forwarder.partition(generation),
            Route::Zone(_) | Route::Upstream => generation.into(),
        }
    }

    /// The route of a name that no zone holds: the stub or the `[[forward]]` of the longest apex
    /// that covers `name`, and the ordinary route otherwise. A stub and a forward at one
    /// apex are refused where the revision is checked, so the two never tie. Never a zone.
    fn elsewhere(&self, name: &Name<'_>) -> Route<'_> {
        let stub = self.stub_for(name);
        let forward = self.forward_for(name);
        match (stub, forward) {
            (Some(stub), Some((forward, forwarder))) => {
                match stub.apex.is_subdomain_of(forward.suffix()) {
                    true => Route::Stub(stub),
                    false => Route::Forwarded(forwarder),
                }
            }
            (Some(stub), None) => Route::Stub(stub),
            (None, Some((_, forwarder))) => Route::Forwarded(forwarder),
            (None, None) => Route::Upstream,
        }
    }

    /// Whether the zone `owner` of an operator may hand on what a lookup of one of its ANAME
    /// targets read, whose chain holds `names`, the target first: the two rules of ANAME flattening
    /// at each lookup. A zone of an operator that the chain reaches must answer every client of
    /// `owner`: its `query_from` covers that of `owner`. A name that a `[[forward]]` or a stub
    /// answers must be one that every client of `owner` may resolve: the `query_from` of `owner`
    /// lies inside `allow_recursion`, and inside `encrypted_allow_recursion` where
    /// [`Settings::encrypted_listener`] says a listener reads it. The upstream route and the zones
    /// that this build serves itself answer everybody.
    ///
    /// Each name takes the route of the query path. A name at or below a cut of a zone keeps the
    /// rule of that zone, whose `query_from` refuses an outsider there too,
    /// and then takes the route of a name that no zone holds ([`Policy::elsewhere`]): a forward or a
    /// stub at, below or above the cut, as the query path answers it. Review found such a name
    /// read as the zone alone.
    fn may_flatten(
        &self,
        owner: &zone::ZoneId,
        names: &[Name<'static>],
        qtype: RecordType,
        dnssec_ok: bool,
    ) -> Result<(), Forbidden> {
        let list_of = |zone: &zone::Zone| {
            zone.overrides()
                .query_from()
                .unwrap_or(&self.settings.zone_query_from)
                .to_vec()
        };
        // A network covers another where it holds the other whole, as the check of the set reads
        // it for a narrower zone (`config::cross_file`), which errs on the side of the narrowed
        // zone. A recursion list holds the owner's list where the clients that it allows hold
        // every address of it, deny entries applied ([`tadoru_core::Recursion::covers`]), as the
        // check of the set reads it for a route. Review found a list of two halves refused.
        let covers = |outer: &[dns_proto::IpNet], inner: &[dns_proto::IpNet]| {
            inner.iter().all(|net| {
                outer
                    .iter()
                    .any(|wide| wide.prefix() <= net.prefix() && wide.contains(net.address()))
            })
        };
        let Some(home) = self
            .settings
            .zones
            .iter()
            .find(|zone| zone.origin() == zone::Origin::Operator && zone.id() == owner)
        else {
            return Err(Forbidden::NoZone {
                zone: owner.clone(),
            });
        };
        let open = list_of(home);
        let mut lists = vec![(RecursionList::Plain, &self.settings.recursion)];
        if self.settings.encrypted_listener {
            lists.push((RecursionList::Encrypted, &self.settings.encrypted_recursion));
        }
        let private =
            |name: &Name<'static>| match lists.iter().find(|(_, list)| !list.covers(&open)) {
                Some((list, _)) => Err(Forbidden::Private {
                    name: name.clone(),
                    list: *list,
                    owner: owner.clone(),
                }),
                None => Ok(()),
            };
        for name in names {
            let step = Question {
                name: name.clone(),
                qtype,
                qclass: Class::IN,
            };
            match self.route(&step, dnssec_ok) {
                // A stopped zone answers SERVFAIL for every name in it, as the query path answers
                // it, so the chain ends there with nothing read, and the lookup fails as SERVFAIL
                // rather than as a refusal. Review found it refused.
                Route::Zone(zone) if zone.stopped().is_some() => break,
                Route::Zone(zone) => {
                    if zone.origin() == zone::Origin::Operator && !covers(&list_of(zone), &open) {
                        return Err(Forbidden::Narrower {
                            name: name.clone(),
                            zone: zone.id().clone(),
                            owner: owner.clone(),
                        });
                    }
                    if matches!(zone.look_up(name, qtype), zone::Found::Referral(_))
                        && let Route::Forwarded(_) | Route::Stub(_) = self.elsewhere(name)
                    {
                        private(name)?;
                    }
                }
                Route::Forwarded(_) | Route::Stub(_) => private(name)?,
                Route::Upstream => {}
            }
        }
        Ok(())
    }

    /// Whether this policy keeps the set of `owner`: each chain that its lookups read passes
    /// [`Policy::may_flatten`] for the zone of the owner, as a lookup under this policy would judge
    /// it. The hand-over of a revision and the publish of new zones ask it of every set, so a
    /// change of a recursion list, a listener, a route, a `query_from`, or of the shape of a zone,
    /// such as a cut that makes a forward answer a name, drops a set that it forbids.
    /// Review found a list of inputs that missed the shape
    /// of a zone. A lookup asks with DO clear, so the chain is judged so too.
    fn keeps_set(&self, owner: &flattened::OwnerKey, set: &flattened::FlatSet) -> bool {
        set.chains()
            .iter()
            .all(|(qtype, names)| self.may_flatten(owner.zone(), names, *qtype, false).is_ok())
    }

    /// Whether `client` may ask `holder` about `name` of type `qtype`, by `query_from`:
    /// inside the list of the zone, its own from
    /// `zone.toml` or else that of `[zones]`.
    ///
    /// A DS question at the apex of a zone of the operator below `holder` asks `holder`, which
    /// holds the DS set at its cut (RFC 4035 section 5). It needs the client inside the list of
    /// that zone as well, because a zone above a narrowed zone does not answer for it. Review found
    /// the DS set of a narrowed child zone, or its absence, told to a client that the child
    /// refuses.
    fn may_ask(
        &self,
        holder: &zone::Zone,
        name: &Name<'_>,
        qtype: RecordType,
        client: std::net::IpAddr,
    ) -> bool {
        let inside =
            |zone: &zone::Zone| update::in_query_from(zone, &self.settings.zone_query_from, client);
        if !inside(holder) {
            return false;
        }
        if qtype != RecordType::DS {
            return true;
        }
        self.settings
            .zones
            .covering_in(name, zone::Origin::Operator)
            .filter(|child| child.apex() == name && child.apex() != holder.apex())
            .is_none_or(inside)
    }

    /// What answers this name: the four classes of reverse forwarding, in their order.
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
        // `resolver.arpa` answers from the built-in zone ahead of everything else. RFC 9462
        // section 6.1 asks a forwarder not to send it on, and section 6.4 asks for NODATA under
        // it. A `[[forward]]` for `arpa` covers it, and so does a zone of an operator's at `arpa`,
        // which answers NXDOMAIN for a name it does not hold. A zone at `resolver.arpa` itself is
        // refused.
        if zone::under_resolver_arpa(name)
            && let Some(zone) = self.settings.zones.covering_in(name, zone::Origin::BuiltIn)
        {
            return Route::Zone(zone);
        }
        if let Some(zone) = self
            .settings
            .zones
            .covering_in(name, zone::Origin::Operator)
        {
            // DS is data of the parent zone (RFC 4035 section 5). A DS question for the apex of a
            // zone this server holds goes to the zone above it, where this server holds that zone
            // too and it holds a cut at the apex. Without a cut, the apex is no name of the zone
            // above at all, which answers NXDOMAIN, and a resolver that follows RFC 8020 then
            // denies the whole child. So the child answers its own DS question with NODATA, as for
            // any child without a cut.
            //
            // The zones above are walked up to the first that holds the cut, because a zone of this
            // server can sit between the child and the zone that delegates it. Found by review.
            if question.qtype == RecordType::DS && zone.apex() == name {
                let mut above = name.parent();
                while let Some(at) = above {
                    let Some(holder) = self.settings.zones.covering_in(&at, zone::Origin::Operator)
                    else {
                        break;
                    };
                    // A stopped zone answers the question itself, with SERVFAIL: its files can lack
                    // the cut that its journal holds.
                    if holder.stopped().is_some() || holder.cut_at(name).is_some() {
                        return Route::Zone(holder);
                    }
                    above = holder.apex().parent();
                }
            }
            return Route::Zone(zone);
        }
        // DS is data of the parent zone (RFC 4035 section 5). The DS question at the apex of a stub
        // goes to the route of the name above, as the chain of trust asks it there. That name is
        // routed for a type other than DS, so no rule for DS moves it up once more: the DS set of
        // a stub inside another stub is the outer stub's. Review found it moved twice.
        if question.qtype == RecordType::DS
            && let Route::Stub(stub) = self.elsewhere(name)
            && stub.apex == *name
            && let Some(parent) = name.parent()
        {
            let above = Question {
                name: parent.into_owned(),
                qtype: RecordType::NS,
                qclass: question.qclass,
            };
            return self.route(&above, dnssec_ok);
        }
        // A stub or a forward beats a zone this build serves, as an operator's route does.
        let elsewhere = self.elsewhere(name);
        if !matches!(elsewhere, Route::Upstream) {
            return elsewhere;
        }
        match self.settings.zones.covering_in(name, zone::Origin::BuiltIn) {
            Some(zone) => Route::Zone(zone),
            None => Route::Upstream,
        }
    }

    /// Whether an answer from outside to `question` reaches into a zone that is stopped, by
    /// `records`, its answer section, by `held`, the chain of a failure that a client with CD set
    /// reads, or for a question for the alias itself by the SOA records of `authorities`. Each name
    /// is read by [`Policy::route`], as the query path reads it, so a name under `resolver.arpa` is
    /// the built-in zone's.
    ///
    /// A stopped zone answers SERVFAIL for every name in it, an alias into it included.
    /// An answer from outside that leads into it
    /// carries data for a name that this server says it cannot answer, or sends the client there,
    /// so the caller answers SERVFAIL too. For a question of any type but CNAME, the names read are
    /// the owner of each record, the target of each CNAME and of each SVCB or HTTPS record, and
    /// each name that the DNAMEs make of the question and of those targets, as a client derives it
    /// (RFC 6672 section 3.3, and [`dname_rewrites`]). For a question of type CNAME they are the
    /// owner of each record, the target of the CNAME at the queried name, and the owner of each SOA
    /// of the authority sections, and nothing else. After `without_volunteered` these are the
    /// names of the chain, and a
    /// chain past the bound of a walk, or with two aliases at one name, keeps every record as it
    /// arrived. SVCB and HTTPS count where the question asks for them or for every type, in
    /// AliasMode and in ServiceMode, as `alias_inside` reads them (RFC 9460 sections 2.4.2 and
    /// 2.5.2).
    ///
    /// A question for every type is answered with the alias, whose chain is not followed (RFC 1034
    /// section 4.3.2), so no CNAME target is read for it. A DNAME still rewrites the question,
    /// because the server that answers makes the CNAME for any type (RFC 6672 section 3.2), so the
    /// DNAMEs are walked from the question and the other targets.
    ///
    /// A question for the alias itself reads only the owner of each record, the target of the CNAME
    /// at the queried name, and the owner of an SOA in the authority sections. `without_volunteered`
    /// keeps only the records of the queried name for it, so no DNAME is left to walk, and the cache
    /// keeps no DNAME either: a CNAME it gives back, fresh, stale or asked for by an earlier question
    /// of another type, can be the one a DNAME into a stopped zone made. So a CNAME whose target is
    /// in a stopped zone answers SERVFAIL. That is stricter than the query path, which answers a
    /// question for a local alias into a stopped zone with the alias, because that alias is this
    /// server's own data. The zone that gives the code and the SOA of the authority section can be
    /// the stopped one, where an upstream followed a DNAME anyway, so the owner of that SOA is read
    /// too. The owner of each record counts for a question in every class, which the scrub leaves as
    /// it arrived. In class IN the scrub leaves only the queried name, so that refuses nothing more
    /// there. Review found a CNAME made into a stopped zone reaching the client, fresh and from the
    /// cache, and then a record of a stopped zone in an answer in every class.
    ///
    /// Nothing is copied before the answer is known to name an alias and a zone to be stopped, and
    /// a name is copied only as a DNAME makes it. Review found ANY passed over the DNAMEs and the
    /// SVCB and HTTPS records, the SOA of a stopped zone under a question for a CNAME, and the names
    /// copied before the bound. An answer with no alias, and a set with no stopped zone, are read
    /// without a route, which is nearly every answer.
    fn leads_into_stopped(
        &self,
        question: &Question<'_>,
        records: &[Record<'_>],
        held: &[Record<'_>],
        authorities: [&[Record<'_>]; 2],
        dnssec_ok: bool,
    ) -> bool {
        let cname = question.qtype == RecordType::CNAME;
        let any = question.qtype == RecordType::ANY;
        let cnames = !any;
        let bindings = matches!(
            question.qtype,
            RecordType::SVCB | RecordType::HTTPS | RecordType::ANY
        );
        let rewrites = |record: &Record<'_>| record.record_type() == RecordType::DNAME;
        let aliases = |record: &Record<'_>| match &record.rdata {
            RData::Cname(_) => cnames,
            RData::Svcb(_) | RData::Https(_) => bindings,
            _ => rewrites(record),
        };
        let all = || records.iter().chain(held);
        let soas = || {
            authorities
                .iter()
                .flat_map(|section| section.iter())
                .filter(|record| record.record_type() == RecordType::SOA)
        };
        // The CNAME at the queried name, which is the answer to a question for the alias itself.
        let alias = || {
            all().filter_map(|record| match &record.rdata {
                RData::Cname(target) if record.name == question.name => Some(target),
                _ => None,
            })
        };
        let reads = match cname {
            true => soas().next().is_some() || all().next().is_some(),
            false => all().any(aliases),
        };
        if !reads
            || self
                .settings
                .zones
                .iter()
                .all(|zone| zone.stopped().is_none())
        {
            return false;
        }
        let stopped = |name: &Name<'_>| {
            let question = Question {
                name: name.clone(),
                qtype: question.qtype,
                qclass: Class::IN,
            };
            match self.route(&question, dnssec_ok) {
                Route::Zone(zone) => zone.stopped().is_some(),
                Route::Forwarded(_) | Route::Stub(_) | Route::Upstream => false,
            }
        };
        if cname {
            return soas().any(|record| stopped(&record.name))
                || all().any(|record| stopped(&record.name))
                || alias().any(&stopped);
        }
        let targets = || all().filter_map(|record| alias_target(record, cnames, bindings));
        if all().any(|record| stopped(&record.name)) || targets().any(&stopped) {
            return true;
        }
        let dnames: Vec<&Record<'_>> = all().filter(|record| rewrites(record)).collect();
        if dnames.is_empty() {
            return false;
        }
        let first: Vec<&Name<'_>> = std::iter::once(&question.name).chain(targets()).collect();
        match dname_rewrites(&first, &dnames).0 {
            Rewrites::Read(made) => made.iter().any(&stopped),
            Rewrites::Unread(_) => true,
        }
    }

    /// The route that the probe of a negative trust anchor at `question` asks, the validator that
    /// judges its replies, and what the probe rests on ([`DnsService::probe`]). `None` where the
    /// probe asks nothing: a zone this server holds answers the name, the route has nobody to ask,
    /// or nothing validates.
    ///
    /// A forward with `dnssec = "insecure"` validates with the validator of the ordinary route.
    /// So does a stub that validates nothing, which [`Forwarder::probe`] probes all the same,
    /// because the probe seeks the proof that the operator's rule does not ask for. Such a stub
    /// keeps the links of its private zone in a chain store of the probe alone, and the trust notes
    /// the ordinary validator, whose anchors and rules judge, and whose store the chain marks reach.
    fn probed_route(
        &self,
        question: &Question<'_>,
    ) -> Option<(&Arc<Forwarder>, &Arc<resolver::Validator>, ProbeTrust)> {
        let forwarder = match self.route(question, true) {
            // An entry over a zone this server holds changes no answer.
            Route::Zone(_) => return None,
            Route::Forwarded(forwarder) => forwarder,
            // A stub with no servers to start at has nobody to ask.
            Route::Stub(stub) => stub.forwarder.as_ref()?,
            Route::Upstream => self.forwarder.as_ref()?,
        };
        let validator = forwarder
            .validator
            .as_ref()
            .or(self.settings.dnssec.as_ref())?;
        let trust = ProbeTrust {
            data: self.route_mark(forwarder),
            judge: Arc::clone(&validator.chain),
            anchors: Arc::clone(&validator.anchors),
            changes: validator.anchors.changes(),
            chain: self.chain_marks(&question.name),
        };
        Some((forwarder, validator, trust))
    }

    /// What the probe reads of `forwarder`: where it is, how it asks, with the route of each server
    /// of a stub named outside it, its trust epoch and its chain store ([`ProbeTrust`]). The servers
    /// are in the order of their names in canonical form, whatever the order of the start, as
    /// `resolver::StubStart` compares its servers. So a refresh that learns the same servers in
    /// another order leaves the mark as it is. Review found the order read.
    fn route_mark(&self, forwarder: &Forwarder) -> RouteMark {
        let asks = match &forwarder.walk {
            Some(RouteWalk::Root(_)) => Asks::Root,
            Some(RouteWalk::Stub(walk)) => {
                let mut servers: Vec<(Vec<u8>, Name<'static>, ServerMark)> = walk
                    .start()
                    .outside_servers()
                    .map(|server| {
                        let mut canonical = Vec::new();
                        server.write_canonical(&mut canonical);
                        (canonical, server.clone(), self.server_mark(server))
                    })
                    .collect();
                servers.sort_by(|one, other| one.0.cmp(&other.0));
                Asks::Stub(
                    servers
                        .into_iter()
                        .map(|(_, server, mark)| (server, mark))
                        .collect(),
                )
            }
            None => Asks::Upstreams(forwarder.upstreams.clone()),
        };
        RouteMark {
            at: forwarder.suffix.clone(),
            asks,
            epoch: forwarder.epoch,
            chain: forwarder
                .validator
                .as_ref()
                .map(|validator| Arc::clone(&validator.chain)),
        }
    }

    /// The route of `server`, a server of a stub named outside it, as the probe reads it: the one
    /// that [`route_stub_servers`] gives the walk. The addresses of a zone are in order, so a zone
    /// that holds the same addresses in another order gives the same mark.
    fn server_mark(&self, server: &Name<'_>) -> ServerMark {
        match self.server_route(server) {
            Route::Zone(zone) => {
                let mut addresses = addresses_in(zone, server);
                addresses.sort_unstable();
                ServerMark::Zone(addresses)
            }
            Route::Forwarded(forward) => {
                ServerMark::Forward(forward.suffix.clone(), forward.upstreams.clone())
            }
            Route::Stub(stub) => ServerMark::Stub(stub.apex.clone(), stub.epoch),
            Route::Upstream => ServerMark::Ordinary,
        }
    }

    /// The route of the DS and the DNSKEY question at `name` and at each name above it, up to the
    /// root: every chain question that the proof of an answer or a denial at `name` with no alias
    /// can ask, because each key that signs at `name` belongs to `name` or to a name above it. A
    /// reply that holds an alias makes the probe Failed before any of it is judged
    /// ([`Forwarder::probe`]), so the chain of a target is never read. Review found the arm of the
    /// upstreams judging the target of an alias, whose routes these marks do not hold.
    fn chain_marks(&self, name: &Name<'_>) -> Vec<ChainMark> {
        let mut marks = Vec::new();
        let mut at = Some(name.clone().into_owned());
        while let Some(name) = at {
            for qtype in [RecordType::DS, RecordType::DNSKEY] {
                let question = Question {
                    name: name.clone(),
                    qtype,
                    qclass: Class::IN,
                };
                marks.push(match self.chain_route(&question) {
                    ChainRoute::Ask(forwarder) => ChainMark::Ask(self.route_mark(forwarder)),
                    ChainRoute::Local => ChainMark::Local,
                    ChainRoute::Unreachable => ChainMark::Unreachable,
                });
            }
            at = name.parent().map(Name::into_owned);
        }
        marks
    }

    /// Every chain store this policy holds: the ordinary route's, one per `[[forward]]` that
    /// validates, and one per stub that validates.
    /// A flush and the probe of a negative trust anchor reach each one. Review found the stores
    /// of the stubs left out.
    fn chain_stores(&self) -> impl Iterator<Item = &resolver::Chain> {
        let ordinary = self
            .settings
            .dnssec
            .as_ref()
            .map(|validator| &*validator.chain);
        let forwards = self
            .by_suffix
            .iter()
            .filter_map(|(_, forwarder)| forwarder.validator.as_ref());
        let stubs = self
            .stubs
            .iter()
            .filter_map(|stub| stub.forwarder.as_ref()?.validator.as_ref());
        ordinary
            .into_iter()
            .chain(forwards.chain(stubs).map(|validator| &*validator.chain))
    }

    /// Every delegation store this policy holds, each once: the store of the walk the stubs are made
    /// from, which is the walk from the root where this server recurses, and the store of the walk
    /// of each stub that has servers to start at. A
    /// flush reaches each one. Review found the stores of the stubs left out, so a flushed cut
    /// under a stub led the walk on.
    fn delegation_stores(&self) -> impl Iterator<Item = &resolver::Delegations> {
        let root = self.settings.stub_base().map(|walk| &**walk.delegations());
        let stubs = self
            .stubs
            .iter()
            .filter_map(|stub| match &stub.forwarder.as_ref()?.walk {
                Some(RouteWalk::Stub(walk)) => Some(&**walk.delegations()),
                Some(RouteWalk::Root(_)) | None => None,
            });
        root.into_iter().chain(stubs)
    }

    /// The route of one chain question: [`Policy::route`] read for its owner, or for a DS question
    /// for the name one label above it, because DS is data of the parent (RFC 4035 section
    /// 3.1.4.1). The two differ only where the owner is the suffix of a `[[forward]]` or the apex
    /// of a stub. So a DS question for that apex goes to the route above, and a DNSKEY question for
    /// it goes to the forward's destination or the servers of the stub. That is the one split that
    /// proves a private zone under a signed public name.
    ///
    /// The name above is routed for NS, a type with no rule of its own, so the move to the parent
    /// happens here once. The DS question of a zone one label below a stub then goes to the stub,
    /// which holds the cut. Review found it moved twice, to the public route.
    ///
    /// A name at or below a cut of a zone of this server takes the route of a name that no zone
    /// holds ([`Policy::elsewhere`]), as the query path sends it. So a forward or a stub below a
    /// cut asks its own route for its keys, and its DS question goes to the route of the child of
    /// the cut. Where that route has nobody to ask, no ordinary upstream or a stub with no servers,
    /// the zone that holds the cut answers, as `Local`. Review found every name of a zone read as
    /// `Local`, so a route above a forward below a cut that changed went unseen, and then the
    /// route with nobody to ask answering SERVFAIL.
    fn chain_route(&self, question: &Question<'_>) -> ChainRoute<'_> {
        let routed = match question.qtype == RecordType::DS {
            true => Question {
                name: question
                    .name
                    .parent()
                    .map_or_else(Name::root, Name::into_owned),
                qtype: RecordType::NS,
                qclass: question.qclass,
            },
            false => question.clone().into_owned(),
        };
        let route = match self.route(&routed, true) {
            Route::Zone(zone)
                if matches!(
                    zone.look_up(&routed.name, routed.qtype),
                    zone::Found::Referral(_)
                ) =>
            {
                // The unsigned zone that holds the cut is the boundary where the route of the child
                // has nobody to ask, so the chain reads Insecure there rather than unbuilt, as a
                // stub below a cut reads. Review found it SERVFAIL.
                match self.elsewhere(&routed.name) {
                    Route::Upstream if self.forwarder.is_none() => return ChainRoute::Local,
                    Route::Stub(stub) if stub.forwarder.is_none() => return ChainRoute::Local,
                    route => route,
                }
            }
            route => route,
        };
        let asked = match route {
            Route::Forwarded(forwarder) => Some(forwarder),
            Route::Stub(stub) => stub.forwarder.as_ref(),
            Route::Upstream => self.forwarder.as_ref(),
            Route::Zone(_) => return ChainRoute::Local,
        };
        asked.map_or(ChainRoute::Unreachable, ChainRoute::Ask)
    }

    /// The route of the DS question above each validating `[[forward]]`, and above each route
    /// that question goes to, up to the ordinary route: a zone of this server, nobody, or the
    /// route that answers, by kind and name, with the servers of a stub. Sorted, each once. A
    /// value of the policy rather than of the settings, because a learned stub has its servers
    /// from its last refresh, and none before the first.
    ///
    /// The answers of a forward rest on the DS set that this chain gave. Where the route above one
    /// forward changes, that forward gets a new chain store at the next trust epoch
    /// ([`renew_chains`]), and the rest of the cache stays. A snapshot carries the whole list
    /// ([`Policy::identity`]), so a snapshot of other routes above does not load. No pointer is in
    /// it, such as the chain store of a route, so a start of the server under the same routes reads
    /// the same value.
    fn routes_above(&self) -> Vec<(String, String)> {
        let mut above = Vec::new();
        for (forward, forwarder) in &self.by_suffix {
            if forwarder.validator.is_none() {
                continue;
            }
            let mut at = forward.suffix().clone();
            loop {
                let question = Question {
                    name: at.clone(),
                    qtype: RecordType::DS,
                    qclass: Class::IN,
                };
                let (kind, next) = match self.chain_route(&question) {
                    ChainRoute::Local => ("local".to_owned(), None),
                    ChainRoute::Unreachable => ("unreachable".to_owned(), None),
                    ChainRoute::Ask(route) => match (&route.walk, &route.suffix) {
                        (Some(RouteWalk::Stub(walk)), suffix) => {
                            (format!("stub {}", walk.start()), suffix.clone())
                        }
                        (_, Some(suffix)) => (format!("forward {suffix}"), Some(suffix.clone())),
                        (_, None) => ("ordinary".to_owned(), None),
                    },
                };
                above.push((at.to_string().to_ascii_lowercase(), kind));
                // The route above answers for a name above `at`, so the chain ends.
                match next.filter(|next| next.label_count() < at.label_count()) {
                    Some(next) => at = next,
                    None => break,
                }
            }
        }
        above.sort();
        above.dedup();
        above
    }

    /// The part of the cache of each `[[forward]]`, at its trust epoch: what a snapshot
    /// holds beside the shared part, and where a load files the names of each forward.
    fn forward_parts(&self) -> Vec<tadoru_core::Partition<'_>> {
        self.by_suffix
            .iter()
            .map(|(_, forwarder)| forwarder.partition(self.cache_generation))
            .filter(|part| part.route.forward().is_some())
            .collect()
    }

    /// The identity of the answers of this policy, which a snapshot carries:
    /// that of its settings, and the routes above its
    /// validating forwards ([`Policy::routes_above`]).
    fn identity(&self) -> identity::AnswerIdentity {
        identity::AnswerIdentity::of(&self.settings).with_routes_above(self.routes_above())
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
        match self.chain_route(&question) {
            ChainRoute::Ask(forwarder) => forwarder
                .validator
                .as_deref()
                .map_or(fallback, |validator| &*validator.chain),
            ChainRoute::Local | ChainRoute::Unreachable => fallback,
        }
    }
}

/// The verdict of two parts of one chain of aliases, each from a route of its own: the weakest
/// state of the two, with the sets of both. A part that nobody judged, the aliases of a zone of
/// this server or the answer of a route that validates nothing, counts as `Unchecked`. `None`
/// where neither part was judged. Review found the part in the middle of a chain of three routes
/// left out, so an insecure middle read Secure.
fn joined_verdict(
    before: Option<resolver::Verdict>,
    after: Option<resolver::Verdict>,
) -> Option<resolver::Verdict> {
    let unchecked = |verdict: resolver::Verdict| resolver::Verdict {
        validation: verdict
            .validation
            .weakest(tadoru_core::Validation::Unchecked),
        ..verdict
    };
    match (before, after) {
        (Some(before), Some(after)) => Some(resolver::Verdict {
            validation: before.validation.weakest(after.validation),
            sets: before.sets.into_iter().chain(after.sets).collect(),
        }),
        (Some(one), None) | (None, Some(one)) => Some(unchecked(one)),
        (None, None) => None,
    }
}

/// Where one chain question goes ([`Policy::chain_route`]).
#[derive(Debug)]
enum ChainRoute<'p> {
    /// A zone this server holds answers the name. It is unsigned, and it takes the place of a
    /// signed parent, so the zone the question is about reads Insecure.
    Local,
    /// This route answers it.
    Ask(&'p Arc<Forwarder>),
    /// The route of the name has nobody to ask: no ordinary upstream, or a stub with no servers to
    /// start at. The chain cannot be built, so a route that validates answers SERVFAIL. Review
    /// found it read as a zone of this server, Insecure, so a tampered answer passed.
    Unreachable,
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
    /// The entry itself is not here. `Policy::forward_for` answers with it, which is what the
    /// validation reads `dnssec` and `note` through, and the suffix travels on the [`Forwarder`]
    /// because that is what names it in a log line.
    Forwarded(&'p Arc<Forwarder>),
    /// A stub zone an operator wrote, whose servers a walk starts at.
    Stub(&'p StubRoute),
    /// The ordinary upstream list, which is every name nothing above covers.
    Upstream,
}

impl StubRoute {
    /// The part of the cache of this route under `generation`: the part of its forwarder, at its
    /// trust epoch, or the part of its apex at the trust epoch of the route where it has no servers
    /// to ask, which a refresh that loses the servers moves.
    fn partition(&self, generation: Generation) -> tadoru_core::Partition<'_> {
        self.forwarder.as_ref().map_or_else(
            || {
                tadoru_core::Partition::in_stub(generation, self.apex.borrowed())
                    .at_epoch(self.epoch)
            },
            |forwarder| forwarder.partition(generation),
        )
    }

    /// The store of the cuts that the walk of this stub learned, where it has servers to start at.
    fn delegations(&self) -> Option<&resolver::Delegations> {
        match &self.forwarder.as_ref()?.walk {
            Some(RouteWalk::Stub(walk)) => Some(&**walk.delegations()),
            Some(RouteWalk::Root(_)) | None => None,
        }
    }
}

/// A stub zone that is on, with the client that walks from its servers.
#[derive(Debug, Clone)]
struct StubRoute {
    /// The id of the stub zone, which the report of the routes in force names it by.
    id: zone::ZoneId,
    apex: Name<'static>,
    /// What a stub that learns its servers starts at, its last refresh, which the route was built
    /// from. `None` for a static stub and for a learned one before its first refresh.
    learned: Option<Arc<zone::LearnedStub>>,
    /// Whether the answers of the stub are held to the check of rebinding, its `rebind_protection`.
    protected: bool,
    /// The client whose walk starts at the servers of the stub. `None` for a stub with no servers
    /// to start at, such as a learned stub before its first refresh, which answers SERVFAIL to the
    /// walk.
    forwarder: Option<Arc<Forwarder>>,
    /// The trust epoch of the route, the one of its forwarder where it has one, kept across a time
    /// with none.
    epoch: u64,
}

impl Route<'_> {
    /// Whether answering this way means asking somebody else.
    ///
    /// A zone is data on this machine, so answering from one costs nothing and hides nothing. The
    /// other two are work done for whoever asked, which is what the recursion list decides about.
    /// Asking a router on a client's behalf is still work done for them.
    fn asks_elsewhere(&self) -> bool {
        matches!(self, Self::Forwarded(_) | Self::Stub(_) | Self::Upstream)
    }
}

/// Build one forwarder per `[[forward]]`, keeping the latency history where it still holds.
///
/// `running` is the policy in force. A suffix keeps its history where all of these are the same:
/// the suffix, its entries, the upstreams built from them, with the route and the protocol of
/// each, the alpha, the timeout and the deadline. The history is measured against them, which is
/// what [`DnsService::reload`] compares for the ordinary list. The chain store and the trust epoch
/// of a validating forward go with the history.
///
/// Matched by suffix rather than by place in the file. An entry added above another one moves every
/// place below it, and the history belongs to the destinations rather than to a line number.
fn build_suffix_forwarders(
    settings: &Settings,
    running: Option<&Policy>,
    epochs: &Epochs<'_>,
) -> Vec<(tadoru_core::Forward, Arc<Forwarder>)> {
    settings
        .forwards
        .iter()
        .map(|forward| {
            // One `Upstream` per address rather than one holding them all. The resolver budgets its
            // attempts by upstream count and measures health per upstream, so a single one would
            // leave every address past the retry budget untried and would average them into one
            // number. Review found that: `to = [a, b, c]` never reached `c`.
            // Each entry takes the route of its whole entry, from the routes that the ordinary
            // list was built with.
            let upstreams: Vec<Upstream> = forward
                .to()
                .flat_map(|entry| Upstream::routed(entry, &settings.forwarding.routes))
                .collect();
            let forwarding = Forwarding {
                upstreams,
                resolution: settings.forwarding.resolution.clone(),
                latency_alpha: settings.forwarding.latency_alpha,
                concurrency: settings.forwarding.concurrency,
                routes: settings.forwarding.routes.clone(),
            };
            let keep = running.and_then(|running| {
                // The entry with this exact suffix, rather than the one a lookup would answer with.
                // A shorter suffix covering this one is a different entry with its own destinations.
                let (same, held) = running
                    .by_suffix
                    .iter()
                    .find(|(same, _)| same.suffix() == forward.suffix())?;
                // The same entries, and the same upstreams built from them. An upstream holds the
                // route of its entry and its protocol, so a change of route, such as from one proxy
                // to another, or of a plain entry from UDP to TCP through a proxy, keeps no
                // history, no rest, no chain store and no trust epoch: each was measured or proved
                // over the old way.
                if !same.to().eq(forward.to()) || held.upstreams != forwarding.upstreams {
                    return None;
                }
                if running.settings.forwarding.latency_alpha != settings.forwarding.latency_alpha
                    || running.settings.forwarding.resolution.upstream_timeout()
                        != settings.forwarding.resolution.upstream_timeout()
                    || running.settings.forwarding.resolution.deadline()
                        != settings.forwarding.resolution.deadline()
                {
                    return None;
                }
                Some(held.as_ref())
            });
            // A forward the operator wrote `dnssec = "insecure"` for validates nothing, and
            // neither does one inside such a forward: its chain runs through a name the operator
            // took out of validation.
            let validates = *forward.dnssec() == tadoru_core::Dnssec::Validate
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
            let base = forwarder_on(&forwarding, keep, &forward.suffix().to_string());
            let resolution = base.resolution.clone().with_dnssec(validator.is_some());
            let epoch = forward_epoch(running, forward.suffix(), validator.as_deref(), epochs);
            let client = Arc::new(Forwarder {
                suffix: Some(forward.suffix().clone()),
                exempt: match forward.rebind_protection() {
                    true => None,
                    false => Some(forward.suffix().clone()),
                },
                validator,
                resolution,
                epoch,
                ..base
            });
            (forward.clone(), client)
        })
        .collect()
}

/// The trust epoch of the forward of `suffix` built with `validator` over the policy `running`. A
/// forward that does not validate has none, so its part is the part of its suffix at epoch 0. One
/// that keeps the chain store of the forward of `running` keeps its epoch, and one with a new store
/// takes a new one from `epochs` ([`Epochs::next`]), as a stub does, so no answer that the old
/// store proved is read under the new one, nor one that another service over the cache proved under
/// its own new store. A forward that `running` does not hold starts at 0: its suffix moved the
/// cache generation, because the forwards are in `AnswerIdentity`.
fn forward_epoch(
    running: Option<&Policy>,
    suffix: &Name<'static>,
    validator: Option<&resolver::Validator>,
    epochs: &Epochs<'_>,
) -> u64 {
    let Some(validator) = validator else {
        return 0;
    };
    let held = running.and_then(|running| {
        running
            .by_suffix
            .iter()
            .find(|(forward, _)| forward.suffix() == suffix)
    });
    match held {
        Some((_, held)) => match held.validator.as_ref() {
            Some(old) if Arc::ptr_eq(&old.chain, &validator.chain) => held.epoch,
            _ => epochs.next(held.epoch),
        },
        None => 0,
    }
}

/// Where the trust epochs of one build of a policy come from.
///
/// A build takes each new epoch from the cache ([`Cache::next_epoch`]), so two policies over one
/// cache never share an epoch of one route. Where the cache has no epoch left, the build notes it,
/// and must not be put in force: its caller builds again `apart`, under a generation that the cache
/// gives anew. Every part of such a generation is new, so a route keeps the epoch it had, and no
/// epoch is taken. A cache given to a service built over another one is built apart too, because
/// the epochs of the service came from the other cache.
struct Epochs<'c> {
    cache: &'c Cache,
    apart: bool,
    short: std::cell::Cell<bool>,
}

impl<'c> Epochs<'c> {
    fn of(cache: &'c Cache, apart: bool) -> Self {
        Self {
            cache,
            apart,
            short: std::cell::Cell::new(false),
        }
    }

    /// The epoch of a route with a new chain store or a new start, whose epoch was `after`.
    fn next(&self, after: u64) -> u64 {
        if self.apart {
            return after;
        }
        self.cache.next_epoch(after).unwrap_or_else(|| {
            self.short.set(true);
            after
        })
    }

    /// Whether the cache had no epoch left for the build.
    fn short(&self) -> bool {
        self.short.get()
    }
}

/// The walk that one route runs, where it walks rather than forwards: the walk from the root of the
/// ordinary route, or the walk of one stub zone. Each is made from the [`WalkBase`] of the settings.
#[derive(Debug, Clone)]
enum RouteWalk {
    /// The walk from the root of the ordinary route.
    Root(resolver::Iteration),
    /// The walk of one stub zone, from its servers.
    Stub(resolver::StubWalk),
}

impl RouteWalk {
    /// The store of zone cuts the walk reads.
    fn delegations(&self) -> &Arc<resolver::Delegations> {
        match self {
            Self::Root(walk) => walk.delegations(),
            Self::Stub(walk) => walk.delegations(),
        }
    }
}

/// The gauges of the lists of differences of `zones`, against the budget of 64 MiB.
fn note_differences(zones: &zone::Zones) {
    gauge!(telemetry::ZONE_DIFFERENCES).set(zones.differences_count() as f64);
    gauge!(telemetry::ZONE_DIFFERENCES_BYTES).set(zones.differences_heap_size() as f64);
}

/// The stub routes of `policy`, as the report of the routes in force gives them.
fn stubs_in_force_of(policy: &Policy) -> zone::StubsInForce {
    zone::StubsInForce {
        revision: policy.revision,
        stubs: policy
            .stubs
            .iter()
            .map(|stub| {
                let route = zone::StubInForce {
                    apex: stub.apex.clone(),
                    learned: stub.learned.clone(),
                };
                (stub.id.clone(), route)
            })
            .collect(),
    }
}

/// One route per stub zone that is on, keeping the store of a walk whose servers are the same.
///
/// The walk of each stub is made from [`Settings::stub_base`]. A server of a stub named outside it
/// gets its address from `ordinary`, the ordinary route of the policy, which asks about no private
/// name of this server: no name at or below an apex of a zone that is on, of an operator or of
/// this build, a suffix of a `[[forward]]` or an apex of a stub that is on. A stub with no servers to start at, a learned stub before its
/// first refresh among them, gets no client, and its walk answers SERVFAIL.
fn build_stub_routes(
    settings: &Settings,
    running: Option<&Policy>,
    ordinary: Option<&Arc<Forwarder>>,
    flushes: &Arc<tadoru_core::Flushes>,
    learned: &LearnedStubs,
    epochs: &Epochs<'_>,
) -> Vec<StubRoute> {
    if settings.stubs.is_empty() {
        return Vec::new();
    }
    let ordinary = ordinary.and_then(|ordinary| match &ordinary.walk {
        Some(RouteWalk::Root(walk)) => Some(resolver::stub::Ordinary::Walk(walk.clone())),
        Some(RouteWalk::Stub(_)) => None,
        None => Some(resolver::stub::Ordinary::Forward(
            resolver::stub::Forwarders::new(
                ordinary.resolution.clone(),
                ordinary.upstreams.clone(),
                Arc::clone(&ordinary.health),
            ),
        )),
    });
    // The names that answer on a route of their own: each zone that is on, of an operator or of
    // this build, each forward, and each stub that is on. A zone or a stub that is off sends its
    // names to the next class, so it hides nothing. Review found them in the set.
    let private: Vec<Name<'static>> = settings
        .zones
        .iter()
        .filter(|zone| zone.enabled())
        .map(|zone| zone.apex().clone())
        .chain(
            settings
                .forwards
                .iter()
                .map(|forward| forward.suffix().clone()),
        )
        .chain(
            settings
                .stubs
                .iter()
                .filter(|stub| stub.enabled())
                .map(|stub| stub.apex().clone()),
        )
        .collect();
    // The flushes of the service, as the walk from the root has them, so a referral in flight
    // across a flush writes no cut back into the store of a stub. Review found the stubs without.
    let base = settings
        .stub_base()
        .map(|base| base.clone().with_flushes(Arc::clone(flushes)));
    settings
        .stubs
        .iter()
        .filter(|stub| stub.enabled())
        .map(|stub| {
            let apex = stub.apex().clone();
            let rule = settings.stub_rules.iter().find(|rule| rule.apex() == &apex);
            // A stub with its protection off answers private addresses for the names under its
            // apex, as a forward to a router on this network does.
            let protected = rule.is_none_or(tadoru_core::StubRule::rebind_protection);
            // A stub that validates checks its answers by the chain of trust, with a chain store of
            // its own, because a link one route proved says nothing true about another route's
            // zone. A stub that is `insecure`, or that sits inside an insecure forward or stub,
            // checks nothing. A stub at a cut of a zone
            // of this server validates: the unsigned zone above takes the place of a signed parent,
            // so its answers read Insecure, as those of a forward there do.
            let validates = rule.is_none_or(|rule| *rule.dnssec() == tadoru_core::Dnssec::Validate)
                && !inside_insecure(settings, &apex);
            // A stub that learns its servers starts at those of its last refresh, and its walk
            // answers SERVFAIL past their expire.
            let learned = match stub.source() {
                zone::StubSource::Learned { .. } => learned.get(stub.id()),
                zone::StubSource::Static(_) => None,
            };
            let expires = learned
                .as_ref()
                .map(|learned| learned.refreshed() + learned.timers().expire());
            let walk = base
                .as_ref()
                .zip(start_of(stub, learned.as_deref()))
                .and_then(|(base, start)| {
                    let outside = ordinary
                        .clone()
                        .map(|ordinary| resolver::stub::Outside::new(ordinary, private.clone()));
                    resolver::StubWalk::new(base, start, outside)
                        .map(|walk| walk.with_expires(expires))
                        .inspect_err(|error| {
                            tracing::warn!(%error, apex = %stub.apex(), "a stub zone has no walk");
                        })
                        .ok()
                });
            let kept_route =
                running.and_then(|running| running.stubs.iter().find(|kept| kept.apex == apex));
            let kept = kept_route.and_then(|kept| kept.forwarder.as_ref());
            let held = kept.and_then(|kept| match &kept.walk {
                Some(RouteWalk::Stub(walk)) => Some(walk),
                _ => None,
            });
            // What the old servers proved is no proof of what the new ones say, so the chain store
            // is kept only where the walk starts at the same servers. Review found it kept by apex.
            let same_start = walk
                .as_ref()
                .zip(held)
                .is_some_and(|(walk, held)| walk.start() == held.start());
            let walk = match (walk, held) {
                (Some(walk), Some(held)) => Some(walk.keeping(held)),
                (walk, _) => walk,
            };
            // The chain store is kept where the stub is, as the store of a forward is, and not
            // where the rule of SHA-1 changed. [`renew_chains`] gives a new one where the
            // route above the apex changed.
            let validator = settings
                .dnssec
                .as_ref()
                .filter(|_| validates)
                .map(|validator| {
                    let chain = kept
                        .filter(|_| same_start)
                        .and_then(|kept| kept.validator.as_ref())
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
            // The epoch of the stub as it ran, while its chain store and its start stay, and a new
            // one from the cache where either is new, so two services built from one over the cache
            // never share one. The servers of a stub that learns them change with no revision, so
            // the generation of the cache stays, and the epoch alone keeps the answers of the old
            // servers unread, whether or not the stub validates. The epoch is the route's, so it
            // keeps rising across a time with no servers to start at: a stub whose learned servers
            // went and came back never meets the epoch of the servers before. Review found it
            // starting again at 0.
            let same = kept.is_some_and(|kept| {
                same_start
                    && match (&kept.validator, &validator) {
                        (Some(before), Some(now)) => Arc::ptr_eq(&before.chain, &now.chain),
                        (None, None) => true,
                        (Some(_), None) | (None, Some(_)) => false,
                    }
            });
            let epoch = match (kept_route, same) {
                (None, _) => 0,
                (Some(kept), true) => kept.epoch,
                (Some(kept), false) => epochs.next(kept.epoch),
            };
            let forwarder = walk.map(|walk| {
                Arc::new(Forwarder {
                    suffix: Some(apex.clone()),
                    exempt: (!protected).then(|| apex.clone()),
                    walk: Some(RouteWalk::Stub(walk.with_dnssec(validator.is_some()))),
                    validator,
                    resolution: settings.forwarding.resolution.clone(),
                    upstreams: Vec::new(),
                    health: Arc::new(UpstreamHealth::new(&[])),
                    epoch,
                    // A stub walks, and a walk never races.
                    concurrency: Concurrency::One,
                })
            });
            StubRoute {
                id: stub.id().clone(),
                apex,
                learned,
                protected,
                forwarder,
                epoch,
            }
        })
        .collect()
}

/// Give a new chain store to each validating stub and each validating `[[forward]]` of `policy`
/// that kept the store of `running`, where the DS question at its apex or its suffix goes to another
/// chain store than it did. The links of the route rest on the DS set that the route above gave, so
/// a route above that changed leaves them no proof: a
/// zone of this server that comes or goes over the name, a `[[forward]]` or a stub added above it,
/// or the route above given a new store. Review found them kept, for the stubs and then for the
/// forwards.
///
/// The routes are read outer first, stubs and forwards in one pass, so a stub inside a forward
/// that got a new store gets one too, and a forward inside such a stub. A new store moves the trust
/// epoch of the route ([`Forwarder::with_chain`]). The answers and the spans of a stub or a
/// validating forward carry that epoch, so those of its old store answer nothing, and the rest of
/// the cache stays. A route above whose servers changed has a new store of its own, and the routes
/// are read outer first, so a change two routes up reaches the forward too. A store that a build
/// made anew is not renewed here:
/// it is at a new epoch already ([`forward_epoch`]). Review found the answers kept where the
/// store was not. Whether a forward got a new store.
fn renew_chains(policy: &mut Policy, running: &Policy, epochs: &Epochs<'_>) -> bool {
    // Where the DS question at an apex goes: a zone of this server, nobody, or a route with the
    // chain store it validates with, where it validates.
    #[derive(PartialEq)]
    enum Above {
        Local,
        Unreachable,
        Ask(Option<*const resolver::Chain>),
    }
    // The three are three states, so a change between a zone of this server and a route with
    // nobody to ask moves the epoch too. Review found the two read as one.
    fn above(policy: &Policy, apex: &Name<'static>) -> Above {
        let question = Question {
            name: apex.clone(),
            qtype: RecordType::DS,
            qclass: Class::IN,
        };
        match policy.chain_route(&question) {
            ChainRoute::Ask(forwarder) => Above::Ask(
                forwarder
                    .validator
                    .as_ref()
                    .map(|validator| Arc::as_ptr(&validator.chain)),
            ),
            ChainRoute::Local => Above::Local,
            ChainRoute::Unreachable => Above::Unreachable,
        }
    }
    // One route of either kind, by its place in its list.
    #[derive(Clone, Copy)]
    enum At {
        Stub(usize),
        Forward(usize),
    }
    let name_of = |policy: &Policy, at: At| match at {
        At::Stub(at) => policy.stubs[at].apex.clone(),
        At::Forward(at) => policy.by_suffix[at].0.suffix().clone(),
    };
    let mut order: Vec<At> = (0..policy.stubs.len())
        .map(At::Stub)
        .chain((0..policy.by_suffix.len()).map(At::Forward))
        .collect();
    order.sort_by_key(|at| name_of(policy, *at).label_count());
    let mut renewed = false;
    for at in order {
        let name = name_of(policy, at);
        let (forwarder, held) = match at {
            At::Stub(at) => {
                let Some(forwarder) = &policy.stubs[at].forwarder else {
                    continue;
                };
                let held = running
                    .stubs
                    .iter()
                    .find(|held| held.apex == name)
                    .and_then(|held| held.forwarder.as_ref());
                (forwarder, held)
            }
            At::Forward(at) => {
                let held = running
                    .by_suffix
                    .iter()
                    .find(|(forward, _)| *forward.suffix() == name)
                    .map(|(_, forwarder)| forwarder);
                (&policy.by_suffix[at].1, held)
            }
        };
        let Some(chain) = forwarder
            .validator
            .as_ref()
            .map(|validator| &validator.chain)
        else {
            continue;
        };
        let kept = held
            .and_then(|held| held.validator.as_ref())
            .is_some_and(|held| Arc::ptr_eq(&held.chain, chain));
        if !kept || above(policy, &name) == above(running, &name) {
            continue;
        }
        let fresh = Arc::new(forwarder.with_chain(
            Arc::new(resolver::Chain::new(resolver::Chain::FORWARD_BYTES)),
            epochs.next(forwarder.epoch),
        ));
        match at {
            At::Stub(at) => {
                policy.stubs[at].epoch = fresh.epoch;
                policy.stubs[at].forwarder = Some(fresh);
            }
            At::Forward(at) => {
                policy.by_suffix[at].1 = fresh;
                renewed = true;
            }
        }
    }
    renewed
}

/// Give the walk of each stub the route of each of its servers named under a private name of this
/// server: the route that [`Policy::route`] gives that name, as a question of a client takes it.
/// A zone of this server gives the addresses it holds,
/// a `[[forward]]` its forwarders, and another stub its walk, which takes no such route of its own,
/// so one lookup never leads to another. A name of the ordinary route takes that route as before.
/// Review found such a server passed over, although its name has a route of its own.
///
/// A name below a cut of a zone takes the stub or the forward that covers it first, as the cut
/// step of a question of a client reads [`Policy::elsewhere`], then a zone of this build at or
/// below the cut, and the glue of the cut only where none does. Each walk gets its routes, none
/// included, so a publish whose zones hold a server no more drops the route that the walk kept.
/// Review found both.
fn route_stub_servers(policy: &mut Policy) {
    use resolver::stub::PrivateRoute;
    // The walks as they are, without routes of their own, for a server named under another stub.
    let walks: Vec<(Name<'static>, resolver::StubWalk)> = policy
        .stubs
        .iter()
        .filter_map(|stub| match &stub.forwarder.as_ref()?.walk {
            Some(RouteWalk::Stub(walk)) => {
                Some((stub.apex.clone(), walk.clone().with_routes(Vec::new())))
            }
            Some(RouteWalk::Root(_)) | None => None,
        })
        .collect();
    for at in 0..policy.stubs.len() {
        let Some(forwarder) = policy.stubs[at].forwarder.clone() else {
            continue;
        };
        let Some(RouteWalk::Stub(walk)) = &forwarder.walk else {
            continue;
        };
        let routes: Vec<(Name<'static>, PrivateRoute)> = walk
            .start()
            .outside_servers()
            .filter_map(|server| {
                let route = match policy.server_route(server) {
                    Route::Zone(zone) => PrivateRoute::Zone(addresses_in(zone, server)),
                    Route::Forwarded(forward) => {
                        PrivateRoute::Forward(Box::new(resolver::stub::Forwarders::new(
                            forward.resolution.clone(),
                            forward.upstreams.clone(),
                            Arc::clone(&forward.health),
                        )))
                    }
                    Route::Stub(other) => {
                        let (_, walk) = walks.iter().find(|(apex, _)| *apex == other.apex)?;
                        PrivateRoute::Stub(Box::new(walk.clone()))
                    }
                    Route::Upstream => return None,
                };
                Some((server.clone(), route))
            })
            .collect();
        let walk = RouteWalk::Stub(walk.clone().with_routes(routes));
        policy.stubs[at].forwarder = Some(Arc::new(forwarder.with_walk(walk)));
    }
}

impl Policy {
    /// The route of `server`, a server of a stub named outside it, as [`route_stub_servers`] gives
    /// it to the walk of the stub.
    fn server_route(&self, server: &Name<'_>) -> Route<'_> {
        let question = Question {
            name: server.clone(),
            qtype: RecordType::A,
            qclass: Class::IN,
        };
        match self.route(&question, false) {
            Route::Zone(zone) => match zone.look_up(server, RecordType::A) {
                // The cut hands the name on: to a stub or a forward that covers it, then to a zone
                // of this build at or below the cut, such as a delegated `home.arpa`, and to the
                // glue of the cut only where none does.
                zone::Found::Referral(cut) => match self.elsewhere(server) {
                    Route::Upstream => self
                        .settings
                        .zones
                        .covering_in(server, zone::Origin::BuiltIn)
                        .filter(|built| built.apex().is_subdomain_of(cut.name()))
                        .map_or(Route::Zone(zone), Route::Zone),
                    other => other,
                },
                _ => Route::Zone(zone),
            },
            route => route,
        }
    }
}

/// The addresses that `zone` holds for `server`: its address sets, or the glue at a cut above it.
/// An alias gives none (RFC 2181 section 10.3), and a stopped zone gives none.
fn addresses_in(zone: &zone::Zone, server: &Name<'_>) -> Vec<std::net::IpAddr> {
    if zone.stopped().is_some() {
        return Vec::new();
    }
    let mut addresses = Vec::new();
    for rtype in [RecordType::A, RecordType::AAAA] {
        let records: Vec<Record<'static>> = match zone.look_up(server, rtype) {
            zone::Found::Data(records) => records.to_vec(),
            zone::Found::Made(records) => records,
            zone::Found::Referral(cut) => cut
                .glue()
                .chain(cut.sibling_glue())
                .filter(|record| record.name == *server && record.record_type() == rtype)
                .cloned()
                .collect(),
            _ => Vec::new(),
        };
        addresses.extend(records.iter().filter_map(|record| match record.rdata {
            RData::A(address) => Some(std::net::IpAddr::V4(address)),
            RData::Aaaa(address) => Some(std::net::IpAddr::V6(address)),
            _ => None,
        }));
    }
    addresses
}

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
fn chain_exit_outside(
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

/// The next name of a chain of aliases after `name` in `records`, and the places of the records
/// that make the step: a CNAME at the name, with the DNAME it was made from where there is one, or
/// a DNAME above the name with no CNAME made from it. A DNAME and its CNAME are one step.
///
/// Only the records of `qclass` count, or of every class where it is ANY, as `ChainEnd::of` reads
/// them. Review found a CNAME of another class taking the place of the alias of the question.
fn alias_step(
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
fn kept_before<'a>(records: &[Record<'a>], used: &[usize]) -> Vec<Record<'a>> {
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

/// Where the chain of an answer leaves its route with no answer at its end ([`Policy::exit_of`]):
/// the first name of another route it reaches, and the places of the aliases before that name.
#[derive(Debug, Clone, PartialEq, Eq)]
struct AliasExit {
    target: Name<'static>,
    used: Vec<usize>,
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
struct ChaseState {
    visited: Vec<Name<'static>>,
    steps: usize,
    spend: Option<Arc<Spend>>,
}

impl ChaseState {
    /// A chase that starts at `name`.
    fn starting_at(name: &Name<'_>) -> Self {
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
    fn step(&mut self, next: &Name<'_>) -> bool {
        self.steps += 1;
        if self.steps > zone::MAX_CHAIN || self.visited.iter().any(|known| known == next) {
            return false;
        }
        self.visited.push(next.clone().into_owned());
        true
    }
}

/// The work that one client question can still do across the routes that its aliases cross: one
/// deadline, and the chain questions and the crypto budget that its chases share. Without
/// it, each crossing had a deadline, 24 questions and a crypto budget of its own, so eight crossings
/// gave nine of each. The halves of a chase run one after another, so the share moves from one
/// chase to the next. The first half resolves as any question does: only a later half is bound by
/// the deadline. A half that joins the flight of another question spends nothing of it.
#[derive(Debug)]
struct Spend {
    deadline: tokio::time::Instant,
    /// Whether a half of the question began, so the next one is a later half.
    begun: std::sync::atomic::AtomicBool,
    /// The share, `None` while a chase holds it.
    left: std::sync::Mutex<Option<resolver::Share>>,
    /// The size that the datagrams of the question offer, on every route it crosses: once a
    /// datagram of one half that offered more than 1232 bytes was lost, every half after it offers
    /// 1232.
    offer: resolver::Offer,
}

impl Spend {
    /// The whole budget, until `deadline`.
    fn until(deadline: tokio::time::Instant) -> Self {
        Self {
            deadline,
            begun: std::sync::atomic::AtomicBool::new(false),
            left: std::sync::Mutex::new(Some(resolver::Share::default())),
            offer: resolver::Offer::default(),
        }
    }

    /// The offer of the question, which each half shares.
    fn offer(&self) -> &resolver::Offer {
        &self.offer
    }

    /// Whether an earlier half spent any of the share. A later half that runs out of a share that
    /// nobody reduced ran out of a whole budget, which is a failure of the name, as for any
    /// question. A share that a chase holds now reads as reduced.
    fn reduced(&self) -> bool {
        self.left
            .lock()
            .ok()
            .and_then(|left| left.as_ref().map(resolver::Share::is_reduced))
            .unwrap_or(true)
    }

    /// Note that the chase follows the alias of the first half, so every resolution under this
    /// spend from now on is a later half. Only the chase calls it, as it follows: a refresh of the
    /// first half that runs behind a stale answer is still the first half. Review found a stale
    /// answer that made its own refresh a later half.
    fn follow(&self) {
        self.begun.store(true, std::sync::atomic::Ordering::SeqCst);
    }

    /// Whether a resolution under this spend is a later half, which the deadline binds.
    fn later(&self) -> bool {
        self.begun.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// The share, for one chase. A second chase of the same question at the same moment, which a
    /// question does not start, gets nothing.
    fn take(&self) -> resolver::Share {
        self.left
            .lock()
            .ok()
            .and_then(|mut left| left.take())
            .unwrap_or_else(Self::spent)
    }

    /// What `chase` left, or nothing where the chase was lost at its deadline.
    fn give_back(&self, chase: Option<resolver::Chase>) {
        self.give_share(match chase {
            Some(chase) => resolver::Share {
                asked: chase.asked(),
                budget: chase.into_budget(),
            },
            None => Self::spent(),
        });
    }

    /// What a chase or a walk left of the share.
    fn give_share(&self, left: resolver::Share) {
        if let Ok(mut held) = self.left.lock() {
            *held = Some(left);
        }
    }

    /// A share with nothing left.
    fn spent() -> resolver::Share {
        resolver::Share {
            asked: resolver::MOST_QUESTIONS,
            budget: resolver::CryptoBudget::spent(),
        }
    }
}

/// The SERVFAIL of a chase of aliases that looped or passed its bound: a failure of this server,
/// with no record of the routes it went through, counted with the failures of the walk.
///
/// It is `failed`, because the same data loops again: a chase across routes holds its own question
/// off for `failure_ttl`.
fn chain_failure<'a>() -> Answer<'a> {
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
struct ChaseHolds {
    held: std::sync::Mutex<std::collections::HashMap<HoldKey, ChaseHold>>,
    /// The count of holds, read before the lock, so a question takes no lock where there is none.
    count: std::sync::atomic::AtomicUsize,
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
struct ChaseHold {
    until: Instant,
    /// The count of flushes when the hold was written.
    seen: tadoru_core::Seen,
    /// The trust epoch of every route of the policy when the hold was written
    /// ([`Policy::trust_epochs`]).
    epochs: Vec<u64>,
    /// The cache generation when the hold was written.
    generation: Generation,
    /// The fault and the joined chain of a Bogus failure, which a client with CD reads.
    bogus: Option<(tadoru_core::Fault, tadoru_core::BadAnswer)>,
}

impl ChaseHolds {
    /// The most holds at once. A full table holds nothing more until an entry ends, so a flood of
    /// failing aliases costs a bounded table and asks again.
    const MOST: usize = 4_096;

    /// Hold `key` as `hold` says, where there is room. A full table first drops every hold that
    /// no longer stands: past its end, or where `stands` says its flush count, its epochs or its
    /// generation moved. Review found such holds keeping their places until their end.
    fn hold(
        &self,
        key: HoldKey,
        hold: ChaseHold,
        now: Instant,
        stands: impl Fn(&ChaseHold) -> bool,
    ) -> bool {
        let Ok(mut held) = self.held.lock() else {
            return false;
        };
        if held.len() >= Self::MOST {
            held.retain(|_, hold| hold.until > now && stands(hold));
        }
        if held.len() >= Self::MOST && !held.contains_key(&key) {
            return false;
        }
        held.insert(key, hold);
        self.count
            .store(held.len(), std::sync::atomic::Ordering::Relaxed);
        true
    }

    /// The failure held for `key`, where it stands: before its end, with no flush since it was
    /// written, and with the trust epochs that `epochs` gives now. One that no longer stands is
    /// dropped.
    fn read(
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
        let hold = held.get(key)?;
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

/// Where an answer came from, by the route of its name, as the chase reads it.
#[derive(Debug, Clone, PartialEq, Eq)]
enum RouteKind {
    /// A zone of this server holds the name as data.
    Zone,
    /// A `[[forward]]` at this suffix.
    Forward(Name<'static>),
    /// A stub at this apex.
    Stub(Name<'static>),
    /// The ordinary route.
    Ordinary,
}

/// What the probe of a negative trust anchor rests on, as it notes it at its start and reads it
/// again at its end ([`DnsService::probe`]). Each part is compared by what it means, and never by
/// the address of the policy, so a policy built again with the same routes leaves the probe as it
/// is. The probe holds the policy it started under, so no store of it goes while the two are
/// compared, and a new store cannot be at the address of an old one.
///
/// The check at the end and the lift at the end of the round are not one step: a change can come
/// after the check, before the NTA task lifts the entry. That is safe, because a lift only ends
/// the exception: the answers under the suffix then follow the validation policy in force, which
/// is never less strict than it was while the entry acted. An entry lifted on trust that changed
/// just after the check answers as one lifted just before that change.
#[derive(Debug)]
struct ProbeTrust {
    /// The route that the probe asks.
    data: RouteMark,
    /// The chain store of the validator that judges its replies. Under a stub that validates
    /// nothing, the probe keeps the links of the stub in a store of its own, and this is the store
    /// of the ordinary validator, which the chain questions above the stub use.
    judge: Arc<resolver::Chain>,
    /// The trust anchors of that validator, and the count of their changes, `None` while one runs
    /// ([`resolver::Anchors::changes`]). A count that is `None` at the start or at the end fails the
    /// probe, so a change that never ends holds every probe Failed.
    anchors: Arc<resolver::Anchors>,
    changes: Option<u64>,
    /// The route of each chain question at the suffix and at the names above it
    /// ([`Policy::chain_marks`]).
    chain: Vec<ChainMark>,
}

impl ProbeTrust {
    /// Whether the trust noted at the start of a probe still stands in `now`, noted at its end.
    /// Not where a change of the trust anchors ran as either was noted.
    fn stands_in(&self, now: &Self) -> bool {
        self.data == now.data
            && Arc::ptr_eq(&self.judge, &now.judge)
            && Arc::ptr_eq(&self.anchors, &now.anchors)
            && self.changes.is_some()
            && self.changes == now.changes
            && self.chain == now.chain
    }
}

/// One route as the probe reads it ([`ProbeTrust`]).
#[derive(Debug)]
struct RouteMark {
    /// The suffix of a `[[forward]]` or the apex of a stub, and `None` for the ordinary route.
    at: Option<Name<'static>>,
    asks: Asks,
    epoch: u64,
    /// The chain store of the route, where it validates.
    chain: Option<Arc<resolver::Chain>>,
}

impl PartialEq for RouteMark {
    fn eq(&self, other: &Self) -> bool {
        let chain = match (&self.chain, &other.chain) {
            (Some(one), Some(other)) => Arc::ptr_eq(one, other),
            (None, None) => true,
            (Some(_), None) | (None, Some(_)) => false,
        };
        self.at == other.at && self.asks == other.asks && self.epoch == other.epoch && chain
    }
}

/// How a route asks, as the probe reads it ([`RouteMark`]).
#[derive(Debug, PartialEq, Eq)]
enum Asks {
    /// The upstreams of a forward or of the ordinary route, in order.
    Upstreams(Vec<Upstream>),
    /// The walk from the root.
    Root,
    /// The walk of a stub, with the route of each of its servers named outside it.
    Stub(Vec<(Name<'static>, ServerMark)>),
}

/// The route of one server of a stub named outside it ([`Policy::server_mark`]).
#[derive(Debug, PartialEq, Eq)]
enum ServerMark {
    /// The addresses that a zone of this server holds for it.
    Zone(Vec<std::net::IpAddr>),
    /// The upstreams of the `[[forward]]` at this suffix.
    Forward(Option<Name<'static>>, Vec<Upstream>),
    /// The walk of the stub at this apex, at this trust epoch.
    Stub(Name<'static>, u64),
    /// The ordinary route.
    Ordinary,
}

/// Where one chain question goes, as the probe reads it ([`ChainRoute`]).
#[derive(Debug, PartialEq)]
enum ChainMark {
    Ask(RouteMark),
    Local,
    Unreachable,
}

/// The part of `held` that the route that answered may say: its chain from `from` up to the first
/// name for which `crosses` holds, with the signatures at the names it passed. `None` where its
/// chain loops or passes the bound of `state`. A client with CD set reads it in place of the
/// failure (RFC 4035 section 3.2.2).
fn held_within(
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
                .collect();
            return Some(tadoru_core::BadAnswer {
                rcode: Rcode::NOERROR,
                answers,
                authorities: Vec::new(),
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
fn joined_chain<'a>(prefix: Answer<'a>, chased: Answer<'a>) -> Answer<'a> {
    let upstream = joined_upstream(&prefix, &chased);
    let path = joined_path(prefix.path.as_deref(), chased.path.as_deref());
    let verdict = joined_verdict(prefix.verdict, chased.verdict.clone());
    let held = chased.held.map(|held| {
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
        records: prefix.records.into_iter().chain(chased.records).collect(),
        // The authority section of the chased answer, so a negative one stays worth remembering
        // downstream. It is the external zone's SOA and not this server's, which is what the name
        // in it says.
        authorities: chased.authorities,
        // Still true about the question's name, whoever answered for the target.
        authoritative: prefix.authoritative,
        verdict,
        held,
        // The upstream that each half named itself, and not one read again from the joined path,
        // which knows neither the source of a half nor the steps that it left out. Review found a
        // SERVFAIL of this server naming the server of a referral.
        upstream,
        path,
        ..chased
    }
}

/// `answer` with `path`, and the upstream that the path names, only where the answer stays the
/// upstream's, as `Forwarder::forward` gives them: a SERVFAIL that this server wrote, because a
/// chain question failed or a budget ran out, is no upstream's reply.
fn traced_answer(answer: Answer<'static>, path: resolver::Path) -> Answer<'static> {
    let upstream = match answer.source {
        Source::Forwarded => upstream_of(Some(&path)),
        _ => None,
    };
    Answer { upstream, ..answer }.with_path(path)
}

/// The upstream that a path names: the server of its last step of the question that a server
/// replied to ([`resolver::Path::answered`]), as its address and port, or as the name and port of
/// an upstream that a proxy reaches by its name.
fn upstream_of(path: Option<&resolver::Path>) -> Option<tadoru_core::Destination> {
    path.and_then(resolver::Path::answered)
        .map(|step| step.server.clone())
}

/// [`upstream_of`], for the count of allocations of `tests/allocations_logged.rs`. A build with
/// debug assertions and `test-support` only.
#[cfg(all(debug_assertions, feature = "test-support"))]
#[doc(hidden)]
pub fn upstream_of_for_tests(path: &resolver::Path) -> Option<tadoru_core::Destination> {
    upstream_of(Some(path))
}

/// The upstream of an answer that joins `prefix` and the half `chased` after it. A half whose
/// path holds a step that a server replied to speaks for itself, with its own upstream: `None`
/// where the answer is this server's failure or its path left steps out. A half that no server
/// replied to, such as one from the cache or one whose servers stayed silent, leaves the upstream
/// of `prefix`.
fn joined_upstream(prefix: &Answer<'_>, chased: &Answer<'_>) -> Option<tadoru_core::Destination> {
    match chased.path.as_deref().and_then(resolver::Path::answered) {
        Some(_) => chased.upstream.clone(),
        None => prefix.upstream.clone(),
    }
}

/// The answer of a zone of this server at the end of a chase, after the aliases of `before`: the
/// path of both, and the upstream that `before` named, because the zone asked nobody. The AA bit
/// and the source are the ones the chase decided.
fn ended_in_zone<'a>(
    answer: Answer<'a>,
    before: Option<&resolver::Path>,
    upstream: Option<tadoru_core::Destination>,
    authoritative: bool,
    source: Source,
) -> Answer<'a> {
    let path = joined_path(before, answer.path.as_deref());
    Answer {
        authoritative,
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
fn upstream_of_walk(path: &resolver::Path) -> Option<tadoru_core::Destination> {
    match path.left_out() {
        0 => upstream_of(Some(path)),
        _ => None,
    }
}

/// The path of an answer that a chase across two routes joined: the steps of the first route,
/// then those of the second, in one path that `MAX_STEPS` bounds. So the row shows the route that
/// sent the alias and the route that answered its end. The maintainer chose this on 2026-11-01.
fn joined_path(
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

/// Where the walk of `stub` starts: the servers of a static stub. A learned stub has none until
/// its refresh task gives them.
fn start_of(
    stub: &zone::StubZone,
    learned: Option<&zone::LearnedStub>,
) -> Option<resolver::StubStart> {
    let servers = match stub.source() {
        zone::StubSource::Static(servers) => servers,
        zone::StubSource::Learned { .. } => learned?.servers(),
    };
    let named = servers
        .servers()
        .iter()
        .map(|server| (server.name().clone(), server.addresses().to_vec()))
        .collect();
    resolver::StubStart::new(stub.apex().clone(), named)
        .inspect_err(
            |error| tracing::warn!(%error, apex = %stub.apex(), "a stub zone has no start"),
        )
        .ok()
}

/// Whether a `[[forward]]` or a stub at `suffix` sits inside another `[[forward]]` or stub that the
/// operator took out of validation.
///
/// Every other entry that covers the suffix counts, at any depth, and every stub that is on with a
/// rule that is not `validate`. A chain that runs through a name outside validation cannot be
/// built. Review found the longest covering entry
/// alone deciding: with `a.lan` insecure and `b.a.lan` validating, a forward for `c.b.a.lan`
/// validated, although its chain runs through `a.lan`. Review found the stubs left out too.
fn inside_insecure(settings: &Settings, suffix: &Name<'_>) -> bool {
    let inside = |apex: &Name<'_>| apex != suffix && suffix.is_subdomain_of(apex);
    let forward = settings
        .forwards
        .iter()
        .any(|other| inside(other.suffix()) && *other.dnssec() != tadoru_core::Dnssec::Validate);
    let stub = settings
        .stubs
        .iter()
        .filter(|stub| stub.enabled() && inside(stub.apex()))
        .any(|stub| {
            settings
                .stub_rules
                .iter()
                .find(|rule| rule.apex() == stub.apex())
                .is_some_and(|rule| *rule.dnssec() != tadoru_core::Dnssec::Validate)
        });
    forward || stub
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
    /// The client and the retry policy, which carry the wait of one forwarder, the
    /// resolution deadline and the retry count. The ordinary list and each `[[forward]]` share
    /// them, and so does a stub whose servers are reached through a forwarder. The binary builds
    /// them from `forwarder_timeout_ms` and `forwarder_retries`, which fall back to
    /// `upstream_timeout_ms` and `max_retries`. A walk takes only the deadline from them: its own
    /// client carries its timeout.
    pub resolution: Resolution,
    /// How far one measurement moves an upstream's average, in hundredths.
    pub latency_alpha: u32,
    /// How many upstreams a question that a client waits for goes to at once
    /// (`forwarder_concurrency`). The ordinary list and each `[[forward]]` share it.
    pub concurrency: Concurrency,
    /// The proxy routes of the revision (`tadoru_core::Routes`, not a route of DNS such as a
    /// `[[forward]]` or a stub). The binary builds `upstreams` with them, and the pipeline builds
    /// the upstreams of each `[[forward]]` with them, so each entry takes the route of its whole
    /// entry. Direct by default.
    pub routes: tadoru_core::Routes,
}

impl Forwarding {
    /// Forward to these upstreams, with the defaults for everything else.
    pub fn to(upstreams: Vec<Upstream>) -> Self {
        Self {
            upstreams,
            resolution: Resolution::default(),
            latency_alpha: u32::try_from(resolver::DEFAULT_ALPHA_PERCENT).unwrap_or(20),
            concurrency: Concurrency::One,
            routes: tadoru_core::Routes::direct(),
        }
    }
}

/// How many upstreams of a route a forwarded question that a client waits for goes to at once.
/// An enum,
/// because the setting has two values.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Concurrency {
    /// One at a time, as before the race.
    #[default]
    One,
    /// Two at a time, in a race whose first reply that passes judgement wins.
    Two,
}

/// What answers a name nothing else covers: the walk from the root, the upstream list, or nothing.
///
/// The walk travels as a [`Forwarder`] because everything after the answer arrives is the same for
/// both: the rebinding test, the scrub of what nobody asked about, the cache and the failure cache.
/// So a walked answer passes every rule a forwarded one does, and one code path holds them.
///
/// The walk borrows the answer cache and this policy's generation. It reads a denial of a
/// shortened name there before asking about it, and it writes the denials shortened queries meet,
/// which carry no address and no alias.
fn build_ordinary(
    settings: &Settings,
    keep: Option<&Forwarder>,
    (cache, generation): (&Arc<Cache>, Generation),
    flushes: &Arc<tadoru_core::Flushes>,
) -> Option<Arc<Forwarder>> {
    match settings.recurse() {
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
                walk: Some(RouteWalk::Root(walk)),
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
/// always names a destination, because `config` refuses one without. Its routed build can still
/// give it no upstream, such as for an entry of the named form on a direct route.
/// Such a forward stays in place with an empty list and
/// answers SERVFAIL for its names. It never falls through to the walk or to the ordinary list.
fn forwarder_of(forwarding: &Forwarding, keep: Option<&Forwarder>) -> Forwarder {
    forwarder_on(forwarding, keep, "ordinary")
}

/// [`forwarder_of`] for the route that `route` names in the log lines and the counter of a rest
/// of its upstreams: the suffix of a `[[forward]]`, or `ordinary`. A router that two routes list
/// rests on each apart, and a line that named no route sent an operator to the wrong one.
fn forwarder_on(forwarding: &Forwarding, keep: Option<&Forwarder>, route: &str) -> Forwarder {
    let health = match keep {
        Some(old) => Arc::clone(&old.health),
        None => Arc::new(
            UpstreamHealth::new(&forwarding.upstreams)
                .with_alpha(forwarding.latency_alpha)
                .with_route(route),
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
        epoch: 0,
        concurrency: forwarding.concurrency,
    }
}

/// The upstream list and the policy for spending it.
#[derive(Debug)]
struct Forwarder {
    /// The `[[forward]]` suffix this client belongs to, or `None` for the ordinary upstream list.
    ///
    /// A log line names it, because a router that stops answering makes every name under its suffix
    /// SERVFAIL, and a line without it sends an operator to the wrong upstream.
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
    /// The walk, where this route walks rather than forwards: the walk from the root of the
    /// ordinary route where this server recurses, or the walk of a stub zone. `upstreams` is then
    /// empty, and `resolution` gives the walk its deadline.
    walk: Option<RouteWalk>,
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
    /// The trust epoch of the route of a stub or a validating `[[forward]]`, and 0 for every other
    /// route. It moves where the chain store of the route is new, and the part of the cache and the
    /// spans of the route carry it ([`Forwarder::partition`], [`Forwarder::via`]). So an answer or a
    /// span that the old store proved, one that lands after the reload included, is never read
    /// under the new store. Review found such a proof read.
    epoch: u64,
    /// Whether a question that a client waits for races two upstreams of this route.
    concurrency: Concurrency,
}

/// What one probe of a negative trust anchor found.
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
    fn of(states: &[Option<tadoru_core::Validation>]) -> Self {
        use tadoru_core::Validation;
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

/// What one fetch of the root's DNSKEY set for the anchor task found.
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

/// How many resolutions may run where background work starts one: half the cap. A
/// server with a cap of one has none, so a query that a client waits on always finds its place.
fn background_places(settings: &Settings) -> usize {
    settings.max_resolutions / 2
}

/// The ANAME owners of `zones` that this server answers for, each with the zone that holds it. An
/// owner that a deeper zone covers is left out, because that zone answers its name, and so is an
/// owner of a stopped zone, which answers SERVFAIL, and of a zone turned off, which answers nothing. The zone of a name is read as the query path
/// reads it ([`zone::Zones::covering_query`]), so an owner at or under `resolver.arpa` in a zone at
/// `arpa` is left out too: the built-in zone answers it. Review found the plain covering zone
/// read here, which sent such an owner to the flattening task.
fn aname_owners_of(zones: &zone::Zones) -> Vec<(zone::ZoneId, zone::AnameOwner)> {
    zones
        .iter()
        // A stopped zone and a zone turned off answer no query, so their owners are not
        // flattened. The zone that answers in place of one turned off can hold its apex, so the
        // check below, which reads the apex, cannot tell the two apart.
        .filter(|zone| zone.stopped().is_none() && zone.enabled())
        .flat_map(|zone| {
            zone.anames()
                .into_iter()
                .filter(|owner| {
                    zones
                        .covering_query(owner.name())
                        .is_some_and(|answering| answering.apex() == zone.apex())
                })
                .map(|owner| (zone.id().clone(), owner.clone()))
        })
        .collect()
}

/// The sets that the revision of `after` drops at its hand-over, after the revision of `before`.
///
/// Every set goes where a rebinding setting changed and the check of `after` is on: the check
/// turned on, another `rebind_allow`, `rebind_inside` or `rebind_nat64`, or another
/// `rebind_protection` in the `[[forward]]` map or of a stub that is on, a suffix or a stub that
/// comes or goes included. A change
/// that only widens the check drops them too, because such an edit is rare and one lookup per
/// owner is cheap. A set does not record the route of its lookup, so a change of one route drops
/// them all. With the check off, it refuses nothing. Another destination of a forward keeps the
/// sets: the check reads the route, not the address it went to. Each list is compared as a set, so
/// the same entries in another order keep the sets.
///
/// Each other set is judged again at the hand-over under the policy that comes
/// ([`Policy::keeps_set`]), so a set that a setting of the new revision forbids goes too.
///
/// Otherwise the set of each owner whose ANAME records differ between the two goes, because it
/// answers for other targets. That counts an owner that comes or goes: the task removes the slot of
/// a gone owner at its next turn, and a revision can bring the owner back with other targets first.
fn dropped_after(before: &Settings, after: &Settings) -> flattened::Dropped {
    let protections = |settings: &Settings| {
        let mut protections: Vec<(String, bool)> = settings
            .forwards
            .iter()
            .map(|forward| {
                (
                    forward.suffix().to_string().to_ascii_lowercase(),
                    forward.rebind_protection(),
                )
            })
            .collect();
        // A stub that is on reads its rule as a forward does. A stub with no rule is protected.
        protections.extend(
            settings
                .stubs
                .iter()
                .filter(|stub| stub.enabled())
                .map(|stub| {
                    let protected = settings
                        .stub_rules
                        .iter()
                        .find(|rule| rule.apex() == stub.apex())
                        .is_none_or(tadoru_core::StubRule::rebind_protection);
                    let apex = stub.apex().to_string().to_ascii_lowercase();
                    (format!("stub {apex}"), protected)
                }),
        );
        protections.sort();
        protections
    };
    let lists = |settings: &Settings| {
        let sorted = |mut list: Vec<String>| {
            list.sort();
            list.dedup();
            list
        };
        let rebinding = &settings.rebinding;
        (
            sorted(
                rebinding
                    .allowed()
                    .iter()
                    .map(|name| name.to_string().to_ascii_lowercase())
                    .collect(),
            ),
            sorted(rebinding.inside().iter().map(ToString::to_string).collect()),
            sorted(rebinding.nat64().iter().map(ToString::to_string).collect()),
        )
    };
    let rebinding_changed = after.rebinding.is_on()
        && (!before.rebinding.is_on()
            || lists(after) != lists(before)
            || protections(after) != protections(before));
    if rebinding_changed {
        return flattened::Dropped::All;
    }
    if Arc::ptr_eq(&before.zones, &after.zones) {
        return flattened::Dropped::These(Vec::new());
    }
    let owners = |settings: &Settings| -> std::collections::HashMap<_, _> {
        aname_owners_of(&settings.zones)
            .into_iter()
            .map(|(zone, owner)| (flattened::OwnerKey::new(zone, owner.name().clone()), owner))
            .collect()
    };
    let (earlier, later) = (owners(before), owners(after));
    let changed = earlier
        .keys()
        .chain(later.keys().filter(|owner| !earlier.contains_key(*owner)))
        .filter(|owner| earlier.get(*owner) != later.get(*owner))
        .cloned()
        .collect();
    flattened::Dropped::These(changed)
}

/// The rule of an ANAME that a lookup of the flattening task broke, as
/// [`DnsService::flatten_lookup_of`] reads its chain.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Forbidden {
    /// The running revision holds no zone of the owner.
    #[error("the running revision holds no zone {zone}")]
    NoZone { zone: zone::ZoneId },
    /// A name of the chain is in a zone whose `query_from` does not cover that of the owner's zone.
    #[error("{name} is in zone {zone}, whose query_from does not cover that of zone {owner}")]
    Narrower {
        name: Name<'static>,
        zone: zone::ZoneId,
        owner: zone::ZoneId,
    },
    /// A name of the chain goes to a `[[forward]]` or a stub, and a recursion list does not cover
    /// the `query_from` of the owner's zone.
    #[error(
        "{name} goes to a [[forward]] or a stub, and {list} does not cover the query_from of zone \
         {owner}"
    )]
    Private {
        name: Name<'static>,
        list: RecursionList,
        owner: zone::ZoneId,
    },
}

/// A recursion list of `node.toml`, as a refusal names it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecursionList {
    /// `allow_recursion`, which every node reads.
    Plain,
    /// `encrypted_allow_recursion`, which an encrypted listener reads.
    Encrypted,
}

impl std::fmt::Display for RecursionList {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        out.write_str(match self {
            Self::Plain => "allow_recursion",
            Self::Encrypted => "encrypted_allow_recursion",
        })
    }
}

/// What one lookup of the flattening task found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Lookup {
    /// The answer of the zones or of the resolver: its code, and its answer and authority
    /// sections. A lookup that met an ANAME owner on its chain answers SERVFAIL.
    Answered {
        rcode: Rcode,
        answers: Vec<Record<'static>>,
        authorities: Vec<Record<'static>>,
        /// Whether the SERVFAIL came because nothing answered in time: the resolution, or the one
        /// it joined, ran out of its deadline, or its last attempt timed out. Always false for
        /// another code, and for a failure that the failure cache gave back.
        timed_out: bool,
    },
    /// Nothing was asked, because the server has no place left for background work.
    Skipped,
}

/// How long past the deadline of a chase the cut from outside waits for a walk of a chain question,
/// so the walk ends at its own deadline with its steps, rather than a tie of the two timers
/// dropping them.
const CUT_GRACE: Duration = Duration::from_millis(50);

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
        let inner = Inner {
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
                stubs: Vec::new(),
                asking: Arc::new(InFlight::new(InFlight::<()>::DEFAULT_LIMIT)),
                names_epoch: Arc::new(()),
            })),
            queries: None,
            sources: Arc::new(ArcSwap::from_pointee(blocklist::Sources::empty())),
            switch: Arc::new(ArcSwap::from_pointee(tadoru_core::Switch::On)),
            rates: Arc::default(),
            strangers: Arc::default(),
            suppressed: Arc::default(),
            holds: Arc::default(),
            scoped: Arc::default(),
            capacity: Arc::default(),
            names: Arc::default(),
            flushes: Arc::default(),
            flattened: Arc::default(),
            updates: None,
            learned: Arc::default(),
            in_force: Arc::default(),
            edns_marks: Arc::default(),
            payload_marks: Arc::default(),
            transfers: Arc::default(),
            meters: Arc::new(meters::Meters::new()),
        };
        Self {
            inner: Arc::new(inner),
        }
    }

    /// `settings`, with the client of its forwarders reading and writing the table of servers that
    /// refuse the OPT record that this service keeps, and the clients of its forwarders and of its
    /// walk the table of servers that lost a large datagram. A size of `edns_upstream_payload`
    /// other than the one the marks were made under clears them: the binary builds both clients
    /// from that one setting, and the forwarding client says it.
    fn marking(&self, mut settings: Settings) -> Settings {
        self.inner
            .payload_marks
            .follow(settings.forwarding.resolution.client().payload_size());
        settings.forwarding.resolution = settings
            .forwarding
            .resolution
            .with_edns_marks(Arc::clone(&self.inner.edns_marks))
            .with_payload_marks(Arc::clone(&self.inner.payload_marks));
        settings.walk = settings.walk.map(|walk| match walk {
            WalkBase::Root(walk) => {
                WalkBase::Root(walk.with_payload_marks(Arc::clone(&self.inner.payload_marks)))
            }
            WalkBase::Stubs(walk) => {
                WalkBase::Stubs(walk.with_payload_marks(Arc::clone(&self.inner.payload_marks)))
            }
        });
        settings
    }

    /// The servers that lost a large datagram, which the clients of every policy of this service
    /// share. The refresh of a learned stub, whose client the binary builds, reads and writes them
    /// too.
    pub fn payload_marks(&self) -> Arc<resolver::PayloadMarks> {
        Arc::clone(&self.inner.payload_marks)
    }

    /// This service, with the stub zones that learn their servers reading them from `learned`,
    /// which the refresh task of the binary writes.
    #[must_use]
    pub fn with_learned_stubs(mut self, learned: Arc<LearnedStubs>) -> Self {
        let settings = self.settings();
        Arc::make_mut(&mut self.inner).learned = learned;
        self.built_with(settings)
    }

    /// Build the stub routes again from what the stubs that learn their servers learned, and keep
    /// the rest of the policy that runs, as [`DnsService::reload_zones`] keeps it. One pointer
    /// swap. A stub whose servers stay the same keeps its store of cuts and its trust epoch, and
    /// one whose servers changed gets a new store at the next epoch, so no answer of the old
    /// servers is read. The caller keeps it in series
    /// with `reload` and `reload_zones`, as those two are.
    pub fn reload_learned_stubs(&self) {
        let running = self.inner.policy.load();
        let epochs = Epochs::of(&self.inner.cache, false);
        let stubs = build_stub_routes(
            &running.settings,
            Some(&running),
            running.forwarder.as_ref(),
            &self.inner.flushes,
            &self.inner.learned,
            &epochs,
        );
        let mut policy = Policy {
            revision: running.revision,
            settings: running.settings.clone(),
            forwarder: running.forwarder.clone(),
            by_suffix: running.by_suffix.clone(),
            stubs,
            cache_generation: running.cache_generation,
            asking: Arc::clone(&running.asking),
            names_epoch: Arc::clone(&running.names_epoch),
        };
        // A validating forward inside a stub whose servers changed rests on a DS set of other
        // servers, so it gets a new chain store at the next trust epoch, and the rest of the cache
        // stays.
        let renewed = renew_chains(&mut policy, &running, &epochs);
        if epochs.short() {
            // The cache gave its last epoch: a reload of the same settings builds the routes under
            // a generation that the cache gives anew.
            let (revision, settings) = (running.revision, running.settings.clone());
            drop(running);
            return self.reload_as(revision, settings, true);
        }
        route_stub_servers(&mut policy);
        // A question in flight to the old servers of a stub whose epoch moved is no answer under
        // the new epoch, so no question joins it. A new table of questions in flight, as a reload
        // makes. Review found a question joining a flight to the servers before.
        let moved = policy.stubs.iter().any(|stub| {
            running
                .stubs
                .iter()
                .find(|held| held.apex == stub.apex)
                .is_none_or(|held| held.epoch != stub.epoch)
        });
        // So does a question in flight to a forward inside a stub, whose chain store is new, and
        // every question of the generation before.
        if moved || renewed || policy.cache_generation != running.cache_generation {
            policy.asking = Arc::new(InFlight::new(InFlight::<()>::DEFAULT_LIMIT));
        }
        self.put_in_force(policy);
    }

    /// Put `policy` in force, then publish its stub routes ([`DnsService::stubs_in_force`]). The
    /// two are two pointers, so a reader between the two stores sees the routes of the policy
    /// before: of another revision, whose revision says so, or of the same revision before a
    /// refresh of a learned stub, which shows the servers before for that one store. Routes that no
    /// policy had are never seen. The window was accepted for an admin view: it changes no answer
    /// of DNS.
    fn put_in_force(&self, policy: Policy) {
        let in_force = stubs_in_force_of(&policy);
        // The lists of differences of the very set that goes in force. Every path that puts a set
        // in force comes here, a reload and the publish of an update alike, and the binary runs
        // them in series, so the gauges follow the order of the publishes.
        note_differences(&policy.settings.zones);
        self.inner.policy.store(Arc::new(policy));
        self.inner.in_force.store(Arc::new(in_force));
    }

    /// Set the gauges of the lists of differences from the set of zones in force. The binary calls
    /// it once it installs the recorder of the metrics, which can come after the first publish: a
    /// gauge set before that goes nowhere.
    pub fn note_differences(&self) {
        note_differences(&self.inner.policy.load().settings.zones);
    }

    /// The stub routes of the policy in force, as the query path built them: which stubs are
    /// routed, and what each learned stub starts at, with the revision they come from. For the
    /// zone routes of the API, which read it and never write it; the binary hands it over behind a
    /// read-only handle.
    pub fn stubs_in_force(&self) -> Arc<ArcSwap<zone::StubsInForce>> {
        Arc::clone(&self.inner.in_force)
    }

    /// This service, sending each update that the policy lets in to `channel`, whose other end
    /// applies it.
    #[must_use]
    pub fn with_updates(
        mut self,
        channel: tokio::sync::mpsc::UnboundedSender<UpdateRequest>,
    ) -> Self {
        Arc::make_mut(&mut self.inner).updates = Some(update::Updates::new(channel));
        self
    }

    /// The queue of the updates that this service sends, where it sends any
    /// ([`DnsService::with_updates`]).
    pub fn update_queue(&self) -> Option<UpdateQueue> {
        self.inner.updates.as_ref().map(update::Updates::queue)
    }

    /// The answer for a query a rate limit refuses, or `None` where it may go on.
    ///
    /// Over UDP the query is dropped: REFUSED is an answer, and an answer is what an attacker
    /// using this server as a reflector wants. Over a stream it is a REFUSED and the connection
    /// closes. [`limited_response`] says which REFUSED. The first refusal of a key's window logs a line, and every refusal
    /// moves a counter, so a flood makes one line a window rather than one per query.
    fn limited(
        &self,
        query: &[u8],
        ctx: &QueryContext,
        policy: &Policy,
        out: &mut Vec<u8>,
    ) -> Option<Response> {
        let client = ctx.client_ip();
        if !policy.settings.recursion_for(ctx.transport).allows(client) {
            return None;
        }
        let over = self
            .inner
            .rates
            .charge_query(
                client,
                ctx.transport,
                &policy.settings.rates,
                Instant::now(),
            )
            .err()?;
        note_limited(over);
        Some(limited_response(query, ctx, out))
    }

    /// This service with every address in `zone_query_from`, as the default was before it narrowed
    /// to the private ranges: for a test or a fuzz mode of another rule, whose clients are
    /// documentation addresses (RFC 5737).
    #[cfg(any(test, fuzzing))]
    pub(crate) fn open_to_every_address(self) -> Self {
        let settings = Settings {
            zone_query_from: ["0.0.0.0/0", "::/0"]
                .iter()
                .filter_map(|range| dns_proto::IpNet::parse(range))
                .collect(),
            ..self.settings()
        };
        self.built_with(settings)
    }

    /// This service with `table` as its table of the clients it resolves for, for a test that
    /// fills a small one.
    #[cfg(test)]
    fn with_rates_table(mut self, table: rate::RateTable) -> Self {
        Arc::make_mut(&mut self.inner).rates = Arc::new(table);
        self
    }

    /// This service with `table` as its table of strangers, for a test that fills a small one.
    #[cfg(test)]
    fn with_strangers(mut self, table: rate::RateTable) -> Self {
        Arc::make_mut(&mut self.inner).strangers = Arc::new(table);
        self
    }

    /// Charge one answer to `client`, a client outside the recursion list, to the table of
    /// strangers, or say which key refused it. The rules of [`rate::RateTable::charge_query`]: the
    /// bar of UDP, or the other bar where the bar of UDP is 0, `rate_bypass`, and nothing counted
    /// where both bars are off. A method of its own, so a test charges it at a time it fixes.
    fn charge_stranger(
        &self,
        client: std::net::IpAddr,
        rates: &tadoru_core::RateLimits,
        now: Instant,
    ) -> Result<(), rate::Over> {
        // With the bar of UDP at 0, the other bar holds strangers, so only both bars at 0, or the
        // bypass list, leave them unbounded.
        let bar = match rates.udp_queries_per_minute() {
            Some(_) => Transport::Udp,
            None => Transport::Tcp,
        };
        self.inner.strangers.charge_query(client, bar, rates, now)
    }

    /// Admit one TCP connection from `client`, or refuse it, before anything on it is read.
    ///
    /// A client can spend this server's TCP slots rather than its queries: connections that send
    /// nothing pass every query limit. So each address and each prefix has a cap on connections
    /// open at once and on connections accepted in a window. The transport holds the permit for
    /// the life of the connection, and closes a connection this refuses. Every client is counted,
    /// the ones outside the access list as well, because a connection holds a slot whatever its
    /// queries are answered.
    pub fn admit_connection(&self, client: std::net::IpAddr) -> Option<rate::Permit> {
        let policy = self.inner.policy.load();
        match self
            .inner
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

    /// Whether [`DnsService::admit_connection`] admits `client` now, without taking a permit or
    /// counting anything. A QUIC listener reads this before the handshake, while nothing proves
    /// the client's address. So a forged source address cannot spend the cap of the address it
    /// names.
    pub fn admits_connection(&self, client: std::net::IpAddr) -> bool {
        let policy = self.inner.policy.load();
        self.inner
            .rates
            .admits_connection(client, &policy.settings.rates, Instant::now())
    }

    /// Whether `peer` must start what it sends with a PROXY protocol header, by the policy that
    /// runs now.
    ///
    /// The configuration and the address that the kernel reports decide, and the octets on the
    /// wire never do. A peer of a dual-stack socket arrives as `::ffff:192.0.2.1`, and the list
    /// holds IPv4 ranges in the IPv4 form, so the peer is read in its canonical form.
    pub fn expects_proxy_header(&self, peer: std::net::IpAddr) -> bool {
        let peer = peer.to_canonical();
        self.inner
            .policy
            .load()
            .settings
            .proxy_protocol_from
            .iter()
            .any(|range| range.contains(peer))
    }

    /// Admit one request of a connection that asks no query, such as the help page of DoH, by the
    /// two checks that [`DnsService::handle`] makes first, under one load of the policy: the claims
    /// that the transport acted on, and the gate of the connection ([`admit_under`]). `None` where
    /// `handle` would answer [`Response::Close`], and then a claim that the policy no longer trusts
    /// has closed the gate. Nothing is parsed and nothing is counted.
    pub fn admit_request(&self, ctx: &QueryContext) -> Option<tokio::time::Instant> {
        admit_under(ctx, &self.inner.policy.load().settings)
    }

    /// Admit one connection that the load balancer at `peer` relays for `client`, from one load of
    /// the policy: `None` where `peer` is no longer in `proxy_protocol_from`, or `client` is at its
    /// connection cap.
    ///
    /// One load, so a revision that removes the load balancer cannot land between the check and the
    /// charge. A charge counts against the client's minute even after its permit drops, and a
    /// relay this server no longer trusts must not spend it. Found by review.
    pub fn admit_relayed_connection(
        &self,
        peer: std::net::IpAddr,
        client: std::net::IpAddr,
    ) -> Option<rate::Permit> {
        let policy = self.inner.policy.load();
        let peer = peer.to_canonical();
        if !policy
            .settings
            .proxy_protocol_from
            .iter()
            .any(|range| range.contains(peer))
        {
            return None;
        }
        match self
            .inner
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
        Arc::make_mut(&mut self.inner).sources = sources;
        self
    }

    /// Read and write the disable switch through this pointer.
    ///
    /// `api` owns the other end of it. A server with no route wired to it, which is every test
    /// that does not ask for one, reads `On` and never turns itself off.
    #[must_use]
    pub fn with_switch(mut self, switch: Arc<ArcSwap<tadoru_core::Switch>>) -> Self {
        Arc::make_mut(&mut self.inner).switch = switch;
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
        &self.inner.cache
    }

    /// The address sets of the ANAME owners, which the flattening task writes.
    pub fn flattened(&self) -> &Arc<flattened::Flattened> {
        &self.inner.flattened
    }

    /// How many flushes ran. The snapshot task reads it before its load, so a flush while the load
    /// waits stops the load, and the file cannot bring back what the flush removed.
    pub fn flushes(&self) -> &tadoru_core::Flushes {
        &self.inner.flushes
    }

    /// What this service keys cache entries under right now.
    ///
    /// It moves when a setting that decides what an answer **is** changes, which
    /// today is the upstream list. Whoever reads the cache
    /// from outside the query path needs it, or they look under a key nothing is
    /// stored at.
    pub fn cache_generation(&self) -> Generation {
        self.inner.policy.load().cache_generation
    }

    /// Ask each validating route whether its answers carry the DNSSEC signatures, and record what
    /// came back.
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
    pub async fn probe_signatures(&self, found: &tadoru_core::Signatures) {
        let policy = self.inner.policy.load_full();
        let question = Question {
            name: Name::root(),
            qtype: RecordType::DNSKEY,
            qclass: Class::IN,
        };
        let mut report = tadoru_core::Report::default();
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
    /// NTA task asks this before it lifts an entry.
    ///
    /// The probe takes the route a query for the suffix takes. A forward with `dnssec = "insecure"`
    /// validates with the validator of the ordinary route. Otherwise the probe of an entry below it
    /// lifts on a policy rather than on a proof. In the recursive mode each server of the zone is
    /// asked. In the forwarding mode the upstream is the only path, so one reply decides.
    ///
    /// The probe is background work. It takes a place under half the cap, and where it finds none
    /// it is skipped until the next one. One place covers up to nine questions at once in the
    /// recursive mode: the walk, and one per server. The NTA task probes one entry at a time, so a
    /// round stays inside that bound. It reads and writes no answer cache. First it drops the links
    /// of every chain store at and below the suffix, so a Bogus link that an earlier probe stored
    /// does not decide this one. While the entry acts, no answer reads those links. The drop moves
    /// the flush epoch of every chain store of the policy, and marks every store as flushing until
    /// the last removal ends (`resolver::Chain::flush_all`). So neither the probe nor any chase
    /// after it uses a chain reply from before it. And no chase stores a link that rests on what it
    /// read of a chain store before the drop, a reply, a link or a state it kept, because each
    /// carries the epoch of its store. That holds in every chain store of the policy, for names
    /// outside the suffix too. A link that rests on evidence read after the drop is stored. The
    /// count of flushes of the whole server does not move, so the holds of chases stand, and the
    /// answer cache and the walk keep the writes of the resolutions in flight. Each probe that ends
    /// moves [`telemetry::NTA_PROBES`] under its outcome. A probe that a revision drops before its
    /// end counts nothing.
    ///
    /// A probe whose trust moved while it ran decides nothing, and is Failed. At its start it notes
    /// what it rests on ([`ProbeTrust`]): the route it asks, with its servers, its trust epoch and
    /// its chain store, the chain store that judges its replies, the trust anchors and the count of
    /// their changes, and the route of every chain question at the suffix and above it. At its end
    /// it reads the same from the policy in force, and any difference fails it. A refresh of a
    /// learned stub, a change of the zones and a change of the trust anchors come with no revision
    /// of the configuration, so the NTA task does not drop the round, and the replies of the old
    /// servers or the links of the old store would lift an entry that the new trust never proved.
    /// A policy built again with the same routes leaves the probe as it is. The next round decides.
    pub async fn probe(&self, suffix: &Name<'static>) -> Probed {
        let outcome = self.probe_uncounted(suffix).await;
        counter!(telemetry::NTA_PROBES, "outcome" => outcome.as_str()).increment(1);
        outcome
    }

    /// The probe of [`DnsService::probe`], with no count.
    async fn probe_uncounted(&self, suffix: &Name<'static>) -> Probed {
        let policy = self.inner.policy.load_full();
        let Some(_running) = self
            .inner
            .capacity
            .start(background_places(&policy.settings))
        else {
            return Probed::Skipped;
        };
        let question = Question {
            name: suffix.clone(),
            qtype: RecordType::SOA,
            qclass: Class::IN,
        };
        let Some((forwarder, validator, trusted)) = policy.probed_route(&question) else {
            return Probed::Skipped;
        };
        let below = cached::Flush::Below(suffix.clone());
        // Each store moves its own flush epoch, which fences the chain replies, the links and the
        // kept parent states of before the drop. One mark over every store, so a child of a store
        // that the drop passed cannot rest on a parent of one that it has not reached yet.
        resolver::Chain::flush_all(policy.chain_stores(), &below);
        // A real count of the server's flushes, so the probe's own writes stop where a flush of
        // the cache comes while it runs.
        let seen = (self.inner.flushes.seen(), &self.inner.flushes);
        let outcome = match forwarder.probe(validator, &question, &policy, seen).await {
            Some(states) => Probed::of(&states),
            // A reply that holds an alias, which the probe does not follow.
            None => Probed::Failed,
        };
        let in_force = self.inner.policy.load();
        let moved = in_force
            .probed_route(&question)
            .is_none_or(|(_, _, now)| !trusted.stands_in(&now));
        match moved {
            true => Probed::Failed,
            false => outcome,
        }
    }

    /// Ask for `qtype` of `target`, the target of an ANAME, as the server itself, for the
    /// flattening task.
    ///
    /// The question takes the path of a client's question that has recursion: the zones first,
    /// then the cache and the resolver, so a target in a local zone answers from that zone. It is
    /// no client's question, so no client group, no blocklist and no recursion list apply. An
    /// answer from outside goes through the rebinding check of its route, as any answer does.
    ///
    /// A lookup never reads another flattened set. One that meets an ANAME owner on its chain
    /// answers SERVFAIL: a local chain to an owner, and an outside alias that leads to one. The
    /// zones refuse a target that leads to an owner, so only an outside alias that changed meets
    /// one here. A lookup whose chain enters a stopped zone answers SERVFAIL too, because that
    /// zone holds no record to tell an owner by.
    ///
    /// It is background work. A resolution it starts takes a place only where fewer than half are
    /// in use, and charges no client's budget. Where it finds no place, the lookup answers
    /// [`Lookup::Skipped`]. A local answer and a cache hit need no place. It holds the deadline of
    /// a query.
    pub async fn flatten_lookup(&self, target: &Name<'static>, qtype: RecordType) -> Lookup {
        // With no owner, no rule of an ANAME applies, so no refusal comes back.
        self.lookup_as_server(None, target, qtype)
            .await
            .unwrap_or_else(|_| Lookup::Answered {
                rcode: Rcode::SERVFAIL,
                answers: Vec::new(),
                authorities: Vec::new(),
                timed_out: false,
            })
    }

    /// How long a lookup of [`DnsService::flatten_lookup`] can take before it answers SERVFAIL by
    /// a deadline: the smaller of the deadline of a query and that of a resolution, in the settings
    /// in force. The DNS client cuts its lookup before it, so a lookup that no upstream answered in
    /// time reads as a timeout.
    pub fn lookup_deadline(&self) -> Duration {
        let policy = self.inner.policy.load();
        policy
            .settings
            .deadline
            .min(policy.settings.forwarding.resolution.deadline())
    }

    /// [`DnsService::flatten_lookup`] for an ANAME of the zone `owner`, with the two rules of ANAME
    /// flattening checked again on the chain of this lookup. Each zone of an operator that the
    /// chain reaches must answer every client of the zone `owner`, and a name of the chain that a
    /// `[[forward]]` or a stub answers must be one that every client of that zone may resolve:
    /// inside `allow_recursion`, and inside `encrypted_allow_recursion` where an encrypted listener
    /// reads it. An outside alias can change after the check of the set, so a lookup that breaks
    /// either rule is the refusal that names it, and the task keeps the last good value of the set.
    pub async fn flatten_lookup_of(
        &self,
        owner: &zone::ZoneId,
        target: &Name<'static>,
        qtype: RecordType,
    ) -> Result<Lookup, Forbidden> {
        self.lookup_as_server(Some(owner), target, qtype).await
    }

    /// The lookup of [`DnsService::flatten_lookup`], held to the rules of an ANAME of `owner`
    /// where it names one ([`DnsService::flatten_lookup_of`]).
    async fn lookup_as_server(
        &self,
        owner: Option<&zone::ZoneId>,
        target: &Name<'static>,
        qtype: RecordType,
    ) -> Result<Lookup, Forbidden> {
        let policy = self.inner.policy.load_full();
        let question = Question {
            name: target.clone(),
            qtype,
            qclass: Class::IN,
        };
        let mut request = Message::query(0, Opcode::QUERY, question);
        request.flags = request.flags.with_recursion_desired(true);
        let held = self.inner.sources.load_full();
        // A group that tests nothing, so no list blocks what the operator wrote as a target.
        let group = Group {
            blocking: false,
            cname_blocking: false,
            canary: false,
            ..Group::default()
        };
        let deciding = Deciding {
            asker: Asker {
                client: tadoru_core::ClientId::FALLBACK,
                group: &group,
            },
            origin: Origin::Server,
            subnet: Subnet::Absent,
            held: &held,
        };
        let deadline = tokio::time::Instant::now() + policy.settings.deadline;
        let answer = tokio::time::timeout_at(
            deadline,
            self.resolve_or_answer_locally(&request, &policy, deciding, true),
        )
        .await
        .unwrap_or_else(|_| Answer {
            timed_out: true,
            ..Answer::code(Rcode::SERVFAIL)
        });
        // A resolution that found no place under half the cap. A local answer and a cache hit
        // need none, so only a lookup that had to ask outside gets here.
        if answer.skipped {
            return Ok(Lookup::Skipped);
        }
        // An alias from outside that leads to an ANAME owner of this server. The answer from
        // there stops at the alias, and the address behind it is the set of that owner. Only the
        // chain from the target counts, as the task reads it: a record of another name is no step.
        let owned: Vec<Record<'static>> = answer
            .records
            .iter()
            .map(|record| record.clone().into_owned())
            .collect();
        // A stopped zone holds no record to tell an owner by. It answers SERVFAIL for every name
        // in it, so a chain into it fails the lookup too. Each name takes the route of the query
        // path, so the zone read is the one that answers it: a name under `resolver.arpa` is the
        // built-in zone's, whatever an operator's zone at `arpa` holds. Review found
        // `Zones::covering` here, and a stopped zone at `arpa` failing a chain into
        // `resolver.arpa`.
        let dnssec = dnssec_ok(&request);
        let names = flattened::chain(target, &owned);
        let meets_owner = names.iter().skip(1).any(|name| {
            let step = Question {
                name: name.clone(),
                qtype,
                qclass: Class::IN,
            };
            match policy.route(&step, dnssec) {
                Route::Zone(zone) => {
                    zone.stopped().is_some()
                        || matches!(zone.look_up(name, qtype), zone::Found::Flattened { .. })
                }
                Route::Forwarded(_) | Route::Stub(_) | Route::Upstream => false,
            }
        });
        // The two rules of the ANAME of `owner` on every name of the chain, the target included.
        if let Some(owner) = owner {
            policy.may_flatten(owner, &names, qtype, dnssec)?;
        }
        // An answer that failed validation is SERVFAIL to a client, and it fails the lookup the
        // same way, before anything reads its records. Stale data never gets here: `resolve` serves
        // none to the server.
        if meets_owner || bogus(answer.verdict.as_ref()) {
            return Ok(Lookup::Answered {
                rcode: Rcode::SERVFAIL,
                answers: Vec::new(),
                authorities: Vec::new(),
                timed_out: false,
            });
        }
        Ok(Lookup::Answered {
            timed_out: answer.timed_out && answer.rcode == Rcode::SERVFAIL,
            rcode: answer.rcode,
            answers: answer.records.into_iter().map(Record::into_owned).collect(),
            authorities: answer
                .authorities
                .into_iter()
                .map(Record::into_owned)
                .collect(),
        })
    }

    /// The revision in force, and the ANAME owners of its zones that this server answers for, each
    /// with the id of its zone, from one read of the policy. So the number is the revision of these
    /// owners. An owner that a deeper zone answers for is never flattened.
    pub fn aname_owners(&self) -> (u64, Vec<(zone::ZoneId, zone::AnameOwner)>) {
        let policy = self.inner.policy.load_full();
        (policy.revision, aname_owners_of(&policy.settings.zones))
    }

    /// Ask the route of the root for its DNSKEY set, with DO and CD set, for the anchor task.
    ///
    /// The fetch reads no cache and writes none, because the tracker judges the set against its
    /// own keys, and a set from the cache is one the tracker saw before. It is background work, so
    /// it takes a place only where fewer than half are in use.
    pub async fn root_keys(&self) -> RootKeys {
        let policy = self.inner.policy.load_full();
        let Some(_running) = self
            .inner
            .capacity
            .start(background_places(&policy.settings))
        else {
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
        let ChainRoute::Ask(forwarder) = policy.chain_route(&question) else {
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

    /// The cache generation of a policy of `settings` built from `running`: that of `running` where
    /// [`Policy::cache_generation_after`] keeps it, and the next one that the cache gives
    /// ([`cache::Cache::next_generation`]) where it moves it, so that two services built from one
    /// over one cache never share a generation.
    fn generation_after(&self, running: &Policy, settings: &Settings) -> Generation {
        match Policy::cache_generation_after(running, settings) == running.cache_generation {
            true => running.cache_generation,
            false => self.inner.cache.next_generation(running.cache_generation),
        }
    }

    /// Whether these settings would move the cache generation, which is what makes every answer
    /// stored under the running one unreachable.
    ///
    /// The caller is the binary, which holds state of its own that lives as long as the answers of
    /// one generation: the links the chain of trust proved.
    /// Asked before [`DnsService::reload`], because
    /// it answers about the settings that are about to be put in force.
    ///
    /// It reads the settings alone. Where the route above a validating forward changed, which only
    /// the routes built show, that forward moves its trust epoch rather than the generation
    /// ([`renew_chains`]). The store of the binary keeps its links then, because they are links of
    /// the ordinary route, and no zone of this server changes what the public tree says.
    pub fn moves_cache_generation(&self, settings: &Settings) -> bool {
        let running = self.inner.policy.load_full();
        Policy::cache_generation_after(&running, settings) != running.cache_generation
    }

    /// The bytes of a snapshot of the answer cache, under the configuration identity of the policy
    /// running now.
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
    /// time.
    pub fn cache_snapshot(&self) -> Option<Vec<u8>> {
        let mut names = self
            .inner
            .names
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let policy = self.inner.policy.load();
        if !policy.settings.privacy.store_names {
            return None;
        }
        let Kept::From(since) = names.settle(Instant::now()) else {
            return None;
        };
        let identity = policy.identity().to_bytes();
        let seen = self.inner.flushes.seen();
        let forwards = policy.forward_parts();
        let copy = |anchors: Vec<u8>| {
            self.inner.cache.write_snapshot(
                policy.cache_generation,
                &forwards,
                identity,
                anchors,
                since,
            )
        };
        let bytes = match policy.settings.dnssec.as_deref() {
            Some(validator) => validator
                .anchors
                .unchanged(|anchors| copy(anchors.to_bytes()))?,
            None => copy(Vec::new()),
        };
        if self.inner.flushes.since(seen) {
            return None;
        }
        Some(bytes)
    }

    /// How many times a reload turned `store_names` off in this run. A snapshot task that sees it
    /// move deletes the file, even where the switch is on again by the time it looks.
    pub fn names_turned_off(&self) -> u64 {
        self.inner
            .names
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .turned_off
    }

    /// Remove what `flush` asks for from every store: the answer cache and its spans, the tailored
    /// answers, the zone cuts of the walk in force and of the walk of each stub, and the links of
    /// the chains of trust.
    ///
    /// One load of the policy, because only the policy knows which delegation store is current: the
    /// binary replaces it where its budget or its hints change. The forwarding mode has no walk from
    /// the root, so it flushes the cuts of the stubs alone. Each store counts what it removed, and
    /// the counters take the counts.
    pub fn flush(&self, flush: &cached::Flush) -> cached::Flushed {
        // Before anything goes, so a write the resolutions in flight still make lands before the
        // removal and goes with it. The flush runs until this drops, below, and a resolution that
        // starts in between stores nothing.
        let running = self.inner.flushes.begin();
        let policy = self.inner.policy.load();
        #[cfg(test)]
        tests::in_flush(tests::InFlush::BeforeRemovals);
        // The cache holds the answers and the spans, and it counts both.
        let removed = self.inner.cache.flush(flush);
        let flushed = cached::Flushed {
            answers: removed.answers,
            spans: removed.spans,
            tailored: self.inner.scoped.flush(flush),
            delegations: policy
                .delegation_stores()
                .map(|store| store.flush(flush))
                .sum(),
            // Every store: the ordinary route's, and the one each `[[forward]]` proves its own
            // links in.
            links: resolver::Chain::flush_all(policy.chain_stores(), flush),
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
            (cache::telemetry::STORE_SPANS, flushed.spans),
        ] {
            counter!(cache::telemetry::FLUSHED, "store" => store).increment(count as u64);
        }
        // A resolution that started while the removal ran can have read a cut the removal had not
        // reached yet, and its count does not hold. The end moves the count before it ends the
        // mark, so a read that saw the count during the flush and no mark after it is dropped too.
        // One that starts after this reads only what the flush left.
        #[cfg(test)]
        tests::in_flush(tests::InFlush::AfterRemovals);
        drop(running);
        flushed
    }

    /// What the three stores hold at `name`, and one page of the labels below it.
    ///
    /// One load of the policy gives the generation, the walk and both privacy switches, the same
    /// reading a query row takes. With `store_names` off no label below is listed, because a browse
    /// never names a name the caller did not send. With `store_clients` off no tailored answer
    /// names its network, because that network comes from a client's address. The totals count
    /// the span store as well, which holds nothing at one name that a browse can list.
    ///
    /// The name is read in the part of the cache of its route, as a query reads it, and a name at
    /// or below a cut of a zone of this server is routed past the cut, as `route_kind` does. Each
    /// entry names its part: the part of a stub where a stub routes the name, the part of a
    /// forward where one forwards it, and for DS the part of the route of a DS
    /// question, which at the apex of a stub is the route above it. The cut comes from the store of
    /// the walk of the route of the name. The names below and the totals read the shared part and
    /// the part of each stub and of each forward at its trust epoch, and the cuts of
    /// every walk, each owner and each cut name counted once.
    /// With `store_names` off, the apex of the stub and the servers of the cut are left out too,
    /// because they are names the caller did not send.
    pub fn survey(&self, name: &Name<'_>, page: &cached::Page, now: Instant) -> cached::Survey {
        let policy = self.inner.policy.load();
        let settings = &policy.settings;
        let generation = policy.cache_generation;
        let mut counted = cached::BelowNames::new();
        let mut below = settings.privacy.store_names.then_some(&mut counted);
        let stub = policy.stub_of(name, RecordType::A);
        let part = policy.part_of(name, RecordType::A);
        let ds_part = policy.part_of(name, RecordType::DS);
        let parts: Vec<tadoru_core::Partition> = std::iter::once(generation.into())
            .chain(policy.stubs.iter().map(|stub| stub.partition(generation)))
            .chain(policy.forward_parts())
            .collect();
        let shown = cache::Shown::new(&parts);
        let mut answers =
            self.inner
                .cache
                .survey_within(name, &part, &shown, now, below.as_deref_mut());
        // A DS question for the name reads another part where the route of DS differs, as at the
        // apex of a stub. Its entry comes from there, and the DS entry of the part of the name,
        // which no query reads, is left out.
        if ds_part != part {
            answers
                .entries
                .retain(|entry| entry.rtype != RecordType::DS);
            let (ds, ds_denied) = self.inner.cache.entries_within(name, &ds_part, now);
            let mut ds: Vec<cached::Entry> = ds
                .into_iter()
                .filter(|entry| entry.rtype == RecordType::DS)
                .collect();
            // A denial of the whole name that a DS question cached in its part answers DS alone,
            // so it is an entry of type DS, marked with its part, and not `does_not_exist`.
            if let Some(denied) = ds_denied.filter(|_| ds.is_empty()) {
                ds.push(cached::Entry {
                    rtype: RecordType::DS,
                    kind: cached::Kind::NoName { soa: denied.soa },
                    ttl: denied.ttl,
                    stale: denied.stale,
                    validation: denied.validation,
                    stub: ds_part.route.stub().map(|apex| apex.clone().into_owned()),
                    forward: ds_part
                        .route
                        .forward()
                        .map(|suffix| suffix.clone().into_owned()),
                });
            }
            answers.entries.extend(ds);
            answers.entries.sort_by_key(|entry| entry.rtype.value());
        }
        let (mut tailored, tailored_totals) =
            self.inner
                .scoped
                .survey(name, &part, &parts, now, below.as_deref_mut());
        if !settings.privacy.store_clients {
            for answer in &mut tailored {
                answer.network = None;
            }
        }
        // The cut at the name from the store of the walk of its route, and the cuts below from
        // every store. A cut name that several stores hold counts once.
        let route_store = match stub {
            Some(stub) => stub.delegations(),
            None => settings.recurse().map(|walk| &**walk.delegations()),
        };
        let mut delegation = None;
        let mut delegation_totals = cached::CutTotals::default();
        let mut cut_names = std::collections::HashSet::new();
        for store in policy.delegation_stores() {
            let (cut, totals) = store.survey(name, now, below.as_deref_mut());
            if route_store.is_some_and(|route| std::ptr::eq(route, store)) {
                delegation = cut;
            }
            store.each_cut(|apex| {
                cut_names.insert(apex.clone());
            });
            delegation_totals.bytes += totals.bytes;
        }
        delegation_totals.cuts = cut_names.len();
        // A denial above answers this name only where a walk answers the name: the walk from the
        // root, not under a `[[forward]]`, or the walk of its stub. The walk reads the reach up to
        // the first cut it knows (RFC 8020), and so does this. The walk of a stub holds its apex as
        // a cut, so a denial at the apex answers no name below it, as the walk reads it
        // (`resolver::assemble`).
        let walked = match stub {
            Some(_) => route_store,
            None => route_store.filter(|_| policy.forward_for(name).is_none()),
        };
        let denied_by = walked.and_then(|delegations| {
            let denier = answers.denied_by?;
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
        let names = settings.privacy.store_names;
        if !names {
            for entry in &mut answers.entries {
                entry.stub = None;
                entry.forward = None;
            }
        }
        cached::Survey {
            name: name.clone().into_owned(),
            stub: stub.filter(|_| names).map(|stub| stub.apex.clone()),
            forward: part
                .route
                .forward()
                .filter(|_| names)
                .map(|suffix| suffix.clone().into_owned()),
            entries: answers.entries,
            does_not_exist: answers.does_not_exist,
            denied_by: denied_by.filter(|_| names),
            tailored,
            delegation: delegation.map(|mut cut| {
                if !names {
                    cut.servers.clear();
                }
                cut
            }),
            below,
            more,
            names_hidden: !names,
            totals: cached::Totals {
                answers: answers.totals,
                tailored: tailored_totals,
                delegations: delegation_totals,
                spans: self.inner.cache.span_totals_within(&shown),
            },
        }
    }

    /// File a snapshot's names into the answer cache, where it was written under the configuration
    /// running now.
    ///
    /// One load of the policy gives the identity and the generation. The file's identity is compared
    /// byte for byte, and not as a hash, because two configurations that collide would share their
    /// answers. In the recursive mode every denial of a whole name is dropped, because the
    /// store of zone cuts starts empty, and a restored NXDOMAIN would then reach below a cut the
    /// walk no longer knows.
    ///
    /// The file's trust anchors are compared with the running ones in the same way. A file written
    /// before a revocation holds answers the revoked key proved, and the running anchors no longer
    /// trust that key. A change of the anchors that
    /// runs refuses the file as well, because the anchors it ends with are not known yet. A change
    /// that begins after the comparison flushes what the restore filed, and the flush stops the
    /// restore. With validation off, both sides are empty, and the identity already refuses a file
    /// of the other setting.
    ///
    /// The restore stops before the next name where `going` answers false, or where a flush ran
    /// since it began. A name a flush removed then never comes back from the file.
    ///
    /// The bytes of the file go once they are decoded, before the restore fills the cache.
    pub fn restore_cache(
        &self,
        bytes: Vec<u8>,
        mut going: impl FnMut() -> bool,
    ) -> Result<CacheRestore, RestoreProblem> {
        let seen = self.inner.flushes.seen();
        let policy = self.inner.policy.load();
        let read = cache::snapshot::decode(&bytes);
        drop(bytes);
        let mut read = read.map_err(RestoreProblem::Unreadable)?;
        if read.identity != policy.identity().to_bytes() {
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
        if policy.settings.recurse().is_some() {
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
        let forwards = policy.forward_parts();
        let restored = self
            .inner
            .cache
            .restore(read, policy.cache_generation, &forwards, || {
                going() && !self.inner.flushes.since(seen)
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
    /// it checks a generation. A caller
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

    /// This service with the limits of a transfer that a test or the fuzz target `pipeline` sets,
    /// and counts of its own.
    #[cfg(any(test, fuzzing))]
    #[must_use]
    fn with_transfer_limits(mut self, limits: transfer::TransferLimits) -> Self {
        Arc::make_mut(&mut self.inner).transfers = Arc::new(transfer::Transfers::new(limits));
        self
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
    fn built_with(self, settings: Settings) -> Self {
        self.built_as(settings, false)
    }

    /// [`DnsService::built_with`], where `apart` builds the policy under a generation that the
    /// cache gives anew ([`Epochs`]). A build that finds the cache out of epochs is built apart.
    fn built_as(mut self, settings: Settings, apart: bool) -> Self {
        let settings = self.marking(settings);
        let running = self.inner.policy.load();
        // The cache and the names it may keep are shared with the clone, and a fetch under the
        // policy replaced here can still store an answer asked with `store_names` off. So a builder
        // keeps that policy in view as a reload does. Review found a builder between such a fetch
        // and a reload, which let the fetch go unseen.
        let names_epoch = Arc::new(());
        self.inner
            .names
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .replaced(&running, &settings, &names_epoch, Instant::now());
        // A map of sets of its own, as it has a policy of its own: a set read under the zones of
        // the clone is no answer under these. The fields of a clone are copied before the first
        // change, so the clone keeps its own.
        Arc::make_mut(&mut self.inner).flattened =
            Arc::new(flattened::Flattened::at(running.revision));
        let build = |apart: bool| {
            let cache_generation = match apart {
                true => self.inner.cache.next_generation(running.cache_generation),
                false => self.generation_after(&running, &settings),
            };
            let epochs = Epochs::of(&self.inner.cache, apart);
            let forwarder = build_ordinary(
                &settings,
                None,
                (&self.inner.cache, cache_generation),
                &self.inner.flushes,
            );
            let mut policy = Policy {
                revision: running.revision,
                cache_generation,
                // The stubs of the policy in force, so a builder keeps their stores, their chain
                // stores and their trust epochs, as a reload does. Review found a builder
                // restarting each epoch at 0 over the shared cache.
                stubs: build_stub_routes(
                    &settings,
                    Some(&running),
                    forwarder.as_ref(),
                    &self.inner.flushes,
                    &self.inner.learned,
                    &epochs,
                ),
                forwarder,
                // The forwards of the policy in force, as a reload keeps them, so a stub under a
                // validating forward that stays the same keeps its chain store and its epoch.
                // Review found a builder giving each forward a new chain store, which moved the
                // epoch of the stub and left its answers unread.
                by_suffix: build_suffix_forwarders(&settings, Some(&running), &epochs),
                asking: Arc::new(InFlight::new(InFlight::<()>::DEFAULT_LIMIT)),
                names_epoch: Arc::clone(&names_epoch),
                settings: settings.clone(),
            };
            renew_chains(&mut policy, &running, &epochs);
            route_stub_servers(&mut policy);
            (policy, epochs.short())
        };
        let policy = match build(apart) {
            (_, true) => build(true).0,
            (policy, false) => policy,
        };
        let inner = Arc::make_mut(&mut self.inner);
        inner.in_force = Arc::new(ArcSwap::from_pointee(stubs_in_force_of(&policy)));
        // A table of its own, as the policy is: the window and the grouping of these settings, and
        // no count of the service this was cloned from. The holds of the
        // suppression are its own for the same reason: they carry the grouping.
        inner.rates = Arc::new(rate::RateTable::with_shape(
            policy.settings.rate_window,
            policy.settings.rate_prefix,
        ));
        inner.strangers = Arc::new(rate::RateTable::with_shape(
            policy.settings.rate_window,
            policy.settings.rate_prefix,
        ));
        inner.suppressed = Arc::new(rate::Suppressed::grouped(policy.settings.rate_prefix));
        inner.policy = Arc::new(ArcSwap::from_pointee(policy));
        self
    }

    /// The settings in force, as a value a caller can change one field of and put in force with
    /// [`DnsService::reload`], as a transport test does to revise a list.
    pub fn settings(&self) -> Settings {
        self.inner.policy.load().settings.clone()
    }

    /// Whether a line of a resolution that started under `started` may name its question: only
    /// where `store_names` was on as it started and is on in the settings in force as the line is
    /// written. So a reload that turns names off during a resolution keeps them out of its lines,
    /// and one that turns them on names no question that was asked while they were off.
    fn names_at(&self, started: &Policy) -> bool {
        started.settings.privacy.store_names
            && self.inner.policy.load().settings.privacy.store_names
    }

    /// Which generation the settings in force came from.
    pub fn revision(&self) -> u64 {
        self.inner.policy.load().revision
    }

    /// Put a generation's settings in force, without a restart.
    ///
    /// One pointer swap, so a query in flight finishes under the settings it
    /// started with and the next one uses these.
    ///
    /// The latency history is carried over when the upstream list and the alpha
    /// are unchanged. Those two are what the history is measured against: a
    /// changed timeout does not invalidate what has been measured, and throwing
    /// the measurements away would send the next queries to whichever upstream
    /// comes first in the list rather than to the one answering fastest.
    pub fn reload(&self, revision: u64, settings: Settings) {
        self.reload_as(revision, settings, false);
    }

    /// [`DnsService::reload`], where `apart` builds the policy under a generation that the cache
    /// gives anew ([`Epochs`]). A build that finds the cache out of epochs is built apart.
    fn reload_as(&self, revision: u64, settings: Settings, apart: bool) {
        let settings = self.marking(settings);
        let mut names = self
            .inner
            .names
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let running = self.inner.policy.load_full();
        let names_epoch = Arc::new(());
        names.replaced(&running, &settings, &names_epoch, Instant::now());

        // Kept when nothing it was measured against changed. The upstream list and the alpha are
        // two of those. So is the timeout: a sample of an upstream that did not answer is the
        // timeout itself, so raising the timeout leaves averages that were taken against a smaller
        // one, and a silent upstream then looks faster than a healthy one. Found by review. So is
        // the deadline: a suspicion and a rest count only attempts that had their whole timeout,
        // and the deadline decides which ones did.
        let unchanged = running.forwarder.as_ref().filter(|old| {
            old.upstreams == settings.forwarding.upstreams
                && running.settings.forwarding.latency_alpha == settings.forwarding.latency_alpha
                && running.settings.forwarding.resolution.upstream_timeout()
                    == settings.forwarding.resolution.upstream_timeout()
                && running.settings.forwarding.resolution.deadline()
                    == settings.forwarding.resolution.deadline()
        });
        let aggressive = settings
            .dnssec
            .as_ref()
            .is_some_and(|validator| validator.aggressive);
        let dropped = dropped_after(&running.settings, &settings);
        let build = |apart: bool| {
            let cache_generation = match apart {
                true => self.inner.cache.next_generation(running.cache_generation),
                false => self.generation_after(&running, &settings),
            };
            let epochs = Epochs::of(&self.inner.cache, apart);
            let forwarder = build_ordinary(
                &settings,
                unchanged.map(Arc::as_ref),
                (&self.inner.cache, cache_generation),
                &self.inner.flushes,
            );
            // The same rule per suffix, matched by suffix rather than by place in the file.
            let by_suffix = build_suffix_forwarders(&settings, Some(&running), &epochs);
            let stubs = build_stub_routes(
                &settings,
                Some(&running),
                forwarder.as_ref(),
                &self.inner.flushes,
                &self.inner.learned,
                &epochs,
            );
            let mut policy = Policy {
                revision,
                settings: settings.clone(),
                forwarder,
                by_suffix,
                stubs,
                cache_generation,
                // One map per policy. Carrying it while the upstream list was
                // unchanged looked like a saving and let a query under new timeouts
                // wait on a leader running the old ones, so the answer it got was
                // fetched under a policy it never saw. Found by review. The cost is
                // that a reload stops the questions in flight being shared with the
                // ones that arrive next, which lasts as long as those questions do.
                asking: Arc::new(InFlight::new(InFlight::<()>::DEFAULT_LIMIT)),
                names_epoch: Arc::clone(&names_epoch),
            };
            renew_chains(&mut policy, &running, &epochs);
            route_stub_servers(&mut policy);
            (policy, epochs.short())
        };
        let policy = match build(apart) {
            (_, true) => build(true).0,
            (policy, false) => policy,
        };
        let cache_generation = policy.cache_generation;
        let window = policy.settings.rate_window;
        let grouping = policy.settings.rate_prefix;
        let limits = policy.settings.rates.clone();
        // The flattened sets take the revision before any query reads it, so no query under the
        // new policy meets a set that its rebinding check forbids, that answers for other targets,
        // or whose chain the new policy refuses, and no lookup under the old one writes a set after
        // this.
        self.inner
            .flattened
            .hand_over(revision, &dropped, |owner, set| {
                policy.keeps_set(owner, set)
            });
        // The window, the grouping and its regroup, the grouping of the suppression and the policy
        // go in force under one write guard of the table, in that order, so a query that loads this
        // policy reads this window and this grouping. The table of strangers takes the same shape
        // inside that guard, so a query that loads this policy reads this shape in both tables. The
        // order of the two guards is always `rates`, then `strangers`.
        self.inner
            .rates
            .set_shape_and(window, grouping, &limits, &self.inner.suppressed, || {
                self.inner
                    .strangers
                    .set_shape_beside(window, grouping, &limits);
                self.put_in_force(policy)
            });
        // Spans answer names they are not stored under, so no lookup under the new generation
        // reaches the old zones, and the store drops them now rather than at eviction. A proof in
        // flight under the old generation can still write one zone after this. It is never read,
        // and the bound of the store removes it.
        if cache_generation != running.cache_generation {
            self.inner.cache.retire_spans(cache_generation);
        }
        // `aggressive_nsec` moves no generation, so turning it off empties the store here. A proof
        // in flight can still write one zone after this, and nothing reads it while the setting is
        // off. A later reload that turns it on reads such a zone as it reads any other.
        if !aggressive {
            self.inner.cache.clear_spans();
        }
    }

    /// Put a new set of zones and a designation in force, and keep the rest of the policy that
    /// runs: the revision, the forwarders, the questions in flight, the cache generation and the
    /// token of its names. The flattened sets keep their revision, so none is dropped.
    ///
    /// For the publish of a dynamic update, which changes the records of a zone and makes no
    /// revision. An answer from a zone of this server never enters the cache, which takes
    /// what a resolution brings back alone. The decisions that the check of rebinding made from the
    /// zones are read again as each answer from outside leaves ([`DnsService::guarded`]), so an
    /// answer from the cache or from a question in flight meets the zones in force, and nothing is
    /// flushed. An update also adds and removes no ANAME owner, so the flattening task has nothing
    /// to take over.
    ///
    /// One exception: an update that adds or removes a cut can change the kind of route above a
    /// validating forward or stub ([`Policy::routes_above`]). That route then gets a new chain
    /// store at the next trust epoch, as a reload gives it.
    ///
    /// One pointer swap, as [`DnsService::reload`] is, so a query in flight finishes under the
    /// zones it started with. It takes no lock and blocks on nothing. It allocates one policy, and
    /// the ordinary route and the stubs where the generation moves, so the binary can call it
    /// while it holds its own locks. The caller keeps it in series with
    /// `reload`: a `reload` that ran between the load and the store here would be lost. The binary
    /// runs both under `Live::hold()`.
    pub fn reload_zones(
        &self,
        zones: Arc<zone::Zones>,
        designation: Option<designation::Designation>,
    ) {
        let running = self.inner.policy.load();
        let mut policy = Policy {
            revision: running.revision,
            settings: Settings {
                zones,
                designation,
                ..running.settings.clone()
            },
            forwarder: running.forwarder.clone(),
            by_suffix: running.by_suffix.clone(),
            stubs: running.stubs.clone(),
            cache_generation: running.cache_generation,
            asking: Arc::clone(&running.asking),
            names_epoch: Arc::clone(&running.names_epoch),
        };
        // An update can add or remove a cut above a validating forward or stub, which sends the DS
        // question at its name to another kind of route. The route then gets a new chain store at
        // the next trust epoch, as a reload gives it, and the rest of the cache stays.
        let epochs = Epochs::of(&self.inner.cache, false);
        let renewed = renew_chains(&mut policy, &running, &epochs);
        if epochs.short() {
            // The cache gave its last epoch: a reload of the same settings builds the routes under
            // a generation that the cache gives anew, and takes the lock of the names as a reload
            // does, once in the life of a cache.
            let (revision, settings) = (running.revision, policy.settings.clone());
            drop(running);
            return self.reload_as(revision, settings, true);
        }
        let moved = policy.stubs.iter().any(|stub| {
            running
                .stubs
                .iter()
                .find(|held| held.apex == stub.apex)
                .is_none_or(|held| held.epoch != stub.epoch)
        });
        if moved || renewed || policy.cache_generation != running.cache_generation {
            policy.asking = Arc::new(InFlight::new(InFlight::<()>::DEFAULT_LIMIT));
        }
        // The addresses that a zone holds for a server of a stub are read again from the zones
        // in force. The walks keep their fence of private names: a publish carries the zones of
        // the revision with the same ones on, and only a revision turns a zone on or off.
        route_stub_servers(&mut policy);
        // An update can add a cut or an alias that makes the chain of a set one that the new
        // zones refuse, so each set is judged again before a query reads them.
        self.inner
            .flattened
            .judge_again(|owner, set| policy.keeps_set(owner, set));
        self.put_in_force(policy);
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
    ///
    /// The policy is built again under a generation that the new cache gives, so the parts of the
    /// cache that the service reads are new to it. The generation and the trust epochs of the
    /// service came from another cache, and a second service built apart and given the same cache
    /// could hold the same ones under other chains of trust. Review found the two reading each
    /// other's answers.
    #[must_use]
    pub fn with_cache(mut self, cache: Arc<Cache>) -> Self {
        Arc::make_mut(&mut self.inner).cache = cache;
        let settings = self.settings();
        self.built_as(settings, true)
    }

    /// How long a query with stale data behind it waits for a refresh, 1.8 seconds as RFC 8767
    /// section 5 suggests.
    pub const DEFAULT_STALE_WAIT: Duration = Duration::from_millis(1_800);

    /// How long a failed refresh with stale data behind it is remembered.
    pub const DEFAULT_STALE_RESET_TTL: Ttl = match Ttl::new(30) {
        Some(ttl) => ttl,
        None => Ttl::ZERO,
    };

    /// The largest answer over UDP, and the size that each answer offers: `edns_answer_payload`.
    /// A fuzz target gives `u16::MAX`, so the cap of its input alone decides, as the cap of the
    /// listener did before the setting.
    #[must_use]
    pub fn with_answer_payload(self, bytes: u16) -> Self {
        let mut settings = self.settings();
        settings.edns_answer_payload = bytes;
        self.built_with(settings)
    }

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
    /// database on this thread, so the query path pays a channel send.
    /// Without one, the server answers and records nothing,
    /// which is what a broken telemetry database leaves it doing.
    #[must_use]
    pub fn with_query_log(mut self, log: query_log::QueryLog) -> Self {
        Arc::make_mut(&mut self.inner).queries = Some(log);
        self
    }

    /// Answer one query.
    ///
    /// Writes the response into `out` and returns [`Response::Answered`], or
    /// writes nothing and returns [`Response::Drop`].
    ///
    /// A zone transfer is never answered here: every transfer through this entry point is
    /// refused, whatever its transport. A stream transport
    /// calls [`DnsService::handle_stream`]. An IXFR over UDP, behind the gate
    /// [`Settings::ixfr`], gets the SOA of its zone here, which is one answer and no transfer.
    pub async fn handle(&self, query: &[u8], ctx: QueryContext, out: &mut Vec<u8>) -> Response {
        match self.answer(query, ctx, out, Entry::Single).await {
            Streamed::Once(response) => response,
            // Never reached: the transport check of a transfer refuses every one that comes through
            // this entry point. Dropping it gives its places back.
            Streamed::Transfer(transfer) => {
                drop(transfer);
                out.clear();
                Response::Drop
            }
        }
    }

    /// Answer one query of a stream transport: one message, as [`DnsService::handle`] answers it,
    /// or a zone transfer, whose messages the transport writes in order. A query that is
    /// no transfer gets exactly the answer of `handle`.
    pub async fn handle_stream(
        &self,
        query: &[u8],
        ctx: QueryContext,
        out: &mut Vec<u8>,
    ) -> Streamed {
        self.answer(query, ctx, out, Entry::Stream).await
    }

    /// The body of both entry points.
    async fn answer(
        &self,
        query: &[u8],
        mut ctx: QueryContext,
        out: &mut Vec<u8>,
        entry: Entry,
    ) -> Streamed {
        // The rate limit, before the bytes are parsed, so a flood of malformed packets costs a
        // client its budget exactly as a flood of queries does. The address comes from the socket,
        // so nothing has to be read first. A client outside the access list is not counted here: it
        // gets REFUSED, which is a decision about each name rather than about the client. What a
        // zone answers it over UDP is counted below, once the answer is known, in a table of its
        // own.
        //
        // The policy is read here, once, for the whole of this query. A second read could land on
        // the other side of a generation change, and the answer would then be built from two
        // configurations. The rate check reading one and the rest another was
        // that bug. Found by review.
        let policy = self.inner.policy.load_full();

        // The size of an answer over UDP, and the size that its OPT record offers: the setting of
        // the policy that answers, under the cap of the listener, once and before anything reads
        // the field. So the answer, the refusal of a rate limit, an UPDATE and a zone transfer all
        // get it, and a revision applies it to the next query with no new socket.
        ctx.max_udp_payload = ctx.max_udp_payload.min(policy.settings.edns_answer_payload);

        // The claims and the gate, under the policy captured above ([`admit_under`]). The
        // deadline starts before the parse, which the parse spends from it. It is fixed before
        // `decide` runs too, so the time `decide` spends leaves the resolution less of the budget
        // rather than adding to it. Found by review.
        let Some(deadline) = admit_under(&ctx, &policy.settings) else {
            return Streamed::Once(Response::Close);
        };

        if let Some(response) = self.limited(query, &ctx, &policy, out) {
            // A query that the rate limit stops writes no row of the query log, and a dynamic
            // update is no exception: the limit answers before anything reads what the message
            // is. The log keeps the questions and the updates that the server read, and the
            // `dns_rate_limited_total` counter counts the rest. Review asked to keep it so.
            //
            // An answer that ends the connection ends its admission too.
            if let (Response::AnsweredThenClose, Some(gate)) = (response, &ctx.gate) {
                gate.close();
            }
            return Streamed::Once(response);
        }

        // An update goes its own way before the parse, which refuses the records of a deletion.
        if update::is_update(query) {
            let sender = ctx.client_ip();
            let zones = &policy.settings.zones;
            let query_from = policy.settings.zone_query_from.as_slice();
            // Whether the command applier counts the update, which it does where the deadline
            // passed while it held the request (`update::Pending`).
            let mut counted_later = false;
            let (read, verdict) = match dns_proto::Update::parse(query) {
                Ok(read) => {
                    self.inner
                        .meters
                        .now()
                        .count_query(ctx.transport, Opcode::UPDATE);
                    let mut verdict =
                        update::judge(zones, query_from, &read, sender, ctx.transport);
                    // An OPT record of a version this server does not speak is BADVERS, which
                    // `update::write` answers. It never reaches the command applier. Review found
                    // it queued.
                    let unspoken = read
                        .edns()
                        .is_some_and(|edns| edns.version > Edns::SUPPORTED_VERSION);
                    if let (update::Verdict::Allowed, Some(updates), false) =
                        (verdict, &self.inner.updates, unspoken)
                        && let Some(zone) =
                            zones.covering_in(&read.zone().name, zone::Origin::Operator)
                    {
                        let request = read.clone().into_owned();
                        // The row and the count for the case where this future drops while it
                        // waits, and the update still applies (`update::Pending`).
                        let pending = update::Pending::new(
                            self.inner.queries.clone(),
                            &read,
                            &ctx,
                            &policy.settings,
                        );
                        let asked = updates
                            .ask(
                                zone.id().clone(),
                                request,
                                sender,
                                ctx.transport,
                                deadline,
                                Some(pending),
                            )
                            .await;
                        verdict = update::Verdict::Applied(asked.answer);
                        counted_later = asked.counted_later;
                    }
                    (Some(read), verdict)
                }
                Err(error) => {
                    self.inner.meters.now().count_malformed(ctx.transport);
                    (
                        None,
                        update::unread(zones, query_from, query, &error, sender),
                    )
                }
            };
            let rcode = update::write(
                query,
                read.as_ref(),
                verdict,
                &ctx,
                out,
                &self.inner.meters.now(),
            );
            // A row for each update, an update that did not read included, as the query log
            // keeps one for each question.
            if let Some(log) = &self.inner.queries {
                log.record(update::row(read.as_ref(), out, &ctx, &policy.settings));
            }
            // Every update, one that did not read included, by what the server did with it.
            if !counted_later {
                counter!(
                    telemetry::UPDATES,
                    "result" => update::result_of(verdict, rcode).label(),
                )
                .increment(1);
            }
            {
                let meters = self.inner.meters.now();
                meters.count_response(ctx.transport, rcode);
                meters.record_duration(ctx.transport, ctx.received_at.elapsed());
            }
            return Streamed::Once(Response::Answered);
        }

        // Decode. A packet we cannot read gets no reply at all.
        let Ok(request) = Message::parse(query) else {
            self.inner.meters.now().count_malformed(ctx.transport);
            return Streamed::Once(Response::Drop);
        };

        // A response is not a question. Answering one starts a loop between two
        // servers, so drop it.
        if request.flags.kind() == MessageKind::Response {
            self.inner.meters.now().count_malformed(ctx.transport);
            return Streamed::Once(Response::Drop);
        }

        self.inner
            .meters
            .now()
            .count_query(ctx.transport, request.flags.opcode());

        let budget = self.budget(&request, &ctx);

        // The compiled lists, read once for the whole of this query, for the same reason as the
        // policy above. Both blocking tests read them, and a read each would let a refresh land
        // between the two: the old content blocks only the target, the new content blocks only
        // the question, and the query in the middle is answered by neither. An `Arc` rather than
        // a guard, because the second test runs after an await. Found by
        // review.
        let held = self.inner.sources.load_full();

        // Whether this server does work on this client's behalf, read once for the whole query
        // from the same snapshot as everything else. It decides two
        // things: whether a query that needs the cache or an upstream is answered at all, and
        // whether the answer says recursion is available.
        let recursion = policy
            .settings
            .recursion_for(ctx.transport)
            .allows(ctx.client_ip());

        // Who asked, once for the whole query. Both the policy below and the row further down
        // need it, and it used to be resolved inside the row: a group decides what a query is
        // answered, so the lookup belongs ahead of the decision rather than inside the log.
        // The id never leaves this query, because a later revision
        // numbers the table again.
        //
        // A client subnet option from a trusted sender names the client behind that sender, so it
        // picks the client here, before the group.
        //
        // The client a trusted proxy named is the sender of the option as well, because the proxy
        // forwards that client's request.
        let subnet = inbound_subnet(&request, ctx.client_ip(), &policy.settings.subnets);
        let mut delegated = tadoru_core::Delegated::default();
        if let Some(address) = ctx.claimed_address() {
            delegated = delegated.with_client_address(address);
        }
        // The option cleared every bit past its source when it was read, so its network is
        // always one `IpNet` takes.
        if let Subnet::Honoured(option) = subnet
            && let Some(net) = dns_proto::IpNet::new(option.address(), option.source())
        {
            delegated = delegated.with_client_subnet(net);
        }
        let identity =
            tadoru_core::Identity::from_observed(ctx.observed()).with_delegated(delegated);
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
            origin: Origin::Client {
                address: ctx.client_ip(),
                transport: ctx.transport,
            },
            subnet,
            held: &held,
        };
        // A zone transfer is decided apart from every question about a name, in the place of the
        // checks of `decide` that it shares.
        let transferring = transfer::asks_transfer(&request);
        let decided = match transferring {
            true => match self.decide_transfer(&request, &ctx, &policy, entry) {
                transfer::Decision::Answer(answer) => {
                    (Some(*answer), query_log::PolicyState::Applied)
                }
                transfer::Decision::Transfer(transfer) => {
                    return Streamed::Transfer(
                        self.admitted(transfer, &request, &ctx, &policy, asker),
                    );
                }
            },
            false => self.decide(&request, &ctx, &policy, asker, &held, recursion),
        };
        let (answer, applied) = match decided {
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
                        if !policy.settings.rates.bypasses(ctx.client_ip()) {
                            self.inner.suppressed.hold(
                                ctx.client_ip(),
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
                // at all: a bypassed client and a group that tests nothing are past both tests.
                // `recursion` is the other half of the condition. A client this server does
                // not resolve for is answered from a local zone without the question going
                // through the lists, and the row still reads `applied` because no rule was
                // skipped for them. Reading the value alone ran this test for such a client,
                // and with the switch off as well. Found by review.
                // The answer the cache holds for a client with CD set, in place of the SERVFAIL
                // everybody else reads. Before the test below, so the names inside it are tested
                // as the names of any other answer are.
                let answer = with_held(answer, Asked::of(&request));
                let answer = match applied {
                    query_log::PolicyState::Applied if recursion => {
                        let option = request.edns.is_some();
                        let question = &request.questions[0];
                        let answer =
                            without_blocked_additionals(answer, asker.group, &policy, &held);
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
            return Streamed::Once(limited_response(query, &ctx, out));
        }

        // A client this server does not resolve for is counted on what it is answered, over plain
        // UDP, where a forged source makes the answer a reflection. It reads the zones alone, so in
        // practice this is an answer of a zone. An answer with no record and no extended code is
        // about the size of its query and goes uncounted here: it is counted below, once written,
        // where it came out longer than the query. A REFUSED that carries the aliases of a chase
        // counts. Past the bar the client gets an empty answer with TC set and the code of the
        // answer it replaces, so a real client asks again over TCP, and no row, as for every query
        // that a limit stops.
        let stranger = !recursion && ctx.transport.is_datagram();
        let (slip_rcode, slip_authoritative) = (answer.rcode, answer.authoritative);
        let carries_nothing = answer.carries_nothing(request.edns.is_some());
        if stranger
            && !carries_nothing
            && let Err(over) =
                self.charge_stranger(ctx.client_ip(), &policy.settings.rates, Instant::now())
        {
            note_truncated(over);
            return Streamed::Once(truncated_reply(
                query,
                &request,
                (slip_rcode, slip_authoritative),
                &ctx,
                out,
            ));
        }

        // What the row needs from the answer, taken before the answer's records are
        // moved into the response.
        let (source, upstream) = (answer.source, answer.upstream.clone());
        let blocked = answer.blocked.clone();
        // The path of the resolution, behind its `Arc`, so a waiter of a coalesced answer costs a
        // count here as well.
        let path = answer.path.clone();

        // One line and one count per answer judged, before the writer takes what this client may
        // not read.
        // The state of an answer somebody else gave. `Unchecked` where no route validated it,
        // which is a server with the switch off. An answer this server wrote itself was judged by
        // nobody, so it has no state at all.
        let validation = match answer.source {
            Source::Local | Source::Blocked => None,
            _ => Some(
                answer
                    .verdict
                    .as_ref()
                    .map_or(tadoru_core::Validation::Unchecked, |verdict| {
                        verdict.validation
                    }),
            ),
        };
        if let Some(state) = validation {
            self.inner.meters.now().count_validation(state);
            if let tadoru_core::Validation::Bogus(fault) = state {
                counter!(telemetry::DNSSEC_BOGUS, "fault" => fault.word()).increment(1);
                match policy.settings.privacy.store_names {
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
        // What the answer's state lets this client read, by its own DO, CD and AD bits.
        let (mut answer, authentic) = written(
            answer,
            request.questions.first(),
            Asked::of(&request),
            &policy,
        );
        // ANY over plain UDP keeps one set of the name, from every source, and the transports that
        // prove the address keep every set. After `written`, so the trim reads what this client may
        // read, and the AD bit, judged on the whole, still holds for a part of it.
        if ctx.transport.is_datagram()
            && let Some(question) = request.questions.first()
        {
            one_set_of_any(&mut answer, question, dnssec_ok(&request));
        }
        let soa_line = answer.soa_line.take();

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
        response.additionals = answer.additionals;
        response.set_required_additionals(answer.required);
        response.flags = response
            .flags
            .with_authoritative(answer.authoritative)
            .with_truncated(answer.truncated)
            .with_authentic_data(authentic)
            // We offer recursion when a forwarder is configured and this client is one we
            // resolve for. Saying so is what tells a client it can ask us for names we do not
            // own, so a client outside the list reads a clear bit rather than an offer this
            // server refuses a moment later.
            // An answer to a transfer is never recursive, so RA is 0 there whoever asks
            // (RFC 5936 section 2.2.1).
            .with_recursion_available(policy.offers_recursion() && recursion && !transferring);

        // Finalize. A message we cannot serialize is a bug on our side, so the
        // client gets SERVFAIL rather than silence.
        let mut replaced = false;
        // The codes the client received, for the counter and for the row. The failure path
        // below leaves it empty, because the failure carries no code.
        let mut sent = Vec::new();
        let outcome = match write_answer(&response, &request, ctx.transport, out, budget) {
            Ok(written) => {
                if written.truncated {
                    counter!(telemetry::TRUNCATED).increment(1);
                }
                // An SOA that did not fit the client went as TC with no record.
                if let Some(line) = soa_line.filter(|_| !written.truncated) {
                    line.log();
                }
                sent = codes_received(
                    &answer.extended,
                    response.edns.is_some(),
                    written.extended_errors,
                );
                let meters = self.inner.meters.now();
                for code in &sent {
                    meters.count_extended(*code);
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
                match write_answer(&response, &request, ctx.transport, out, budget) {
                    Ok(_) => Response::Answered,
                    Err(_) => {
                        out.clear();
                        Response::Drop
                    }
                }
            }
        };

        // An answer with nothing in it that still came out longer than its query, as a question
        // that points into the header does, is counted after all, and past the bar it goes the way
        // of every slip.
        if stranger
            && carries_nothing
            && outcome == Response::Answered
            && out.len() > query.len()
            && let Err(over) =
                self.charge_stranger(ctx.client_ip(), &policy.settings.rates, Instant::now())
        {
            note_truncated(over);
            return Streamed::Once(truncated_reply(
                query,
                &request,
                (slip_rcode, slip_authoritative),
                &ctx,
                out,
            ));
        }

        if outcome == Response::Answered {
            self.inner
                .meters
                .now()
                .count_response(ctx.transport, response.rcode());
        }

        // Measured from the moment the transport received the datagram, so the
        // number covers everything the client waited for, not only our own work.
        let waited = ctx.received_at.elapsed();
        self.inner
            .meters
            .now()
            .record_duration(ctx.transport, waited);

        // The row, after the answer is written and before this returns. Every
        // answered query becomes one, and a query this server would not answer at
        // all does not: there is no client waiting to account for.
        if outcome == Response::Answered
            && let Some(log) = &self.inner.queries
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
                    // The failure is this server's, and no resolution answered it.
                    path: None,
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
                    path,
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

        Streamed::Once(outcome)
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
    /// name a zone holds is answered from that zone rather than asked for outside.
    /// A client outside the access list
    /// reaches the zone lookup alone, with no blocking test between.
    fn decide<'a>(
        &self,
        request: &Message<'a>,
        ctx: &QueryContext,
        policy: &Arc<Policy>,
        asker: Asker<'_>,
        held: &blocklist::Sources,
        recursion: bool,
    ) -> (Option<Answer<'a>>, query_log::PolicyState) {
        if let Some(refusal) = edns_refusal(request) {
            return (Some(refusal), query_log::PolicyState::Applied);
        }

        // Exactly one question. Every major server refuses anything else,
        // because the response format cannot express two answers cleanly.
        if request.questions.len() != 1 {
            return (
                Some(Answer::code(Rcode::FORMERR)),
                query_log::PolicyState::Applied,
            );
        }
        if request.flags.opcode() != Opcode::QUERY {
            return (
                Some(Answer::code(Rcode::NOTIMP)),
                query_log::PolicyState::Applied,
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
                query_log::PolicyState::Applied,
            );
        }

        // A transfer never reaches here: `answer` sends every AXFR and IXFR question that passed
        // the checks above to `DnsService::decide_transfer`, ahead of the recursion list, the
        // blocking test and the zones, because a transfer is not a question about a name.
        // The refusal stays, so a path that skips that branch
        // fails closed.
        if matches!(question.qtype, RecordType::AXFR | RecordType::IXFR) {
            return (
                Some(Answer::code(Rcode::REFUSED)),
                query_log::PolicyState::Applied,
            );
        }

        // The recursion access list, ahead of everything that answers a name.
        // A client this server does not resolve for gets one
        // answer, REFUSED, for every name no local zone covers. A local zone is the exception,
        // because this server holds that data and refusing it protects nothing, unless the
        // `query_from` of the zone leaves the client out (`answer_in_zone`).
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
        // A client outside the list reads the zone, where `query_from` holds it, and nothing else.
        // The second review found the hole the first fix left: a name a zone covers passed this
        // gate and then met the blocking test, so an operator whose zone covers a blocked name, the
        // canary name or a
        // Private Relay name handed a stranger a synthesized answer, and the `block_report` TXT
        // one is larger than the query. Filtering is what this server does for its own clients,
        // and a stranger is not one, so the exception is the zone's own data alone.
        //
        // The zone lookup runs for a client outside the list only, so an ordinary query pays
        // nothing for this. `Policy::Applied` is the row for both, the same as the protocol
        // refusals above: no rule of the blocking policy was skipped for this client, and
        // `manual/server/query-log.md` says what `applied` covers.
        //
        // A suffix forward is on the asking side of this gate, not the zone side. A forward for a
        // reverse name beats the zone this build serves, so the query leaves the machine, and
        // asking a router on a stranger's behalf is work done for them.
        // `Policy::route` is the one place that order is written.
        if !recursion {
            if policy.route(question, dnssec_ok(request)).asks_elsewhere() {
                counter!(
                    telemetry::REFUSED,
                    "reason" => telemetry::REFUSED_RECURSION,
                )
                .increment(1);
                // Code 18 names the reason: this server recurses, and not for this client. The fix
                // is `allow_recursion`, on the operator's side.
                //
                // Over UDP the refusal goes without it. A bare refusal to a stranger is not
                // counted, and the source of a datagram can be forged, so a refusal larger than its
                // query makes this server an amplifier (RFC 5358). A connection proved the address,
                // so the code costs nothing there. Found by review.
                let refused = Answer::code(Rcode::REFUSED);
                let refused = match ctx.transport.is_datagram() {
                    true => refused,
                    false => refused.with_extended(InfoCode::PROHIBITED),
                };
                return (Some(refused), query_log::PolicyState::Applied);
            }
            // `Applied` because no rule of the blocking policy was skipped for this client:
            // the policy does not apply to them at all, which `manual/server/query-log.md` says this
            // value covers. What must not happen is the answer-side test running for them, and
            // the caller holds that rather than this value: it runs the test only where this
            // server resolves for the client, which is where the lists read the question.
            // Found by review, twice over: the first fix returned `Disabled` here, which
            // contradicted the manual and still ran the test while blocking was on.
            return (None, query_log::PolicyState::Applied);
        }

        // Every name under `resolver.arpa` takes one branch, and it always answers: the encrypted
        // endpoints of this node, or the NODATA of the built-in zone. It sits after the recursion
        // gate above and the rate limits of `handle`, and before the setting `enabled`, the switch,
        // the bypass subnets and the lists below, so no blocklist entry changes the answer.
        // A client outside
        // the recursion list never reaches here: the gate above sends it to the zone.
        if zone::under_resolver_arpa(&question.name) {
            // The row says what the blocking test of the TargetName met, as for any other
            // question: the setting and the switch, the bypass subnets and the group come before
            // the lists.
            let standing = if self.blocking_off(&policy.settings.blocking) {
                query_log::PolicyState::Disabled
            } else if policy
                .settings
                .blocking
                .bypass
                .iter()
                .any(|net| net.contains(ctx.client_ip()))
            {
                query_log::PolicyState::Bypassed
            } else if !asker.group.blocking {
                query_log::PolicyState::GroupOff
            } else {
                query_log::PolicyState::Applied
            };
            return (
                self.designated(question, ctx, policy, asker.group, held),
                standing,
            );
        }

        // The setting and the switch, ahead of bypass and the lists: an operator who turned
        // blocking off means off for everybody, not off for everybody the file does not already
        // name.
        if self.blocking_off(&policy.settings.blocking) {
            return (None, query_log::PolicyState::Disabled);
        }

        // The blocking test, after the checks above and before the cache below. Two things
        // follow from that place. A blocked name never reaches an
        // upstream, which is the privacy half of blocking: with the test after the cache, the
        // first query for every blocked name still tells a stranger's resolver what somebody's
        // television asks for. And the cache stays policy-neutral, because a
        // blocking decision is neither stored nor part of a key.
        //
        // A dynamic update or a two-question message never reaches here, because the checks
        // above answer those. A blocked answer to one of them is a protocol error dressed as
        // policy.
        self.blocked(
            question,
            ctx.client_ip(),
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
    /// name that goes there.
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
            // This server holds no data of a stub zone, so a client that asks for no recursion
            // gets REFUSED, with code 20, rather than an answer of the cache. A stub at or below a
            // cut of a zone never arrives here: the zone answers the cut first.
            Route::Stub(stub) => {
                if !request.flags.recursion_desired() {
                    return Answer::code(Rcode::REFUSED).with_extended(InfoCode::NOT_AUTHORITATIVE);
                }
                let stub = stub.clone();
                self.ask_stub(request, policy, &stub, &deciding).await
            }
            Route::Upstream => self.ask_elsewhere(request, policy, None, &deciding).await,
        }
    }

    /// The answer of the walk of `stub`, or SERVFAIL with code 22 where the stub has no servers to
    /// start at.
    async fn ask_stub<'a>(
        &self,
        request: &Message<'a>,
        policy: &Arc<Policy>,
        stub: &StubRoute,
        deciding: &Deciding<'_>,
    ) -> Answer<'a> {
        let Some(forwarder) = &stub.forwarder else {
            return Answer::code(Rcode::SERVFAIL).with_extended(InfoCode::NO_REACHABLE_AUTHORITY);
        };
        // A stub that validates holds the failure of its chase across routes, as the chase that
        // `ask_elsewhere` starts does. The count of flushes is read before the
        // walk. A stub that validates nothing answers as before.
        let seen = self.inner.flushes.seen();
        let question = Question::clone(&request.questions[0]).into_owned();
        let holds = forwarder.validator.is_some();
        let subnet = outbound_subnet(deciding.subnet, deciding.client(), &policy.settings.subnets);
        if holds && let Some(held) = self.held_chase(forwarder, &question, policy, subnet) {
            return held;
        }
        let answer = self
            .ask_elsewhere(request, policy, Some(Arc::clone(forwarder)), deciding)
            .await;
        // The walk's own failure is in the part of the stub already, and only a failure past it
        // is the chase's to hold.
        let walked_failed = answer.failed;
        // The walk of a stub stops at an alias that leaves the stub, with the chain so far. The
        // target takes the route of its own name, as the target of an alias of a zone does, so the
        // store and the servers of the stub never meet a name outside it.
        let name = request.questions[0].name.clone().into_owned();
        let state = ChaseState::starting_at(&name);
        let chased = self
            .continue_chain(
                request,
                None,
                answer,
                name,
                RouteKind::Stub(stub.apex.clone()),
                state,
                policy,
                *deciding,
            )
            .await;
        if holds && !walked_failed {
            self.hold_failed_chase(forwarder, &question, policy, &chased, seen, subnet);
        }
        chased
    }

    /// Read the chain of `segment`, the answer of the route `answering` for `from`, and go on where
    /// it crosses into another route: a name outside the stub that answered, or a name of a stub
    /// that did not. The records from there on are what the wrong route said, so they are cut, and
    /// the chase asks the route of that name. Each step counts in `state`, so a loop or a chain
    /// past the bound answers SERVFAIL before any data at its end is taken. `prefix` holds the
    /// aliases of the routes before, and the answer is `segment` behind them. Review found the
    /// chase going on only where the target was a stub.
    #[allow(clippy::too_many_arguments)]
    async fn continue_chain<'a>(
        &self,
        request: &Message<'a>,
        prefix: Option<Answer<'a>>,
        segment: Answer<'a>,
        from: Name<'static>,
        answering: RouteKind,
        mut state: ChaseState,
        policy: &Arc<Policy>,
        deciding: Deciding<'_>,
    ) -> Answer<'a> {
        let question = &request.questions[0];
        let crosses =
            |next: &Name<'_>| policy.crosses(next, question.qtype, dnssec_ok(request), &answering);
        let follows = !matches!(question.qtype, RecordType::CNAME | RecordType::ANY);
        // The answer that a client with CD set reads is held to the same rules: its chain stops at
        // the first name of another route, and it is dropped where its chain loops or passes the
        // bound. Review found it read whole.
        let segment = Answer {
            held: match follows {
                true => segment
                    .held
                    .and_then(|held| {
                        held_within(*held, &from, question.qclass, state.clone(), crosses)
                    })
                    .map(Box::new),
                false => segment.held,
            },
            ..segment
        };
        let mut name = from;
        let mut used: Vec<usize> = Vec::new();
        // A denial is read as an answer is: its aliases lead to the name that the route denied,
        // which can be a name of another route. Review found it joined uncut.
        let ends =
            matches!(segment.rcode, Rcode::NOERROR | Rcode::NXDOMAIN) && !segment.failed && follows;
        while ends && let Some((next, at)) = alias_step(&segment.records, &name, question.qclass) {
            if !state.step(&next) {
                return chain_failure();
            }
            used.extend(at);
            if crosses(&next) {
                let kept = kept_before(&segment.records, &used);
                let source = segment.source;
                // The verdict of each route so far, so the part of this route counts.
                let aliased = match prefix {
                    // The path of each route so far, so a chain across three routes shows all of
                    // them.
                    Some(prefix) => Answer {
                        upstream: joined_upstream(&prefix, &segment),
                        verdict: joined_verdict(prefix.verdict.clone(), segment.verdict.clone()),
                        path: joined_path(prefix.path.as_deref(), segment.path.as_deref()),
                        records: prefix.records.into_iter().chain(kept).collect(),
                        source,
                        held: None,
                        ..prefix
                    },
                    None => Answer {
                        records: kept,
                        held: None,
                        exit: None,
                        ..segment
                    },
                };
                return self
                    .follow_target(request, aliased, next, state, policy, deciding)
                    .await;
            }
            name = next;
        }
        match prefix {
            Some(prefix) => joined_chain(prefix, segment),
            None => segment,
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
        let name = request.questions[0].name.clone();
        let state = ChaseState::starting_at(&name);
        self.answer_in_zone_from(
            request,
            zone,
            name,
            Vec::new(),
            state,
            true,
            policy,
            deciding,
            recursion,
        )
        .await
    }

    /// The answer of `zone` for `name`, with `answer` in front of it: the aliases that led there.
    /// [`DnsService::answer_in_zone`] starts at the name of the question, with no alias, and the
    /// chase out of a stub starts at the target of its last alias.
    #[allow(clippy::too_many_arguments)]
    async fn answer_in_zone_from<'a, 'z>(
        &self,
        request: &Message<'a>,
        zone: &'z zone::Zone,
        mut name: Name<'a>,
        mut answer: Vec<Record<'a>>,
        mut state: ChaseState,
        authoritative: bool,
        policy: &'z Arc<Policy>,
        deciding: Deciding<'_>,
        recursion: bool,
    ) -> Answer<'a> {
        let question = &request.questions[0];
        // The answer being built: each alias of the chain, and then the records the last name
        // holds. Empty for the answers with no alias in them, which are most of them.
        // The zone that holds the name being looked up, which moves when an alias crosses into
        // another local zone.
        let mut holder = zone;
        // One turn per link of the longest chain a revision can hold, plus the turn that finds
        // the data at the end of it. `config` refuses a longer chain and a loop while it checks
        // the revision, so the loop below cannot run out inside a published snapshot. It is
        // bounded anyway, because a query path with an unbounded walk in it is one bad
        // validation away from a hang.
        for _ in 0..=zone::MAX_CHAIN {
            // `query_from`: a zone an operator wrote
            // answers only the clients of its networks. The zones this build serves itself answer
            // everybody, and the lookups of the server itself have no client. Each zone of a chase
            // is checked. Ahead of the stopped zone below, so a refusal says nothing about the state
            // of the zone.
            // The list of the zone's own `zone.toml`, and else the one of `[zones]`, and for a DS
            // question at the apex of a zone below, that zone's list too.
            if let Origin::Client { address, transport } = deciding.origin
                && holder.origin() == zone::Origin::Operator
                && !policy.may_ask(holder, &name, question.qtype, address)
            {
                // Two routes past the zones of the operator are taken, in the order of
                // `Policy::route`: a `[[forward]]` that covers the name, then a built-in zone that
                // covers it. Every other name of the zone is refused, and is never asked about
                // anywhere: the names of a narrowed zone stay inside the network (the choice of the
                // maintainer). Review found a REFUSED under `home.arpa` that told which names held
                // a zone, and then a built-in zone ahead of a forward.
                //
                // A forward is work done for the client, so a client that this server does not
                // resolve for gets the refusal of `decide` there, as on a server without the zone.
                // A client that it resolves for is asked about at the forward, with RD as it set
                // it. A built-in zone answers anybody: `home.arpa` above a zone of the operator, or
                // a private reverse range that the operator's zone of the same apex shadows.
                //
                // A zone of the operator above this one does not answer for it, even where the
                // client may ask that zone: the names of the narrowed zone stay its own.
                if let Some((_, forwarder)) = policy.forward_for(&name) {
                    if !recursion {
                        return Answer::refused_in_zone(answer, transport);
                    }
                    let forwarder = Arc::clone(forwarder);
                    if answer.is_empty() {
                        return self
                            .ask_elsewhere(request, policy, Some(forwarder), &deciding)
                            .await;
                    }
                    // The chase takes the forward too: it reads the forward of its target first.
                    let target = name.clone().into_owned();
                    return self
                        .chase_outside(
                            request,
                            Answer {
                                authoritative,
                                ..Answer::authoritative(answer)
                            },
                            target,
                            state,
                            policy,
                            deciding,
                            recursion,
                        )
                        .await;
                }
                match policy
                    .settings
                    .built_in_zones
                    .covering_in(&name, zone::Origin::BuiltIn)
                {
                    Some(built_in) => holder = built_in,
                    None => return Answer::refused_in_zone(answer, transport),
                }
            }
            // A zone that the start stopped answers nothing: its files can lack an update that was
            // answered, or hold a record that an update took away.
            // An alias into it ends the same way.
            // The aliases that led here are true, as the arm of an ANAME owner keeps them.
            if holder.stopped().is_some() {
                return match answer.is_empty() {
                    true => Answer::code(Rcode::SERVFAIL),
                    false => Answer {
                        rcode: Rcode::SERVFAIL,
                        ..Answer::authoritative(answer)
                    },
                };
            }
            // The arms that answer return. The arms of an alias give the name to look up next.
            let target = match holder.look_up(&name, question.qtype) {
                zone::Found::Data(records) => {
                    answer.extend(records.iter().cloned());
                    return Answer::authoritative(answer).with_addresses_in(holder);
                }
                // Records the zone made for the name that was asked for rather than records a
                // file holds, which is how `db.localhost` answers loopback.
                // The same answer either way: the zone owns the
                // name and this server holds it.
                zone::Found::Made(records) => {
                    answer.extend(records);
                    return Answer::authoritative(answer).with_addresses_in(holder);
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
                // An A, AAAA or ANY question at an ANAME owner, answered from the set of the
                // owner: its addresses, owned by the name that was looked up, with the other
                // records of the name for ANY, and the lifetime that the set gives at this moment.
                // A family with no address is NODATA with
                // the SOA. An owner with no set within its stale limit answers SERVFAIL with
                // Extended DNS Error 14, Not Ready. NODATA there would stay in the cache of a
                // resolver after the set arrives.
                zone::Found::Flattened { owner, data } => {
                    // A lookup of the flattening task never reads a set. Two owners that lead to
                    // each other would feed each other their last good set forever.
                    if deciding.origin == Origin::Server {
                        return Answer::code(Rcode::SERVFAIL);
                    }
                    let key = flattened::OwnerKey::new(holder.id().clone(), owner.clone());
                    let Some((set, ttl)) = self
                        .inner
                        .flattened
                        .get(&key)
                        .and_then(|set| set.ttl_at(Instant::now()).map(|ttl| (set, ttl)))
                    else {
                        // The aliases that led here are true, as a chase outside that fails keeps
                        // its aliases too.
                        let failed = match answer.is_empty() {
                            true => Answer::code(Rcode::SERVFAIL),
                            false => Answer {
                                rcode: Rcode::SERVFAIL,
                                ..Answer::authoritative(answer)
                            },
                        };
                        return failed.with_extended(InfoCode::NOT_READY);
                    };
                    let qtype = question.qtype;
                    let four = matches!(qtype, RecordType::A | RecordType::ANY);
                    let six = matches!(qtype, RecordType::AAAA | RecordType::ANY);
                    let addresses = set
                        .a()
                        .iter()
                        .filter(|_| four)
                        .map(|four| RData::A(*four))
                        .chain(
                            set.aaaa()
                                .iter()
                                .filter(|_| six)
                                .map(|six| RData::Aaaa(*six)),
                        )
                        .map(|rdata| Record::new(name.clone(), Class::IN, ttl, rdata));
                    // The aliases of a chain that led here are in the answer already, so the count
                    // before says whether this name added anything.
                    let before = answer.len();
                    answer.extend(data.into_owned());
                    answer.extend(addresses);
                    if answer.len() == before {
                        // A resolver keeps NODATA for the lifetime of the SOA (RFC 2308 section 5),
                        // and the set can end sooner. A family that appears at the next lookup then
                        // reaches the client when the set does.
                        let mut denied = Answer::denied_locally(Rcode::NOERROR, holder, answer);
                        for soa in &mut denied.authorities {
                            soa.ttl = soa.ttl.min(ttl);
                        }
                        return denied;
                    }
                    return Answer::authoritative(answer).with_addresses_in(holder);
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
                    target
                }
                // A wildcard's CNAME, its owner already the name that was asked for. The chase
                // from here is the same as an ordinary alias, on an owned record instead of a
                // borrowed one.
                zone::Found::MadeAlias(alias) => {
                    let RData::Cname(target) = &alias.rdata else {
                        return Answer::code(Rcode::SERVFAIL);
                    };
                    let target = target.clone();
                    answer.push(alias);
                    target
                }
                // A DNAME above the name, and the CNAME it makes (RFC 6672 section 3.1). Both go
                // in the answer, and the mapped name is routed like the target of a CNAME. So a
                // mapped name in another local zone continues there, and one outside every zone
                // goes out with the rights of the client.
                zone::Found::Rewritten { dname, alias } => {
                    let RData::Cname(target) = &alias.rdata else {
                        return Answer::code(Rcode::SERVFAIL);
                    };
                    let target = target.clone();
                    answer.push(dname.clone());
                    answer.push(alias);
                    target
                }
                // The mapped name is longer than a name can be, which is YXDOMAIN with the DNAME
                // in the answer (RFC 6672 section 2.2).
                zone::Found::TooLong(dname) => {
                    answer.push(dname.clone());
                    return Answer {
                        rcode: Rcode::YXDOMAIN,
                        ..Answer::authoritative(answer)
                    };
                }
                // A cut. A client that asks for recursion and gets it is given an answer,
                // a name error or a temporary error, never a referral (RFC 1034 section 4.3.1). It
                // gets recursion where it is on the list and this server resolves anything, which
                // is what the RA bit says. Its query takes the route of a name no zone holds: a
                // `[[forward]]` that covers the name, at or below the cut or above it, and the
                // ordinary route otherwise. The aliases before the cut stay in front of that answer.
                // Every other client gets the referral, with the aliases in front of it too.
                zone::Found::Referral(cut) => {
                    let recursive =
                        request.flags.recursion_desired() && recursion && policy.offers_recursion();
                    if !recursive {
                        return Answer::referral(holder, cut, answer);
                    }
                    if answer.is_empty() {
                        return match policy.elsewhere(&name) {
                            Route::Stub(stub) => {
                                let stub = stub.clone();
                                self.ask_stub(request, policy, &stub, &deciding).await
                            }
                            Route::Forwarded(forwarder) => {
                                let forwarder = Arc::clone(forwarder);
                                self.ask_elsewhere(request, policy, Some(forwarder), &deciding)
                                    .await
                            }
                            Route::Zone(_) | Route::Upstream => {
                                self.ask_elsewhere(request, policy, None, &deciding).await
                            }
                        };
                    }
                    let target = name.clone().into_owned();
                    return self
                        .chase_outside(
                            request,
                            Answer {
                                authoritative,
                                ..Answer::authoritative(answer)
                            },
                            target,
                            state,
                            policy,
                            deciding,
                            recursion,
                        )
                        .await;
                }
            };
            // The same four classes the question's own name went through. A target a forward
            // covers leaves this walk even where a zone this build serves holds it, because a
            // forward beats that zone. Review of the first draft
            // found `Zones::covering` here, which sent such a target into the empty served zone
            // instead of to the destination the operator named. The chase asks about the target
            // with the question's own type and bits.
            // Each step of the chain counts in the chase, which can run across routes and back.
            if !state.step(&target) {
                return chain_failure();
            }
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
                Route::Forwarded(_) | Route::Stub(_) | Route::Upstream => {
                    return self
                        .chase_outside(
                            request,
                            Answer {
                                authoritative,
                                ..Answer::authoritative(answer)
                            },
                            target,
                            state,
                            policy,
                            deciding,
                            recursion,
                        )
                        .await;
                }
            }
        }
        // A chain longer than the budget, which a checked revision does not hold. SERVFAIL says
        // this server could not answer, which is true and is what an operator can act on.
        Answer::code(Rcode::SERVFAIL)
    }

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
    async fn chase_outside<'a>(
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
        let route = match policy.route(&chased, dnssec_ok(request)) {
            // A target below a cut of a local zone takes the route of a name no zone holds: a
            // stub or a `[[forward]]` that covers it, and the ordinary list otherwise.
            Route::Zone(_) => policy.elsewhere(&target),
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
            Asked::of(request),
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
    fn follow_target<'s, 'a, 'd>(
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
            match policy.route(&chased, dnssec_ok(request)) {
                Route::Zone(zone) => {
                    let authoritative = aliased.authoritative;
                    let source = aliased.source;
                    // The exchanges that brought the chain here, which the zone's answer does not
                    // hold.
                    let before = aliased.path.clone();
                    let upstream = aliased.upstream.clone();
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
                    ended_in_zone(answer, before.as_deref(), upstream, authoritative, source)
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
        asked: Asked,
        answer: Answer<'static>,
    ) -> Answer<'static> {
        let answer = held_to_stops(policy, question, asked, answer);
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
            alias_inside(question, records, policy, forwarder, &self.inner.flattened)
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
    async fn ask_elsewhere<'a>(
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
                            Asked::of(request),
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
            )
            .await;
        let answer = self.guarded(
            policy,
            &forwarder,
            &forward.question,
            Asked::of(request),
            answer,
        );
        // An answer that holds an alias and not its target, whose chain reaches a name of another
        // route, goes on there: `Forwarder::forward` judged it as its aliases, kept them alone and
        // marked where the chain left, and only where the route validates. The chase
        // follows that mark rather than the rule read again, so a waiter under other zones cannot
        // send the half as an answer. The walk of a stub follows its own rule in `ask_stub`, and
        // a walk from the root follows its aliases itself. A route that validates nothing marks
        // nothing, and answers as before. Review found the rule read twice.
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
        let chased = self
            .continue_chain(
                request,
                None,
                answer,
                name,
                forwarder.kind(),
                state,
                policy,
                *deciding,
            )
            .await;
        // A mark that is still there is a half that no route took: the policy in force has no
        // other route at that name. The half proves nothing about the name, so it is no answer.
        if chased.exit.is_some() {
            return unvalidated();
        }
        self.hold_failed_chase(&forwarder, &forward.question, policy, &chased, seen, subnet);
        chased
    }

    /// The failure that a chase of `question` met, held in the part of `forwarder`, where it stands
    /// ([`ChaseHolds::read`]).
    fn held_chase(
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
    /// client, which is part of the key ([`HoldKey`]).
    fn hold_failed_chase(
        &self,
        forwarder: &Forwarder,
        question: &Question<'_>,
        policy: &Policy,
        chased: &Answer<'_>,
        seen: tadoru_core::Seen,
        subnet: Option<dns_proto::ClientSubnet>,
    ) {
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
                    authorities: chased
                        .authorities
                        .iter()
                        .map(|record| record.clone().into_owned())
                        .collect(),
                },
            };
            (fault, bad)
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

    /// Whether blocking is off for a query: the setting `enabled` of this revision is false, or
    /// the switch says off. The four paths of a query call this, with the blocking settings of
    /// the policy that the query reads, so no path reads one state alone.
    ///
    /// The switch is read whatever the setting says, so a timed disable that ended is written
    /// back to `On`, with its line, at the first query after its deadline, as it is with the
    /// setting true. The switch keeps its own state, and the setting does not hold it off.
    fn blocking_off(&self, blocking: &Blocking) -> bool {
        let off = self.switch_off(blocking);
        off || !blocking.enabled
    }

    /// [`DnsService::blocking_off`] at `now`, which writes nothing: the switch is read with
    /// `Switch::is_off(now)` and not with `switch_off`, which writes an ended timed disable back.
    /// The search calls this, because a search writes nothing.
    fn blocking_off_at(&self, blocking: &Blocking, now: Instant) -> bool {
        !blocking.enabled || self.inner.switch.load().is_off(now)
    }

    /// Whether the switch is off right now.
    ///
    /// Nothing owns a timer: a timed disable expires by being
    /// read, and this is the read. Past its deadline, the first call to notice writes it back
    /// to `On` and logs the line that says the switch is back on. Every later call finds `On`
    /// already there and says nothing, because the swap failed on a pointer that had moved.
    ///
    /// The line names the switch, and where the setting `enabled` of `blocking` is false, it says
    /// that the setting keeps blocking off, so nobody reads it as blocking in force.
    ///
    /// The gauge is not written here. `report_switch` in the binary samples it on its own clock,
    /// the same as the cache and blocklist gauges, because the switch changes while no query
    /// arrives: a disable on a quiet server left the gauge reading 0 until traffic came. Found
    /// by review.
    fn switch_off(&self, blocking: &Blocking) -> bool {
        let current = self.inner.switch.load();
        let off = current.is_off(std::time::Instant::now());
        if !off && matches!(**current, tadoru_core::Switch::OffUntil(_)) {
            let previous = self
                .inner
                .switch
                .compare_and_swap(&current, Arc::new(tadoru_core::Switch::On));
            if Arc::ptr_eq(&previous, &current) {
                match blocking.enabled {
                    true => tracing::info!("the switch is on again: the timed disable ended"),
                    false => tracing::info!(
                        "the switch is on again: the timed disable ended, and the setting \
                         enabled = false of blocking.toml keeps blocking off"
                    ),
                }
            }
        }
        off
    }

    /// What the blocklists say about this question, where they say anything.
    ///
    /// `None` for a client in `bypass`, answered as though no rule matched, the smallest form of
    /// the client model. Checked before either set is read, and before the fast path for a file
    /// that names neither: a bypassed client reads `bypassed` in the query log whether or not
    /// anything else is configured.
    ///
    /// The second value is why `blocked` is empty, when it is, for the query log row: a
    /// client the policy never ran for, or simply one no rule matched.
    ///
    /// One read of the compiled sets and one key, whatever the answer. The key is built once
    /// and passed to every set, so a server with five sources reverses the name once.
    ///
    /// Steps 2 to 5 of the order of the client groups. Step 1 is the setting `enabled` and the
    /// switch, which `decide` reads before this through `blocking_off`: an operator who turned
    /// blocking off means off for everybody, group by group included.
    ///
    /// The pattern rules are the last step of each half, after the sorted sets, because a binary
    /// search over a buffer is cheaper than a pattern match. They run here rather than inside
    /// `blocklist::decide`, which that function's comment expected. `decide` takes a key and knows
    /// nothing of the text a pattern reads or of the query type, and the answer is the same either
    /// way: an allow beats a block wherever the two are found, so asking the allow patterns after
    /// `decide` returns a block gives the order that the groups need.
    fn blocked<'a>(
        &self,
        question: &Question<'a>,
        client: std::net::IpAddr,
        group: &Group,
        policy: &Arc<Policy>,
        held: &blocklist::Sources,
        option: bool,
    ) -> (Option<Answer<'a>>, query_log::PolicyState) {
        let blocking = &policy.settings.blocking;
        // Bypass first, whatever else the file names: a client in it reads `bypassed` even
        // where no source or entry is configured either, and the list stays short enough
        // that scanning it costs nothing worth saving for that
        // case. Found by review, which is why the order is written down.
        if blocking.bypass.iter().any(|net| net.contains(client)) {
            return (None, query_log::PolicyState::Bypassed);
        }
        // Then the group, which is the third way to answer without testing anything. Its own
        // value in the log rather than `bypassed`: an operator who turned this group off
        // edits `clients.toml`, and one who wrote the bypass list edits `blocking.toml`.
        if !group.blocking {
            return (None, query_log::PolicyState::GroupOff);
        }
        // Then the two built-in answers, ahead of the lists and the entries. An allow entry must
        // not answer the canary normally, because such an entry is a rule about advertising and
        // this answer is about which resolver a browser uses. They
        // sit after the three checks above rather than before, because each of those three is the
        // operator saying "stop filtering", and a server that filters nothing has no business
        // telling Firefox that it does. Review found the first draft, which ran them ahead
        // of the switch and so left `tadoru blocking disable` unable to bring Private Relay
        // back. Only `canary` and `private_relay` turn these off, and `built_in` reads both from
        // the group.
        if let Some(kind) = built_in(&question.name, group) {
            return (
                Some(self.built_in_answer(kind, group, policy, option)),
                query_log::PolicyState::Applied,
            );
        }
        // Nothing configured for this group that can block a query of this type, so there is
        // nothing to test.
        if tests_nothing(group, blocking, held, question.qtype) {
            return (None, query_log::PolicyState::Applied);
        }

        match judged(&question.name, question.qtype, group, blocking, held).blocked() {
            Some(hit) => (
                Some(self.blocked_answer(question, &hit, group, policy, option)),
                query_log::PolicyState::Applied,
            ),
            // Allowed by a rule and unlisted are the same answer here: the query goes on the
            // way it would have without any list.
            None => (None, query_log::PolicyState::Applied),
        }
    }

    /// The answer at `_dns.resolver.arpa` that names the encrypted endpoints of this node, or
    /// `None` where the built-in zone answers NODATA instead.
    ///
    /// Four conditions, beside the recursion gate that the caller already passed:
    ///
    /// 1. The question is `_dns.resolver.arpa` of type SVCB, in class IN, which the caller holds.
    /// 2. The settings hold a designation with a set for the address the query arrived on.
    /// 3. The client is inside `encrypted_allow_recursion`. A client that the encrypted listeners
    ///    refuse loses its DNS after it follows the records.
    /// 4. The blocking test lets the TargetName through for this client, for type A and for type
    ///    AAAA. The client looks up both later (RFC 9460 section 7.3), and that lookup meets the
    ///    test before the zone does, so a group that blocks either type would get no listener
    ///    address. The test runs per query, so a blocklist refresh reaches the next answer. The
    ///    setting, the switch and the bypass subnets apply as for any other question.
    ///
    /// Two kinds of record then drop for one client, read by the address it is answered for. A
    /// client in `http_trust` loses the DoH records, because the DoH listener wants a client header
    /// from it, and a standard DoH client sends none. A client in `proxy_protocol_from` loses every
    /// record, because every listener wants a PROXY header from it. A set with no record left is
    /// NODATA.
    fn designated<'a>(
        &self,
        question: &Question<'_>,
        ctx: &QueryContext,
        policy: &Arc<Policy>,
        group: &Group,
        held: &blocklist::Sources,
    ) -> Option<Answer<'a>> {
        if question.qtype != RecordType::SVCB
            || Name::from_text("_dns.resolver.arpa")? != question.name
        {
            return None;
        }
        let settings = &policy.settings;
        let set = settings
            .designation
            .as_ref()?
            .for_address(ctx.arrived_on.ip())?;
        let client = ctx.client_ip().to_canonical();
        if !settings.encrypted_recursion.allows(client) {
            return None;
        }
        // No certificate serves yet, so a client that moved would fail its handshake.
        if settings
            .certificate_serves
            .as_ref()
            .is_some_and(|serves| !serves.load(std::sync::atomic::Ordering::Acquire))
        {
            return None;
        }
        let target = &set.additional().name;
        if !self.blocking_off(&settings.blocking) {
            for qtype in [RecordType::A, RecordType::AAAA] {
                let lookup = Question {
                    name: target.clone(),
                    qtype,
                    qclass: Class::IN,
                };
                if self
                    .blocked(&lookup, client, group, policy, held, false)
                    .0
                    .is_some()
                {
                    return None;
                }
            }
        }
        let listed =
            |ranges: &[dns_proto::IpNet]| ranges.iter().any(|range| range.contains(client));
        if listed(&settings.proxy_protocol_from) {
            return None;
        }
        let without_doh = settings.http_trust.allows(client);
        let records: Vec<Record<'a>> = set
            .records()
            .iter()
            .filter(|(endpoint, _)| !(without_doh && *endpoint == designation::Endpoint::Doh))
            .map(|(_, record)| record.clone())
            .collect();
        if records.is_empty() {
            return None;
        }
        counter!(telemetry::DESIGNATION_ANSWERS, "transport" => ctx.transport.label()).increment(1);
        let mut answer = Answer::code(Rcode::NOERROR);
        answer.records = records;
        answer.additionals = vec![set.additional().clone()];
        // This server serves `resolver.arpa` as a local zone, so the claim is true.
        answer.authoritative = true;
        Some(answer)
    }

    /// The second blocking test: the names inside the answer rather than the name in the question.
    ///
    /// A query for `metrics.example.com` can come back as an alias chain that ends at a tracker on
    /// a list, and the name the client asked for is on no list at all. So the chain is walked and
    /// every target goes through the same decision the question went through.
    ///
    /// It runs where the first test found nothing, on the answer the cache or the resolver
    /// produced, and before that answer is written to the client. The caller holds it to that:
    /// this runs inside the arm that resolved an answer, so a query the first test answered never
    /// reaches here.
    ///
    /// The decision is not cached and the answer is. So a cached cloaked answer is tested again on
    /// every request, which buys one cache for every group and a policy change that takes effect
    /// on the next query rather than at the next expiry.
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
        // The chase out of a local zone tested this chain before its query left, and the answer is
        // its block (`DnsService::chase_outside`). Testing it again blocks the same target twice.
        if answer.chain_judged {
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
            // owns one allowed name would otherwise carry any tracker behind it.
            let Some(hit) = judged(target, question.qtype, group, blocking, held).blocked() else {
                continue;
            };
            let mut blocked = self.blocked_answer(question, &hit, group, policy, option);
            // Which name matched, and the chain it sits in. Filled here rather than in
            // `Answer::blocked`, because the first test has no chain to report.
            if let Some(carried) = blocked.blocked.as_mut()
                && policy.settings.privacy.store_names
            {
                carried.name = Some(target.to_string());
                carried.chain = chain_json(question, &chain);
            }
            return blocked;
        }

        // The walk stopped before the end of the chain, and nothing was blocked in the part it
        // covered. The answer is refused rather than sent: a target the walk never reached is a
        // target no rule was read against, and sending the answer would make a chain this cannot
        // read the way to reach a blocked tracker through this server.
        //
        // The name goes into the line only where the query log would hold it anyway. A line in
        // the journal is a name written down, which is the one thing `store_names = false` asks
        // this server not to do. Found by review.
        match (chain.stop, policy.settings.privacy.store_names) {
            (Cut::Ended, _) => answer,
            (Cut::TooLong, names) => {
                let reason = "an answer whose alias chain is longer than this server tests";
                match names {
                    true => {
                        tracing::warn!(target: RESOLUTION_TARGET, name = %question.name, hops = MAX_CHAIN, "{reason}")
                    }
                    false => {
                        tracing::warn!(target: RESOLUTION_TARGET, hops = MAX_CHAIN, "{reason}")
                    }
                }
                Answer::code(Rcode::SERVFAIL)
            }
            (Cut::Ambiguous, names) => {
                let reason = "an answer with two aliases of one name, which has no one chain";
                match names {
                    true => {
                        tracing::warn!(target: RESOLUTION_TARGET, name = %question.name, "{reason}")
                    }
                    false => tracing::warn!(target: RESOLUTION_TARGET, "{reason}"),
                }
                Answer::code(Rcode::SERVFAIL)
            }
            (Cut::Crowded, names) => {
                let reason = "an answer whose alias owns other data, which has no one chain";
                match names {
                    true => {
                        tracing::warn!(target: RESOLUTION_TARGET, name = %question.name, "{reason}")
                    }
                    false => tracing::warn!(target: RESOLUTION_TARGET, "{reason}"),
                }
                Answer::code(Rcode::SERVFAIL)
            }
        }
    }

    /// The blocked answer a hit produces, with the counter a person watches.
    ///
    /// Both tests of a request end here. Everything after a decision is the same work whichever
    /// name matched: the counter, the log strings, the report and the answer to send.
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
            self.inner.queries.is_some(),
            // And whether the rule in particular is, which is a name.
            policy.settings.privacy.store_names,
            // The group's answer, which a pattern rule with a `mode` of its own overrides
            // inside. `ttl` and `report` stay global on purpose: a lifetime per group is a
            // setting with no question behind it, and the report is about what this server
            // tells a device.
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
    /// all absent here, and the log row says so.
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
            blocked: self.inner.queries.is_some().then(|| Blocked {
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
        origin: Origin,
        asker: Option<scoped::Asker>,
        spend: Option<&Arc<Spend>>,
    ) -> Answer<'static> {
        let bypass = bypassed(request, forwarder);
        // The server's own lookup claims no prefetch, marks no name asked, is held off nothing, and
        // takes no stale answer: those are a client's. A stale answer would renew a flattened set
        // from data past its lifetime, and a claim it does not use would take the one prefetch of
        // the entry from the next client.
        let client = origin.client();
        let prefetch = client.and(policy.settings.prefetch);

        // A tailored answer for this client's network comes before the plain cache, for a name the
        // store holds one for. The plain cache first answered from the general entry for ever, and
        // broke the longest-prefix rule of RFC 7871 section 7.3.2.
        if !bypass
            && let Some((answer, claimed)) =
                self.tailored(forwarder, request, policy, asker, prefetch)
        {
            // A due hit on a tailored answer refreshes with the client's own request, whose option
            // `outbound_subnet` built. That carries the longest SOURCE this server caches, unless
            // the client's own trusted option asked for fewer bits (RFC 7871 section 7.1.1).
            if claimed && let Some(client) = client {
                self.prefetch(forwarder, request, policy, client);
            }
            return answer;
        }
        // The plain cache, counted here rather than inside the read, so a stale answer counts once,
        // in its own counter, and not as a hit or a miss as well.
        let mut stale = None;
        if !bypass {
            match self.look(request, policy, forwarder, prefetch) {
                Some(found) if found.negative() != Some("failed") => {
                    // This read claimed the one prefetch of a due link's life, so the question is
                    // refreshed behind the answer.
                    if found.claimed
                        && let Some(client) = client
                    {
                        self.prefetch(forwarder, request, policy, client);
                    }
                    // The read marked the name as asked by a client in the entry's life, which
                    // the late counter of the prefetch reads: a client's read alone, and an
                    // answer that stands.
                    return read_answer(found, &self.inner.meters);
                }
                // A failure holds the question. Stale data behind it answers at once, with no
                // refresh: that is the failure recheck timer of RFC 8767 section 5.
                Some(failure) => {
                    if client.is_some()
                        && let Some(old) = self.stale(request, policy, forwarder)
                    {
                        counter!(cache::telemetry::STALE_SERVED, "reason" => "held").increment(1);
                        return from_cache(old, Source::Stale);
                    }
                    return read_answer(failure, &self.inner.meters);
                }
                // The miss counter counts what clients miss. The server's own lookup is no
                // client's, and one that then finds no place would count a miss for every retry.
                None if client.is_none() => {}
                None => {
                    self.note_late(request, policy, forwarder);
                    stale = self.stale(request, policy, forwarder);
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
        let suppressible = client.filter(|client| !policy.settings.rates.bypasses(*client));
        if let Some(client) = suppressible
            && self
                .inner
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
        if let (Some(old), Some(client)) = (stale, client) {
            return self
                .race(forwarder, request, policy, client, asker, old, spend)
                .await;
        }
        let answer = self
            .resolve_new(forwarder, request, policy, origin, asker, bypass, spend)
            .await;
        // A later half that ran out of its own question's budget holds no prefix off: the failure
        // is that question's, not this client's.
        if let Some(client) = suppressible
            && answer.costly.is_some()
            && !answer.spent
        {
            self.inner
                .suppressed
                .hold(client, &request.question, Instant::now());
        }
        answer
    }

    /// The part of [`Self::resolve`] after the cache and the suppression: the single flight, and
    /// the resolution itself.
    #[allow(clippy::too_many_arguments)]
    async fn resolve_new(
        &self,
        forwarder: &Arc<Forwarder>,
        request: &Request<'_>,
        policy: &Arc<Policy>,
        origin: Origin,
        asker: Option<scoped::Asker>,
        bypass: bool,
        spend: Option<&Arc<Spend>>,
    ) -> Answer<'static> {
        let request = request.clone().into_owned();
        let mut asked_again = false;
        loop {
            match self.refresh(
                forwarder,
                &request,
                policy,
                bypass,
                match origin {
                    Origin::Client { address, .. } => Trigger::Query { client: address },
                    Origin::Server => Trigger::Background,
                },
                spend.cloned(),
            ) {
                Refresh::Leader(mut answer) => return received(heard(&mut answer, origin).await),
                Refresh::Waiter(mut answer) => {
                    // The cache again, after joining and before waiting. The leader writes the cache
                    // before it sends, so a waiter that joined late reads the answer here at once. A
                    // waiter that finds nothing reads the answer off the flight, which keeps it until
                    // the last waiter has read it, so one that joined after the send still gets it. The
                    // flight saves a query that reads no cache, and an answer the leader did not store.
                    // The network-aware store as well, which the leader can have written instead of
                    // the plain cache. Found by review.
                    if !bypass
                        && let Some((answer, _)) =
                            self.tailored(forwarder, &request, policy, asker, None)
                    {
                        return answer;
                    }
                    // A failure found here reads stale data the way `resolve` does, or a waiter that
                    // subscribed a moment late got SERVFAIL where every other client got the stale
                    // answer.
                    if !bypass && let Some(found) = self.look(&request, policy, forwarder, None) {
                        if found.negative() != Some("failed") {
                            return read_answer(found, &self.inner.meters);
                        }
                        if let Some(old) = self.stale(&request, policy, forwarder) {
                            counter!(cache::telemetry::STALE_SERVED, "reason" => "held")
                                .increment(1);
                            return from_cache(old, Source::Stale);
                        }
                        return read_answer(found, &self.inner.meters);
                    }
                    let waited = received(heard(&mut answer, origin).await);
                    // The leader ran out of what was left of the budget of its own question: a
                    // later half of a chase of another question, or a candidate of a race after one
                    // that reduced the share. That failure is not this question's: it asks again,
                    // once, on its own, and runs the race again where its route races. Review found
                    // a client able to hand its spent budget to every client that waited. It waits
                    // for that leader to leave first, or it joins the same flight again and reads
                    // the same answer. Review found it.
                    if waited.spent && !asked_again {
                        asked_again = true;
                        answer.ended().await;
                        continue;
                    }
                    return waited;
                }
                // The server's own lookup asked nothing, because the cap or the table of questions in
                // flight was full, and no client waits on it: no refusal is counted, and the task tries
                // again a moment later.
                Refresh::Refused(Refusal::Capacity | Refusal::Full) if origin == Origin::Server => {
                    return Answer {
                        skipped: true,
                        ..Answer::code(Rcode::SERVFAIL)
                    };
                }
                Refresh::Refused(refusal) => return refused(refusal),
            }
        }
    }

    /// Refresh `request` behind the answer a hit found due, paid for by `client`, and wait for
    /// nothing.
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
            None,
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

    /// A query with stale data behind it: a refresh started or joined, and a wait of `stale_wait`
    /// for it (RFC 8767 section 5).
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
    ///
    /// `spend` is the budget of a chase across routes that this refresh is a half of, which it
    /// spends from as `resolve_new` does.
    #[allow(clippy::too_many_arguments)]
    async fn race(
        &self,
        forwarder: &Arc<Forwarder>,
        request: &Request<'_>,
        policy: &Arc<Policy>,
        client: std::net::IpAddr,
        asker: Option<scoped::Asker>,
        old: resolver::CachedAnswer,
        spend: Option<&Arc<Spend>>,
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
            spend.cloned(),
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
                            self.inner
                                .suppressed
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
        match tokio::time::timeout_at(until, answer.recv_for_client()).await {
            Ok(Some(fetched)) if refreshes(&fetched) => {
                counter!(cache::telemetry::MISSES).increment(1);
                (*fetched).clone()
            }
            // A costly failure holds this client's prefix off, as it holds a waiter's that asked
            // with no stale data. A prefetch leader holds none, because no client asked. Found by
            // review.
            Ok(Some(fetched)) => {
                if fetched.costly.is_some()
                    && !fetched.spent
                    && !policy.settings.rates.bypasses(client)
                {
                    self.inner
                        .suppressed
                        .hold(client, &request.question, Instant::now());
                }
                // The resolution of this query failed, so its row shows why.
                Answer {
                    path: fetched.path.clone(),
                    ..served("failed")
                }
            }
            Ok(None) => served("failed"),
            Err(_) => {
                if let Some((answer, _)) = self.tailored(forwarder, &request, policy, asker, None) {
                    return answer;
                }
                match self.look(&request, policy, forwarder, None) {
                    Some(found) if found.negative() != Some("failed") => {
                        read_answer(found, &self.inner.meters)
                    }
                    _ => served("waited"),
                }
            }
        }
    }

    /// Count a miss auto prefetch would have prevented, where prefetch is on.
    /// The cache still holds the expired entry of such a
    /// miss, because expiry is lazy and serve-stale keeps it for the stale window.
    fn note_late(&self, request: &Request<'_>, policy: &Policy, forwarder: &Forwarder) {
        let Some(rule) = policy.settings.prefetch else {
            return;
        };
        let late = resolver::due_at(
            &self.inner.cache,
            &request.question,
            forwarder.partition(policy.cache_generation),
            rule,
            Instant::now(),
        )
        .is_some_and(|due| due.asked && due.expired);
        if late {
            counter!(cache::telemetry::PREFETCH_LATE).increment(1);
        }
    }

    /// The stale answer for `request` from the plain cache, where serve-stale is on and the cache
    /// holds one.
    ///
    /// The plain cache alone. The network-aware store of ECS keeps no stale window, so a stale
    /// answer covers every client and goes out with SCOPE 0. An answer whose every link is fresh is
    /// not stale, so it is `None` here: the fresh reads own it.
    fn stale(
        &self,
        request: &Request<'_>,
        policy: &Policy,
        forwarder: &Forwarder,
    ) -> Option<resolver::CachedAnswer> {
        if self.inner.cache.stale_limits().window() == Ttl::ZERO {
            return None;
        }
        resolver::assemble_stale(
            &self.inner.cache,
            &request.question,
            forwarder.partition(policy.cache_generation),
            wall_seconds(),
            Instant::now(),
        )
        .filter(|found| found.freshness == cache::Freshness::Stale)
        // An entry the clock gate made has no stale window. A window of three days makes a short
        // deviation a long one.
        .filter(|found| {
            found.validation
                != tadoru_core::Validation::Indeterminate(tadoru_core::Undecided::Clock)
        })
    }

    /// A resolution of one question, started or joined, with nobody obliged to wait for it.
    ///
    /// The one place a resolution starts. A query waits on what this answers with no bound, a stale
    /// query waits on it for `stale_max_wait_ms`, and a prefetch does not wait at all. So the three
    /// share one single flight, one task, one match that takes the permits, and one write to the
    /// cache.
    ///
    /// The permits are taken under the lock the single flight holds, so a cache hit and a waiter
    /// cost nothing against them, and a leader refused a permit opens no slot for others to wait on.
    /// The server's own cap is asked first, so a
    /// client the cap refuses spends none of its own budget. Both permits come back together to the
    /// leader, and neither leaves a slot open where the other refused.
    fn refresh(
        &self,
        forwarder: &Arc<Forwarder>,
        request: &Request<'static>,
        policy: &Arc<Policy>,
        bypass: bool,
        trigger: Trigger,
        spend: Option<Arc<Spend>>,
    ) -> Refresh {
        let joined = policy.asking.join_admitted(request, || match trigger {
            Trigger::Query { client } | Trigger::Stale { client } => {
                let running = self
                    .inner
                    .capacity
                    .start(policy.settings.max_resolutions)
                    .ok_or(Refusal::Capacity)?;
                let permit = self
                    .inner
                    .rates
                    .start_resolution(client, &policy.settings.rates, Instant::now())
                    .map_err(Refusal::Limited)?;
                Ok((running, permit))
            }
            // Half the cap and half the client's budget, so a refresh nobody waits on never
            // refuses a query somebody waits on.
            Trigger::Prefetch { client } => {
                let running = self
                    .inner
                    .capacity
                    .start(background_places(&policy.settings))
                    .ok_or(Refusal::Capacity)?;
                let permit = self
                    .inner
                    .rates
                    .start_prefetch(client, &policy.settings.rates, Instant::now())
                    .ok_or(Refusal::Spent)?;
                Ok((running, permit))
            }
            // Half the cap, as for a prefetch, and no client's budget, because no client asked.
            Trigger::Background => {
                let running = self
                    .inner
                    .capacity
                    .start(background_places(&policy.settings))
                    .ok_or(Refusal::Capacity)?;
                Ok((running, rate::Permit::uncounted_resolution()))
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
                let suppressible = trigger.client().filter(|client| {
                    trigger.waited_on() && !policy.settings.rates.bypasses(*client)
                });
                tokio::spawn(async move {
                    let fetched = service
                        .fetch(
                            &forwarder,
                            &request,
                            bypass,
                            policy,
                            trigger,
                            spend.as_deref(),
                        )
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
                    // A spent later half holds no prefix off: its failure is its question's alone.
                    if let Some(client) = suppressible
                        && fetched.costly.is_some()
                        && !fetched.spent
                    {
                        service
                            .inner
                            .suppressed
                            .hold(client, &request.question, Instant::now());
                    }
                    // The cache is written before the answer is sent, so a query that arrives after
                    // the question is forgotten finds the answer there rather than asking again. A
                    // waiter that joined before then reads it off the flight. A prefetch reads
                    // nothing, so its answer counts for the clients that joined it alone.
                    leader.finish(Arc::new(fetched));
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
    ///
    /// With the outbound direction off, nothing is read and no lock is taken. No answer goes into
    /// the store under such a policy, because an answer is stored for the bits this server sends.
    /// The bits sent are part of what an answer depends on, so a policy that sends none runs under
    /// a cache generation of its own, and the store holds nothing that its reads can match.
    fn tailored(
        &self,
        forwarder: &Forwarder,
        request: &Request<'_>,
        policy: &Policy,
        asker: Option<scoped::Asker>,
        prefetch: Option<tadoru_core::Prefetch>,
    ) -> Option<(Answer<'static>, bool)> {
        let asker = asker?;
        // The outbound direction off: nothing to read, and no lock.
        policy.settings.subnets.send()?;
        // An empty store: no lock, and no part, whose suffix of a forward or apex of a stub is a
        // name to copy, and no read of the clock.
        if self.inner.scoped.is_empty() {
            return None;
        }
        let found = self.inner.scoped.get(
            &request.question.name,
            request.question.qtype,
            request.question.qclass,
            forwarder.partition(policy.cache_generation),
            asker,
            prefetch,
            Instant::now(),
        )?;
        // The same rule as the plain cache: an entry the clock gate made is a miss once the gate
        // trusts the clock. The tailored read skipped it first. Found by review.
        if !self.decided(found.validation, policy) {
            return None;
        }
        self.inner.meters.now().count_hit();
        let answer = Answer {
            arrived: None,
            records: found.records,
            authorities: found.authorities,
            source: Source::Cache,
            scope: found.scope,
            // The state it was stored with. No set of it is judged again.
            verdict: (found.validation != tadoru_core::Validation::Unchecked).then(|| {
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

    /// The answer the cache already holds, or the one the spans of proven denials make.
    fn cached(
        &self,
        request: &Request<'_>,
        policy: &Policy,
        forwarder: &Forwarder,
    ) -> Option<Answer<'static>> {
        // One hit or one miss for one query, however many lookups the answer
        // took. An answer behind an alias is a chain of them, and an operator
        // reading a hit ratio means "how many queries did this save", not "how
        // many map lookups succeeded". An answer the spans made is neither. The
        // hit ratio stays the ratio of answers the answer cache held, and a
        // counter of its own counts the spans.
        match self.look(request, policy, forwarder, None) {
            Some(found) => Some(read_answer(found, &self.inner.meters)),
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
        prefetch: Option<tadoru_core::Prefetch>,
    ) -> Option<resolver::CachedAnswer> {
        let now = Instant::now();
        let system_time = std::time::SystemTime::now();
        // A client's read marks the name it asked where the answer stands, so it reads the verdict
        // of the clock gate before the read, and the test below reads the same verdict. A read
        // then never marks an answer that the test drops.
        let client = prefetch.map(|prefetch| cache::ClientRead {
            prefetch,
            dropped: self.dropped(policy, system_time, now),
        });
        let found = self.read(request, policy, forwarder, client, now, system_time)?;
        // An entry the clock gate made is a miss once the gate trusts the clock, so the first query
        // after a time client sets it validates again, and no client waits out the 30 seconds with a
        // SERVFAIL.
        let stands = match client {
            Some(client) => Some(found.validation) != client.dropped,
            None => self.decided(found.validation, policy),
        };
        stands.then_some(found)
    }

    /// Whether a state the cache holds still stands. Every state but the clock's does. A clock the
    /// gate now trusts makes its own entries a miss.
    fn decided(&self, state: tadoru_core::Validation, policy: &Policy) -> bool {
        state != tadoru_core::Validation::Indeterminate(tadoru_core::Undecided::Clock)
            || self
                .dropped(policy, std::time::SystemTime::now(), Instant::now())
                .is_none()
    }

    /// The state of a cached answer that no longer stands at this moment: the state the clock gate
    /// gives its own entries, once the gate trusts the clock. `None` where no state is dropped.
    fn dropped(
        &self,
        policy: &Policy,
        system_time: std::time::SystemTime,
        now: Instant,
    ) -> Option<tadoru_core::Validation> {
        let validator = policy.settings.dnssec.as_ref()?;
        (!validator.clock.clock(system_time, now).grace()).then_some(
            tadoru_core::Validation::Indeterminate(tadoru_core::Undecided::Clock),
        )
    }

    /// The three readers of the cache, by the route.
    fn read(
        &self,
        request: &Request<'_>,
        policy: &Policy,
        forwarder: &Forwarder,
        client: Option<cache::ClientRead>,
        now: Instant,
        system_time: std::time::SystemTime,
    ) -> Option<resolver::CachedAnswer> {
        // A name the walk answers reads a denial of a name above as well (RFC 8020), stopped at the
        // cuts the walk knows. Only such a name, and not every name of the recursive mode: a name
        // under a `[[forward]]` goes to that forward, and a denial the walk cached for its parent
        // says nothing about what the router there holds. Review found the first version reading
        // the reach for every route. A forwarded NXDOMAIN carries no proof of the zone that said
        // it, so the forwarding mode reads the name alone.
        //
        // Where this route validates, `aggressive_nsec` is on and the clock gate trusts the wall
        // clock, the spans of proven denials answer a miss in either mode.
        // A span lives up to three hours. A clock set back past the floor in that time is `Wrong`,
        // and `Wall::checked_seconds` gives it no seconds, so it reads none of the spans.
        let via = forwarder.via();
        let negative = forwarder
            .validator
            .as_ref()
            .filter(|validator| validator.aggressive)
            .map(|validator| (validator, validator.negative.load()));
        let aggressive = negative.as_ref().and_then(|(validator, negative)| {
            let wall = validator.wall(&request.question.name, system_time, now);
            Some(resolver::Aggressive {
                via: &via,
                wall: wall.checked_seconds(system_time)?,
                negative,
                system_time,
            })
        });
        match forwarder.walk.as_ref().map(RouteWalk::delegations) {
            Some(delegations) => resolver::assemble_reaching(
                &self.inner.cache,
                &request.question,
                forwarder.partition(policy.cache_generation),
                delegations,
                client,
                aggressive,
                now,
            ),
            None => assemble(
                &self.inner.cache,
                &request.question,
                forwarder.partition(policy.cache_generation),
                client,
                aggressive,
                now,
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
    /// cache. The alias check reads the
    /// zones, which can change while the cache holds the answer, so it runs again as each answer
    /// leaves (`DnsService::guarded`).
    async fn fetch(
        &self,
        forwarder: &Forwarder,
        request: &Request<'_>,
        bypass: bool,
        policy: Arc<Policy>,
        trigger: Trigger,
        spend: Option<&Spend>,
    ) -> Answer<'static> {
        // Read before the resolution starts, so a flush while it runs drops what it stores below.
        // The walk reads the same count at its own start.
        let seen = self.inner.flushes.seen();
        // The path of the answer, where the query log will store it.
        let traced = self.inner.queries.is_some() && policy.settings.privacy.store_names;
        // A question that a client waits for races two upstreams of a forwarded route where the
        // route asks for it. A prefetch and the work of the server run one at a time, so the extra
        // queries go only to a question that somebody waits for.
        let racing = forwarder.concurrency == Concurrency::Two
            && forwarder.walk.is_none()
            && trigger.waited_on();
        let (answer, rebound) = match racing {
            true => {
                self.race_forward(forwarder, request, &policy, (seen, spend), traced)
                    .await
            }
            false => {
                // A prefetch and the work of the server walk as with `recursion_parallel` 1 too, with
                // no group, their chases included.
                let answer = forwarder
                    .forward_for(
                        request,
                        &policy,
                        Some((seen, &self.inner.flushes)),
                        spend,
                        traced,
                        trigger.waited_on(),
                    )
                    .await;
                let rebound = self.rebound(request, &answer, &policy, forwarder);
                if let Rebound::Refused(refusal) = &rebound {
                    refusal.log(self.names_at(&policy), &request.question);
                }
                (answer, rebound)
            }
        };
        // The rebinding check reads the answer as it arrived, because a volunteered record with a
        // private address in it is what says this upstream is hostile. A refusal for the whole
        // answer beats a quiet drop of the record that earned it. So the scrub below runs after
        // this and not before it. A race read it for each candidate, logged each refusal, and gives
        // the one of its reply. One refusal counts here, for the reply that goes out.
        match rebound {
            Rebound::Ordinary => {}
            // The source, the upstream and the verdict stay, so the query log reads a fresh refusal
            // as it reads one from the cache (`DnsService::guarded`).
            Rebound::Refused(_) => {
                RebindRefusal::count();
                return Answer {
                    source: answer.source,
                    upstream: answer.upstream,
                    path: answer.path,
                    verdict: answer.verdict,
                    ..Answer::code(Rcode::SERVFAIL)
                };
            }
            // An answer the allow list covers goes to the clients that asked and no further. The
            // cache is keyed by name and shared by everybody, and `resolver::cacheable` stores the
            // set at the end of the chain under its own name. Storing it would answer a later
            // question for that name, from any client, with an address an exception was written for
            // one name. Review found it.
            Rebound::Allowed => return without_volunteered(request, answer),
        }
        let mut answer = without_volunteered(request, answer);
        if policy.settings.rebinding.is_on() {
            answer = without_unread_bindings(answer);
        }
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
        let unflushed = || !self.inner.flushes.since(seen);
        // The part of the cache of the route that answered: the route of a stub or a forward keeps
        // its answers apart, so a lookup of another route never reads them, and a new trust epoch
        // of the route leaves them unread.
        // The spans of a proof are kept apart by `Forwarder::via` instead, which names the route
        // and its epoch, `Via::Stub` and `Via::Forward`.
        let partition = forwarder.partition(policy.cache_generation);
        // An answer a server tailored to the client's network goes to the network-aware store,
        // under the network the rules of RFC 7871 section 7.3.1 decide, and not to the plain cache.
        // A denial is not network-specific, which section 7.4 asks a resolver to assume, so it goes
        // to the plain cache below whatever its scope.
        // A chain whose alias was tailored and whose target is denied stores the alias as tailored
        // and the denial as general. Found by review.
        // The route of a stub stores no tailored answer. The walk of a stub sends no option, so a
        // scope in its reply was not asked for, and the answer goes to the plain cache, in the part
        // of the stub. Review found the scoped store open to it. The scoped store is keyed by the
        // part as the plain cache is, so a tailored answer of another route stays in its part.
        let tailored = request
            .client_subnet
            .filter(|_| !matches!(forwarder.walk, Some(RouteWalk::Stub(_))))
            .and_then(|option| {
                let most = policy.settings.subnets.bits_for(option.address())?;
                scoped::stored_under(option.address(), option.source(), answer.scope, most)
            });
        // A Bogus answer that a server tailored to one network is not a failure of every network.
        let tailored_answer = tailored.is_some();
        if let Some((stored, matches)) = tailored {
            // The bounds the plain cache puts on every answer, applied here because this store
            // holds its answers apart from it. The first version stored them as they arrived, so a
            // tailored answer with a lifetime of a week lived a week. Found while designing the
            // prefetch. A set with a lifetime of zero keeps the whole answer out, which is RFC 2181
            // section 8, and a chain with a set left out is not an answer. `with_ttl` keeps the
            // signatures of each set, which the rebuild from its records dropped. The state of each
            // set bounds it as it bounds the plain cache, and a Bogus answer is not stored here
            // either.
            let limits = self.inner.cache.limits();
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
            // A set of a name that another route answers keeps the whole answer out, as the plain
            // cache keeps such a set out (`Policy::caches_at`). The address still goes to the
            // client. Review found the store taking a set of a stub.
            let elsewhere = answer
                .cacheable
                .iter()
                .any(|set| !policy.caches_at(forwarder, set.name()));
            if let Some(sets) = bounded
                && !elsewhere
                && unflushed()
            {
                self.inner.scoped.insert(
                    &request.question.name,
                    request.question.qtype,
                    request.question.qclass,
                    partition.clone(),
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
            // `Cache::fail_bogus`.
            // A Secure set that a wildcard made is also stored at its source of synthesis, with
            // the same signatures. The spans then prove the next name under that wildcard, and
            // the set there answers it. A
            // tailored answer is not stored there, because its network is not every network.
            for set in answer
                .cacheable
                .iter()
                .filter(|set| unflushed() && policy.caches_at(forwarder, set.name()))
            {
                let unsigned = set.signatures().is_empty();
                if let Some(kept) =
                    answer.kept(set.name(), set.class(), Some(set.rtype()), unsigned)
                {
                    self.inner
                        .cache
                        .insert(partition.clone(), answer.proved(set), kept, arrived);
                    if kept.validation() == tadoru_core::Validation::Secure
                        && let Some(source) = set.clone().into_source()
                    {
                        self.inner
                            .cache
                            .insert(partition.clone(), source, kept, arrived);
                    }
                }
            }
        }
        // A denial with no SOA is a bare denial (`resolver::cacheable`). It goes in through its own
        // call, which reads the limit that the operator set under the lock of its shard, so a
        // revision that lowers it holds a resolution that runs across it.
        // A Bogus one has no
        // `kept`, and its failure entry below is all that is written.
        if let Some(denial) = &answer.denial
            && unflushed()
            && policy.caches_at(forwarder, &denial.name)
            && let Some(kept) = answer.kept(&denial.name, denial.class, denial.rtype, false)
        {
            match denial.denial.soa {
                Some(_) => self
                    .inner
                    .cache
                    .deny(partition.clone(), denial, kept, arrived),
                None => {
                    self.inner
                        .cache
                        .insert_bare_denial(partition.clone(), denial, kept, arrived)
                }
            };
        }
        // The NSEC and NSEC3 sets that proved a denial answer later names of their zone. The chase
        // gives them only for a proof that held against a trusted clock. With `aggressive_nsec`
        // off, the store stays empty.
        if let Some(verdict) = &answer.verdict
            && forwarder
                .validator
                .as_ref()
                .is_some_and(|validator| validator.aggressive)
            && unflushed()
        {
            let via = forwarder.via();
            resolver::learn(
                &self.inner.cache,
                policy.cache_generation,
                verdict,
                &via,
                arrived,
            );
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
        // which the resolver does not cache, because the entry sends no client SERVFAIL, it sends
        // them the stale answer. A failure of the machine is left to the prefix, because the entry
        // is shared, and one client that spent the socket budget would otherwise stop every refresh
        // it touched, for everybody.
        //
        // A failed prefetch writes the stale rule above and nothing else.
        // A plain entry still inside its time to live keeps
        // answering, and one that went stale during the refresh gets the recheck entry. A tailored
        // entry has no stale window, and a failure in the plain cache would answer every client for
        // a failure one network met, so it writes nothing in either store.
        let prefetching = matches!(trigger, Trigger::Prefetch { .. });
        // A Bogus answer is held whole as the failure of its question, for a client with CD set.
        // The lifetime is a failure's, or `stale_reset_ttl` where stale data stands behind it, and
        // a prefetch writes no failure, as for any other.
        let bogus = matches!(answer.validation(), tadoru_core::Validation::Bogus(_));
        if let tadoru_core::Validation::Bogus(fault) = answer.validation()
            && !tailored_answer
        {
            let lifetime = match self.stale(request, &policy, forwarder).is_some() {
                true => Some(policy.settings.stale_reset_ttl),
                false => (!prefetching).then_some(policy.settings.failure_ttl),
            };
            let bad = tadoru_core::BadAnswer {
                rcode: answer.rcode,
                answers: answer.records.clone(),
                authorities: answer.authorities.clone(),
            };
            if let Some(lifetime) = lifetime
                && unflushed()
                && self.inner.cache.fail_bogus(
                    partition.clone(),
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
        let lifetime = match (
            self.stale(request, &policy, forwarder).is_some(),
            answer.costly,
        ) {
            _ if bogus => None,
            (true, Some(Cost::Machine)) => None,
            (true, _) => (!refreshes(&answer)).then_some(policy.settings.stale_reset_ttl),
            (false, _) if prefetching => None,
            (false, _) => answer.failed.then_some(policy.settings.failure_ttl),
        };
        if let Some(lifetime) = lifetime
            && unflushed()
            && self.inner.cache.fail(
                partition,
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

    /// The race of a forwarded question that a client waits for. Answers the reply that goes out,
    /// with its path, and what rebinding protection said of it.
    ///
    /// The race gives each candidate in the order of arrival, and the candidates are judged one at
    /// a time, with the one [`Judging`] and the one [`Spend`] of the question, so validation stays
    /// sequential and no candidate gets a fresh budget. Where the caller gives no `Spend`, the race
    /// makes one for the question. While a candidate is judged, `Race::next` is polled beside it,
    /// so the other exchange goes on and its time is measured; a candidate that arrives meanwhile
    /// waits in a queue. A candidate passes where its judgement gave no failure and rebinding
    /// protection says `Ordinary` or `Allowed`; the first that passes wins, and `Race::settle`
    /// drops the rest. A candidate after another, whose share was reduced before its judgement,
    /// fails alone where it runs out (`alone`). Where none passes, [`fallback`] picks the reply.
    /// The loop ends where the race can give no more candidates, no judgement runs and none waits.
    ///
    /// `dns_forward_races_total` counts the question where two of its exchanges went out at once:
    /// `first` where the first candidate to arrive passed the checks, `later` where it failed them
    /// and a later one passed, `none` where none passed (the choice of the maintainer). A candidate
    /// is a usable reply: the schedule keeps a failure code and a timeout back, so neither is
    /// first.
    async fn race_forward(
        &self,
        forwarder: &Forwarder,
        request: &Request<'_>,
        policy: &Arc<Policy>,
        (seen, spend): (tadoru_core::Seen, Option<&Spend>),
        traced: bool,
    ) -> (Answer<'static>, Rebound) {
        let seen = Some((seen, &self.inner.flushes));
        let own;
        let spend = match spend {
            Some(spend) => spend,
            None => {
                own = Spend::until(tokio::time::Instant::now() + forwarder.resolution.deadline());
                &own
            }
        };
        let fresh = || match traced {
            true => resolver::Path::new(),
            false => resolver::Path::off(),
        };
        // The verdict of rebinding protection on one reply, with its refusal logged. A refusal of a
        // candidate that does not go out is logged and not counted.
        let verdict = |answer: &Answer<'_>| {
            let rebound = self.rebound(request, answer, policy, forwarder);
            if let Rebound::Refused(refusal) = &rebound {
                refusal.log(self.names_at(policy), &request.question);
            }
            rebound
        };
        let mut path = fresh();
        let (judging, race) = forwarder.race(request, Some(spend), &mut path).await;
        let mut race = match race {
            Ok(race) => race,
            Err(error) => {
                let answer = traced_answer(forwarder.unanswered(error, &judging), path);
                let rebound = verdict(&answer);
                return (answer, rebound);
            }
        };
        type Judgement<'j> = std::pin::Pin<
            Box<dyn std::future::Future<Output = (ForwardJudged, resolver::Path)> + Send + 'j>,
        >;
        let mut queue: std::collections::VecDeque<resolver::Candidate> =
            std::collections::VecDeque::new();
        let mut current: Option<(resolver::Entrant, Judgement<'_>)> = None;
        let mut done = false;
        let mut judged = 0usize;
        let mut first: Option<resolver::Entrant> = None;
        let mut paths: Vec<(resolver::Entrant, resolver::Path)> = Vec::new();
        let mut failed: Vec<Failed> = Vec::new();
        let mut winner: Option<(resolver::Entrant, Answer<'static>, Rebound)> = None;
        loop {
            if current.is_none()
                && let Some(candidate) = queue.pop_front()
            {
                // Read before the chase takes the share: a candidate after another fails alone
                // where the one before it spent any of the budget.
                let alone = judging.inherited || (judged > 0 && spend.reduced());
                judged += 1;
                let mut own_path = fresh();
                let judging = &judging;
                let judgement: Judgement<'_> = Box::pin(async move {
                    let judged = forwarder
                        .judge(
                            candidate.reply,
                            candidate.arrived,
                            judging,
                            alone,
                            request,
                            policy,
                            seen,
                            Some(spend),
                            &mut own_path,
                        )
                        .await;
                    (judged, own_path)
                });
                current = Some((candidate.entrant, judgement));
            }
            if done && current.is_none() && queue.is_empty() {
                break;
            }
            let active = current.is_some();
            let judging_now = async {
                match current.as_mut() {
                    Some((_, judgement)) => judgement.as_mut().await,
                    None => std::future::pending().await,
                }
            };
            tokio::select! {
                (judged_reply, own_path) = judging_now, if active => {
                    let Some((entrant, _)) = current.take() else {
                        continue;
                    };
                    paths.push((entrant, own_path));
                    let ForwardJudged {
                        answer,
                        failure,
                        aged,
                    } = judged_reply;
                    let failure = match failure {
                        Some(failure) => Some((failure, Rebound::Ordinary)),
                        None => match verdict(&answer) {
                            Rebound::Refused(refusal) => {
                                Some((Failure::Refused, Rebound::Refused(refusal)))
                            }
                            rebound => {
                                race.settle();
                                winner = Some((entrant, answer, rebound));
                                break;
                            }
                        },
                    };
                    if let Some((failure, rebound)) = failure {
                        failed.push(Failed {
                            entrant,
                            failure,
                            answer,
                            rebound,
                            aged,
                        });
                    }
                }
                next = race.next(), if !done => match next {
                    Some(candidate) => {
                        first.get_or_insert(candidate.entrant);
                        queue.push_back(candidate);
                    }
                    None => done = true,
                },
            }
        }
        let raced = race.raced();
        let count = |outcome: &'static str| {
            if raced {
                counter!(telemetry::FORWARD_RACES, "outcome" => outcome).increment(1);
            }
        };
        if let Some((entrant, answer, rebound)) = winner {
            count(match first == Some(entrant) {
                true => "first",
                false => "later",
            });
            race.join(Some(entrant), paths, &mut path);
            return (traced_answer(answer, path), rebound);
        }
        count("none");
        let failures: Vec<Failure> = failed.iter().map(|failed| failed.failure).collect();
        if let Some(at) = fallback(&failures) {
            let Failed {
                entrant,
                failure,
                answer,
                rebound,
                aged,
            } = failed.swap_remove(at);
            race.join(Some(entrant), paths, &mut path);
            // It waited after its judgement for the rest of the race.
            let answer = traced_answer(aged_to(answer, aged, Instant::now()), path);
            // A refused candidate was read once; any other is read now, as one reply is today.
            let rebound = match failure {
                Failure::Refused => rebound,
                _ => verdict(&answer),
            };
            return (answer, rebound);
        }
        let (selected, unanswered) = race.unanswered();
        let answer = match unanswered {
            // The failure reply of the route is judged as one reply is, where a failure code
            // carries nothing to judge.
            Ok(reply) => {
                forwarder
                    .judge(
                        reply,
                        Instant::now(),
                        &judging,
                        judging.inherited,
                        request,
                        policy,
                        seen,
                        Some(spend),
                        &mut resolver::Path::off(),
                    )
                    .await
                    .answer
            }
            Err(error) => forwarder.unanswered(error, &judging),
        };
        race.join(selected, paths, &mut path);
        let answer = traced_answer(answer, path);
        let rebound = verdict(&answer);
        (answer, rebound)
    }

    /// What to do with an upstream answer that points at an address inside the network.
    ///
    /// [`Rebound::Ordinary`] for every answer on an ordinary server. The chain walk runs only where
    /// the check can act: the setting off returns before the walk rather than after it.
    ///
    /// The refusal carries no records and is remembered nowhere, so the next query reaches a
    /// corrected upstream. The cost of the rule is one forwarded query per client that asks.
    ///
    /// A verdict and nothing else: the caller logs and counts a refusal with [`RebindRefusal::log`]
    /// and [`RebindRefusal::count`], so a race that reads each candidate counts the reply that goes
    /// out alone.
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
        let walked: Vec<&Name<'_>> = chain.targets.iter().collect();
        let reach = match chain.stop {
            Cut::Ended => tadoru_core::Reach::Walked(&walked),
            Cut::TooLong | Cut::Ambiguous | Cut::Crowded => tadoru_core::Reach::Unknown,
        };
        // The subtree this destination is allowed to answer private addresses for, and `None` for
        // every other query. A `[[forward]]` to a resolver on this network exists to answer those,
        // and an entry says so with `rebind_protection = false`. `Policy::exempts` is the rule: a
        // record passes where the forward covering its own name is the one that answered. So one
        // answer cannot carry a private address for a name nobody forwarded, and a nested forward
        // keeps its own names.
        // An alias into this network, checked before an address. The address check reads the rdata of
        // each record for one that points inside, and the rdata of a CNAME holds a name. So
        // `evil.example CNAME nas.home.arpa` carries no address and passes it, the client asks for
        // the target next, and a zone here answers it with the private address. The browser's origin
        // stays `evil.example`, which is the whole of a rebinding attack.
        if let Some((record, target)) = alias_inside(
            &request.question,
            &answer.records,
            policy,
            forwarder,
            &self.inner.flattened,
        ) {
            if rebinding.allows(&request.question.name) {
                return Rebound::Allowed;
            }
            return Rebound::Refused(RebindRefusal::Alias {
                owner: record.name.clone().into_owned(),
                target: target.into_owned(),
            });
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
        // SERVFAIL rather than REFUSED. REFUSED says this server will not do the work for policy
        // reasons (RFC 1035 section 4.1.1), and it did the work. What came back is the thing at
        // fault, so the failure is this server's to report.
        Rebound::Refused(RebindRefusal::Address {
            owner: record.name.clone().into_owned(),
            address,
        })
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
    /// The part of the cache this route reads and writes under `generation`: the part of its stub
    /// for the route of a stub, the part of its suffix for every `[[forward]]`, each at the trust
    /// epoch of the route, and the shared part for the ordinary route. A private answer under a
    /// stub and a public one for the same name are two entries, and neither route reads the other.
    /// The answers of a validating forward rest on the DS set of the route above it, so a new chain
    /// store moves its epoch, and the rest of the cache stays.
    ///
    /// A forward that does not validate has its part too, at epoch 0. A router answers for its
    /// suffix, and its answer can hold an alias to a public name and an address there, or a denial
    /// of it. In the shared part that answer answered every client of the ordinary route, and the
    /// ordinary route's view of a name under the suffix answered the forward. Where the ordinary
    /// route validates, it served the router's set as it was, unchecked. The stub arm stays first,
    /// because the walk of a stub has a suffix of its own. Found by
    /// review.
    ///
    /// The part borrows the name of the route, so a query that names its part copies nothing. A
    /// store that keeps the part owns a copy ([`tadoru_core::Partition::into_owned`]).
    fn partition(&self, generation: Generation) -> tadoru_core::Partition<'_> {
        match (&self.walk, &self.suffix) {
            (Some(RouteWalk::Stub(walk)), _) => {
                tadoru_core::Partition::in_stub(generation, walk.start().apex().borrowed())
                    .at_epoch(self.epoch)
            }
            (None, Some(suffix)) => {
                tadoru_core::Partition::in_forward(generation, suffix.borrowed())
                    .at_epoch(self.epoch)
            }
            _ => generation.into(),
        }
    }

    /// The kind of this route, as the chase of an alias names the route that answered: the stub of
    /// its walk, its `[[forward]]`, or the ordinary route.
    fn kind(&self) -> RouteKind {
        match (&self.walk, &self.suffix) {
            (Some(RouteWalk::Stub(walk)), _) => RouteKind::Stub(walk.start().apex().clone()),
            (_, Some(suffix)) => RouteKind::Forward(suffix.clone()),
            (_, None) => RouteKind::Ordinary,
        }
    }

    /// The route of the names this destination answers, which keeps the spans of one route from
    /// answering a name of another.
    /// `Policy::route` picks the destination, so its suffix is the route: the apex of the walk of a
    /// stub, or the suffix of a `[[forward]]`. A stub and a forward at one name are two routes,
    /// so neither reads the spans of the other. It borrows the name of the route, as
    /// [`Forwarder::partition`] does.
    fn via(&self) -> Via<'_> {
        match (&self.walk, &self.suffix) {
            (Some(RouteWalk::Stub(walk)), _) => {
                Via::Stub(walk.start().apex().borrowed(), self.epoch)
            }
            (_, Some(suffix)) => Via::Forward(suffix.borrowed(), self.epoch),
            (_, None) => Via::Upstream,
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
    /// reads it. `policy` routes the chain questions.
    ///
    /// `spend` is the deadline and the budget of the client question this resolution answers a
    /// part of, where it can cross routes. Its chase spends from that budget. A later half
    /// ends at that deadline at the latest, as an upper bound of the resolution's own clock.
    ///
    /// `traced` says whether the query log will store the path of this answer: the log is on and
    /// `store_names` is on. Otherwise the path is off, and records nothing and costs nothing.
    ///
    /// `waited` says whether a client waits on the question. The offer of a question that nobody
    /// waits on, a prefetch or work of the server, says so, and every walk of the question reads
    /// it: the walk of this route, the lookups inside it, and the chain questions of the chase of
    /// its reply on any route. Each walks as with `recursion_parallel` 1, whatever the setting
    /// says, so it sends no group, and it keeps the hedge and the race of two families of a walk
    /// at 1.
    async fn forward_for(
        &self,
        request: &Request<'_>,
        policy: &Arc<Policy>,
        seen: Option<(tadoru_core::Seen, &Arc<tadoru_core::Flushes>)>,
        spend: Option<&Spend>,
        traced: bool,
        waited: bool,
    ) -> Answer<'static> {
        let path = || match traced {
            true => resolver::Path::new(),
            false => resolver::Path::off(),
        };
        if let Some(walk) = &self.walk {
            // The deadline of the question, where this is a later half of it.
            let until = spend
                .filter(|spend| spend.later())
                .map(|spend| spend.deadline);
            // The path of the walk, and of the chase of a stub's reply, as for a forward.
            let mut path = path();
            let answer = self
                .recurse(
                    walk,
                    request,
                    policy,
                    seen,
                    (spend, until),
                    waited,
                    &mut path,
                )
                .await;
            // The server whose reply ended the walk, as for a forward: a referral before it, a
            // server silent after it, a lookup and a chain question are never it. Only where the
            // answer is the walk's: a SERVFAIL that this server wrote, because the walk failed or a
            // budget ran out, is no server's reply.
            let upstream = match answer.source {
                Source::Recursed => upstream_of_walk(&path),
                _ => None,
            };
            return Answer { upstream, ..answer }.with_path(path);
        }
        // The path of this query: each attempt, and each chain question of the chase, whatever the
        // answer is, a failure included.
        let mut path = path();
        let answer = self
            .forward_traced(request, policy, seen, spend, waited, &mut path)
            .await;
        // The upstream whose reply the client got: the last attempt that a server replied to, a
        // failure code included. A later attempt that timed out does not hide it, and a chain
        // question is never it (`resolver::Path::answered`). Only where the answer stays the
        // upstream's: a SERVFAIL that this server wrote, because a chain question failed or a
        // budget ran out, is no upstream's reply, and its path says what happened.
        let upstream = match answer.source {
            Source::Forwarded => upstream_of(Some(&path)),
            _ => None,
        };
        Answer { upstream, ..answer }.with_path(path)
    }

    /// [`Forwarder::forward_for`] over the upstreams, recording each exchange in `path`: the
    /// resolution, then [`Forwarder::judge`] of its reply or [`Forwarder::unanswered`] of its error,
    /// with the one [`Judging`] of the question.
    async fn forward_traced(
        &self,
        request: &Request<'_>,
        policy: &Arc<Policy>,
        seen: Option<(tadoru_core::Seen, &Arc<tadoru_core::Flushes>)>,
        spend: Option<&Spend>,
        waited: bool,
        path: &mut resolver::Path,
    ) -> Answer<'static> {
        let judging = self.judging(spend, waited);
        let resolved = self
            .resolution
            .resolve_offering(
                request,
                &self.upstreams,
                &self.health,
                judging.until,
                &judging.offer,
                path,
            )
            .await;
        match resolved {
            Ok(reply) => {
                let arrived = Instant::now();
                let alone = judging.inherited;
                self.judge(
                    reply, arrived, &judging, alone, request, policy, seen, spend, path,
                )
                .await
                .answer
            }
            Err(error) => self.unanswered(error, &judging),
        }
    }

    /// The race of `request` over the upstreams of this route, with the one [`Judging`] of the
    /// question, which comes back whatever the race answers, so the error of a race that could not
    /// start is read with it. Its probe, where a rest is due, goes into `path`.
    async fn race<'a>(
        &'a self,
        request: &'a Request<'a>,
        spend: Option<&Spend>,
        path: &mut resolver::Path,
    ) -> (Judging, Result<resolver::Race<'a>, resolver::UpstreamError>) {
        // Only a question that a client waits on races.
        let judging = self.judging(spend, true);
        let race = self
            .resolution
            .race(
                request,
                &self.upstreams,
                &self.health,
                judging.until,
                &judging.offer,
                path,
            )
            .await;
        (judging, race)
    }

    /// What one forwarded question fixes at its start, for the resolution and for the judgement of
    /// each reply: its deadlines, its `until`, its offer, and whether a budget that runs out fails
    /// it alone. A race judges each candidate with the same one, so no candidate gets a fresh
    /// deadline.
    ///
    /// `waited` says whether a client waits on the question, which its offer then carries.
    fn judging(&self, spend: Option<&Spend>, waited: bool) -> Judging {
        // The deadline of the question, where this is a later half of it.
        let until = spend
            .filter(|spend| spend.later())
            .map(|spend| spend.deadline);
        // Whether this later half got less than a whole budget, which only then fails alone.
        let inherited = until.is_some() && spend.is_some_and(Spend::reduced);
        // One deadline for the resolution and the chase of its reply.
        let own = tokio::time::Instant::now() + self.resolution.deadline();
        let deadline = until.map_or(own, |until| until.min(own));
        // One offer for the resolution and the chase of its reply, so a question whose datagram of
        // more than 1232 bytes was lost asks each chain question at 1232 too. Where the
        // question crosses routes, every half shares the offer of its spend.
        let offer = offer_of(spend, waited);
        Judging {
            own,
            deadline,
            until,
            offer,
            inherited,
        }
    }

    /// Judge `reply`, which arrived at `arrived`, as the answer of `request`: the exit of an alias
    /// chain that leaves the route, the chase of validation where this route validates, what the
    /// cache can keep, and the ageing of the records by the time since `arrived`. A reply that
    /// waited while another was judged is aged for that wait too.
    ///
    /// `alone` says that a budget that runs out in this chase fails this question alone, with
    /// `spent()`: a later half whose share was reduced, and in a race a candidate after another
    /// whose share was reduced. The answer comes with why it fails, where it does, for the rank of
    /// a race where no candidate passes.
    #[allow(clippy::too_many_arguments)]
    async fn judge(
        &self,
        reply: Message<'static>,
        arrived: Instant,
        judging: &Judging,
        alone: bool,
        request: &Request<'_>,
        policy: &Arc<Policy>,
        seen: Option<(tadoru_core::Seen, &Arc<tadoru_core::Flushes>)>,
        spend: Option<&Spend>,
        path: &mut resolver::Path,
    ) -> ForwardJudged {
        // A chain that leaves this route with nothing at its end, or with a denial of the
        // ordinary route there, is judged as the aliases before the name of the other route,
        // and nothing of it is kept, the denial included: the pipeline asks that name on its
        // own route. Only where this route validates, so a server
        // with validation off answers as before.
        let exit = self
            .validator
            .as_ref()
            .filter(|_| !resolver::is_failure_code(reply.rcode()))
            .and_then(|_| {
                policy.exit_of(
                    &reply.answers,
                    &reply.authorities,
                    reply.rcode(),
                    &request.question,
                    request.dnssec_ok,
                    &self.kind(),
                )
            });
        // A failure code carries nothing to judge.
        let verdict = match &self.validator {
            Some(validator) if !resolver::is_failure_code(reply.rcode()) => {
                let speaker = resolver::Speaker::Resolver;
                let chase = match &exit {
                    Some(exit) => {
                        let mut before = reply.clone();
                        before.answers = kept_before(&reply.answers, &exit.used);
                        resolver::Chase::aliases(&before, speaker)
                    }
                    None => resolver::Chase::new(&reply, &request.question, speaker),
                };
                match self
                    .chase(
                        validator,
                        chase,
                        request,
                        policy,
                        seen,
                        judging.deadline,
                        spend,
                        &judging.offer,
                        path,
                    )
                    .await
                {
                    // A later half, or a candidate of a race after another, whose chase ran out
                    // of the budget that an earlier one reduced failed for that question alone:
                    // a crypto budget that ends Bogus here was not full when it began. Review
                    // found its Bogus failure held for every client.
                    Ok(verdict) if alone && on_budget(&verdict) => {
                        return ForwardJudged::failed(spent(), Failure::Spent);
                    }
                    Ok(verdict) => Some(verdict),
                    Err(why @ (Unjudged::Unknown | Unjudged::Late)) if alone => {
                        return ForwardJudged::failed(
                            spent_late(why == Unjudged::Late),
                            Failure::Spent,
                        );
                    }
                    Err(why) => return ForwardJudged::failed(why.answer(), Failure::Unjudged(why)),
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
        let kept = match exit {
            Some(_) => resolver::Cacheable::default(),
            None => cacheable(&reply, &request.question),
        };
        // The client counts a time to live from when it gets the answer, so the seconds the
        // chase took come off, as they come off in the cache. Found by review.
        let spent = u32::try_from(arrived.elapsed().as_secs()).unwrap_or(u32::MAX);
        // A chain that leaves the route keeps the half of this route alone, for every
        // client, one with CD and the failure entry of a Bogus half included: what this
        // route said past that name is another route's to say, the denial with it. Review
        // found the whole reply handed to a client with CD.
        let rcode = match exit {
            Some(_) => Rcode::NOERROR,
            None => reply.rcode(),
        };
        let (records, authorities) = match &exit {
            Some(exit) => (kept_before(&reply.answers, &exit.used), Vec::new()),
            None => (reply.answers, reply.authorities),
        };
        let failure = match (failed, bogus(verdict.as_ref())) {
            (true, _) => Some(Failure::Code),
            (false, true) => Some(Failure::Bogus),
            (false, false) => None,
        };
        let answer = Answer {
            arrived: Some(arrived),
            extended: Vec::new(),
            exit: exit.map(|exit| exit.target),
            spent: false,
            resting: false,
            rcode,
            source: Source::Forwarded,
            // Which upstream answered comes from the path, in `forward`.
            upstream: None,
            path: None,
            cacheable: kept.sets,
            denial: kept.denial,
            // A Bogus answer is a failed resolution to the failure cache and to
            // serve-stale.
            failed: failed || bogus(verdict.as_ref()),
            records: aged(records, spent),
            authorities: aged(authorities, spent),
            additionals: Vec::new(),
            required: 0,
            truncated: false,
            // Never. We are repeating somebody else's answer, and AA
            // would claim this server owns the zone.
            authoritative: false,
            soa_line: None,
            blocked: None,
            limited: false,
            skipped: false,
            chain_judged: false,
            timed_out: false,
            costly: None,
            scope: 0,
            verdict,
            held: None,
        };
        ForwardJudged {
            answer,
            failure,
            aged: spent,
        }
    }

    /// The answer where the route gave no reply: `error`, the last thing that went wrong, read as
    /// one attempt at a time reads it, with the deadlines of `judging`.
    fn unanswered(&self, error: resolver::UpstreamError, judging: &Judging) -> Answer<'static> {
        // The suffix, where this client belongs to one. A router that went quiet makes
        // every name under its suffix fail, and a line naming no suffix reads as the
        // ordinary upstream list going down.
        match &self.suffix {
            Some(suffix) => tracing::debug!(%error, %suffix, "forwarding failed"),
            None => tracing::debug!(%error, "forwarding failed"),
        }
        counter!(telemetry::FORWARD_FAILURES, "reason" => error.label()).increment(1);
        // No upstream gave an answer whose alias chain can be walked, and one sent such an
        // answer. A failure of the upstreams, cached as one, and the client learns why.
        if matches!(error, resolver::UpstreamError::Unwalkable { .. }) {
            return Answer::unwalkable();
        }
        // Every upstream of this route rests, so nothing was asked. SERVFAIL, and nothing
        // else: the rest is the cached failure, keyed by the destination as RFC 9520
        // section 3.2 allows, and an entry for the question would outlive a probe that
        // answers. No prefix is held off, because no client caused it. Stale data behind
        // the question still answers, as for any refresh that failed.
        if matches!(error, resolver::UpstreamError::Resting) {
            return Answer {
                resting: true,
                ..Answer::code(Rcode::SERVFAIL)
            };
        }
        let mut answer = Answer::code(Rcode::SERVFAIL);
        // A full socket budget and a deadline spent before any attempt are this server's
        // own, and say nothing about the upstreams. Caching one answered every client
        // SERVFAIL for a failure one client's flood caused, so they are costly instead,
        // which holds off that client's prefix alone. Found by review.
        // So is the deadline of the question of a later half, where it came first: the
        // name did not fail, this question ran out.
        let cut = judging
            .until
            .is_some_and(|until| until < judging.own && tokio::time::Instant::now() >= until);
        let ours = cut
            || matches!(
                error,
                resolver::UpstreamError::NoSocketsLeft { .. }
                    | resolver::UpstreamError::DeadlineSpent { .. }
            );
        answer.failed = !ours;
        answer.costly = ours.then_some(Cost::Machine);
        answer.spent = cut;
        // Nothing answered in time: the last attempt timed out, or a deadline was spent.
        answer.timed_out = cut
            || matches!(
                error,
                resolver::UpstreamError::TimedOut { .. }
                    | resolver::UpstreamError::DeadlineSpent { .. }
            );
        answer
    }
}

/// The offer of a question: that of `spend` where the question crosses routes, so each half
/// shares its state of the size, else a fresh one. Where `waited` is false, nobody waits on the
/// question, and the offer says so to each walk of it.
fn offer_of(spend: Option<&Spend>, waited: bool) -> resolver::Offer {
    let offer = spend.map_or_else(resolver::Offer::default, |spend| spend.offer().clone());
    match waited {
        true => offer,
        false => offer.unwaited(),
    }
}

/// What one forwarded question fixes at its start ([`Forwarder::judging`]).
#[derive(Debug)]
struct Judging {
    /// The end of the resolution's own deadline.
    own: tokio::time::Instant,
    /// The one deadline of the resolution and of the chase of its reply: `own`, or `until` where
    /// that comes first.
    deadline: tokio::time::Instant,
    /// The deadline of the question, where this is a later half of it.
    until: Option<tokio::time::Instant>,
    /// The offer of the question, shared by every datagram of it.
    offer: resolver::Offer,
    /// Whether this later half got less than a whole budget, so a budget that runs out fails it
    /// alone.
    inherited: bool,
}

/// A judged reply: the answer, and why it fails where it does ([`Forwarder::judge`]). Named apart
/// from the `Judged` of blocking.
#[derive(Debug)]
struct ForwardJudged {
    answer: Answer<'static>,
    failure: Option<Failure>,
    /// The whole seconds that the judgement took off each time to live of the answer, from its
    /// arrival to the end of the judgement.
    aged: u32,
}

impl ForwardJudged {
    /// An answer of this server that fails as `failure` says, with no record to age.
    fn failed(answer: Answer<'static>, failure: Failure) -> Self {
        Self {
            answer,
            failure: Some(failure),
            aged: 0,
        }
    }
}

/// `answer`, whose judgement took `aged` whole seconds off each time to live, aged to `now`: the
/// whole seconds since it arrived, less those taken off already, in the answer and the authority
/// sections. So a reply that waited after its judgement loses that wait, and no second is taken
/// twice or kept. An answer with no moment of arrival is this server's, and stays as it is.
fn aged_to(answer: Answer<'static>, aged: u32, now: Instant) -> Answer<'static> {
    let Some(arrived) = answer.arrived else {
        return answer;
    };
    let whole = u32::try_from(now.saturating_duration_since(arrived).as_secs()).unwrap_or(u32::MAX);
    let more = whole.saturating_sub(aged);
    Answer {
        records: self::aged(answer.records, more),
        authorities: self::aged(answer.authorities, more),
        ..answer
    }
}

/// A candidate of a race that did not pass ([`DnsService::race_forward`]): why, its answer, the
/// verdict of rebinding protection where that refused it, and the seconds its judgement aged it.
struct Failed {
    entrant: resolver::Entrant,
    failure: Failure,
    answer: Answer<'static>,
    rebound: Rebound,
    aged: u32,
}

/// Why a judged reply fails, so the rank of a race where no candidate passes reads the cause and
/// not the code of the answer, which is SERVFAIL for most of them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Failure {
    /// A share of the budget that an earlier half or candidate reduced ran out: `spent()`.
    Spent,
    /// Validation found the reply Bogus.
    Bogus,
    /// The chase of the reply gave no verdict.
    Unjudged(Unjudged),
    /// The reply carries a failure code.
    Code,
    /// Rebinding protection refused the answer of the reply (`DnsService::rebound`), which a
    /// race reads after the judgement.
    Refused,
}

impl Failure {
    /// The place of a failed candidate in the rank of [`fallback`], the best first, or `None` for
    /// a failure code, which ranks with the failure reply of the route. A schedule never makes a
    /// reply with a failure code a candidate, so that arm is a guard.
    const fn rank(self) -> Option<u8> {
        match self {
            Self::Spent => Some(0),
            Self::Bogus => Some(1),
            Self::Unjudged(_) => Some(2),
            Self::Refused => Some(3),
            Self::Code => None,
        }
    }
}

/// Which reply goes out of a race where no candidate passed (the choice of the maintainer,
/// 2026-11-09): the place in `failed`, the candidates that failed in the order they were judged, of
/// the one whose answer goes out, or `None` where the route's own answer goes out, which
/// `Race::unanswered` gives: the failure reply of the schedule, else its error.
///
/// The rank, the best first:
///
/// 1. a candidate that ran out of a share an earlier one reduced: `spent()`, SERVFAIL with no
///    failure entry;
/// 2. a Bogus candidate, so a client with CD gets its data and its failure entry is written;
/// 3. a candidate whose chase gave no verdict;
/// 4. a candidate that rebinding protection refused, with the refusal of today;
/// 5. the failure reply of the route, then its error.
///
/// Two of one rank go to the earlier. The rank reads the cause and not the code, so two SERVFAIL
/// answers of different causes rank apart.
fn fallback(failed: &[Failure]) -> Option<usize> {
    failed
        .iter()
        .enumerate()
        .filter_map(|(at, failure)| Some((failure.rank()?, at)))
        .min()
        .map(|(_, at)| at)
}

impl Forwarder {
    /// The same route with `walk` as its walk, its trust epoch and chain store kept.
    fn with_walk(&self, walk: RouteWalk) -> Self {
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
        }
    }

    /// The same route with `chain` as the chain store of its validator, for a route whose links no
    /// longer hold, at `epoch`, a new trust epoch of the build ([`Epochs::next`]).
    fn with_chain(&self, chain: Arc<resolver::Chain>, epoch: u64) -> Self {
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
    async fn chase(
        &self,
        validator: &Arc<resolver::Validator>,
        chase: resolver::Chase,
        request: &Request<'_>,
        policy: &Arc<Policy>,
        seen: Option<(tadoru_core::Seen, &Arc<tadoru_core::Flushes>)>,
        deadline: tokio::time::Instant,
        spend: Option<&Spend>,
        offer: &resolver::Offer,
        path: &mut resolver::Path,
    ) -> Result<resolver::Verdict, Unjudged> {
        let Some(spend) = spend else {
            let judged = self
                .chase_spending(
                    validator, chase, request, policy, seen, deadline, offer, path,
                )
                .await
                .0;
            return late_at(judged, deadline);
        };
        let share = spend.take();
        let chase = chase.with_asked(share.asked).with_budget(share.budget);
        let (judged, chase) = self
            .chase_spending(
                validator, chase, request, policy, seen, deadline, offer, path,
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
        offer: &resolver::Offer,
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
        let system_time = std::time::SystemTime::now();
        let wall = validator.wall(&request.question.name, system_time, Instant::now());
        let anchors = validator.anchors.load();
        // One reading of the list for the whole answer, as of the anchors.
        let negative = validator.negative.load_full();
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
                #[cfg(test)]
                tests::in_step(&validator.chain);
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
        // Whether the store holds the link that `question` asks for now: a live link at the zone
        // that a DS or DNSKEY question is about, in the store where the next step reads it. Another
        // chase can store it after this chase's step read the store and before this chase joins
        // the flight, because a leader stores before it finishes, and the flight is gone then. An
        // SOA question finds an apex, and the store holds nothing that answers it.
        let stored = |question: &Question<'_>| {
            matches!(question.qtype, RecordType::DS | RecordType::DNSKEY)
                && policy
                    .chain_store(&question.name, &validator.chain)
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
                Chased::Done(verdict) => return (Ok(verdict), Some(chase)),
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
            let route = match policy.chain_route(&question) {
                ChainRoute::Ask(route) => route,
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
    async fn ask_chain(
        &self,
        question: &Question<'static>,
        deadline: tokio::time::Instant,
        offer: &resolver::Offer,
        path: &mut resolver::Path,
    ) -> Result<Message<'static>, Unjudged> {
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
        self.ask_unjudged(question, deadline, offer, path).await
    }

    /// [`Self::ask_chain`], with the reply shared, as the single flight of the chain store hands
    /// it on: its TTL counts from now, and it carries `seen`, the count of flushes that the
    /// resolution of the chase that asked started under, and the epoch of `store`, the store of
    /// its flight, read before it asks.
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
            .map(|message| resolver::ChainReply::new(message, Instant::now(), seen, epoch))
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
    async fn ask_with_dnssec(&self, question: &Question<'static>) -> Option<Message<'static>> {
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
    async fn ask_unjudged(
        &self,
        question: &Question<'static>,
        until: tokio::time::Instant,
        offer: &resolver::Offer,
        path: &mut resolver::Path,
    ) -> Result<Message<'static>, Unjudged> {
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
                    Ok(Ok(walked)) => Ok(walked.reply),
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
                    false => Ok(reply),
                }),
        }
    }
}

impl Forwarder {
    /// The state of each reply to the SOA question of a probe, `None` where no reply came. The
    /// walk from the root and the walk of a stub ask each server of the zone, and an upstream list
    /// gives one reply. `validator` judges the reply of an upstream list and each reply of the walk
    /// of a stub, with every negative trust anchor ignored. The walk from the root judges with its
    /// own validator in the same way (`resolver::Iteration::probe`).
    ///
    /// `None` where a reply of the walk of a stub or of the upstreams holds an alias. The walk from
    /// the root follows an alias in its own walk and judges it with its own store, as before. The
    /// probe follows no alias, so it
    /// cannot decide, and the entry stays until it ends. Such a reply is not a silent server, which
    /// a Secure reply beside it would outweigh. `None` too where the stub is past its expire, or a
    /// chain question of a reply found a stub past its expire.
    async fn probe(
        &self,
        validator: &resolver::Validator,
        question: &Question<'static>,
        policy: &Arc<Policy>,
        seen: (tadoru_core::Seen, &Arc<tadoru_core::Flushes>),
    ) -> Option<Vec<Option<tadoru_core::Validation>>> {
        let deadline = tokio::time::Instant::now() + self.resolution.deadline();
        let validator = validator.ignoring_negative_anchors();
        let (replies, validator) = match &self.walk {
            Some(RouteWalk::Root(walk)) => return Some(walk.probe(&question.name, deadline).await),
            // The walk of a stub gives the reply of each server of the zone, as the walk from the
            // root asks each one, and the route judges each reply as it judges a walk. A stub that
            // validates nothing is probed by a walk that asks for DNSSEC, with a chain store for
            // the probe alone, so the links of its private zone reach no store that a route reads.
            // Review found one server asked, and an entry under an `insecure` stub never probed.
            Some(RouteWalk::Stub(walk)) => {
                let validator = match &self.validator {
                    Some(_) => validator,
                    None => resolver::Validator {
                        chain: Arc::new(resolver::Chain::new(resolver::Chain::FORWARD_BYTES)),
                        ..validator
                    },
                };
                // Past the expire the servers can be gone, so the probe asks none, and it decides
                // nothing: `Failed`, as a probe with no reply. Review found it read as one with
                // nothing to ask.
                let Ok(replies) = walk
                    .clone()
                    .with_dnssec(true)
                    .probe(&question.name, deadline)
                    .await
                else {
                    return None;
                };
                (replies, validator)
            }
            // A reply of the upstreams that holds an alias fails the probe, as one of a stub does:
            // the chain of its target takes routes that the trust of the probe does not note
            // (`Policy::chain_marks`). Review found the target judged.
            None => {
                let reply = resolver::ProbeReply::of(self.ask_with_dnssec(question).await);
                (vec![reply], validator)
            }
        };
        let validator = Arc::new(validator);
        let request = Request {
            dnssec_ok: true,
            ..Request::new(question.clone())
        };
        let mut states = Vec::with_capacity(replies.len());
        for reply in replies {
            let reply = match reply {
                resolver::ProbeReply::Read(reply) => reply,
                resolver::ProbeReply::Silent => {
                    states.push(None);
                    continue;
                }
                resolver::ProbeReply::Alias => return None,
            };
            let chase = resolver::Chase::new(&reply, question, resolver::Speaker::Resolver);
            match self
                .chase(
                    &validator,
                    chase,
                    &request,
                    policy,
                    Some(seen),
                    deadline,
                    None,
                    // The probe is work of the server, so its chain questions send no group.
                    &resolver::Offer::default().unwaited(),
                    &mut resolver::Path::off(),
                )
                .await
            {
                Ok(verdict) => states.push(Some(verdict.validation)),
                Err(Unjudged::StubExpired) => return None,
                Err(Unjudged::Unknown | Unjudged::Late) => states.push(None),
            }
        }
        Some(states)
    }
}

impl Forwarder {
    /// Walk to the answer, and turn it into one for the client the way a forwarded one is.
    ///
    /// The walk answers with a reply as a name server sends one, so `cacheable` reads it by the
    /// rules it reads any other reply by. A failure the network caused is marked failed, so the
    /// failure cache remembers it. A failure this server caused is not: a spent budget, a deadline,
    /// a full socket budget and a root that could not be primed say nothing about the name, and
    /// caching one denies a name that works (RFC 9520 section 3).
    ///
    /// `spend` and `until` are those of [`Forwarder::forward_for`]: the walk ends at `until` at the
    /// latest, and the chase of a stub's reply spends from `spend`.
    ///
    /// Each exchange of the walk, and each chain question of the chase of a stub's reply, is
    /// recorded in `path`.
    // The parts of one question that its walk and the chase of its reply read.
    #[allow(clippy::too_many_arguments)]
    async fn recurse(
        &self,
        walk: &RouteWalk,
        request: &Request<'_>,
        policy: &Arc<Policy>,
        seen: Option<(tadoru_core::Seen, &Arc<tadoru_core::Flushes>)>,
        (spend, until): (Option<&Spend>, Option<tokio::time::Instant>),
        waited: bool,
        path: &mut resolver::Path,
    ) -> Answer<'static> {
        let own = tokio::time::Instant::now() + self.resolution.deadline();
        let deadline = until.map_or(own, |until| until.min(own));
        // Whether this later half got less than a whole budget, which only then fails alone.
        let inherited = until.is_some() && spend.is_some_and(Spend::reduced);
        // One offer for the walk and the chase of its reply, the offer of the question
        // where it crosses routes, which says whether a client waits on it.
        let offer = offer_of(spend, waited);
        let walked = match (walk, spend) {
            // The walk from the root judges its answer itself, so it takes the share of the
            // question for its own chases and gives back the rest. Review found it
            // starting each later half on a fresh budget.
            (RouteWalk::Root(walk), Some(spend)) => {
                let (walked, left) = walk
                    .resolve_sharing(request, deadline, spend.take(), &offer, path)
                    .await;
                spend.give_share(left);
                walked
            }
            (RouteWalk::Root(walk), None) => {
                walk.resolve_offering(request, deadline, &offer, path).await
            }
            (RouteWalk::Stub(walk), _) => {
                walk.resolve_offering(request, deadline, &offer, path).await
            }
        };
        // A later half whose walk ran out of what an earlier half left of the budget of its
        // question fails for that question alone. A whole budget run out is a
        // failure of the name.
        let ran_out = match &walked {
            Ok(walked) => walked.verdict.as_ref().is_some_and(on_budget),
            Err(error) => matches!(
                error,
                resolver::IterationError::Spent(resolver::Bound::Chain)
                    | resolver::IterationError::DeadlineSpent
            ),
        };
        if inherited && ran_out && matches!(walk, RouteWalk::Root(_)) {
            let late = matches!(walked, Err(resolver::IterationError::DeadlineSpent));
            return spent_late(late);
        }
        match walked {
            Ok(walked) => {
                // A chain that leaves a stub is no answer to the question until it is chased on the
                // route of its target.
                let leaves = match walk {
                    RouteWalk::Stub(walk) => chain_exit_outside(
                        &walked.reply.answers,
                        &request.question,
                        walk.start().apex(),
                    )
                    .is_some(),
                    RouteWalk::Root(_) => false,
                };
                // The walk from the root judges its answer itself. The walk of a stub cannot reach
                // the parent of its apex, so the route judges its reply by the chain of trust, as it
                // judges the reply of a forward, with each chain question on the route of its name.
                // A chain that leaves the stub is judged as its aliases alone: the name at its end
                // is another route's to answer or deny. Review found it read as a denial.
                //
                // What the cache keeps is read first, from the walk, which knows whether its server
                // sent a denial bare. The reply cannot say it.
                let kept = walked.cacheable(&request.question);
                let verdict = match (walk, &self.validator) {
                    (RouteWalk::Stub(_), Some(validator))
                        if !resolver::is_failure_code(walked.reply.rcode()) =>
                    {
                        let speaker = resolver::Speaker::Resolver;
                        let chase = match leaves {
                            true => resolver::Chase::aliases(&walked.reply, speaker),
                            false => {
                                resolver::Chase::new(&walked.reply, &request.question, speaker)
                            }
                        };
                        match self
                            .chase(
                                validator, chase, request, policy, seen, deadline, spend, &offer,
                                path,
                            )
                            .await
                        {
                            // A later half whose chase ran out of the budget of its question
                            // failed for that question alone: a crypto budget that ends Bogus
                            // here was not full when it began. Review found its Bogus failure
                            // held for every client.
                            Ok(verdict) if inherited && on_budget(&verdict) => {
                                return spent();
                            }
                            Ok(verdict) => Some(verdict),
                            Err(why @ (Unjudged::Unknown | Unjudged::Late)) if inherited => {
                                return spent_late(why == Unjudged::Late);
                            }
                            Err(why) => return why.answer(),
                        }
                    }
                    _ => walked.verdict,
                };
                let failed = bogus(verdict.as_ref());
                let reply = walked.reply;
                // The client counts a time to live from when it gets the answer, so the seconds the
                // walk spent after its earliest reply come off, as they come off in the cache.
                let spent = walked.arrived.map_or(0, |arrived| {
                    u32::try_from(arrived.elapsed().as_secs()).unwrap_or(u32::MAX)
                });
                // So the cache does not take a chain that leaves a stub as an answer. Found by
                // review.
                let kept = match leaves {
                    true => resolver::Cacheable::default(),
                    false => kept,
                };
                // The SCOPE the servers returned to the client subnet option, which the walk
                // carries back on its reply. None came back is SCOPE 0.
                let scope = reply
                    .edns
                    .as_ref()
                    .and_then(Edns::client_subnet)
                    .and_then(Result::ok)
                    .map_or(0, |option| option.scope());
                Answer {
                    exit: None,
                    spent: false,
                    resting: false,
                    arrived: walked.arrived,
                    extended: Vec::new(),
                    scope,
                    verdict,
                    held: None,
                    rcode: reply.rcode(),
                    source: Source::Recursed,
                    upstream: None,
                    path: None,
                    cacheable: kept.sets,
                    denial: kept.denial,
                    failed,
                    records: aged(reply.answers, spent),
                    authorities: aged(reply.authorities, spent),
                    additionals: Vec::new(),
                    required: 0,
                    truncated: false,
                    // Never. This server walked to the answer and does not hold the zone.
                    authoritative: false,
                    soa_line: None,
                    blocked: None,
                    limited: false,
                    skipped: false,
                    chain_judged: false,
                    timed_out: false,
                    costly: None,
                }
            }
            // The servers of a learned stub past their expire can be gone, so its walk asks none
            // of them, a walk under way when the expire passed included. SERVFAIL with code 22, and
            // no failure for the failure cache, so the answer of the next refresh is not held off.
            Err(resolver::IterationError::StubExpired { .. }) => Unjudged::StubExpired.answer(),
            Err(error) => {
                tracing::debug!(%error, "recursion failed");
                counter!(telemetry::RECURSION_FAILURES, "reason" => error.label()).increment(1);
                if matches!(error, resolver::IterationError::Unwalkable { .. }) {
                    return Answer::unwalkable();
                }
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
                answer.timed_out = walk_timed_out(&error);
                answer
            }
        }
    }
}

/// Which kind of costly failure an answer is.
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

/// What a restore of the answer cache did.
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
    /// Too many distinct questions are in flight, which is the bound of the single flight.
    Full,
    /// The payer of a prefetch spent the first half of its resolution budget, which is all a
    /// prefetch may spend. Counted as a skipped prefetch and nowhere else.
    Spent,
}

/// A resolution of one question, started or joined by [`DnsService::refresh`]. The variants carry
/// the names of `resolver::Admitted`, which is what they come from.
enum Refresh {
    /// This call started it, in a task of its own. The receiver hears the answer.
    Leader(resolver::Waiting<Arc<Answer<'static>>>),
    /// One was running already, and this call joined it.
    Waiter(resolver::Waiting<Arc<Answer<'static>>>),
    /// None started, and the `Refusal` says why.
    Refused(Refusal),
}

/// Why a resolution was wanted, and who pays for it.
///
/// The client lives inside the variants that have one. A resolution no client asked for then has no
/// client to invent, which is the auto prefetch.
#[derive(Debug, Clone, Copy)]
enum Trigger {
    /// A client asked, and waits with no bound.
    Query { client: std::net::IpAddr },
    /// A client asked, found stale data, and waits `stale_max_wait_ms` at most.
    Stale { client: std::net::IpAddr },
    /// A client's hit found the entry due, and the client pays. Nobody waits.
    Prefetch { client: std::net::IpAddr },
    /// The server asked for itself, for the flattening task of an ANAME. No client pays, and the
    /// task waits.
    Background,
}

/// Who a query comes from: a client at its address, or the server itself, for the flattening task
/// of an ANAME. The server has no address, so nothing that
/// reads the address of a client can read one for it.
///
/// A client carries the transport its query came over too, because a refusal in a zone carries
/// Extended DNS Error 18 over a connection alone.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Origin {
    Client {
        address: std::net::IpAddr,
        transport: Transport,
    },
    Server,
}

impl Origin {
    /// The address of the client, or `None` for the server.
    fn client(self) -> Option<std::net::IpAddr> {
        match self {
            Self::Client { address, .. } => Some(address),
            Self::Server => None,
        }
    }
}

impl Trigger {
    /// The client whose query caused the work, or `None` for work of the server.
    fn client(self) -> Option<std::net::IpAddr> {
        match self {
            Self::Query { client } | Self::Stale { client } | Self::Prefetch { client } => {
                Some(client)
            }
            Self::Background => None,
        }
    }

    /// Whether a client waits on this resolution. A costly failure of one that nobody waits on
    /// holds no prefix, because no client asked.
    fn waited_on(self) -> bool {
        match self {
            Self::Query { .. } | Self::Stale { .. } => true,
            // The task waits, but no client asked, so no prefix is held.
            Self::Prefetch { .. } | Self::Background => false,
        }
    }

    /// The label on `dns_cache_refreshes_total`, or `None` for a plain miss, which the miss
    /// counter counts.
    fn refresh_label(self) -> Option<&'static str> {
        match self {
            Self::Query { .. } | Self::Background => None,
            Self::Stale { .. } => Some("stale"),
            Self::Prefetch { .. } => Some("prefetch"),
        }
    }
}

/// A read of the cache as an answer. One that the spans made is not a hit of the answer cache, so
/// it moves no hit counter. It counts in `dns_cache_synthesized_total` instead, and the query log
/// names it apart.
fn read_answer(found: resolver::CachedAnswer, meters: &meters::Meters) -> Answer<'static> {
    if found.synthesized {
        // The spans make a denial or a wildcard answer. A denial at the end of an alias chain
        // carries the chain as records, so the rcode and the SOA give the kind, not the records.
        let kind = match found.negative() {
            None => "wildcard",
            Some(kind) => {
                debug_assert!(matches!(kind, "nxdomain" | "nodata"), "spans made {kind}");
                kind
            }
        };
        counter!(cache::telemetry::SYNTHESIZED, "kind" => kind).increment(1);
        from_cache(found, Source::Synthesized)
    } else {
        from_cache(counted_hit(found, meters), Source::Cache)
    }
}

/// A cache hit, counted: a hit, and a negative hit of its kind where it is one.
fn counted_hit(found: resolver::CachedAnswer, meters: &meters::Meters) -> resolver::CachedAnswer {
    meters.now().count_hit();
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
/// the data.
///
/// Where the route does not validate, the CD and DO bits still bypass it. A query with checking
/// disabled asks the upstream for data it would otherwise refuse, and storing that would serve it
/// to the next client. A query with DO wants signatures that nothing stores, and a cached answer
/// would hand a validating client an unsigned copy of a signed name. A `[[forward]]` with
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

/// Whether a verdict is Bogus because a crypto budget ran out, which says nothing about the zone.
fn on_budget(verdict: &resolver::Verdict) -> bool {
    matches!(
        verdict.validation,
        tadoru_core::Validation::Bogus(tadoru_core::Fault::Budget(_))
    )
}

/// Whether a verdict says the answer failed validation.
fn bogus(verdict: Option<&resolver::Verdict>) -> bool {
    verdict.is_some_and(|verdict| matches!(verdict.validation, tadoru_core::Validation::Bogus(_)))
}

/// The client's own DNSSEC bits, read from its query. The bits of an outgoing query are this
/// server's where it validates, so these travel to the writer on their own.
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
        let tadoru_core::BadAnswer {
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
/// SERVFAIL for any other.
///
/// A client with CD set asked for the data, so it gets it whatever the clock says. `Indeterminate`
/// for another reason, such as a trust point that was deleted, is not this file's: it stays the
/// data with AD clear, and the trust anchor code owns it.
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
        Some(tadoru_core::Validation::Bogus(
            tadoru_core::Fault::Expired | tadoru_core::Fault::NotYetValid
        ))
    );
    if on_times
        && validator
            .clock
            .clock(std::time::SystemTime::now(), Instant::now())
            == tadoru_core::Clock::Assumed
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

/// What a key of [`one_set_of_any`] names: the records of one type at the name, or the signatures
/// at the name that cover one type.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AnySet {
    Of(RecordType),
    SignaturesOf(RecordType),
}

/// Keep one set of the name in an answer to QTYPE ANY over plain UDP (RFC 8482 section 4.1).
///
/// The set is the smallest complete one by [`Record::wire_len`], with, where DO is set, the RRSIG
/// records at the name that cover it. The lowest type code breaks a tie. RRSIG, NSEC and NSEC3 are
/// not candidates while another set is there, and with DO clear none of them stays. A name that
/// holds only DNSSEC records keeps its smallest NSEC or NSEC3 set with its signatures, or else its
/// smallest group of signatures of one covered type, whatever DO says, so a name with data never
/// answers an empty NOERROR.
///
/// Of the other names, only a DNAME at an ancestor of the name stays, in the class of the
/// question, with its signatures where DO is set: the synthesized CNAME at the name needs it
/// (RFC 6672 section 3.2). That rule holds where the name holds no record too. The authority
/// section keeps the proof of a wildcard, the NSEC and NSEC3 records and the RRSIG records that
/// cover them, where DO is set, and nothing where it is clear. The additional section goes. An answer with no record, or with
/// another code, is left as it is.
fn one_set_of_any(answer: &mut Answer<'_>, question: &Question<'_>, dnssec_ok: bool) {
    if question.qtype != RecordType::ANY
        || answer.rcode != Rcode::NOERROR
        || answer.records.is_empty()
    {
        return;
    }
    let meta = |rtype: RecordType| {
        matches!(
            rtype,
            RecordType::RRSIG | RecordType::NSEC | RecordType::NSEC3
        )
    };
    let covered = |record: &Record<'_>| match &record.rdata {
        RData::Rrsig(signature) => Some(signature.type_covered()),
        _ => None,
    };
    let at_name =
        |record: &Record<'_>| record.name == question.name && record.class == question.qclass;
    let key_of = |record: &Record<'_>| match covered(record) {
        Some(rtype) => AnySet::SignaturesOf(rtype),
        None => AnySet::Of(record.record_type()),
    };
    // Each key at the name once, in the order of the answer.
    let mut keys: Vec<AnySet> = Vec::new();
    for record in answer.records.iter().filter(|record| at_name(record)) {
        let key = key_of(record);
        if !keys.contains(&key) {
            keys.push(key);
        }
    }
    let size = |key: AnySet, signed: bool| -> usize {
        answer
            .records
            .iter()
            .filter(|record| at_name(record))
            .filter(|record| match (key, key_of(record)) {
                (AnySet::Of(want), AnySet::Of(have)) => want == have,
                (AnySet::Of(want), AnySet::SignaturesOf(have)) => signed && want == have,
                (AnySet::SignaturesOf(want), AnySet::SignaturesOf(have)) => want == have,
                (AnySet::SignaturesOf(_), AnySet::Of(_)) => false,
            })
            .map(Record::wire_len)
            .sum()
    };
    let smallest = |candidates: Vec<AnySet>, signed: bool| {
        candidates.into_iter().min_by_key(|key| {
            let code = match key {
                AnySet::Of(rtype) | AnySet::SignaturesOf(rtype) => rtype.value(),
            };
            (size(*key, signed), code)
        })
    };
    let data: Vec<AnySet> = keys
        .iter()
        .copied()
        .filter(|key| matches!(key, AnySet::Of(rtype) if !meta(*rtype)))
        .collect();
    let denials: Vec<AnySet> = keys
        .iter()
        .copied()
        .filter(|key| matches!(key, AnySet::Of(rtype) if meta(*rtype)))
        .collect();
    let signatures: Vec<AnySet> = keys
        .iter()
        .copied()
        .filter(|key| matches!(key, AnySet::SignaturesOf(_)))
        .collect();
    // The set, and whether its signatures go with it. `None` where the name holds no record, and
    // the rest of the answer is then held to the rule of other names alone.
    let kept = match smallest(data, dnssec_ok) {
        Some(key) => Some((key, dnssec_ok)),
        None => smallest(denials, true)
            .or_else(|| smallest(signatures, true))
            .map(|key| (key, true)),
    };
    let dname_above = |record: &Record<'_>| {
        record.class == question.qclass
            && record.name != question.name
            && question.name.is_subdomain_of(&record.name)
            && (record.record_type() == RecordType::DNAME
                || (dnssec_ok && covered(record) == Some(RecordType::DNAME)))
    };
    answer.records.retain(|record| {
        if !at_name(record) {
            return dname_above(record);
        }
        let Some((kept, signed)) = kept else {
            return false;
        };
        match (kept, key_of(record)) {
            (AnySet::Of(want), AnySet::Of(have)) => want == have,
            (AnySet::Of(want), AnySet::SignaturesOf(have)) => signed && want == have,
            (AnySet::SignaturesOf(want), AnySet::SignaturesOf(have)) => want == have,
            (AnySet::SignaturesOf(_), AnySet::Of(_)) => false,
        }
    });
    // The proof of a wildcard: NSEC and NSEC3, and the RRSIG records that cover them.
    match dnssec_ok {
        true => answer.authorities.retain(|record| {
            matches!(record.record_type(), RecordType::NSEC | RecordType::NSEC3)
                || matches!(covered(record), Some(RecordType::NSEC | RecordType::NSEC3))
        }),
        false => answer.authorities.clear(),
    }
    answer.additionals.clear();
    answer.required = 0;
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
    // The clock gate first: a name it cannot judge is the data or a SERVFAIL, by the name asked.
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
        matches!(validation, tadoru_core::Validation::Bogus(_)) && !asked.checking_disabled;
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
    // A SERVFAIL holds no data for AD to vouch for, though the SERVFAIL of a chain into a stopped
    // zone keeps the state of the answer it replaced. AD says that the records of the answer and
    // the authority sections are authentic (RFC 4035 section 3.2.3), so every other code keeps it,
    // such as a YXDOMAIN whose DNAME was proved (RFC 6672 section 2.2). Review found an allowlist
    // of NOERROR and NXDOMAIN that cleared AD there.
    let authentic = validation == tadoru_core::Validation::Secure
        && judged
        && answer.rcode != Rcode::SERVFAIL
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
        Source::Cache | Source::Stale | Source::Synthesized => Proofs::Stored,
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
/// reason among its sets. A trust point that was deleted belongs to the trust anchor code, and it
/// stays the data with AD clear. The gate acts on this verdict alone, and its codes say so.
fn clock_alone(verdict: &resolver::Verdict) -> bool {
    let of = |state: tadoru_core::Validation| match state {
        tadoru_core::Validation::Indeterminate(reason) => Some(reason),
        _ => None,
    };
    of(verdict.validation) == Some(tadoru_core::Undecided::Clock)
        && verdict
            .sets
            .iter()
            .filter_map(|judged| of(judged.validation))
            .all(|reason| reason == tadoru_core::Undecided::Clock)
}

/// The Extended DNS Error that says why the state of `answer` is not Secure, as this client gets it.
///
/// It is decided here rather than where the state was judged, because two facts of this client
/// decide it. The CD bit is one: the clock gate does not act for a client with CD set, so that
/// client gets no code for the clock. The other is the response code
/// the gate left. An answer shared by the single flight gets it once for each waiter. An answer
/// this server wrote itself was judged by nobody, so it gets none.
fn validation_code(
    answer: &Answer<'_>,
    asked: Asked,
    policy: &Policy,
) -> Option<ExtendedError<'static>> {
    use tadoru_core::{Clock, Undecided, Validation};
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
/// the order of the alias chain.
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
    if verdict.validation == tadoru_core::Validation::Secure
        || !matches!(answer.rcode, Rcode::NOERROR | Rcode::NXDOMAIN)
    {
        return Vec::new();
    }
    let standing = validator.negative.load();
    let mut entries: Vec<&tadoru_core::NegativeAnchor> = verdict.passed();
    if verdict.sets.is_empty() && !standing.is_empty() {
        let now = std::time::SystemTime::now();
        let chain = chain_of(question, &answer.records);
        for name in std::iter::once(&question.name).chain(chain.targets.iter()) {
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

/// The codes of one answer in the order the wire carries them, each code once.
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
/// proved broken.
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

/// Why the chase of a reply gave no verdict.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Unjudged {
    /// No reply to a chain question for a cause other than time, such as a failure code, a route
    /// with nobody to ask, or a chain that could not be built.
    Unknown,
    /// Nothing answered the chain questions of the chase in time: its deadline passed before it
    /// reached a verdict, or a chain question that it asked ran out of time on its own attempt or
    /// deadline, and the chase gave no verdict without that reply. Its answer says so in
    /// `timed_out`, so the lookup of the server reads it as a timeout.
    Late,
    /// The route of a chain question is the walk of a learned stub past its expire, whose servers
    /// can be gone.
    StubExpired,
}

impl Unjudged {
    /// The answer of a question whose reply was not judged. A learned stub past its expire
    /// answers SERVFAIL with code 22, and no failure for the failure cache, so the answer of the
    /// next refresh is not held off.
    fn answer(self) -> Answer<'static> {
        match self {
            Self::Unknown => unvalidated(),
            Self::Late => Answer {
                timed_out: true,
                ..unvalidated()
            },
            Self::StubExpired => {
                Answer::code(Rcode::SERVFAIL).with_extended(InfoCode::NO_REACHABLE_AUTHORITY)
            }
        }
    }
}

/// Whether a walk failed because it ran out of its deadline: in the walk, or while it primed the
/// root. A walk whose servers each timed out ends with another error, such as
/// an unresolvable zone, and reads as no timeout, in its own answer as in a chain question.
fn walk_timed_out(error: &resolver::IterationError) -> bool {
    matches!(
        error,
        resolver::IterationError::DeadlineSpent
            | resolver::IterationError::Priming(resolver::PrimingError::DeadlineSpent)
    )
}

/// A chase that gave no verdict, read against its `deadline`: where the deadline has passed, the
/// chain question that went unanswered went so for want of time, so the chase is
/// [`Unjudged::Late`]. A chain question that the deadline cuts ends as
/// one with no reply, and the chase can then end on the step after it, before its own read of the
/// clock.
fn late_at(
    judged: Result<resolver::Verdict, Unjudged>,
    deadline: tokio::time::Instant,
) -> Result<resolver::Verdict, Unjudged> {
    match judged {
        Err(Unjudged::Unknown) if tokio::time::Instant::now() >= deadline => Err(Unjudged::Late),
        judged => judged,
    }
}

fn unvalidated() -> Answer<'static> {
    let mut answer = Answer::code(Rcode::SERVFAIL);
    answer.costly = Some(Cost::Question);
    answer
}

/// The failure of a later half of a chase across routes that ran out of what was left of its
/// question: its deadline, its chain questions or its crypto budget. The name did
/// not fail, so nothing remembers it, and a client that waited on it asks again.
fn spent() -> Answer<'static> {
    Answer {
        costly: Some(Cost::Machine),
        spent: true,
        ..Answer::code(Rcode::SERVFAIL)
    }
}

/// [`spent`], where `late` says that what ran out was the deadline, so the answer says that nothing
/// answered in time. A budget that ran out is no timeout.
fn spent_late(late: bool) -> Answer<'static> {
    Answer {
        timed_out: late,
        ..spent()
    }
}

/// The answer a client gets from what the cache holds.
///
/// The records carry what is left of their time to live, not what arrived (RFC 2181 section 8),
/// so every cache downstream expires in step with this one. A denial comes back with its own
/// response code and the SOA that says how long it is good for. A stale answer carries the stale
/// answer time to live on every stale link, which the cache gave it.
///
/// A stale answer carries code 3, and a stale NXDOMAIN code 19 alone, because section 4.20 of RFC
/// 8914 defines 19 for that answer and 3 beside it says nothing more.
///
/// It does not read `CachedAnswer::synthesized`. `read_answer` is its one reader. A stale read
/// passes no spans to the cache, so a stale answer is never synthesized.
fn from_cache(found: resolver::CachedAnswer, source: Source) -> Answer<'static> {
    let failed = found.negative() == Some("failed");
    let extended = match (source, found.rcode) {
        (Source::Stale, Rcode::NXDOMAIN) => {
            vec![ExtendedError::new(InfoCode::STALE_NXDOMAIN_ANSWER)]
        }
        (Source::Stale, Rcode::NOERROR) => vec![ExtendedError::new(InfoCode::STALE_ANSWER)],
        _ => Vec::new(),
    };
    Answer {
        exit: None,
        spent: false,
        resting: false,
        arrived: None,
        extended,
        rcode: found.rcode,
        records: found.records,
        source,
        upstream: None,
        path: None,
        authorities: found.authorities,
        additionals: Vec::new(),
        required: 0,
        truncated: false,
        // Already remembered, which is how it came to be here.
        cacheable: Vec::new(),
        denial: None,
        // A failure entry is a failed resolution, read again. The chase across routes holds its
        // own question off where the target's entry says so.
        failed,
        authoritative: false,
        soa_line: None,
        blocked: None,
        limited: false,
        skipped: false,
        chain_judged: false,
        timed_out: false,
        costly: None,
        scope: 0,
        // The weakest state of the links it was read from. No set of it is judged again.
        held: found.held,
        verdict: (found.validation != tadoru_core::Validation::Unchecked).then(|| {
            resolver::Verdict {
                validation: found.validation,
                sets: Vec::new(),
            }
        }),
    }
}

/// Whether an answer refreshes the question it answers (RFC 8767 section 4).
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
        && !matches!(answer.validation(), tadoru_core::Validation::Bogus(_))
}

/// What a query waiting with no bound is told, from what its resolution sent.
/// The answer of a flight, read as a client's where a client asked. The coalescing counters count
/// the reads of clients alone, so the server's own lookup moves neither.
async fn heard(
    answer: &mut resolver::Waiting<Arc<Answer<'static>>>,
    origin: Origin,
) -> Option<Arc<Answer<'static>>> {
    match origin {
        Origin::Client { .. } => answer.recv_for_client().await,
        Origin::Server => answer.recv().await,
    }
}

fn received(answer: Option<Arc<Answer<'static>>>) -> Answer<'static> {
    match answer {
        Some(answer) => (*answer).clone(),
        // The leader's task ended without sending, which a panic inside it would do. SERVFAIL is
        // what this server says when it could not resolve.
        None => Answer::code(Rcode::SERVFAIL),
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
    /// The query carried none, and `ecs_network` names a network of the family of the client,
    /// which stands in for its address in each query of the walk. The option is
    /// built once, here, so the query, the lookup, the store, the flight, the refresh and the hold
    /// of a failure all read one network. The client gets no option back: none in, none out.
    Declared(ClientSubnet),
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
            Self::Absent | Self::Declared(_) => None,
            Self::Ignored(option) | Self::Honoured(option) => Some(option),
        }
    }
}

impl Deciding<'_> {
    /// The address of the client that asked, or `None` for the server.
    fn client(&self) -> Option<std::net::IpAddr> {
        self.origin.client()
    }

    /// Who this query reads the network-aware store as, or `None` where it reads nothing there.
    ///
    /// An honoured option is read by the network it names, SOURCE included, so a SOURCE of zero
    /// reads only what a zero source stored. An ignored option reads nothing: it never reaches the
    /// cache, and reading by the sender's own address answered with SCOPE 0 for an answer that was
    /// tailored. A query with no option is read by its own address. Found by review.
    ///
    /// A declared network is read as a trusted option of that network is, its SOURCE included. A
    /// network shorter than `ecs_send` stores a reply with a longer SCOPE for that exact SOURCE
    /// alone, and a read with no SOURCE would never find it (RFC 7871 section 7.3.1).
    fn asker(&self) -> Option<scoped::Asker> {
        match self.subnet {
            Subnet::Honoured(option) | Subnet::Declared(option) => Some(scoped::Asker {
                address: option.address(),
                source: Some(option.source()),
            }),
            Subnet::Ignored(_) => None,
            // The server's own lookup has no address, and reads nothing there.
            Subnet::Absent => self.client().map(|address| scoped::Asker {
                address,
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
/// no part of the address, so the answer is good for every client.
fn inbound_subnet(
    request: &Message<'_>,
    sender: std::net::IpAddr,
    policy: &tadoru_core::SubnetPolicy,
) -> Subnet {
    let Some(Some(Ok(option))) = request.edns.as_ref().map(Edns::client_subnet) else {
        return declared(sender, policy);
    };
    if option.scope() != 0 {
        return declared(sender, policy);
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

/// The network that `ecs_network` declares for the family of `client`, as the option a query of
/// the walk carries, or [`Subnet::Absent`] where it declares none or the outbound direction is off.
///
/// The declaration is a SOURCE that the operator chose, not the most this server caches:
/// `bits_for` stays what `ecs_send` says. The configuration keeps the network within those bits,
/// and the cut here keeps a policy built another way to them as well.
fn declared(client: std::net::IpAddr, policy: &tadoru_core::SubnetPolicy) -> Subnet {
    let Some(network) = policy.network().for_client(client) else {
        return Subnet::Absent;
    };
    match policy.bits_for(network.address()) {
        Some(most) => Subnet::Declared(ClientSubnet::new(
            network.address(),
            network.prefix().min(most),
        )),
        None => Subnet::Absent,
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
/// address, truncated to the shorter of the configured bits and the client's own SOURCE. A network
/// that `ecs_network` declares goes in place of the address of a client that sent no option, which
/// departs from section 10.
fn outbound_subnet(
    subnet: Subnet,
    client: Option<std::net::IpAddr>,
    policy: &tadoru_core::SubnetPolicy,
) -> Option<ClientSubnet> {
    let (address, asked) = match subnet {
        Subnet::Ignored(_) => return None,
        // A declared network goes as its own SOURCE, under the same cut and the same check of
        // routing as a trusted option, which the read of the file already passed.
        Subnet::Honoured(option) | Subnet::Declared(option) => {
            (option.address(), Some(option.source()))
        }
        // The server's own lookup has no address, and sends no option.
        Subnet::Absent => (client?, None),
    };
    let most = policy.bits_for(address)?;
    let bits = asked.map_or(most, |asked| asked.min(most));
    (bits > 0 && tadoru_core::destination::routes_publicly(address))
        .then(|| ClientSubnet::new(address, bits))
}

/// Count a query a rate limit refused, and log the first refusal of its key's window for that
/// limit, so a flood makes one line a window rather than one per query.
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
            length = over.length,
            scope = over.scope.label(),
            limit = over.limit.label(),
            "a client reached a rate limit, and this server drops what goes past it"
        );
    }
}

/// [`note_limited`] for an answer past the bar of a client outside the recursion list, which gets
/// an empty answer with TC set rather than silence. The same counter and the same labels, and one
/// line for the first refusal of a key's window, with its own text.
fn note_truncated(over: rate::Over) {
    counter!(
        telemetry::RATE_LIMITED,
        "limit" => over.limit.label(),
        "scope" => over.scope.label(),
    )
    .increment(1);
    if over.first {
        tracing::warn!(
            key = %over.key,
            length = over.length,
            scope = over.scope.label(),
            limit = over.limit.label(),
            "a client outside allow_recursion reached a rate limit, and this server answers what \
             goes past it empty with TC set, so a real client asks again over TCP"
        );
    }
}

/// Write `response` to `query` within `budget`, padded where the query arrived over an encrypted
/// transport and carried an OPT record. A padded answer
/// moves [`telemetry::PADDED`].
fn write_answer(
    response: &Message<'_>,
    query: &Message<'_>,
    transport: Transport,
    out: &mut Vec<u8>,
    budget: usize,
) -> Result<Written, ProtoError> {
    let written = match padding_for(query, transport) {
        Some(padding) => response.write_within_padded(out, budget, padding),
        None => response.write_within(out, budget),
    };
    if let Ok(Written {
        padded: Padded::Yes,
        ..
    }) = written
    {
        counter!(telemetry::PADDED, "transport" => transport.label()).increment(1);
    }
    written
}

/// How the answer to `query` is padded over `transport`. `None` on plain UDP and TCP, because
/// padding there hides nothing (RFC 7830 section 6), and `None` for a query with no OPT record.
///
/// DoT pads up to the payload size the query advertised. DoH, on either version of HTTP, and DoQ
/// pad up to the message limit, because RFC 8484 section 6 and RFC 9250 section 4.6 tell the server
/// to ignore that size.
fn padding_for(query: &Message<'_>, transport: Transport) -> Option<Padding> {
    let ceiling = match transport {
        Transport::Tls => Ceiling::Advertised,
        Transport::Https | Transport::Quic | Transport::Http3 => Ceiling::MessageLimit,
        Transport::Udp | Transport::Tcp => return None,
    };
    Padding::response_to(query, ceiling)
}

/// What a query a rate limit refused gets: nothing over UDP, and a REFUSED with the connection
/// closed after it over a stream.
///
/// Over UDP the query is dropped: REFUSED is an answer, and an answer is what an attacker using
/// this server as a reflector wants. Over a stream, silence protects nothing, because the
/// connection already cost this server its state.
///
/// Over an encrypted transport the REFUSED carries the question and an OPT record, so it is padded
/// as any answer is (RFC 7830 section 4). `Message::refusal_to` reads the bytes with a bound on the
/// work, so a refused client gets no parse. A query outside that bound, and every query over plain
/// TCP, get a bare header.
fn limited_response(query: &[u8], ctx: &QueryContext, out: &mut Vec<u8>) -> Response {
    out.clear();
    if ctx.transport.is_datagram() {
        return Response::Drop;
    }
    if ctx.transport.is_encrypted()
        && let Some(refusal) = Message::refusal_to(query, ctx.max_udp_payload)
        && write_answer(
            &refusal.response,
            &refusal.query,
            ctx.transport,
            out,
            MAX_MESSAGE_LEN,
        )
        .is_ok()
    {
        return Response::AnsweredThenClose;
    }
    out.clear();
    out.extend_from_slice(&refused_header(query));
    Response::AnsweredThenClose
}

/// What a client outside the recursion list gets past its bar over UDP: an empty answer with TC
/// set, so a real client asks again over TCP. The code and AA of the answer it replaces
/// (`replaced`), the opcode and the question of the query, RA clear, and no record. An OPT record
/// goes back where the query had one, with this server's payload size, the DO bit of the query and
/// no option (RFC 6891 section 6.1.1, RFC 3225 section 3).
///
/// It is never longer than `query`, the datagram that asked: a question that pointed into the
/// header grows when it is written out in full, and such an answer is dropped rather than sent.
fn truncated_reply(
    query: &[u8],
    request: &Message<'_>,
    replaced: (Rcode, bool),
    ctx: &QueryContext,
    out: &mut Vec<u8>,
) -> Response {
    let (rcode, authoritative) = replaced;
    out.clear();
    let mut response = Message::response_to(request, ctx.max_udp_payload);
    response.set_rcode(rcode);
    response.flags = response
        .flags
        .with_authoritative(authoritative)
        .with_truncated(true)
        .with_recursion_available(false);
    match response.write_within(out, usize::from(ctx.max_udp_payload)) {
        Ok(_) if out.len() <= query.len() => Response::Answered,
        _ => {
            out.clear();
            Response::Drop
        }
    }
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
    /// wrote itself, and for a server with validation off.
    validation: Option<tadoru_core::Validation>,
    /// Which upstream answered, when one did.
    upstream: Option<tadoru_core::Destination>,
    /// The exchanges of the resolution that made the answer, where one sent anything.
    path: Option<Arc<resolver::Path>>,
    /// Which rule blocked it, when one did.
    blocked: Option<Blocked>,
    /// Why `blocked` is empty, when it is: a name nobody blocked, or a client the policy
    /// never ran for.
    policy: query_log::PolicyState,
    /// The Extended DNS Error codes the client received, in wire order.
    extended_errors: Vec<u16>,
}

/// Who asked, and the policy that client runs under.
///
/// One value rather than two arguments, because they are resolved together and read together:
/// the group comes from the client. `Copy`, because it is an index and
/// a borrow.
#[derive(Debug, Clone, Copy)]
struct Asker<'a> {
    /// Which row of the client table the address resolved to. It never leaves the request,
    /// because a later revision numbers the table again.
    client: tadoru_core::ClientId,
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
    /// Who asked: a client at the address the query came from, which the bypass list reads, or the
    /// server itself for the flattening task. The lookup of that task never reads a flattened
    /// set, so an ANAME owner on its chain fails it.
    origin: Origin,
    /// The query's client subnet option, and whether it was honoured.
    subnet: Subnet,
    /// The compiled sets this query is answered against, held for the whole query so a refresh
    /// cannot change them halfway.
    held: &'a blocklist::Sources,
}

/// The answer to a query whose OPT record this server cannot read, or `None` where it can. The
/// first checks of [`DnsService::decide`], and of [`DnsService::decide_transfer`] as well.
///
/// An EDNS version we do not implement is answered with BADVERS and nothing else (RFC 6891
/// section 6.1.3). The response advertises version 0, which is the only one ever defined.
/// Forwarding such a query would ask an upstream a question whose answer this server has no agreed
/// way to return.
///
/// A client subnet option this server cannot read is FORMERR, and so is one whose SCOPE is not
/// zero, which is the one value a query may carry (RFC 7871 section 6).
fn edns_refusal<'a>(request: &Message<'_>) -> Option<Answer<'a>> {
    if request
        .edns
        .as_ref()
        .is_some_and(|edns| edns.version > Edns::SUPPORTED_VERSION)
    {
        return Some(Answer::code(Rcode::BADVERS));
    }
    let subnet = request.edns.as_ref().and_then(|edns| edns.client_subnet());
    if matches!(subnet, Some(Err(_))) || matches!(subnet, Some(Ok(option)) if option.scope() != 0) {
        return Some(Answer::code(Rcode::FORMERR));
    }
    None
}

/// One answered query, as the log records it.
///
/// The redaction happens here, where the row is made, and not on the way out:
/// what is not written cannot leak, through a backup or through an endpoint
/// somebody adds in two years.
fn row_for(
    request: &Message<'_>,
    response: &Message<'_>,
    ctx: &QueryContext,
    settings: &Settings,
    asker: Asker<'_>,
    outcome: Outcome,
    waited: Duration,
) -> query_log::QueryRow {
    let Outcome {
        source,
        upstream,
        path,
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
    let privacy = settings.privacy;
    let (block_origin, block_list, block_rule, block_name, chain) = match blocked {
        Some(blocked) => (
            Some(blocked.origin),
            blocked.list,
            blocked.rule,
            blocked.name,
            blocked.chain,
        ),
        None => (None, None, None, None, None),
    };
    let facts = query_log::QueryFacts {
        kind: query_log::Kind::Query,
        // A row without the address is still a row, so the totals stay right and
        // only the machine is removed.
        client: Some(ctx.client_ip()),
        // The peer, where a header named the client, so a row behind a load balancer still says
        // which relay carried it. A peer on `doh.sock` has no address, and `client` holds a
        // placeholder for it, so its row has no relay. Found by review.
        via: ctx
            .claimed_address()
            .filter(|_| !matches!(ctx.relays, Relays::UnixSocket { .. }))
            .map(|_| ctx.client.ip()),
        // Who asked, by the name the operator wrote. The id was
        // resolved in `handle`, before the decision, because the group it names decides
        // what the query is answered. The row keeps the name and
        // never the id, because a later revision numbers the table again.
        //
        // The name and not `Option`: the table answers for every query, and a query
        // nothing matches is the `default` client. Only a question gets here: an update has
        // its row from `update::row`. So a row with the address stored and
        // no name means an older build wrote it. A clone of a name shares its text.
        client_name: Some(
            settings
                .clients
                .name(asker.client)
                .cloned()
                .unwrap_or_else(ClientName::fallback),
        ),
        // The group that client runs under, for every query and not only a blocked one, so the
        // log answers which policy applied.
        client_group: Some(asker.group.name.clone()),
        name: question.map(|question| question.name.borrowed()),
        qtype: question.map(|question| question.qtype),
        rcode: response.rcode(),
        answers: u32::try_from(response.answers.len()).unwrap_or(u32::MAX),
        elapsed: waited,
        source,
        upstream,
        // A path is built where names are kept: a forward with names off builds none, so its
        // text is seldom made for a row that leaves it out. Where one came anyway, the
        // constructor leaves it out with the other names.
        path: path.and_then(|path| path_text::path_json(&path)),
        dnssec: validation,
        policy,
        // Whose policy blocked it, under the same switch as the client: a group of one machine
        // is that machine's name.
        block_group: block_origin.map(|_| asker.group.name.clone()),
        // Which kind of rule it was, beside the list, and which list. With `store_names` off the
        // rule, the name it matched and the chain are left out, and this still says what
        // matched.
        block_origin,
        block_list,
        block_rule,
        block_name,
        chain,
        // The numbers under neither switch: a code is neither the machine nor the name. The
        // text is not kept, because it holds the list, the rule or the note that the columns
        // above hold under the switches.
        extended_errors: Some(extended_errors.into_iter().map(InfoCode::new).collect()),
        transport: Some(ctx.transport),
        // The AA bit of the response that the client got, a failure that replaced the answer
        // included.
        authoritative: Some(response.flags.authoritative()),
        ..query_log::QueryFacts::new(arrived, None, response.rcode(), source)
    };
    // Which switch covers which column is the shape of the row, so this names no field.
    query_log::QueryRow::new(facts, privacy)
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
    /// Where this came from, for the query log. One value and
    /// not a set of flags: a query has exactly one outcome.
    source: Source,
    /// Which upstream answered, when one did.
    upstream: Option<tadoru_core::Destination>,
    /// The exchanges of the resolution that made this answer, for the query log.
    /// Behind an `Arc`, so each waiter
    /// of a coalesced answer shares it for a count. `None` where no resolution sent anything: an
    /// answer from the cache, from this server, or of a route at rest.
    path: Option<Arc<resolver::Path>>,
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
    /// The additional section. The designation puts the address record of the TargetName here
    /// (RFC 9462 section 4), the referral its glue, and a local answer the addresses of the hosts
    /// that its NS, MX or SRV records name (RFC 1034 section 4.3.2 step 6). Empty otherwise.
    additionals: Vec<Record<'a>>,
    /// How many records at the front of `additionals` the answer needs: the in-domain glue of a
    /// referral, without which a resolver cannot reach the servers of the cut (RFC 9471). The
    /// truncating writer sets TC rather than leave one out. Zero for every other answer.
    required: usize,
    /// Whether the answer sets TC whatever fits, so a client over UDP asks again over TCP. An IXFR
    /// over UDP into the whole-zone time of its apex is the one answer that sets it.
    /// False for every other answer.
    truncated: bool,
    authoritative: bool,
    /// The debug line of an answer of one SOA to an IXFR, which goes out once the written answer
    /// is known to hold the SOA (`transfer::SoaLine`). `None` for every other answer.
    soa_line: Option<Box<transfer::SoaLine>>,
    /// Which rule blocked it, for the log row. `None` for every answer that no rule decided.
    blocked: Option<Blocked>,
    /// Whether a rate limit refused the resolution this answer needed. Such a query is dropped
    /// over UDP and refused with the connection closed over a stream, as a query over the query
    /// limit is.
    limited: bool,
    /// Whether the server's own lookup found no place in the background budget, or a full table of
    /// questions in flight, so it asked nothing. The flattening task tries such a lookup again a
    /// moment later, rather than count it as a failure of the target.
    skipped: bool,
    /// Whether the names of this answer's alias chain went through the second blocking test
    /// already, which makes this answer that test's own. The chase out of a local zone sets it on
    /// the block it builds, and `cloaked` leaves such an answer alone, so one alias to a blocked
    /// target is blocked and counted once. A mark rather than the source of the answer: a source
    /// says where an answer came from, and not which test has read its chain.
    chain_judged: bool,
    /// Whether the resolution failed at a cost, and of which kind: it spent its budget, reached
    /// its deadline, or found this server at capacity. Such a failure is not cached, so the same
    /// client asking again walks again, and the one-second suppression is what stops that.
    /// The kind decides whether serve-stale may
    /// share it.
    costly: Option<Cost>,
    /// The SCOPE this answer covers, which the answer to a client carries in its client subnet
    /// option: the length of the network a tailored answer is stored under, and 0 for an answer
    /// that covers every client.
    scope: u8,
    /// The DNSSEC state of each set of the answer, where a route validated it.
    /// `None` for everything else.
    verdict: Option<resolver::Verdict>,
    /// The answer that failed validation, which the cache holds as the failure of this question.
    /// A client with CD set reads it, and every other client gets the SERVFAIL this answer is
    /// (RFC 4035 section 3.2.2).
    held: Option<Box<tadoru_core::BadAnswer>>,
    /// When the reply arrived from an upstream, taken before its chase. A time to live counts
    /// from then (RFC 1035 section 3.2.1), so the time a chase takes comes off every record.
    /// The walk gives the time its earliest reply arrived, because its answer joins several.
    /// `None` where the store takes the time it runs. Found by review.
    arrived: Option<Instant>,
    /// The Extended DNS Errors this answer carries.
    /// Empty for nearly every answer, so it costs no allocation there. Each code is pushed where
    /// the fact that causes it is known, and `handle` writes the list into the OPT record.
    extended: Vec<ExtendedError<'static>>,
    /// The name of another route where the chain of this answer left the route that gave it, with
    /// nothing at its end. The answer then holds the aliases before that name alone, and the chase
    /// asks the name on its own route. `None` for every other answer, and for one that
    /// the chase has followed.
    exit: Option<Name<'static>>,
    /// Whether this failure is a later half of a chase across routes that ran out of what was left
    /// of the deadline or the budget of its question. It is that question's alone:
    /// no failure entry, no hold and no hold-off of the prefix, and a client that waited on it asks
    /// again on its own.
    spent: bool,
    /// Every upstream of the route rests, so nothing was asked (`UpstreamError::Resting`). Not a
    /// failure of the question, so no failure entry and no prefix hold, but a failure of the
    /// network that the hold of a chase across routes keeps, as it keeps a target that timed out.
    resting: bool,
    /// Whether the resolution failed because nothing answered in time: the last attempt of a
    /// forward timed out, its deadline or that of its question was spent, or a walk ran out of its
    /// deadline. A shared resolution sends a clone of its answer to each waiter, so a waiter keeps
    /// it. The lookup of the server reads it, so the DNS client tells a timeout from a name that
    /// gives no address. False for every other
    /// answer, a failure read back from the failure cache included.
    timed_out: bool,
}

/// What a blocked answer tells the query log.
///
/// The kind of rule, the list and the rule, and nothing about the group. Whoever asks gets the
/// answer, so a group name in it tells a device in the house which policy the house put it under.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Blocked {
    /// Which kind of rule matched, which is the `block_origin` column.
    /// Not an `Option` here: every rule that answers came from
    /// somewhere, and the column is empty only for a query nothing blocked.
    origin: query_log::BlockOrigin,
    /// The source that holds the rule, or `None` for the operator's own entry.
    list: Option<String>,
    /// The rule as this server compiled it, which is `name` or `*.name`. `None` where names are
    /// not stored: a rule is a name, and the list and the group are not. Suppressing all three
    /// took away two columns that carry no name. Found by review.
    rule: Option<String>,
    /// The name in the answer's alias chain that matched, which is the `block_name` column.
    ///
    /// `None` for a block on the name asked for, which is how a row says which of the two tests
    /// fired. It is a name, so it follows `store_names`.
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
/// built from memory.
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
/// behavior per machine where a group holds one machine. Found by review,
/// twice. The second time was on the copy of this that `built_in_answer` held, which a
/// later privacy change could have missed.
fn count_blocked(source: &str, group: &Group, policy: &Policy) {
    counter!(
        blocklist::telemetry::BLOCKED,
        "group" => match policy.settings.privacy.store_clients {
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
/// and cannot name a `blocklist` type. So the translation
/// lives here, where both are in view.
const fn origin_of(origin: blocklist::Origin<'_>) -> query_log::BlockOrigin {
    match origin {
        blocklist::Origin::Source(_) => query_log::BlockOrigin::Source,
        blocklist::Origin::Baseline => query_log::BlockOrigin::Baseline,
        blocklist::Origin::Group => query_log::BlockOrigin::Group,
    }
}

/// What a group's rules say about one name.
///
/// The name-by-name half of the order of the client groups, which the two tests of one request
/// share: the question, before the lookup, and every target of the answer's alias chain afterward.
/// One function for both, because a rule about a name means the same thing wherever the name came
/// from.
///
/// The guards that answer without testing anything are not here. The switch, the bypass list and
/// a group that tests nothing are about the client rather than the name, so they run once per
/// request in [`DnsService::blocked`].
///
/// Allowed and unlisted are one answer for the query path, which calls [`Judged::blocked`]: the
/// question goes on either way, and a target of a chain is walked past either way, because an
/// allow rule exempts the name it is about and nothing else. [`Judged`] keeps the allow rule
/// for a caller that wants to show it.
///
/// One read of the compiled sets and one key, whatever the answer. The key is built once and
/// passed to every set, so a server with five sources reverses the name once.
fn judged<'h>(
    name: &Name<'_>,
    qtype: RecordType,
    group: &'h Group,
    blocking: &'h Blocking,
    held: &'h blocklist::Sources,
) -> Judged<'h> {
    // The labels of the name, lower-cased as the key is built. A name this cannot key is a name
    // no rule can be about.
    let Some(key) = blocklist::Key::new(name.labels()) else {
        return Judged::Unlisted;
    };
    // The sets this group asked for, in the order it named them, looked up by the key that
    // carries the fingerprint. A set compiled under other settings answers to another key, so
    // this finds nothing rather than the wrong thing.
    //
    // An iterator rather than a collected `Vec`: this runs on every query, and the allocation
    // bought nothing. Found by review.
    let named = group
        .sources
        .iter()
        .filter_map(|key| held.get(key))
        .map(std::sync::Arc::as_ref);
    // The group's own entries, then the baseline entries, then the group's sources. The narrow
    // tier first is what lets a group allow a name the baseline blocks.
    //
    // Each tier says what a hit from it is called, because a `Rules` is four sets with no name of
    // its own. That word is the `block_origin` column.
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
    // chance to cancel it.
    let found = match by_name {
        blocklist::Decision::Allowed(matched) => return Judged::Allowed(Hit::Name(matched)),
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
    // so a second search for the second half would be the same work twice. The answer
    // carries the group it came from, so neither half reads it against the rules of another group.
    let searched = reads_text.then(|| group.patterns.search(&key.escaped_text()));
    // The end of the allow half: after the group's entries, the baseline entries and the global
    // exceptions of the group's sources, which `decide` read above.
    if let Some(rule) = searched.as_ref().and_then(|search| search.allow(qtype)) {
        return Judged::Allowed(Hit::Pattern(rule));
    }
    // Then the end of the block half. A name a list blocked keeps that rule, because the block
    // patterns cannot beat a block that already answered.
    match found.or_else(|| {
        searched
            .as_ref()
            .and_then(|search| search.block(qtype))
            .map(Hit::Pattern)
    }) {
        Some(hit) => Judged::Blocked(hit),
        None => Judged::Unlisted,
    }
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
///   compiled set answers to another key, is a source no query can read.
/// - A source whose compiled set holds allow rules only, which a list of exceptions is.
/// - Block patterns that are all about another query type. A rule with a `qtype` is about that type
///   and no other.
///
/// The allow patterns are not in the list, for the reason the allow entries are counted out of it:
/// a group whose only rules are allow rules answers what an allow rule answers, so matching them
/// costs a pattern run per query and changes no answer.
///
/// Both tests of a request read this. The second one has to: a group that blocks nothing must
/// refuse nothing either, whatever shape an answer arrives in. Review
/// found the second case, after the first was written as a fast path here.
/// The answer without the extra additional records whose owner a rule of `group` blocks for their
/// type. The address of a blocked host would otherwise reach the client beside an answer that
/// names it, which the first test never read. The required records of a referral stay, because a
/// resolver cannot follow the referral without them. Found by review.
fn without_blocked_additionals<'a>(
    mut answer: Answer<'a>,
    group: &Group,
    policy: &Policy,
    held: &blocklist::Sources,
) -> Answer<'a> {
    let blocking = &policy.settings.blocking;
    if answer.additionals.len() <= answer.required {
        return answer;
    }
    let extra = answer.additionals.split_off(answer.required);
    answer
        .additionals
        .extend(extra.into_iter().filter(|record| {
            tests_nothing(group, blocking, held, record.record_type())
                || judged(&record.name, record.record_type(), group, blocking, held)
                    .blocked()
                    .is_none()
        }));
    answer
}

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
/// removes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BuiltIn {
    /// Mozilla's canary domain, answered NXDOMAIN so Firefox keeps the resolver it was given.
    Canary,
    /// A Private Relay start-up name, answered NXDOMAIN where an operator asked for that.
    PrivateRelay,
}

impl BuiltIn {
    /// Which kind of answer this is, which is the `block_origin` column.
    const fn origin(self) -> query_log::BlockOrigin {
        match self {
            Self::Canary => query_log::BlockOrigin::Canary,
            Self::PrivateRelay => query_log::BlockOrigin::PrivateRelay,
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
    /// names the origin with the words the query log uses.
    const fn report(self) -> &'static str {
        match self {
            Self::Canary => "blocked by tadoru: canary",
            Self::PrivateRelay => "blocked by tadoru: private-relay",
        }
    }
}

/// Which built-in answer covers this name, if any.
///
/// The group carries both settings, resolved, so this reads no other file. A group with `canary`
/// off reads the canary as an ordinary name, which is the only way to turn either answer off.
///
/// The names are compiled in as wire bytes and parsed where they are compared, which allocates
/// nothing: `Name::parse` borrows the slice it reads, and `Name` compares case-insensitively. A
/// `blocklist::Key` for each name is the other choice. A key exists to binary-search a compiled
/// set, and there is no set here, so three name comparisons are the cheaper shape and the one the
/// local zone already uses.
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

/// The text of code 0 on a SERVFAIL where every server's answer had an alias chain that cannot be
/// walked.
const UNWALKABLE_TEXT: &str = "an upstream answer whose alias chain cannot be read";

/// The most hops of an alias chain this server tests.
///
/// Sixteen, which is the bound `resolver::cacheable` walks a chain under. A chain that goes past it
/// is not walked further, and [`DnsService::cloaked`] refuses the answer rather than sending it.
/// The resolver's bound does not cover this, which review found: a forwarded answer arrives whole
/// from somebody else, so a walk over an answer needs a number of its own.
const MAX_CHAIN: usize = 16;

/// The alias chain inside an answer, from the question's name forward.
///
/// An answer with no alias builds an empty one and allocates nothing for it. That is nearly every
/// answer. A target is owned, because a DNAME leads to a name that no record of the answer holds.
///
/// The question's own name is not a target. The first test read it before the lookup, and reading
/// it twice is work with no answer in it.
#[derive(Debug, Default)]
struct Chain {
    /// The targets, in the order the chain reaches them.
    targets: Vec<Name<'static>>,
    /// Why the walk stopped where it did.
    stop: Cut,
}

/// Why a walk of an answer's alias chain stopped.
///
/// One value rather than a flag for each reason: the two reasons that are not `Ended` each refuse
/// the answer, and they refuse it with a different line in the log. An enum keeps a third reason
/// from arriving as a third flag that the caller can forget.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
enum Cut {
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
fn alias_inside<'a>(
    question: &Question<'_>,
    records: &'a [Record<'a>],
    policy: &Policy,
    forwarder: &Forwarder,
    flattened: &flattened::Flattened,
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
                        Some(flattened),
                    ),
                    _ => policy.hosts_lead_inside(std::slice::from_ref(target), Some(flattened)),
                };
                leads.then(|| (record, target.clone()))
            }
            RData::Cname(target) => policy
                .leads_into_this_network(target, question.qtype, Some(flattened))
                .then(|| (record, target.clone())),
            // A DNAME rewrites the question rather than naming one name, so the name a client ends
            // up asking for is worked out and then read by the same rule. A first version tested the
            // whole target subtree, which refused a rewrite into an empty served zone and broke three
            // of this crate's own tests.
            _ if record.record_type() == RecordType::DNAME => {
                let target = dname_target(&record.rdata)?;
                let asked = rewritten_by(&question.name, &record.name, &target)?;
                policy
                    .leads_into_this_network(&asked, question.qtype, Some(flattened))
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
enum Rewrites {
    /// Each name made, every one of them read.
    Read(Vec<Name<'static>>),
    /// The walk stopped short of its end, at its bound or at a DNAME whose target does not read,
    /// so where it leads is not known. The names made until then.
    Unread(Vec<Name<'static>>),
}

/// The name that `record` sends a client on to: the target of a CNAME where `cnames` says so, and
/// that of an SVCB or HTTPS record, other than the root, where `bindings` says so.
fn alias_target<'r, 'n>(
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
const MAX_DNAME_PROBES: usize = MAX_CHAIN * 64;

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
fn dname_rewrites(first: &[&Name<'_>], dnames: &[&Record<'_>]) -> (Rewrites, usize) {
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
enum LeadsTo {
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
    fn of(found: zone::Found<'_>, rebinding: &tadoru_core::Rebinding) -> Self {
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
    fn of_set(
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
fn without_unread_bindings(mut answer: Answer<'_>) -> Answer<'_> {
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
enum Rebound {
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
enum RebindRefusal {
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
    fn log(&self, store_names: bool, question: &Question<'_>) {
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
    fn count() {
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
fn held_to_stops(
    policy: &Policy,
    question: &Question<'_>,
    asked: Asked,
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
fn without_volunteered<'a>(request: &Request<'_>, mut answer: Answer<'a>) -> Answer<'a> {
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
fn chain_of(question: &Question<'_>, records: &[Record<'_>]) -> Chain {
    let walk = resolver::AliasWalk::of(records, question);
    Chain {
        targets: walk.targets,
        stop: match walk.end {
            resolver::WalkEnd::Ended => Cut::Ended,
            resolver::WalkEnd::TooLong => Cut::TooLong,
            resolver::WalkEnd::Ambiguous => Cut::Ambiguous,
            resolver::WalkEnd::Crowded => Cut::Crowded,
        },
    }
}

/// The chain as the query log stores it: a JSON array of names, the question's name first.
///
/// JSON because the column holds a list, and a list in a column is a list whole or it is nothing.
/// Built only where a block happened: serializing a chain for every answer is work for a column
/// nobody reads.
///
/// `None` where the answer held no alias, and where the names do not serialize, which nothing in a
/// `Vec<String>` does.
///
/// `None` as well where the text is longer than the column holds. The queue cuts a long column to
/// its bound, and a cut JSON array is a column no reader can parse, so a chain that does not fit
/// is left out whole. Sixteen names of escaped labels can pass four kilobytes. The row still names
/// the target that matched, which is the part an operator acts on. Found by review.
fn chain_json(question: &Question<'_>, chain: &Chain) -> Option<String> {
    if chain.targets.is_empty() {
        return None;
    }
    let names: Vec<String> = std::iter::once(question.name.to_string())
        .chain(chain.targets.iter().map(ToString::to_string))
        .collect();
    serde_json::to_string(&names)
        .ok()
        .filter(|text| text.len() <= query_log::MAX_CHAIN_TEXT)
}

/// Which rule decided a name: a name in a sorted set, or a pattern. It is a blocking rule or an
/// allow rule; the `block_*` column methods below are read for a blocking hit.
///
/// One type for the two kinds, because everything after the decision is the same work: the
/// counter, the log row, the report string and the answer to send. Two kinds handled apart would
/// be two copies of all four, and a fix applied to one of them.
///
/// `blocklist::Matched` cannot carry a pattern. Its rule is an encoded name, and its `Origin`
/// names the three tiers of sorted sets, while a pattern belongs to the revision rather than to a
/// tier.
#[derive(Debug, Clone, Copy)]
enum Hit<'a> {
    /// A name rule, from a source, the baseline entries or the group's entries.
    Name(blocklist::Matched<'a>),
    /// A `[[regex]]` rule of this revision.
    Pattern(&'a blocklist::RegexRule),
}

/// What a group's rules say about one name: the rule that blocks it, the allow rule that lets it
/// through, or nothing.
#[derive(Debug, Clone, Copy)]
enum Judged<'a> {
    /// A block rule answered, and no allow rule cancelled it.
    Blocked(Hit<'a>),
    /// An allow rule answered, so the query is answered normally. The search reads the rule.
    Allowed(Hit<'a>),
    /// No rule is about this name.
    Unlisted,
}

impl<'a> Judged<'a> {
    /// The blocking rule, which is all the query path reads.
    const fn blocked(self) -> Option<Hit<'a>> {
        match self {
            Self::Blocked(hit) => Some(hit),
            Self::Allowed(_) | Self::Unlisted => None,
        }
    }
}

impl Hit<'_> {
    /// The kind of rule, which is the `block_origin` column.
    const fn origin(&self) -> query_log::BlockOrigin {
        match self {
            Self::Name(matched) => origin_of(matched.origin),
            Self::Pattern(_) => query_log::BlockOrigin::Regex,
        }
    }

    /// The source that holds the rule, which is the `block_list` column.
    ///
    /// `None` for a rule of the operator's own, of either kind. A pattern belongs to a revision
    /// rather than to a published list, so nothing goes in the column.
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
    /// the pattern either.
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
    /// cannot, so the group's answer is what it gets.
    fn answer(&self, group: tadoru_core::Blocked) -> tadoru_core::Blocked {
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
/// the same first 512 bytes one row that names neither, which review found.
const _: () = assert!(blocklist::pattern::MAX_PATTERN_BYTES <= query_log::MAX_RULE_TEXT);

/// The string a TXT question about a blocked name answers with.
///
/// One RFC 1035 section 3.3.14 character string, 255 octets at most. A source id is 40 bytes at
/// most and a rule is a name, so an ordinary answer fits with room. A rule too long for it is
/// cut, and the string ends `...`, so nobody reads a cut rule as the whole one. A pattern is up
/// to 1024 bytes, so a long one is cut the same way. The report is never split into a second
/// string, because a client reading the first string alone reads half a sentence.
fn report_of(hit: &Hit<'_>) -> String {
    const MAX_OCTETS: usize = 255;
    let mut text = format!(
        "blocked by tadoru: list {}, rule {}",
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
/// where one goes out, because a blocked answer comes from memory.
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
/// sentence, and building it once is the cheaper way.
///
/// `report_of` keeps the text to 255 octets, so its length fits the one length octet and the record
/// is always made. A record that could not be made is left out rather than ending the query.
fn report_record<'a>(
    question: &Question<'a>,
    hit: &Hit<'_>,
    ttl: Ttl,
) -> (Option<Record<'a>>, String) {
    let text = report_of(hit);
    let record = u8::try_from(text.len()).ok().and_then(|len| {
        let mut bytes = Vec::with_capacity(text.len() + 1);
        bytes.push(len);
        bytes.extend_from_slice(text.as_bytes());
        let txt = TxtData::new(&bytes)?.into_owned();
        Some(blocked_record(question, RData::Txt(txt), ttl))
    });
    (record, text)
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
    /// The same answer, carrying `path` where the resolution sent anything. A path with no step
    /// and nothing left out is a resolution that asked nobody, such as a route at rest, and the
    /// row of such an answer has no path.
    fn with_path(self, path: resolver::Path) -> Self {
        let sent = !path.steps().is_empty() || path.left_out() > 0;
        Self {
            path: sent.then(|| Arc::new(path)),
            ..self
        }
    }

    /// The weakest state of the answer, or `Unchecked` where no route validated it.
    fn validation(&self) -> tadoru_core::Validation {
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
    fn kept(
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

    /// The set as the cache stores it: with the proof the chase judged, where a wildcard made it,
    /// so a later hit gives a client with DO the proof as well.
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
        }
    }

    /// The refusal of `query_from`, over
    /// `transport`: REFUSED with AA clear, the shape of the refusal of recursion, and Extended DNS
    /// Error 18 over a connection alone. So over UDP a stranger cannot tell a name of a narrowed
    /// zone from a name outside every zone. `aliases` are the aliases of a chase that led here
    /// from a zone the client may ask, which stay true, and the only records of the answer. Each
    /// refusal moves `dns_refused_total{reason="zone"}`.
    fn refused_in_zone(aliases: Vec<Record<'a>>, transport: Transport) -> Self {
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
    fn carries_nothing(&self, option: bool) -> bool {
        self.records.is_empty()
            && self.authorities.is_empty()
            && self.additionals.is_empty()
            && (self.extended.is_empty() || !option)
    }

    /// The same answer with one more Extended DNS Error, with no text. It goes after the codes the
    /// answer holds already.
    fn with_extended(mut self, code: InfoCode) -> Self {
        self.extended.push(ExtendedError::new(code));
        self
    }

    /// The SERVFAIL of a resolution where no server gave an answer whose alias chain can be walked,
    /// and one sent such an answer. Code 0 (Other Error), with a fixed text, because no code of the
    /// registry names it (RFC 8914 section 4.1). A failure read back from the failure cache carries
    /// no code, as a cached failure never does.
    fn unwalkable() -> Self {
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
    fn blocked(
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

    /// A referral to the servers of `cut` (RFC 1034 section 4.3.2 step 3b). AA is clear, because
    /// the zone below answers for the names of the cut, and the answer section is empty. After
    /// an alias whose target sits below the cut, the answer section keeps `aliases` and AA stays
    /// set, because the first owner is in the zone, as BIND answers. The
    /// authority section holds the NS set. The additional section holds the glue of the servers
    /// inside the cut, then the glue of the servers below another cut of the zone, then the
    /// addresses that `zone` holds as data for its other servers. RFC 9471 asks for every
    /// address that is available. Only the first group is required: without it a resolver
    /// cannot reach a server that sits inside the cut it asks about.
    fn referral(zone: &zone::Zone, cut: &zone::Cut, aliases: Vec<Record<'a>>) -> Self {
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

    /// The additional section of RFC 1034 section 4.3.2 step 6: the A and AAAA records that `zone`
    /// holds for each host that an NS, MX, SRV, SVCB or HTTPS record of the answer names. A host in
    /// another zone, or below a cut of this one, adds nothing. The section is a help and not a
    /// promise, so the truncating writer drops it without TC.
    ///
    /// An SVCB or HTTPS target adds its records of the same type as well (RFC 9460 section 4.1).
    /// A target of `.` is the owner itself in ServiceMode, so the owner's addresses go, and no
    /// service in AliasMode, so nothing goes (RFC 9460 section 2.5).
    fn with_addresses_in(mut self, zone: &zone::Zone) -> Self {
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

    fn authoritative(records: Vec<Record<'a>>) -> Self {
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
            costly: None,
            scope: 0,
            verdict: None,
            held: None,
        }
    }
}

/// Whether a datagram is no query: a reply (QR set) or too short for a header. A test server
/// skips it before it counts or answers. Two servers that answer each other's replies would else
/// ping-pong on a port that a closed client socket freed, and their counts would grow.
#[cfg(test)]
fn not_a_query(datagram: &[u8]) -> bool {
    datagram.len() < 12 || datagram[2] & 0x80 != 0
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests;
