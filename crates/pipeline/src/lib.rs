//! The transport-neutral request pipeline: query bytes in, response bytes out.
//!
//! Every transport calls [`DnsService::handle`]. The transport reads bytes from
//! a socket and writes bytes back. It decides nothing about DNS. Everything that
//! decides what a query means lives here.
//!
//! The stages run as plain sequential code inside `handle`: decode, policy,
//! route, answer, finalize. They are not a chain of handler objects.
//!
//! New work goes into a stage rather than into a layer of a stack.
//!
//! # Where each stage lives
//!
//! This file holds the front of a query and the rest of the recursion: `QueryContext`,
//! `Settings`, `DnsService` and its build, `handle`, `answer` and `decide`, the cached path, the
//! recursion (`recurse` and the joins of its verdict), the type `Answer` and the reply. The other
//! stages are modules. A module sees the items of its neighbours through the named `use` lines at
//! its head, and it shows an item to them as `pub(crate)` only where a neighbour or a test reads it.
//!
//! | Module      | Stage or part                                                                      |
//! | ----------- | ---------------------------------------------------------------------------------- |
//! | `policy`    | Policy: `Policy` and its build, the groups, the verdict of a block, a built-in name |
//! | `route`     | Route: where a name goes, the suffix forwarders and stub routes, the answer of a zone |
//! | `forward`   | Answer, forwarded: the forwarder, its race, the judge of an answer, its probe       |
//! | `chase`     | Answer, chased: the alias chain across routes, its budget and the holds of a failure |
//! | `row`       | Finalize: the row of the query log that an answered query makes                      |
//! | `restore`   | The snapshot of the answer cache and its restore                                     |
//! | `update`    | The branch of opcode 5, read and judged before `Message::parse`                      |
//! | `transfer`  | A zone transfer: its decision and the stream that carries it                         |
//! | `search`    | The blocking search, which asks the functions of the query path and writes nothing  |
//!
//! The rest are helpers of those stages: `rate` (the window of each client), `gate` (the
//! admission of the queries of one connection), `scoped` (answers true for part of the
//! internet), `flattened` (the address sets of ANAME owners), `designation` (the SVCB records of
//! the resolver name), `identity` (the configuration a cached answer depends on), `meters`,
//! `telemetry` and `path_text`.

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod capture;
mod chase;
pub mod designation;
pub mod flattened;
mod forward;
mod gate;
mod identity;
mod meters;
mod path_text;
mod policy;
pub mod rate;
mod restore;
mod route;
mod row;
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

#[cfg(any(test, all(debug_assertions, feature = "test-support")))]
use chase::upstream_of;
use chase::{ChaseHolds, Spend, chain_exit_outside, chain_of};
use forward::{Forwarder, build_ordinary, offer_of};
use policy::{
    Blocked, BuiltIn, Hit, Judged, Policy, Report, blocked_record, built_in, judged, report_of,
    report_record, without_blocked_additionals,
};
use route::{
    ChainRoute, Epochs, Route, RouteWalk, build_stub_routes, build_suffix_forwarders, renew_chains,
    route_stub_servers, stubs_in_force_of,
};
use row::{row_for, unix_millis};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, PoisonError, Weak};

use arc_swap::ArcSwap;
use std::time::{Duration, Instant};

use cache::{Cache, TtlLimits};
use metrics::{counter, gauge};
use query_log::Source;
use resolver::{Admitted, InFlight, Request, assemble};
use tadoru_core::cached;
use tadoru_core::{Generation, NegativeAnswer, Observed, RecordSet};

// `with_upstreams` takes this type, so a caller that cannot name it cannot call
// the function. Re-exported rather than duplicated, so there stays one
// definition of an upstream in the workspace.
pub use resolver::Upstream;

use dns_proto::{
    Ceiling, Class, ClientSubnet, Edns, ExtendedError, InfoCode, MAX_MESSAGE_LEN, Message,
    MessageKind, Name, Opcode, Padded, Padding, ProtoError, Question, RData, Rcode, Record,
    RecordType, Ttl, Written,
};

// `QueryContext` carries this type, so a transport that cannot name it cannot
// call `handle`. It moved to `core` because `Observed` holds one, and a crate
// below this one cannot name a type inside it. Re-exported rather than
// duplicated, so there stays one definition of a transport in the workspace.
pub use tadoru_core::Transport;

// `QueryContext` carries this type, so a transport reads its peer through it once, and no rule can
// meet an address in the mapped form.
pub use tadoru_core::PeerAddress;

pub use forward::{Concurrency, Forwarding, Probed};
pub use gate::ConnectionGate;
pub use policy::{BLOCKED_TTL, Blocking, Group, Groups, WalkBase};
pub use restore::{CacheRestore, RestoreProblem};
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

/// The gauges of the lists of differences of `zones`, against the budget of 64 MiB.
fn note_differences(zones: &zone::Zones) {
    gauge!(telemetry::ZONE_DIFFERENCES).set(zones.differences_count() as f64);
    gauge!(telemetry::ZONE_DIFFERENCES_BYTES).set(zones.differences_heap_size() as f64);
}

/// [`upstream_of`], for the count of allocations of `tests/allocations_logged.rs`. A build with
/// debug assertions and `test-support` only.
#[cfg(all(debug_assertions, feature = "test-support"))]
#[doc(hidden)]
pub fn upstream_of_for_tests(path: &resolver::Path) -> Option<tadoru_core::Destination> {
    upstream_of(Some(path))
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

/// The text of code 0 on a SERVFAIL where every server's answer had an alias chain that cannot be
/// walked.
const UNWALKABLE_TEXT: &str = "an upstream answer whose alias chain cannot be read";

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
