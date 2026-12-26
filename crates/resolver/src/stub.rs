//! The walk of a stub zone: it starts at the servers of the stub rather than at the root, keeps
//! what it learns below the stub in a store of its own, and never goes above the apex.
//!
//! A private `corp.example` and a public one are different zones, so the cuts that the walk of a
//! stub learns never enter the public store. That is the route key, applied to delegations. A walk
//! of a stub needs no root hints, so a server in forward mode can run one.
//!
//! A server of the stub whose name is outside it gets its address from the ordinary route,
//! [`Outside`], and nothing that route answers enters the store of the stub. That route asks about
//! no private name of this server. A server named under one gets its address by the route of that
//! name, a [`PrivateRoute`], where the caller gives one, and is passed over where it gives none.
//!
//! The start is pinned, as the static stub of BIND is: the servers that the operator wrote, or that
//! the primary of a learned stub named, always win. Nothing that a server of the stub says
//! replaces them, and where the store lost them, the walk reads them from the start itself.

use core::fmt;
use std::cell::LazyCell;
use std::collections::HashSet;
use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, SystemTime};

use dns_proto::{Class, Message, Name, RData, Record, RecordType, Ttl};
use tadoru_core::RecordSet;
use tokio::time::Instant;

use crate::delegation::{Delegation, Known, Source, sendable};
use crate::delegations::Delegations;
use crate::health::UpstreamHealth;
use crate::iterate::{Iteration, IterationError, Walked};
use crate::request::Request;
use crate::resolution::Resolution;
use crate::upstream::Upstream;

/// Where the walk of a stub starts: its apex, and the servers of its NS set with the addresses that
/// the stub knows. A server outside the stub has none.
///
/// Two starts are equal where they hold the same servers with the same addresses, in any order, so
/// records written in another order keep the store, the chain and the trust epoch of the stub.
/// Review found the order counted.
#[derive(Debug, Clone)]
pub struct StubStart {
    apex: Name<'static>,
    servers: Vec<(Name<'static>, Vec<IpAddr>)>,
}

/// Why servers make no start of a stub.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StartError {
    /// No server.
    NoServers,
    /// More servers than one delegation names.
    TooManyServers { servers: usize, limit: usize },
    /// More addresses of one server than one delegation holds.
    TooManyAddresses { server: Name<'static>, limit: usize },
    /// One server named twice.
    Twice { server: Name<'static> },
    /// An address of a server outside the stub, which the store of the stub refuses, because the
    /// stub does not speak for that name.
    AddressOutside { server: Name<'static> },
    /// No server that the walk can send to: none inside the stub with an address that leaves this
    /// machine, and none outside it with an ordinary route to find its address.
    NobodyToAsk,
}

impl fmt::Display for StartError {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoServers => write!(out, "the stub names no server"),
            Self::TooManyServers { servers, limit } => {
                write!(
                    out,
                    "the stub names {servers} servers, and a walk takes {limit}"
                )
            }
            Self::TooManyAddresses { server, limit } => write!(
                out,
                "the stub gives {server} more than {limit} addresses, and a walk takes {limit}"
            ),
            Self::Twice { server } => write!(out, "the stub names the server {server} twice"),
            Self::AddressOutside { server } => write!(
                out,
                "the stub gives an address to {server}, which is outside it"
            ),
            Self::NobodyToAsk => write!(
                out,
                "no server of the stub is inside it with an address that a query can go to, and \
                 none is outside it with an ordinary route to find its address"
            ),
        }
    }
}

impl std::error::Error for StartError {}

impl PartialEq for StubStart {
    fn eq(&self, other: &Self) -> bool {
        let sorted = |start: &Self| {
            let mut servers: Vec<(Vec<u8>, Vec<IpAddr>)> = start
                .servers
                .iter()
                .map(|(server, addresses)| {
                    let mut addresses = addresses.clone();
                    addresses.sort();
                    addresses.dedup();
                    (server.wire().to_ascii_lowercase(), addresses)
                })
                .collect();
            servers.sort();
            servers
        };
        self.apex == other.apex && sorted(self) == sorted(other)
    }
}

impl Eq for StubStart {}

/// The apex, then each server with its addresses, each sorted and each once, all lowercase, so two
/// starts that are equal write the same text: `corp. dc1.corp. 192.0.2.61,192.0.2.62`.
impl fmt::Display for StubStart {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut servers: Vec<(String, Vec<IpAddr>)> = self
            .servers
            .iter()
            .map(|(server, addresses)| {
                let mut addresses = addresses.clone();
                addresses.sort();
                addresses.dedup();
                (server.to_string().to_ascii_lowercase(), addresses)
            })
            .collect();
        servers.sort();
        write!(out, "{}", self.apex.to_string().to_ascii_lowercase())?;
        for (server, addresses) in servers {
            let addresses: Vec<String> = addresses.iter().map(ToString::to_string).collect();
            write!(out, " {server} {}", addresses.join(","))?;
        }
        Ok(())
    }
}

impl StubStart {
    /// The start of the stub at `apex` with `servers`, held to what one delegation of the store
    /// takes: one to [`Delegations::MAX_SERVERS`] servers, each named once, with
    /// [`Delegations::MAX_ADDRESSES`] addresses at most, no address for a server outside the stub,
    /// and one server at least that a walk can send to: inside the stub with an address that
    /// leaves this machine, or outside it. [`StubWalk::new`] refuses a start of servers outside
    /// the stub alone where the walk has no ordinary route.
    pub fn new(
        apex: Name<'static>,
        servers: Vec<(Name<'static>, Vec<IpAddr>)>,
    ) -> Result<Self, StartError> {
        if servers.is_empty() {
            return Err(StartError::NoServers);
        }
        if servers.len() > Delegations::MAX_SERVERS {
            return Err(StartError::TooManyServers {
                servers: servers.len(),
                limit: Delegations::MAX_SERVERS,
            });
        }
        let mut named = HashSet::new();
        for (server, addresses) in &servers {
            if !named.insert(server.wire().to_ascii_lowercase()) {
                return Err(StartError::Twice {
                    server: server.clone(),
                });
            }
            if addresses.len() > Delegations::MAX_ADDRESSES {
                return Err(StartError::TooManyAddresses {
                    server: server.clone(),
                    limit: Delegations::MAX_ADDRESSES,
                });
            }
            if !addresses.is_empty() && !server.is_subdomain_of(&apex) {
                return Err(StartError::AddressOutside {
                    server: server.clone(),
                });
            }
        }
        let start = Self { apex, servers };
        if !start.has_address() && !start.has_outside() {
            return Err(StartError::NobodyToAsk);
        }
        Ok(start)
    }

    /// Whether a server inside the stub has an address that leaves this machine. Only a server
    /// inside has an address, by the check of [`StubStart::new`].
    fn has_address(&self) -> bool {
        self.servers
            .iter()
            .any(|(_, addresses)| addresses.iter().any(|address| sendable(*address)))
    }

    /// The servers of the stub named outside it.
    pub fn outside_servers(&self) -> impl Iterator<Item = &Name<'static>> {
        self.servers
            .iter()
            .map(|(server, _)| server)
            .filter(|server| !server.is_subdomain_of(&self.apex))
    }

    /// Whether a server of the stub is named outside it.
    fn has_outside(&self) -> bool {
        self.servers
            .iter()
            .any(|(server, _)| !server.is_subdomain_of(&self.apex))
    }

    /// The apex of the stub.
    pub fn apex(&self) -> &Name<'static> {
        &self.apex
    }

    /// The start as one delegation, alive for [`StubWalk::START_LIFE`] from `now`, of the highest
    /// rank, because the operator or the primary of the stub said it.
    pub(crate) fn delegation(&self, now: std::time::Instant) -> Option<Delegation> {
        let life = Ttl::new(u32::try_from(StubWalk::START_LIFE.as_secs()).unwrap_or(u32::MAX))?;
        let record = |owner: &Name<'static>, rdata: RData<'static>| {
            Record::new(owner.clone(), Class::IN, life, rdata)
        };
        let servers = RecordSet::new(
            self.servers
                .iter()
                .map(|(name, _)| record(&self.apex, RData::Ns(name.clone())))
                .collect(),
        )?;
        let mut addresses = Vec::new();
        for (name, known) in &self.servers {
            for rtype in [RecordType::A, RecordType::AAAA] {
                let records: Vec<Record<'static>> = known
                    .iter()
                    .filter_map(|address| match (address, rtype) {
                        (IpAddr::V4(v4), RecordType::A) => Some(record(name, RData::A(*v4))),
                        (IpAddr::V6(v6), RecordType::AAAA) => Some(record(name, RData::Aaaa(*v6))),
                        _ => None,
                    })
                    .collect();
                if let Some(set) = RecordSet::new(records) {
                    addresses.push(Known::arrived(set, now, Source::Answer));
                }
            }
        }
        Delegation::new(
            self.apex.clone(),
            Known::arrived(servers, now, Source::Answer),
            addresses,
        )
    }
}

/// The ordinary route, which finds the address of a server of a stub whose name is outside the
/// stub. The walk of the stub never goes above its
/// apex, so it cannot find that address itself.
///
/// The route asks about no private name of this server: no name at or below an apex of a zone of
/// the operator, a suffix of a `[[forward]]`, or an apex of a stub. Those names answer on a route
/// of their own, and the public root or the plain forwarders must not hear them. A server of the
/// stub named under one is passed over, unless [`Outside::with_routes`] gives the route of its
/// name. Review found the first version asking for them.
#[derive(Debug, Clone)]
pub struct Outside {
    ordinary: Ordinary,
    private: Arc<[Name<'static>]>,
    /// The route of each server of the stub named under a private name, by the name of the server.
    routes: Arc<[(Name<'static>, PrivateRoute)]>,
}

/// The route of the name of a server of a stub that sits under a private name of this server:
/// the route that the name takes for a client. Three
/// real routes, so an enum and no trait, and a route that holds until a deadline.
#[derive(Debug, Clone)]
pub enum PrivateRoute {
    /// A zone of this server, with the addresses it holds for the name, read as the routes were
    /// built.
    Zone(Vec<IpAddr>),
    /// A `[[forward]]`, whose forwarders are asked as the forwarders of forward mode are.
    Forward(Box<Forwarders>),
    /// Another stub, whose walk is asked with the bounds of this one. That walk takes no private
    /// route of its own, so one lookup never leads to another.
    Stub(Box<StubWalk>),
    /// The route inside, until the deadline passes at the clock of the walk. Past it the name
    /// reads as in a zone that holds no address for it. The route that a copy of a secondary gave
    /// holds so, because the copy answers only until its deadline, which moves with no build.
    Until(Arc<dyn Deadline>, Box<PrivateRoute>),
}

/// The deadline of a [`PrivateRoute::Until`]. The resolver reads no zone, so the caller gives the
/// deadline through this.
pub trait Deadline: fmt::Debug + Send + Sync {
    /// Whether the deadline passed at `now`.
    fn passed(&self, now: SystemTime) -> bool;
}

/// A route of [`PrivateRoute`] at the clock of a walk: one of the three real routes.
#[derive(Debug, Clone, Copy)]
pub(crate) enum Resolved<'r> {
    /// A zone of this server, with the addresses it holds for the name.
    Zone(&'r [IpAddr]),
    /// A `[[forward]]`.
    Forward(&'r Forwarders),
    /// Another stub.
    Stub(&'r StubWalk),
}

impl PrivateRoute {
    /// The same route for a probe of the server ([`Outside::uncounted`]).
    fn uncounted(&self) -> Self {
        match self {
            Self::Stub(other) => Self::Stub(Box::new(StubWalk {
                iteration: other.iteration.uncounted(),
                ..StubWalk::clone(other)
            })),
            Self::Until(deadline, inner) => {
                Self::Until(Arc::clone(deadline), Box::new(inner.uncounted()))
            }
            Self::Zone(_) | Self::Forward(_) => self.clone(),
        }
    }

    /// The route at the moment that `now` gives, which it reads once, and only for a route that
    /// holds until a deadline. A route inside a route with a deadline takes the same moment.
    fn resolved(&self, now: &LazyCell<SystemTime, impl FnOnce() -> SystemTime>) -> Resolved<'_> {
        match self {
            Self::Zone(addresses) => Resolved::Zone(addresses),
            Self::Forward(forwarders) => Resolved::Forward(forwarders),
            Self::Stub(other) => Resolved::Stub(other),
            Self::Until(deadline, _) if deadline.passed(**now) => Resolved::Zone(&[]),
            Self::Until(_, inner) => inner.resolved(now),
        }
    }
}

/// The two ordinary routes. Two real ways, so an enum and no trait.
#[derive(Debug, Clone)]
pub enum Ordinary {
    /// The walk from the root of a server in recursive mode.
    Walk(Iteration),
    /// The `forwarders` of a server in forward mode.
    Forward(Forwarders),
}

impl Outside {
    /// The route `ordinary`, which asks about no name at or below one of `private`.
    pub fn new(ordinary: Ordinary, private: Vec<Name<'static>>) -> Self {
        Self {
            ordinary,
            private: private.into(),
            routes: Arc::new([]),
        }
    }

    /// The same route, with `routes`, the route of each server named under a private name.
    #[must_use]
    pub fn with_routes(self, routes: Vec<(Name<'static>, PrivateRoute)>) -> Self {
        Self {
            routes: routes.into(),
            ..self
        }
    }

    /// The same route for a probe of the server, whose lookups the walk from the root does not
    /// count, whichever stub they go through.
    pub(crate) fn uncounted(&self) -> Self {
        let routes = self.routes.iter();
        Self {
            ordinary: match &self.ordinary {
                Ordinary::Walk(walk) => Ordinary::Walk(walk.uncounted()),
                forward @ Ordinary::Forward(_) => forward.clone(),
            },
            private: Arc::clone(&self.private),
            routes: routes
                .map(|(server, route)| (server.clone(), route.uncounted()))
                .collect(),
        }
    }

    /// The route of `server`, a server named under a private name, where one was given, at the
    /// moment that `wall` gives. `wall` is called once at most, and only for a route that holds
    /// until a deadline, so a walk that meets no such route never reads the clock.
    pub(crate) fn route_of(
        &self,
        server: &Name<'_>,
        wall: impl FnOnce() -> SystemTime,
    ) -> Option<Resolved<'_>> {
        let route = self
            .routes
            .iter()
            .find(|(named, _)| named == server)
            .map(|(_, route)| route)?;
        Some(route.resolved(&LazyCell::new(wall)))
    }

    /// The route that a lookup takes.
    pub(crate) fn ordinary(&self) -> &Ordinary {
        &self.ordinary
    }

    /// The private name that `name` sits at or below, where it sits under one.
    pub(crate) fn private_of(&self, name: &Name<'_>) -> Option<&Name<'static>> {
        self.private
            .iter()
            .find(|private| name.is_subdomain_of(private))
    }

    /// Whether the route has anybody to ask. Forwarders with no upstream have nobody.
    fn asks(&self) -> bool {
        match &self.ordinary {
            Ordinary::Walk(_) => true,
            Ordinary::Forward(forwarders) => !forwarders.upstreams.is_empty(),
        }
    }

    /// The route for the walk of the stub at `apex`: the apex joins the private names, and the walk
    /// from the root is fenced by them, so an alias or a server on its way never leads it to ask
    /// about one.
    fn for_stub(self, apex: &Name<'static>) -> Self {
        let mut private = self.private.to_vec();
        if !private.iter().any(|known| known == apex) {
            private.push(apex.clone());
        }
        let private: Arc<[Name<'static>]> = private.into();
        let ordinary = match self.ordinary {
            Ordinary::Walk(walk) => Ordinary::Walk(walk.fenced(Arc::clone(&private))),
            forward @ Ordinary::Forward(_) => forward,
        };
        Self {
            ordinary,
            private,
            routes: self.routes,
        }
    }
}

/// The ordinary `forwarders` of a server in forward mode, with their health, as the pipeline asks
/// them.
#[derive(Debug, Clone)]
pub struct Forwarders {
    pub(crate) resolution: Resolution,
    pub(crate) upstreams: Vec<Upstream>,
    pub(crate) health: Arc<UpstreamHealth>,
}

impl Forwarders {
    /// The forwarders `upstreams`, asked by `resolution`, with the `health` that the ordinary route
    /// measures them by.
    pub fn new(
        resolution: Resolution,
        upstreams: Vec<Upstream>,
        health: Arc<UpstreamHealth>,
    ) -> Self {
        Self {
            resolution,
            upstreams,
            health,
        }
    }
}

/// What one reply to the SOA question of a probe under a stub holds ([`StubWalk::probe`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProbeReply {
    /// An answer or a denial with no alias in it, which the route judges.
    Read(Message<'static>),
    /// A reply that holds an alias. The probe follows no alias, so its caller reads the probe as
    /// one that cannot decide, and the negative trust anchor stays until it ends.
    Alias,
    /// No reply came, or none that the walk can act on.
    Silent,
}

impl ProbeReply {
    /// The kind of `reply`: an alias where its answer section holds a CNAME or a DNAME, and silent
    /// where no reply came. The probe of the upstreams of a route reads its reply by it too.
    pub fn of(reply: Option<Message<'static>>) -> Self {
        let Some(reply) = reply else {
            return Self::Silent;
        };
        let alias = reply
            .answers
            .iter()
            .any(|record| matches!(record.record_type(), RecordType::CNAME | RecordType::DNAME));
        match alias {
            true => Self::Alias,
            false => Self::Read(reply),
        }
    }
}

/// The walk of one stub route: a walk that starts at the servers of the stub, with a store of its
/// own, and no way above the apex.
#[derive(Debug, Clone)]
pub struct StubWalk {
    iteration: Iteration,
    start: Arc<StubStart>,
    /// Where the servers of the start were learned from primaries: the moment they expire, past
    /// which the walk asks none of them, a walk of another stub that looks up a server through
    /// this one and a probe included.
    expires: Option<std::time::SystemTime>,
    /// Whether the store refused the start once, which the log says once rather than at each walk.
    warned: Arc<AtomicBool>,
}

impl StubWalk {
    /// How much the store of one stub route accounts for at most: one shard of the smallest size
    /// that the store gives one, which holds the cuts of the private zones of a house. Thirty-two
    /// stubs, the most a revision holds, take 16 MiB together.
    pub const STORE_BYTES: usize = 512 * 1024;

    /// How long the start lives in the store before the walk puts it back. The walk reads the start
    /// itself where the store has lost it, so this bounds nothing that a server says.
    pub const START_LIFE: Duration = Duration::from_secs(86_400);

    /// The walk of the stub of `start`, from the settings of `base`: its client, its bounds and its
    /// health of the servers. The store is its own and of one shard. The walk reads and writes no
    /// answer cache, and it validates nothing: a route that validates judges what the walk brings
    /// back ([`StubWalk::with_dnssec`]).
    ///
    /// `outside` is the ordinary route of the server, which finds the address of a server of the
    /// stub named outside it. With none, or with forwarders that have no upstream, such a server is
    /// not asked, and a start of such servers alone is refused with [`StartError::NobodyToAsk`].
    pub fn new(
        base: &Iteration,
        start: StubStart,
        outside: Option<Outside>,
    ) -> Result<Self, StartError> {
        let outside = outside
            .filter(Outside::asks)
            .map(|outside| outside.for_stub(&start.apex));
        if outside.is_none() && !start.has_address() {
            return Err(StartError::NobodyToAsk);
        }
        let start = Arc::new(start);
        let iteration = base.bound_to(
            Arc::clone(&start),
            Arc::new(Delegations::single(Self::STORE_BYTES)),
            outside.map(Arc::new),
        );
        let walk = Self {
            iteration,
            start,
            expires: None,
            warned: Arc::default(),
        };
        walk.seed();
        Ok(walk)
    }

    /// The same walk, whose servers expire at `expires`, where they were learned from primaries.
    /// Past it, every walk ends in [`IterationError::StubExpired`], and one that was under way
    /// when it passed does too, so what it brought back answers nobody.
    #[must_use]
    pub fn with_expires(mut self, expires: Option<std::time::SystemTime>) -> Self {
        self.expires = expires;
        self
    }

    /// Whether the servers expired, so the walk asks nobody.
    pub fn is_expired(&self) -> bool {
        self.expires
            .is_some_and(|expires| std::time::SystemTime::now() >= expires)
    }

    /// The refusal of a walk past the expire of the servers, or `Ok` before it.
    fn unexpired(&self) -> Result<(), IterationError> {
        match self.is_expired() {
            true => Err(IterationError::StubExpired {
                apex: self.start.apex.clone(),
            }),
            false => Ok(()),
        }
    }

    /// The same walk with the store of `previous`, where both start at the same servers, so a
    /// reload keeps the cuts that the walk learned below the stub. Where the start moved, the store
    /// is the new one, because what the old servers said is no answer of the new ones.
    #[must_use]
    pub fn keeping(mut self, previous: &StubWalk) -> Self {
        if self.start == previous.start {
            self.iteration = self
                .iteration
                .with_store(Arc::clone(previous.delegations()));
            self.warned = Arc::clone(&previous.warned);
        }
        self
    }

    /// The same walk, asking for the records of DNSSEC where `on`, with DO and CD on every query,
    /// so the route can judge its answers by the chain of trust.
    /// The walk judges nothing itself, because the
    /// chain of a stub runs through the parent of its apex, which the walk never asks. A walk
    /// that asks no DNSSEC sends the DO and CD bits of the client as they are, as a forward that
    /// validates nothing does.
    #[must_use]
    pub fn with_dnssec(mut self, on: bool) -> Self {
        self.iteration.client = self.iteration.client.clone().with_dnssec(on);
        self
    }

    /// The same walk, where `routes` give the route of each server of the stub named under a
    /// private name of this server ([`PrivateRoute`]). A walk with no ordinary route has none to
    /// give them to, and stays as it is.
    #[must_use]
    pub fn with_routes(mut self, routes: Vec<(Name<'static>, PrivateRoute)>) -> Self {
        self.iteration = self.iteration.with_outside_routes(routes);
        self
    }

    /// The addresses of `server` through this walk, with the bounds of `walk`, for a server of
    /// another stub named under this one.
    pub(crate) async fn look_up_for(
        &self,
        walk: &mut crate::walk::Walk,
        server: &Name<'static>,
        until: Instant,
    ) -> Result<Vec<IpAddr>, IterationError> {
        if !server.is_subdomain_of(&self.start.apex) {
            return Ok(Vec::new());
        }
        self.unexpired()?;
        self.seed();
        let found = self.iteration.look_up(walk, None, server, until).await;
        self.unexpired()?;
        found
    }

    /// The start of the walk.
    pub fn start(&self) -> &StubStart {
        &self.start
    }

    /// The store of this route alone.
    pub fn delegations(&self) -> &Arc<Delegations> {
        self.iteration.delegations()
    }

    /// Walk to the answer for `request`, a name at or below the apex of the stub, from its servers.
    ///
    /// A name above the apex ends in [`IterationError::OutsideStub`] rather than a walk from the
    /// root. An alias from inside the stub to a name outside it ends the walk with the records of
    /// the chain so far and no set of the type asked for, so the caller chases the rest on the
    /// route of that name. A server of the stub whose name is outside it gets its address from the
    /// ordinary route. Where the walk has none, or the name is private, it is not asked.
    pub async fn resolve(
        &self,
        request: &Request<'_>,
        deadline: Instant,
    ) -> Result<Walked, IterationError> {
        self.resolve_traced(request, deadline, &mut crate::Path::off())
            .await
    }

    /// [`StubWalk::resolve`], recording each exchange of the walk in `path`, on an error too.
    pub async fn resolve_traced(
        &self,
        request: &Request<'_>,
        deadline: Instant,
        path: &mut crate::Path,
    ) -> Result<Walked, IterationError> {
        self.resolve_offering(request, deadline, &crate::Offer::default(), path)
            .await
    }

    /// [`StubWalk::resolve_traced`], its datagrams offering what `offer`, the state of the client
    /// question, says. The pipeline shares it with the chase of the reply.
    pub async fn resolve_offering(
        &self,
        request: &Request<'_>,
        deadline: Instant,
        offer: &crate::Offer,
        path: &mut crate::Path,
    ) -> Result<Walked, IterationError> {
        if !request.question.name.is_subdomain_of(&self.start.apex) {
            return Err(IterationError::OutsideStub {
                apex: self.start.apex.clone(),
            });
        }
        // The bits of the client go out as they are. A walk that asks for DNSSEC sets DO and CD on
        // every query in any case, through its client. One that asks for none gives a client that
        // sets DO the signatures of an `insecure` stub, as an `insecure` forward does. Review
        // found them cleared. A client without DO still gets the retry without OPT against a
        // server that does not know EDNS.
        self.unexpired()?;
        self.seed();
        let walked = self
            .iteration
            .resolve_offering(request, deadline, offer, path)
            .await;
        self.unexpired()?;
        walked
    }

    /// The reply of each server of the zone that holds `name` to the SOA question at `name`, with
    /// DO and CD set, judged by nobody, for the probe of a negative trust anchor under the stub. The
    /// route judges each reply by the chain of trust, as it judges a walk.
    /// A reply that holds an alias is
    /// [`ProbeReply::Alias`], because the probe follows none. Empty for a name outside the stub.
    /// [`IterationError::StubExpired`] past the expire of the servers, checked before and after
    /// the probe as a walk checks it, so the caller reads a probe that could not ask apart from one
    /// with nothing to ask. Review found the two read as one.
    pub async fn probe(
        &self,
        name: &Name<'static>,
        deadline: Instant,
    ) -> Result<Vec<ProbeReply>, IterationError> {
        if !name.is_subdomain_of(&self.start.apex) {
            return Ok(Vec::new());
        }
        self.unexpired()?;
        self.seed();
        let replies = self.iteration.probe_replies(name, deadline).await;
        self.unexpired()?;
        Ok(replies)
    }

    /// Put the start in the store where it is gone. A bound walk writes nothing at the apex, so the
    /// set there is the start or none.
    fn seed(&self) {
        let now = std::time::Instant::now();
        let held = self
            .delegations()
            .closest(&self.start.apex, RecordType::NS, now)
            .is_some_and(|zone| zone.apex() == &self.start.apex);
        if held {
            return;
        }
        let stored = self
            .start
            .delegation(now)
            .is_some_and(|delegation| self.delegations().insert(delegation, &self.start.apex, now));
        if !stored && !self.warned.swap(true, Ordering::Relaxed) {
            tracing::warn!(
                apex = %self.start.apex,
                "the store of a stub refuses its start, and the walk reads the start itself"
            );
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use dns_proto::{Opcode, Question};

    fn name(text: &str) -> Name<'static> {
        Name::from_text(text).unwrap()
    }

    /// A reply to the SOA question at `corp` whose answer section holds `rdata` at `corp`.
    fn reply(rdata: RData<'static>) -> Message<'static> {
        let question = Question {
            name: name("corp"),
            qtype: RecordType::SOA,
            qclass: Class::IN,
        };
        let query = Message::query(0, Opcode::QUERY, question);
        let mut reply = Message::response_to(&query, 0).into_owned();
        reply.answers = vec![Record::new(
            name("corp"),
            Class::IN,
            Ttl::new(300).unwrap(),
            rdata,
        )];
        reply
    }

    /// A reply that holds a bare CNAME, or a bare DNAME with no CNAME made from it, is an alias, so
    /// the probe fails on it and judges nothing. Any other reply is read, and none is silent.
    #[test]
    fn a_reply_with_an_alias_is_an_alias() {
        for alias in [
            RData::Cname(name("www.example")),
            RData::Dname(name("example")),
        ] {
            assert_eq!(
                ProbeReply::of(Some(reply(alias.clone()))),
                ProbeReply::Alias,
                "{alias:?}"
            );
        }
        let address = reply(RData::A([192, 0, 2, 1].into()));
        assert_eq!(
            ProbeReply::of(Some(address.clone())),
            ProbeReply::Read(address)
        );
        assert_eq!(ProbeReply::of(None), ProbeReply::Silent);
    }
}
