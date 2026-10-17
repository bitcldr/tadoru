//! The walk of a stub zone: it starts at the servers of the stub rather than at the root, keeps
//! what it learns below the stub in a store of its own, and never goes above the apex
//! (`09-authoritative-zones/07-zone-types.md`, ADR-072).
//!
//! A private `corp.example` and a public one are different zones, so the cuts that the walk of a
//! stub learns never enter the public store. That is the route key of ADR-049, applied to
//! delegations. A walk of a stub needs no root hints, so a server in forward mode can run one.
//!
//! The start is pinned, as the static stub of BIND is: the servers that the operator wrote, or that
//! the primary of a learned stub named, always win. Nothing that a server of the stub says
//! replaces them, and where the store lost them, the walk reads them from the start itself.

use core::fmt;
use std::collections::HashSet;
use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use dns_proto::{Class, Name, RData, Record, RecordType, Ttl};
use tadoru_core::RecordSet;
use tokio::time::Instant;

use crate::delegation::{Delegation, Known, Source, sendable};
use crate::delegations::Delegations;
use crate::iterate::{Iteration, IterationError, Walked};
use crate::request::Request;

/// Where the walk of a stub starts: its apex, and the servers of its NS set with the addresses that
/// the stub knows. A server outside the stub has none.
#[derive(Debug, Clone, PartialEq, Eq)]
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
    /// machine. A server outside the stub does not count, because the walk of a stub finds no
    /// address for it.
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
                "no server of the stub is inside it with an address that a query can go to"
            ),
        }
    }
}

impl std::error::Error for StartError {}

impl StubStart {
    /// The start of the stub at `apex` with `servers`, held to what one delegation of the store
    /// takes: one to [`Delegations::MAX_SERVERS`] servers, each named once, with
    /// [`Delegations::MAX_ADDRESSES`] addresses at most, no address for a server outside the stub,
    /// and one server at least that the walk can send to.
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
        // Only a server inside the stub has an address here, by the check above.
        let reachable = servers
            .iter()
            .any(|(_, addresses)| addresses.iter().any(|address| sendable(*address)));
        if !reachable {
            return Err(StartError::NobodyToAsk);
        }
        Ok(Self { apex, servers })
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

/// The walk of one stub route: a walk that starts at the servers of the stub, with a store of its
/// own, and no way above the apex.
#[derive(Debug, Clone)]
pub struct StubWalk {
    iteration: Iteration,
    start: Arc<StubStart>,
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
    /// answer cache, and neither asks for DNSSEC nor validates, until the tasks of the route of a
    /// stub say how (`09-authoritative-zones/07-zone-types.md`).
    pub fn new(base: &Iteration, start: StubStart) -> Self {
        let start = Arc::new(start);
        let iteration = base.bound_to(
            Arc::clone(&start),
            Arc::new(Delegations::single(Self::STORE_BYTES)),
        );
        let walk = Self {
            iteration,
            start,
            warned: Arc::default(),
        };
        walk.seed();
        walk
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
    /// route of that name. A server of the stub whose name is outside it, and that has no address,
    /// is not asked.
    pub async fn resolve(
        &self,
        request: &Request<'_>,
        deadline: Instant,
    ) -> Result<Walked, IterationError> {
        if !request.question.name.is_subdomain_of(&self.start.apex) {
            return Err(IterationError::OutsideStub {
                apex: self.start.apex.clone(),
            });
        }
        // The walk neither asks for DNSSEC nor validates, so the bits of the client stay home as
        // well. A DO bit stops the retry without OPT against a server that does not know EDNS, and
        // CD asks a server to skip a check that nobody here makes. Found by review.
        let request = Request {
            dnssec_ok: false,
            checking_disabled: false,
            ..request.clone()
        };
        self.seed();
        self.iteration.resolve(&request, deadline).await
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
