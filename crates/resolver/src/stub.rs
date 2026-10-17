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

use dns_proto::Name;

use crate::delegation::sendable;
use crate::delegations::Delegations;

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
}
