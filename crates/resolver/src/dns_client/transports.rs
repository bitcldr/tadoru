//! What the attempts of the DNS client take from the server: its socket budget and its outbound
//! rules (`11-console-parity/03-dns-client.md`, "One connection for each attempt").

use std::net::IpAddr;
use std::ops::RangeInclusive;

use crate::budget::SocketBudget;
use crate::client::Local;
use crate::ports::PortSet;

/// The socket budget of the server, and the rules of `node.toml` for a socket that leaves it: the
/// ports that a query must not take, and the addresses that it goes from. The DNS client goes direct
/// (ADR-346), so no proxy is here.
///
/// Task 14 wires it: the binary is to build it with the budget of its `UpstreamClient`, so the DNS
/// client and the forwarders share one ceiling of sockets. The later tasks of the feature add the
/// TLS clients.
#[derive(Debug, Clone)]
pub struct Transports {
    budget: SocketBudget,
    ports: Option<PortSet>,
    sources: Vec<IpAddr>,
}

impl Transports {
    /// The transports of `budget`, with no excluded port and no source address, so the kernel picks
    /// both.
    #[must_use]
    pub fn new(budget: SocketBudget) -> Self {
        Self {
            budget,
            ports: None,
            sources: Vec::new(),
        }
    }

    /// The same transports, whose sockets take a port from 1024 up that `excluded` does not name.
    #[must_use]
    pub fn with_excluded_ports(mut self, excluded: &[RangeInclusive<u16>]) -> Self {
        self.ports = PortSet::excluding(excluded);
        self
    }

    /// The same transports, whose sockets go from one of `sources` of the family of the target.
    #[must_use]
    pub fn with_sources(mut self, sources: &[IpAddr]) -> Self {
        self.sources = sources.to_vec();
        self
    }

    /// The socket budget, which each socket of an attempt holds a place of until it closes.
    #[must_use]
    pub fn budget(&self) -> &SocketBudget {
        &self.budget
    }

    /// Where a socket of an attempt binds.
    pub(crate) fn local(&self) -> Local<'_> {
        Local {
            ports: self.ports.as_ref(),
            sources: &self.sources,
        }
    }
}
