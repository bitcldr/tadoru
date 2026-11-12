//! What the attempts of the DNS client take from the server: its socket budget, its outbound rules,
//! and the client of DoT of the DNS client, which [`super::over_dot`] uses
//! (`11-console-parity/03-dns-client.md`, "One connection for each attempt").

use std::net::IpAddr;
use std::ops::RangeInclusive;
use std::sync::Arc;

use rustls::ClientConfig;
use rustls::client::Resumption;

use crate::budget::SocketBudget;
use crate::client::Local;
use crate::ports::PortSet;
use crate::tls::TlsClients;

/// The socket budget of the server, and the rules of `node.toml` for a socket that leaves it: the
/// ports that a query must not take, and the addresses that it goes from. The DNS client goes direct
/// (ADR-346), so no proxy is here.
///
/// Task 14 wires it: the binary is to build it with the budget of its `UpstreamClient`, so the DNS
/// client and the forwarders share one ceiling of sockets. It holds the client of DoT of the DNS
/// client too ([`Transports::with_tls`]), and the later tasks of the feature add those of DoH and DoQ.
#[derive(Debug, Clone)]
pub struct Transports {
    budget: SocketBudget,
    ports: Option<PortSet>,
    sources: Vec<IpAddr>,
    dot: Option<Arc<ClientConfig>>,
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
            dot: None,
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

    /// The same transports, with the TLS clients of the forwarders, which trust the roots that the
    /// binary read from the trust store of the machine. Without them, an encrypted attempt is `tls`
    /// with no socket.
    ///
    /// The DNS client takes its own copy of the client of DoT, with resumption off: its verifier,
    /// its roots, its versions, its ALPN and its early data, which stays off, are those of the
    /// forwarders. So each attempt checks the certificate that the server shows, and offers no
    /// ticket that a forwarder holds for a server of the same name (decision 516, review DD-P-002).
    /// A copy that kept the field of resumption would share the store of sessions.
    #[must_use]
    pub fn with_tls(mut self, clients: &TlsClients) -> Self {
        let mut dot = ClientConfig::clone(clients.dot());
        dot.resumption = Resumption::disabled();
        self.dot = Some(Arc::new(dot));
        self
    }

    /// The socket budget, which each socket of an attempt holds a place of until it closes.
    #[must_use]
    pub fn budget(&self) -> &SocketBudget {
        &self.budget
    }

    /// The client of DoT of the DNS client, with resumption off, where the binary gave TLS clients.
    pub(crate) fn dot(&self) -> Option<&Arc<ClientConfig>> {
        self.dot.as_ref()
    }

    /// Where a socket of an attempt binds.
    pub(crate) fn local(&self) -> Local<'_> {
        Local {
            ports: self.ports.as_ref(),
            sources: &self.sources,
        }
    }
}
