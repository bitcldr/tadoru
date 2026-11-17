//! What the attempts of the DNS client take from the server: its socket budget, its outbound rules,
//! and the clients of DoT, DoH on both versions of HTTP, and DoQ of the DNS client, which the
//! attempts use
//! (`11-console-parity/03-dns-client.md`, "One connection for each attempt").

use std::net::IpAddr;
use std::ops::RangeInclusive;
use std::sync::Arc;

use quinn::crypto::rustls::QuicClientConfig;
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
/// client and the forwarders share one ceiling of sockets. It holds the clients of DoT, DoH and DoQ
/// of the DNS client too ([`Transports::with_tls`]).
#[derive(Clone)]
pub struct Transports {
    budget: SocketBudget,
    ports: Option<PortSet>,
    sources: Vec<IpAddr>,
    dot: Option<Arc<ClientConfig>>,
    doh: Option<Arc<ClientConfig>>,
    doq: Option<Result<Arc<QuicClientConfig>, String>>,
    h3: Option<Result<Arc<QuicClientConfig>, String>>,
}

impl std::fmt::Debug for Transports {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Transports")
            .field("budget", &self.budget)
            .field("ports", &self.ports)
            .field("sources", &self.sources)
            .field("dot", &self.dot.is_some())
            .field("doh", &self.doh.is_some())
            .field("doq", &self.doq.is_some())
            .field("h3", &self.h3.is_some())
            .finish()
    }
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
            doh: None,
            doq: None,
            h3: None,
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
    /// The DNS client takes its own copy of the clients of DoT, DoH and DoQ, with resumption off:
    /// the verifier, the roots, the versions, the ALPN and the early data, which stays off, are
    /// those of the forwarders. So each attempt checks the certificate that the server shows, and offers no
    /// ticket that a forwarder holds for a server of the same name (decision 516, review DD-P-002).
    /// A copy that kept the field of resumption would share the store of sessions.
    #[must_use]
    pub fn with_tls(mut self, clients: &TlsClients) -> Self {
        let mut dot = ClientConfig::clone(clients.dot());
        dot.resumption = Resumption::disabled();
        self.dot = Some(Arc::new(dot));
        // The same for DoH, which offers HTTP/2 alone (task 10a).
        let mut doh = ClientConfig::clone(clients.doh());
        doh.resumption = Resumption::disabled();
        self.doh = Some(Arc::new(doh));
        // The same for DoQ, on TLS 1.3 with the ALPN `doq` and no 0-RTT. quinn takes the client in
        // its own form, which `ring` always gives. Where it does not, each attempt over DoQ is
        // `tls` with the reason of quinn (review DQ9-A-007).
        let mut doq = ClientConfig::clone(clients.doq());
        doq.resumption = Resumption::disabled();
        self.doq = Some(quic_client(doq));
        // The same for HTTP/3, on TLS 1.3 with the ALPN `h3`.
        let mut h3 = ClientConfig::clone(clients.http3());
        h3.resumption = Resumption::disabled();
        self.h3 = Some(super::h3::quic_client(h3));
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

    /// The client of DoH of the DNS client, with resumption off, where the binary gave TLS clients.
    pub(crate) fn doh(&self) -> Option<&Arc<ClientConfig>> {
        self.doh.as_ref()
    }

    /// The QUIC client of DoQ of the DNS client, with resumption off, where the binary gave TLS
    /// clients, or why quinn could not take the TLS client.
    pub(crate) fn doq(&self) -> Option<Result<&Arc<QuicClientConfig>, &str>> {
        self.doq
            .as_ref()
            .map(|doq| doq.as_ref().map_err(String::as_str))
    }

    /// The QUIC client of HTTP/3 of the DNS client, with resumption off, where the binary gave TLS
    /// clients, or why quinn could not take the TLS client.
    pub(crate) fn h3(&self) -> Option<Result<&Arc<QuicClientConfig>, &str>> {
        self.h3
            .as_ref()
            .map(|h3| h3.as_ref().map_err(String::as_str))
    }

    /// Where a socket of an attempt binds.
    pub(crate) fn local(&self) -> Local<'_> {
        Local {
            ports: self.ports.as_ref(),
            sources: &self.sources,
        }
    }
}

/// The QUIC client of `tls`, or the reason that quinn gives where it cannot take it, such as a TLS
/// client without the cipher suite of the Initial packets.
fn quic_client(tls: ClientConfig) -> Result<Arc<QuicClientConfig>, String> {
    QuicClientConfig::try_from(Arc::new(tls))
        .map(Arc::new)
        .map_err(|error| format!("quinn cannot take the TLS client of DoQ: {error}"))
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests;
