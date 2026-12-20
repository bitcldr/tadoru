//! What a transport knows about a query before anything parses it, built once and read through
//! getters.
//!
//! The address that a relay claims for the client is cleaned once, by
//! [`QueryContext::with_client_address`], and every reader gets that form. No field is public, so
//! no caller can set an address that skipped the clean.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Instant;

use dns_proto::{KeyPin, Name};
use tadoru_core::Observed;
use tadoru_core::tsig::Signed;

use crate::{ConnectionGate, PeerAddress, Relays, Transport};

/// What a transport knows about a query before anything parses it.
///
/// Built by [`QueryContext::new`] and its builders, and read through its getters. The fields are
/// private, so another crate can neither set one nor write the struct as a literal:
///
/// ```compile_fail,E0616
/// use pipeline::{PeerAddress, QueryContext, Relays, Transport};
///
/// let peer = PeerAddress::new("198.51.100.50:40000".parse().unwrap()).unwrap();
/// let arrived_on = "192.0.2.53:53".parse().unwrap();
/// let mut context = QueryContext::new(peer, arrived_on, Transport::Tcp, 1232, Relays::PLAIN);
/// context.client_address = Some("::ffff:192.0.2.1".parse().unwrap());
/// ```
///
/// ```compile_fail,E0451
/// use pipeline::{PeerAddress, QueryContext, Relays, Transport};
///
/// let peer = PeerAddress::new("198.51.100.50:40000".parse().unwrap()).unwrap();
/// let arrived_on = "192.0.2.53:53".parse().unwrap();
/// let context = QueryContext::new(peer, arrived_on, Transport::Tcp, 1232, Relays::PLAIN);
/// let _ = QueryContext { client_address: Some("::ffff:192.0.2.1".parse().unwrap()), ..context };
/// ```
///
/// The same lines with the builder build, so each error above is the privacy of the field:
///
/// ```
/// use pipeline::{PeerAddress, QueryContext, Relays, Transport};
///
/// let peer = PeerAddress::new("198.51.100.50:40000".parse().unwrap()).unwrap();
/// let arrived_on = "192.0.2.53:53".parse().unwrap();
/// let context = QueryContext::new(peer, arrived_on, Transport::Tcp, 1232, Relays::PLAIN)
///     .with_client_address("::ffff:192.0.2.1".parse().unwrap())
///     .unwrap();
/// assert_eq!(context.client_address(), Some("192.0.2.1".parse().unwrap()));
/// ```
///
/// These tests hold the rule for other crates only. Inside this crate, a test that reads this
/// file refuses a public field.
#[derive(Debug, Clone)]
pub struct QueryContext {
    /// The peer, as the socket reported it. The transport reads it through [`PeerAddress::new`]
    /// and drops a peer in the mapped form, which no socket of this server gives for a real
    /// client. The address a datagram is answered to stays with the transport, outside this type.
    client: PeerAddress,
    /// The local address the query was sent to, which names the listener.
    ///
    /// Every transport knows it: a UDP worker reads it from its own socket, and
    /// a TCP transport reads it from the accepted connection.
    arrived_on: SocketAddr,
    transport: Transport,
    /// The largest UDP response this server will send, before the peer's own
    /// limit is taken into account. Ignored on a stream transport. A listener sets its cap, and
    /// [`DnsService::handle`](crate::DnsService::handle) lowers it to `edns_answer_payload` of
    /// the policy that answers, which is also the size that the OPT record of the answer offers.
    max_udp_payload: u16,
    received_at: Instant,
    /// The address of the client behind a trusted proxy, which the proxy named in a header.
    /// `None` where nobody claimed one, and then `client` is the client. Only
    /// [`QueryContext::with_client_address`] sets it, so it is in its clean form.
    client_address: Option<IpAddr>,
    /// The port of the client behind a trusted proxy, where its header named one.
    client_port: Option<u16>,
    /// The claims the transport acted on, so that `handle` can check them against the policy that
    /// admits this query.
    relays: Relays,
    /// The gate of the connection this query came on, or `None` for a datagram.
    gate: Option<Arc<ConnectionGate>>,
    /// The request that passed every check of the TSIG step, with the signer of its answer, where
    /// it was signed. Only the TSIG step sets it, so no transport can claim a key.
    signed: Option<Arc<Signed>>,
    /// What the TLS session of the connection proves, or `None` where no TLS session that this
    /// server ended carries the query. Only [`QueryContext::with_session`] sets it. Behind an
    /// `Arc`, so a context stays small in the future of every query, and a connection makes its
    /// session once.
    session: Option<Arc<Session>>,
}

/// What the TLS session of a stream proves, read once after its handshake by the transport that
/// ended it. The decision on a zone transfer builds the channel of the request from it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Session {
    /// The version of TLS that the handshake agreed.
    pub version: TlsVersion,
    /// The protocol that ALPN agreed, or `None` where the client offered none that this server
    /// takes.
    pub alpn: Option<Alpn>,
    /// The pin of the public key of the leaf certificate that the client showed, or `None` where
    /// it showed none. The handshake proves that the client holds the private key of the leaf, and
    /// of nothing above it.
    pub client_key: Option<KeyPin>,
}

/// A version of TLS that a listener of this server takes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TlsVersion {
    /// TLS 1.2, which DNS over TLS takes for ordinary queries alone.
    Tls12,
    /// TLS 1.3.
    Tls13,
}

/// A protocol that ALPN can agree on a listener of this server (RFC 7301).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Alpn {
    /// `dot`, DNS over TLS and zone transfers over TLS (RFC 7858, RFC 9103 section 7.1).
    Dot,
    /// `doq`, DNS over QUIC (RFC 9250 section 4.1).
    Doq,
}

impl QueryContext {
    /// A query from `client` to the listener at `arrived_on`, received now, with no claimed client
    /// and no gate.
    ///
    /// `relays` has no default, because the wrong one decides a check of the policy: a QUIC peer
    /// must say that it sent no PROXY header, and a peer of a TCP listener must say whether it did.
    #[must_use]
    pub fn new(
        client: PeerAddress,
        arrived_on: SocketAddr,
        transport: Transport,
        max_udp_payload: u16,
        relays: Relays,
    ) -> Self {
        Self {
            client,
            arrived_on,
            transport,
            max_udp_payload,
            received_at: Instant::now(),
            client_address: None,
            client_port: None,
            relays,
            gate: None,
            signed: None,
            session: None,
        }
    }

    /// The same, on the connection whose gate is `gate`.
    #[must_use]
    pub fn with_gate(mut self, gate: Arc<ConnectionGate>) -> Self {
        self.gate = Some(gate);
        self
    }

    /// The same, on a TLS session with the facts `session`.
    ///
    /// The caller is the transport that ended the session: it reads the facts from its own
    /// completed handshake, and never from anything that the peer or a relay claims. A PROXY header
    /// does not set it, so a relay that saw TLS never makes a connection count as encrypted.
    #[must_use]
    pub fn with_session(mut self, session: Arc<Session>) -> Self {
        self.session = Some(session);
        self
    }

    /// The same, with the claims `relays` in place of the ones it had. A transport that learns the
    /// HTTP sender after the context was made, as HTTP/3 does, sets them here.
    #[must_use]
    pub fn with_relays(mut self, relays: Relays) -> Self {
        self.relays = relays;
        self
    }

    /// The same, with the client that a trusted proxy or a load balancer named, or `None` where
    /// no client rule can name that address.
    ///
    /// The field holds one form of each address. An IPv4 address written as IPv6
    /// (`::ffff:192.0.2.1`) is kept as the IPv4 address, which is what the access list and the
    /// client table hold. The deprecated compatible form, `::192.0.2.1`, is refused, because the
    /// configuration refuses it in every list, so no rule could name the client.
    /// `::` and `::1` mean themselves.
    #[must_use]
    pub fn with_client_address(mut self, address: IpAddr) -> Option<Self> {
        let address = address.to_canonical();
        if dns_proto::ip_net::embeds_ipv4_address(address) {
            return None;
        }
        self.client_address = Some(address);
        Some(self)
    }

    /// The same, with the port of the client that a trusted proxy named with its address.
    #[must_use]
    pub const fn with_client_port(mut self, port: u16) -> Self {
        self.client_port = Some(port);
        self
    }

    /// The same, received at `at`, for a test of the time a query took.
    #[cfg(test)]
    #[must_use]
    pub(crate) const fn with_received_at(mut self, at: Instant) -> Self {
        self.received_at = at;
        self
    }

    /// The same, from the peer `client`, for a test that asks from another peer.
    #[cfg(test)]
    #[must_use]
    pub(crate) const fn with_client(mut self, client: PeerAddress) -> Self {
        self.client = client;
        self
    }

    /// The same, to the listener at `arrived_on`, for a test of another listener.
    #[cfg(test)]
    #[must_use]
    pub(crate) const fn with_arrived_on(mut self, arrived_on: SocketAddr) -> Self {
        self.arrived_on = arrived_on;
        self
    }

    /// The same, over `transport`, for a test of another transport.
    #[cfg(test)]
    #[must_use]
    pub(crate) const fn with_transport(mut self, transport: Transport) -> Self {
        self.transport = transport;
        self
    }

    /// The same, with the cap `max_udp_payload` of another listener, for a test.
    #[cfg(test)]
    #[must_use]
    pub(crate) const fn with_max_udp_payload(mut self, max_udp_payload: u16) -> Self {
        self.max_udp_payload = max_udp_payload;
        self
    }

    /// The same, as a request that `signed` passed: the TSIG step found its record good.
    pub(crate) fn set_signed(&mut self, signed: Arc<Signed>) {
        self.signed = Some(signed);
    }

    /// The request that passed the TSIG step and the signer of its answer, where it was signed.
    pub(crate) fn signed(&self) -> Option<&Arc<Signed>> {
        self.signed.as_ref()
    }

    /// The octets that the TSIG record of the answer takes at most, the key name in full: the room
    /// that the budget of every answer to a signed request keeps for it. 0 for an unsigned request.
    pub(crate) fn room(&self) -> usize {
        self.signed
            .as_ref()
            .map_or(0, |signed| signed.trailer_len())
    }

    /// Lower the largest UDP response to `most`, where `most` is lower.
    pub(crate) fn cap_udp_payload(&mut self, most: u16) {
        self.max_udp_payload = self.max_udp_payload.min(most);
    }

    /// The peer, as the socket reported it.
    #[must_use]
    pub const fn client(&self) -> PeerAddress {
        self.client
    }

    /// The local address the query was sent to.
    #[must_use]
    pub const fn arrived_on(&self) -> SocketAddr {
        self.arrived_on
    }

    /// The transport the query came over.
    #[must_use]
    pub const fn transport(&self) -> Transport {
        self.transport
    }

    /// The largest UDP response this server sends for this query, before the peer's own limit.
    #[must_use]
    pub const fn max_udp_payload(&self) -> u16 {
        self.max_udp_payload
    }

    /// When the transport received the query.
    #[must_use]
    pub const fn received_at(&self) -> Instant {
        self.received_at
    }

    /// The client a trusted proxy named, where one did, in the form of
    /// [`QueryContext::with_client_address`].
    #[must_use]
    pub const fn client_address(&self) -> Option<IpAddr> {
        self.client_address
    }

    /// The endpoint of the client, from one source: the address and port that a trusted proxy
    /// named, with port 0 where it named no port, or else the peer as its socket gave it, with
    /// its scope.
    pub(crate) fn client_endpoint(&self) -> SocketAddr {
        match self.client_address {
            Some(address) => SocketAddr::new(address, self.client_port.unwrap_or(0)),
            None => self.client.socket(),
        }
    }

    /// The claims the transport acted on.
    #[must_use]
    pub const fn relays(&self) -> &Relays {
        &self.relays
    }

    /// The name of the key that signed the request, in lower case, where its TSIG record passed
    /// every check. `None` for a request with no record. The rules of a transfer, an update and a
    /// NOTIFY read it.
    #[must_use]
    pub fn signed_by(&self) -> Option<&Name<'static>> {
        self.signed.as_deref().map(|signed| signed.key().name())
    }

    /// The facts of the TLS session this query came on, or `None` where no TLS session that this
    /// server ended carries it.
    #[must_use]
    pub fn session(&self) -> Option<&Session> {
        self.session.as_deref()
    }

    /// The gate of the connection this query came on, or `None` for a datagram.
    #[must_use]
    pub fn gate(&self) -> Option<&Arc<ConnectionGate>> {
        self.gate.as_ref()
    }

    /// The address this query is answered for: the client a trusted proxy named, or the sender.
    ///
    /// The access list, the rate limits, the client table, the trust of a client subnet option,
    /// the bypass list and the query log all read this one. The connection cap does not, because a
    /// connection belongs to the sender.
    #[must_use]
    pub fn client_ip(&self) -> IpAddr {
        self.client_address.unwrap_or_else(|| self.client.ip())
    }

    /// What this server saw, as the observed part of an identity.
    ///
    /// The whole context is not that part: the payload limit and the arrival
    /// moment are about answering the query rather than about who asked.
    #[must_use]
    pub const fn observed(&self) -> Observed {
        Observed {
            client: self.client,
            arrived_on: self.arrived_on,
            transport: self.transport,
        }
    }
}
