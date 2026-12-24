//! Where a query can be sent, and how to speak to it.
//!
//! An upstream is not an address. The reference server ships 53 built-in forwarder
//! entries over 6 operators, and the shape of that list is the shape of this
//! type: an operator, a protocol, and several addresses.
//!
//! ```json
//! { "name": "Cloudflare (DNS-over-TLS)",
//!   "protocol": "TLS",
//!   "addresses": ["cloudflare-dns.com (1.1.1.1:853)",
//!                 "cloudflare-dns.com (1.0.0.1:853)"] }
//! ```

use std::net::SocketAddr;

use rustls::pki_types::ServerName;
use tadoru_core::{Destination, RequestKind, Route, Routes, Target};

/// How to speak to an upstream.
///
/// A `Copy` enum, because it is a metric label and a key of the latency table. What an encrypted
/// protocol needs beyond it, the name and the path, sits on [`UpstreamAddress`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum UpstreamProtocol {
    /// Plain DNS over UDP, port 53 by default.
    Udp,
    /// Plain DNS over TCP: a `tcp://` forwarder, on a pooled connection, and the stream after an
    /// answer that does not fit a datagram, on a connection of its own.
    Tcp,
    /// DNS over TLS (RFC 7858).
    Tls,
    /// DNS over HTTPS (RFC 8484).
    Https,
    /// DNS over QUIC (RFC 9250).
    Quic,
    /// DNS over HTTPS on HTTP/3 (RFC 8484, RFC 9114): an `h3://` forwarder.
    Http3,
}

impl UpstreamProtocol {
    /// Every protocol, each once. The count of transports of the allowance and of the count of
    /// the queries of an exchange is its length, so a new protocol takes a count of its own there.
    pub const ALL: [Self; 6] = [
        Self::Udp,
        Self::Tcp,
        Self::Tls,
        Self::Https,
        Self::Quic,
        Self::Http3,
    ];

    /// The port used when an address does not name one.
    pub const fn default_port(self) -> u16 {
        match self {
            Self::Udp | Self::Tcp => 53,
            Self::Tls | Self::Quic => 853,
            Self::Https | Self::Http3 => 443,
        }
    }

    /// Whether the query goes over TLS, HTTPS or QUIC. Such a query carries the name in the case
    /// the caller wrote, and a case mismatch never moves it to plain TCP: the peer proved its
    /// name, and plain TCP would send the question in clear text.
    ///
    /// A `match` with every arm, so a new protocol has to say which kind it is.
    pub const fn is_encrypted(self) -> bool {
        match self {
            Self::Udp | Self::Tcp => false,
            Self::Tls | Self::Https | Self::Quic | Self::Http3 => true,
        }
    }

    /// A stable label for metrics. Not `Display`: a metric label must not
    /// change when someone improves the wording of an error message.
    pub const fn label(self) -> &'static str {
        match self {
            Self::Udp => "udp",
            Self::Tcp => "tcp",
            Self::Tls => "tls",
            Self::Https => "https",
            Self::Quic => "quic",
            Self::Http3 => "h3",
        }
    }
}

/// One address of an upstream.
///
/// Its peer is the socket address of the entry, including for the encrypted protocols.
/// `cloudflare-dns.com (1.1.1.1:853)` carries both because connecting to a resolver by hostname
/// alone needs a resolver, which is the problem this server exists to solve. The one exception is
/// an encrypted upstream that a SOCKS5 proxy reaches by its name: its peer is the name
/// and port, and this machine never looks the name up.
///
/// The peer is the identity of the address in every key and every output: the marks, the pool,
/// the allowances of a resolution, the labels, the path and the errors. It is the socket address
/// as the entry wrote it, never a canonical form, so an IPv4-mapped address keeps a key of its
/// own. The route of a connection comes from the `tadoru_core::Target` of its entry instead:
/// [`Upstream::routed`] selects once for the whole entry, and each address carries the result.
/// Every other constructor makes a `Direct` address.
///
/// The fields are private, and the constructors of [`Upstream`] are the way to make one for an
/// encrypted protocol. So a TLS, HTTPS or QUIC address always carries the name its certificate
/// must hold, and an HTTPS one its path.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct UpstreamAddress {
    peer: Destination,
    /// The name to expect on the certificate. `None` for UDP and TCP, which authenticate nothing.
    /// An IP address is a name here too: the certificate must list it, and no server name goes in
    /// the handshake.
    server_name: Option<ServerName<'static>>,
    /// The URL path of a DoH upstream, such as `/dns-query`. `None` for every other protocol.
    path: Option<tadoru_core::UrlPath>,
    /// Whether the queries to this address over TCP share one pooled connection. True for an
    /// address of [`Upstream::tcp`], a `tcp://` forwarder, and false for every other: a TCP query
    /// to such an address, the stream after a truncated datagram or a query of the walk, opens a
    /// connection of its own.
    reused: bool,
    /// How a connection to this address goes: the route of the whole entry, which
    /// [`Upstream::routed`] chose once. `Direct` for an address of any other constructor, so the
    /// walk, the stub zones and NOTIFY never take a proxy.
    route: Route,
}

impl UpstreamAddress {
    /// An address for a protocol that authenticates nothing.
    pub const fn plain(socket: SocketAddr) -> Self {
        Self {
            peer: Destination::Address(socket),
            server_name: None,
            path: None,
            reused: false,
            route: Route::Direct,
        }
    }

    /// An address of an encrypted protocol at `peer`, whose certificate holds `name`, with the path
    /// of DoH. Direct until [`Upstream::routed`] gives it the route of its entry.
    fn encrypted(
        peer: Destination,
        name: ServerName<'static>,
        path: Option<tadoru_core::UrlPath>,
    ) -> Self {
        Self {
            peer,
            server_name: Some(name),
            path,
            reused: false,
            route: Route::Direct,
        }
    }

    /// Whether a TCP query to this address goes on the pooled connection of a `tcp://` upstream.
    pub fn reused(&self) -> bool {
        self.reused
    }

    /// Who it is, and where to connect: the socket address, or the name and port that only a
    /// proxy reaches.
    pub fn peer(&self) -> &Destination {
        &self.peer
    }

    /// The socket address, for a test whose upstreams all have one.
    #[cfg(test)]
    pub(crate) fn socket(&self) -> SocketAddr {
        match &self.peer {
            Destination::Address(socket) => *socket,
            Destination::Name { .. } => panic!("{} has no address", self.peer),
        }
    }

    /// The name the certificate must hold, or `None` for a plain address.
    pub fn server_name(&self) -> Option<&ServerName<'static>> {
        self.server_name.as_ref()
    }

    /// The URL path of a DoH upstream, or `None` for every other protocol.
    pub fn path(&self) -> Option<&str> {
        self.path.as_ref().map(tadoru_core::UrlPath::as_str)
    }

    /// How a connection to this address goes: direct, or through the proxy of the route of its
    /// entry.
    pub fn route(&self) -> &Route {
        &self.route
    }
}

/// One upstream resolver: how to speak to it, and where it lives.
///
/// The fields are private. [`Upstream::udp`], [`Upstream::tls`], [`Upstream::https`] and
/// [`Upstream::quic`] make one, so an encrypted upstream without its name cannot exist.
///
/// The addresses are alternates for one operator, usually a primary and a secondary. They are
/// separate machines that fail separately, so the latency selection measures each one on its own
/// rather than averaging them together.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Upstream {
    protocol: UpstreamProtocol,
    addresses: Vec<UpstreamAddress>,
}

/// `forwarder` as an error line shows it: an encrypted entry by its scheme, its host and a port that is
/// not the one of its transport, because its path can hold a token. An IPv6 host is in brackets.
fn shown(forwarder: &tadoru_core::Forwarder) -> String {
    let tadoru_core::Forwarder::Encrypted(entry) = forwarder else {
        return forwarder.to_string();
    };
    let scheme = entry.protocol().scheme();
    let host = match entry.name() {
        tadoru_core::PeerName::Address(std::net::IpAddr::V6(address)) => format!("[{address}]"),
        name => name.to_string(),
    };
    match entry.port() == entry.protocol().default_port() {
        true => format!("{scheme}://{host}"),
        false => format!("{scheme}://{host}:{}", entry.port()),
    }
}

impl Upstream {
    /// The same upstream with its addresses rotated by `by`.
    ///
    /// A retry against one operator has to move to that operator's other
    /// address. The addresses are separate machines, so asking the same one
    /// again asks the machine we already have evidence against.
    pub fn rotated(&self, by: usize) -> Self {
        if self.addresses.len() < 2 {
            return self.clone();
        }
        let start = by % self.addresses.len();
        let mut addresses = self.addresses[start..].to_vec();
        addresses.extend_from_slice(&self.addresses[..start]);
        Self {
            protocol: self.protocol,
            addresses,
        }
    }

    /// An upstream reached over plain UDP at these addresses.
    pub fn udp(addresses: impl IntoIterator<Item = SocketAddr>) -> Self {
        Self {
            protocol: UpstreamProtocol::Udp,
            addresses: addresses.into_iter().map(UpstreamAddress::plain).collect(),
        }
    }

    /// An upstream reached over plain TCP alone at these addresses, a `tcp://` forwarder. Its
    /// queries share one pooled connection for each address (RFC 7766 section 6.2.1).
    pub fn tcp(addresses: impl IntoIterator<Item = SocketAddr>) -> Self {
        Self {
            protocol: UpstreamProtocol::Tcp,
            addresses: addresses
                .into_iter()
                .map(|socket| UpstreamAddress {
                    reused: true,
                    ..UpstreamAddress::plain(socket)
                })
                .collect(),
        }
    }

    /// An upstream reached over plain TCP alone with a connection for each query, the path of the
    /// stream after a truncated datagram, for a test of that path.
    #[cfg(test)]
    pub(crate) fn tcp_per_query(addresses: impl IntoIterator<Item = SocketAddr>) -> Self {
        Self {
            protocol: UpstreamProtocol::Tcp,
            addresses: addresses.into_iter().map(UpstreamAddress::plain).collect(),
        }
    }

    /// An upstream reached over DNS over TLS at these addresses, whose certificate holds `name`.
    pub fn tls(name: ServerName<'static>, addresses: impl IntoIterator<Item = SocketAddr>) -> Self {
        Self::encrypted(UpstreamProtocol::Tls, name, None, addresses)
    }

    /// An upstream reached over DNS over HTTPS at these addresses and `path`, whose certificate
    /// holds `name`.
    pub fn https(
        name: ServerName<'static>,
        path: tadoru_core::UrlPath,
        addresses: impl IntoIterator<Item = SocketAddr>,
    ) -> Self {
        Self::encrypted(UpstreamProtocol::Https, name, Some(path), addresses)
    }

    /// An upstream reached over DNS over HTTPS on HTTP/3 at these addresses and `path`, whose
    /// certificate holds `name`: an `h3://` forwarder. It never falls back to HTTP/2.
    pub fn http3(
        name: ServerName<'static>,
        path: tadoru_core::UrlPath,
        addresses: impl IntoIterator<Item = SocketAddr>,
    ) -> Self {
        Self::encrypted(UpstreamProtocol::Http3, name, Some(path), addresses)
    }

    /// An upstream reached over DNS over QUIC at these addresses, whose certificate holds `name`.
    pub fn quic(
        name: ServerName<'static>,
        addresses: impl IntoIterator<Item = SocketAddr>,
    ) -> Self {
        Self::encrypted(UpstreamProtocol::Quic, name, None, addresses)
    }

    /// The upstreams of one checked destination, an entry of `forwarders` or of the `to` of a
    /// `[[forward]]`: one per address, of the entry's protocol, so the latency choice works on each
    /// address. The upstreams of an
    /// encrypted entry share its name, its port and, for HTTPS, its path.
    ///
    /// The route is chosen once, for the whole entry: `routes.select` of the kind `forwarders` on
    /// `Target::forwarder(entry)`. Every address takes it, and no address is selected alone, so
    /// `tls://dns.lan (192.0.2.1)` with `lan` in the bypass list goes direct.
    /// Through a proxy:
    ///
    /// - a plain entry asks over TCP alone, on the pool of `tcp://`, so its protocol and its label
    ///   are `tcp` and no datagram leaves;
    /// - an entry of QUIC or HTTP/3 makes no upstream, because a proxy carries TCP alone.
    ///
    /// An encrypted entry with no address, `Addresses::ByProxy`, is one upstream whose peer is its
    /// name at its port, on a route through a SOCKS5 proxy alone, which resolves the name.
    /// This machine never looks the name up. On a direct route or through an HTTP proxy it makes no
    /// upstream, with an error line, and the check of a revision refuses it first.
    ///
    /// A split entry makes no upstream either. The check of a revision refuses it first,
    /// so here it fails closed with an error line: nothing is asked and nothing goes direct.
    ///
    /// A name under `onion` with listed addresses, whose route is direct, is asked at its addresses
    /// as before. The check of a revision refuses it, and then the selector's refusal can make no
    /// upstream here too.
    #[must_use]
    pub fn routed(forwarder: &tadoru_core::Forwarder, routes: &Routes) -> Vec<Self> {
        let route = match routes.select(RequestKind::Forwarders, &Target::forwarder(forwarder)) {
            Ok(route) => route,
            Err(tadoru_core::RouteProblem::OnionDirect(_)) => Route::Direct,
            Err(problem) => {
                tracing::error!(entry = shown(forwarder), %problem, "a forwarder has no route, so it is not asked");
                return Vec::new();
            }
        };
        let proxied = matches!(route, Route::Proxy { .. });
        let upstreams = match forwarder {
            // Through a proxy, a plain entry is a `tcp://` one: the proxy carries TCP alone.
            tadoru_core::Forwarder::Plain(address) if proxied => vec![Self::tcp([*address])],
            tadoru_core::Forwarder::Plain(address) => vec![Self::udp([*address])],
            tadoru_core::Forwarder::Tcp(address) => vec![Self::tcp([*address])],
            tadoru_core::Forwarder::Encrypted(entry) => {
                let carried = matches!(
                    entry.protocol(),
                    tadoru_core::Encryption::Tls | tadoru_core::Encryption::Https { .. }
                );
                if proxied && !carried {
                    tracing::error!(
                        entry = shown(forwarder),
                        "a forwarder of QUIC or HTTP/3 has a route through a proxy, which carries TCP alone, so it is not asked"
                    );
                    return Vec::new();
                }
                // `PeerName` takes a host whose last label is a number in hexadecimal, such as
                // `dns.0x123`, and TLS does not, so the entry is said rather than left out without a
                // word.
                let Ok(name) = ServerName::try_from(entry.name().to_string()) else {
                    tracing::error!(
                        entry = shown(forwarder),
                        "a forwarder name is not one TLS can check, so it is not asked"
                    );
                    return Vec::new();
                };
                match entry.addresses() {
                    tadoru_core::Addresses::Listed(_) => entry
                        .sockets()
                        .map(|socket| {
                            Self::encrypted_at(entry, &name, Destination::Address(socket))
                        })
                        .collect(),
                    tadoru_core::Addresses::ByProxy => match Self::named_peer(entry, &route) {
                        Ok(peer) => vec![Self::encrypted_at(entry, &name, peer)],
                        Err(cause) => {
                            tracing::error!(
                                entry = shown(forwarder),
                                "a forwarder that names no address goes through a SOCKS5 proxy \
                                 alone, and {cause}, so it is not asked"
                            );
                            return Vec::new();
                        }
                    },
                }
            }
        };
        upstreams
            .into_iter()
            .map(|upstream| upstream.with_route(&route))
            .collect()
    }

    /// The same upstream with `route` on every address.
    fn with_route(mut self, route: &Route) -> Self {
        for address in &mut self.addresses {
            address.route = route.clone();
        }
        self
    }

    /// The peer of an entry of `Addresses::ByProxy` under `route`: its name at its port, which a
    /// SOCKS5 proxy resolves. Only a route through a SOCKS5 proxy carries
    /// it. A direct route needs a lookup on this machine, and an HTTP proxy resolves the name
    /// itself, so for a name under `onion` it can ask the public DNS. The cause of a
    /// refusal ends the error line of [`Upstream::routed`].
    fn named_peer(
        entry: &tadoru_core::EncryptedForwarder,
        route: &Route,
    ) -> Result<Destination, &'static str> {
        match route {
            Route::Proxy { proxy, .. } if proxy.kind() == tadoru_core::ProxyKind::Socks5 => {}
            Route::Proxy { .. } => return Err("its route is an HTTP proxy"),
            Route::Direct => return Err("its route is direct"),
        }
        match entry.name() {
            tadoru_core::PeerName::Host(host) => Ok(Destination::Name {
                host: host.clone(),
                port: entry.port(),
            }),
            // `EncryptedForwarder::by_proxy` takes a host name alone.
            tadoru_core::PeerName::Address(_) => Err("its name is an address"),
        }
    }

    /// The one upstream of the encrypted entry `entry` at `peer`, whose certificate holds `name`.
    fn encrypted_at(
        entry: &tadoru_core::EncryptedForwarder,
        name: &ServerName<'static>,
        peer: Destination,
    ) -> Self {
        let (protocol, path) = match entry.protocol() {
            tadoru_core::Encryption::Tls => (UpstreamProtocol::Tls, None),
            tadoru_core::Encryption::Https { path } => {
                (UpstreamProtocol::Https, Some(path.clone()))
            }
            tadoru_core::Encryption::Quic => (UpstreamProtocol::Quic, None),
            tadoru_core::Encryption::Http3 { path } => {
                (UpstreamProtocol::Http3, Some(path.clone()))
            }
        };
        Self {
            protocol,
            addresses: vec![UpstreamAddress::encrypted(peer, name.clone(), path)],
        }
    }

    /// The same upstream with `route` on every address, whatever its peer, for a test that needs a
    /// proxied route to a peer on loopback, which the selector always sends direct.
    #[cfg(test)]
    pub(crate) fn routed_for_tests(self, route: &Route) -> Self {
        self.with_route(route)
    }

    fn encrypted(
        protocol: UpstreamProtocol,
        name: ServerName<'static>,
        path: Option<tadoru_core::UrlPath>,
        addresses: impl IntoIterator<Item = SocketAddr>,
    ) -> Self {
        Self {
            protocol,
            addresses: addresses
                .into_iter()
                .map(|socket| {
                    UpstreamAddress::encrypted(
                        Destination::Address(socket),
                        name.clone(),
                        path.clone(),
                    )
                })
                .collect(),
        }
    }

    /// An upstream of `protocol` whose one address is the name `host` at `port`, direct, for a
    /// test that gives it a route of its own. [`Upstream::routed`] makes such an address from an
    /// entry of `Addresses::ByProxy`, for TLS and HTTPS alone. This helper also makes one of a
    /// plain protocol, which takes no name of a certificate. HTTPS takes `/dns-query`.
    #[cfg(test)]
    pub(crate) fn named(protocol: UpstreamProtocol, host: &str, port: u16) -> Self {
        let encrypted = protocol.is_encrypted();
        let path = matches!(protocol, UpstreamProtocol::Https | UpstreamProtocol::Http3)
            .then(|| tadoru_core::UrlPath::parse("/dns-query").unwrap_or_else(|| panic!("a path")));
        Self {
            protocol,
            addresses: vec![UpstreamAddress {
                peer: named(host, port),
                server_name: encrypted.then(|| {
                    ServerName::try_from(host.to_string()).unwrap_or_else(|_| panic!("{host}"))
                }),
                path,
                reused: protocol == UpstreamProtocol::Tcp,
                route: Route::Direct,
            }],
        }
    }

    /// The same upstream with a connection for each TCP query, for a test of that path.
    #[cfg(test)]
    pub(crate) fn per_query(mut self) -> Self {
        for address in &mut self.addresses {
            address.reused = false;
        }
        self
    }

    /// How to speak to it.
    pub fn protocol(&self) -> UpstreamProtocol {
        self.protocol
    }

    /// Its addresses, the primary first. Never empty for an upstream a constructor made from at
    /// least one address.
    pub fn addresses(&self) -> &[UpstreamAddress] {
        &self.addresses
    }
}

/// The port of `peer`, an address or a name.
pub(crate) fn port_of(peer: &Destination) -> u16 {
    match peer {
        Destination::Address(socket) => socket.port(),
        Destination::Name { port, .. } => *port,
    }
}

/// The peer named `host` at `port`: an upstream that a proxy reaches by its name, for a test of
/// the keys of such a peer. `host` must be a host name.
#[cfg(test)]
pub(crate) fn named(host: &str, port: u16) -> tadoru_core::Destination {
    match tadoru_core::PeerName::parse(host) {
        Some(tadoru_core::PeerName::Host(host)) => tadoru_core::Destination::Name { host, port },
        _ => panic!("{host} is no host name"),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod route_tests;

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    /// [`UpstreamProtocol::ALL`] holds each protocol once, and the `match` names every variant, so
    /// a new one stops the build here until it joins the list. Break: leave a protocol out of
    /// `ALL`, and the count does not match.
    #[test]
    fn all_holds_each_protocol_once() {
        let at = |protocol| match protocol {
            UpstreamProtocol::Udp => 0,
            UpstreamProtocol::Tcp => 1,
            UpstreamProtocol::Tls => 2,
            UpstreamProtocol::Https => 3,
            UpstreamProtocol::Quic => 4,
            UpstreamProtocol::Http3 => 5,
        };
        let mut seen = [false; UpstreamProtocol::ALL.len()];
        for protocol in UpstreamProtocol::ALL {
            assert!(!seen[at(protocol)], "{protocol:?} twice");
            seen[at(protocol)] = true;
        }
        assert!(seen.iter().all(|seen| *seen), "{seen:?}");
    }

    /// Hand-written from the RFCs rather than derived from the enum, so a
    /// mistyped constant shows up here.
    #[test]
    fn each_protocol_has_its_assigned_port() {
        assert_eq!(UpstreamProtocol::Udp.default_port(), 53);
        assert_eq!(UpstreamProtocol::Tcp.default_port(), 53);
        assert_eq!(UpstreamProtocol::Tls.default_port(), 853); // RFC 7858
        assert_eq!(UpstreamProtocol::Quic.default_port(), 853); // RFC 9250
        assert_eq!(UpstreamProtocol::Https.default_port(), 443); // RFC 8484
        assert_eq!(UpstreamProtocol::Http3.default_port(), 443); // RFC 9114 section 3.1
    }

    /// Each encrypted constructor puts the name on every address, and the path on an HTTPS one.
    #[test]
    fn an_encrypted_upstream_carries_its_name_on_every_address() {
        let name = ServerName::try_from("dns.quad9.net").unwrap();
        let sockets: [SocketAddr; 2] = [
            "9.9.9.9:853".parse().unwrap(),
            "149.112.112.112:853".parse().unwrap(),
        ];
        for upstream in [
            Upstream::tls(name.clone(), sockets),
            Upstream::quic(name.clone(), sockets),
        ] {
            assert_eq!(upstream.addresses().len(), 2);
            for address in upstream.addresses() {
                assert_eq!(address.server_name(), Some(&name));
                assert_eq!(address.path(), None);
            }
        }
        let doh = Upstream::https(
            name.clone(),
            tadoru_core::UrlPath::parse("/dns-query").unwrap(),
            sockets,
        );
        assert_eq!(doh.protocol(), UpstreamProtocol::Https);
        for address in doh.addresses() {
            assert_eq!(address.server_name(), Some(&name));
            assert_eq!(address.path(), Some("/dns-query"));
        }
        let http3 = Upstream::http3(
            name.clone(),
            tadoru_core::UrlPath::parse("/q").unwrap(),
            sockets,
        );
        assert_eq!(http3.protocol(), UpstreamProtocol::Http3);
        assert!(http3.protocol().is_encrypted());
        assert_eq!(http3.protocol().label(), "h3");
        for address in http3.addresses() {
            assert_eq!(address.server_name(), Some(&name));
            assert_eq!(address.path(), Some("/q"));
            assert!(!address.reused());
        }
        // An address is a name too, and the certificate must list it.
        let by_address = Upstream::tls(
            ServerName::IpAddress("1.1.1.1".parse::<std::net::IpAddr>().unwrap().into()),
            ["1.1.1.1:853".parse().unwrap()],
        );
        assert!(matches!(
            by_address.addresses()[0].server_name(),
            Some(ServerName::IpAddress(_))
        ));
    }

    /// A `tcp://` entry is one upstream over TCP whose address reuses its connection, and a plain
    /// entry is one over UDP whose address does not.
    #[test]
    fn a_tcp_entry_is_one_upstream_over_tcp_with_a_reused_address() {
        let tcp = Upstream::routed(
            &tadoru_core::Forwarder::parse("tcp://192.0.2.1:5353").unwrap(),
            &Routes::direct(),
        );
        assert_eq!(tcp.len(), 1);
        assert_eq!(tcp[0].protocol(), UpstreamProtocol::Tcp);
        assert_eq!(
            tcp[0].addresses()[0].socket(),
            "192.0.2.1:5353".parse::<SocketAddr>().unwrap()
        );
        assert!(tcp[0].addresses()[0].reused());
        let plain = Upstream::routed(
            &tadoru_core::Forwarder::parse("192.0.2.1").unwrap(),
            &Routes::direct(),
        );
        assert_eq!(plain[0].protocol(), UpstreamProtocol::Udp);
        assert!(!plain[0].addresses()[0].reused());
        assert!(!UpstreamAddress::plain("192.0.2.1:53".parse().unwrap()).reused());
    }

    /// A metric label is part of the monitoring contract, so it is asserted
    /// against a literal rather than against the variant name.
    #[test]
    fn labels_are_stable_and_distinct() {
        let labels = [
            UpstreamProtocol::Udp.label(),
            UpstreamProtocol::Tcp.label(),
            UpstreamProtocol::Tls.label(),
            UpstreamProtocol::Https.label(),
            UpstreamProtocol::Quic.label(),
        ];
        assert_eq!(labels, ["udp", "tcp", "tls", "https", "quic"]);

        let mut sorted = labels;
        sorted.sort_unstable();
        let mut unique = sorted;
        let deduped = {
            unique.sort_unstable();
            let mut v = unique.to_vec();
            v.dedup();
            v
        };
        assert_eq!(deduped.len(), labels.len(), "two protocols share a label");
    }

    #[test]
    fn a_udp_upstream_authenticates_nothing() {
        let upstream = Upstream::udp(["1.1.1.1:53".parse().unwrap()]);
        assert_eq!(upstream.protocol(), UpstreamProtocol::Udp);
        assert_eq!(upstream.addresses().len(), 1);
        assert!(
            upstream.addresses()[0].server_name().is_none(),
            "plain UDP has no certificate to check a name against"
        );
    }

    /// A name `PeerName` takes is one rustls takes, so a checked entry does not turn into an
    /// upstream with a name that TLS refuses. The test asks every text of up to five characters
    /// from letters, digits, a hyphen, a dot and an underscore, each with and without a trailing
    /// dot. It also asks the limits of length, 63 octets to a label and 253 to a name, and long
    /// `xn--` labels. It samples the two parsers and proves nothing past those cases. The last
    /// label of digits alone was the case review found: `resolver.123`.
    #[test]
    fn every_peer_name_is_a_name_tls_can_check() {
        let alphabet = ['a', '1', '-', '.', '_'];
        let mut texts = vec![String::new()];
        let mut asked = 0;
        for _ in 0..5 {
            texts = texts
                .iter()
                .flat_map(|text| alphabet.iter().map(move |c| format!("{text}{c}")))
                .collect();
            for text in texts
                .iter()
                .flat_map(|text| [text.clone(), format!("{text}.")])
            {
                let Some(name) = tadoru_core::PeerName::parse(&text) else {
                    continue;
                };
                asked += 1;
                assert!(
                    ServerName::try_from(name.to_string()).is_ok(),
                    "{text:?} reads as {name}, and rustls refuses it"
                );
            }
        }
        assert!(asked > 100, "the alphabet makes names the parser takes");

        let label = |c: char, octets: usize| c.to_string().repeat(octets);
        let longest = [
            label('a', 63),
            label('b', 63),
            label('c', 63),
            label('d', 61),
        ]
        .join(".");
        assert_eq!(longest.len(), 253);
        let idna = format!("xn--{}", label('9', 59));
        for text in [
            format!("{}.example", label('a', 63)),
            longest.clone(),
            format!("{longest}."),
            format!("{idna}.example"),
            format!("dns.{idna}"),
            format!("{}.xn--{}", label('a', 63), label('z', 59)),
        ] {
            let name = tadoru_core::PeerName::parse(&text).expect("a name at the limits");
            assert!(
                ServerName::try_from(name.to_string()).is_ok(),
                "{text:?} reads as {name}, and rustls refuses it"
            );
        }
        for text in [
            "resolver.123".to_owned(),
            "Resolver.123.".to_owned(),
            "123".to_owned(),
            format!("{}.example", label('a', 64)),
            format!("{longest}d"),
        ] {
            assert_eq!(tadoru_core::PeerName::parse(&text), None, "{text:?}");
        }
    }

    /// The peer of each address is the socket address it was built with, byte for byte: its
    /// `Display` is the text of today, and two peers are equal exactly where their sockets are.
    /// Fixed cases cover IPv4, IPv6, an IPv4-mapped IPv6 address, a scope and a flow label, and
    /// pairs that differ in one field alone. The peers go through `Upstream::udp`, `Upstream::tls`,
    /// the key of a pool and the EDNS marks. Break: build the peer through `Destination::of` or a
    /// `Target`, which write a mapped address as IPv4, and the mapped case equals the IPv4 one.
    #[test]
    fn a_peer_keeps_the_socket_address_it_was_built_with() {
        use std::net::{Ipv6Addr, SocketAddrV6};
        let scoped = SocketAddr::V6(SocketAddrV6::new("fe80::1".parse().unwrap(), 53, 0, 2));
        let flowing = SocketAddr::V6(SocketAddrV6::new("2001:db8::1".parse().unwrap(), 53, 7, 0));
        let cases: [(SocketAddr, &str); 6] = [
            ("192.0.2.1:53".parse().unwrap(), "192.0.2.1:53"),
            ("[2001:db8::1]:853".parse().unwrap(), "[2001:db8::1]:853"),
            (
                "[::ffff:192.0.2.1]:53".parse().unwrap(),
                "[::ffff:192.0.2.1]:53",
            ),
            (scoped, "[fe80::1%2]:53"),
            (flowing, "[2001:db8::1]:53"),
            ("[2001:db8::1]:53".parse().unwrap(), "[2001:db8::1]:53"),
        ];
        let name = ServerName::try_from("dns.example").unwrap();
        let marks = crate::EdnsMarks::default();
        let now = std::time::Instant::now();
        for (socket, text) in cases {
            for upstream in [
                Upstream::udp([socket]),
                Upstream::tls(name.clone(), [socket]),
            ] {
                let peer = upstream.addresses()[0].peer();
                assert_eq!(*peer, Destination::Address(socket), "{text}");
                assert_eq!(peer.to_string(), text);
            }
        }
        // Pairs that differ in one field are two peers, two keys of a pool and two marks.
        let pairs: [(SocketAddr, SocketAddr); 5] = [
            (cases[0].0, "192.0.2.2:53".parse().unwrap()),
            (cases[0].0, "192.0.2.1:54".parse().unwrap()),
            (cases[0].0, cases[2].0),
            (cases[4].0, cases[5].0),
            (
                scoped,
                SocketAddr::V6(SocketAddrV6::new("fe80::1".parse().unwrap(), 53, 0, 3)),
            ),
        ];
        for (one, other) in pairs {
            let (left, right) = (
                Upstream::tls(name.clone(), [one]),
                Upstream::tls(name.clone(), [other]),
            );
            let (left, right) = (&left.addresses()[0], &right.addresses()[0]);
            assert_ne!(left.peer(), right.peer(), "{one} and {other}");
            assert_ne!(
                crate::connections::Key::of(
                    UpstreamProtocol::Tls,
                    left,
                    crate::proxy::Way::direct()
                ),
                crate::connections::Key::of(
                    UpstreamProtocol::Tls,
                    right,
                    crate::proxy::Way::direct()
                ),
                "{one} and {other}"
            );
            marks.mark(left.peer(), UpstreamProtocol::Tls, now);
            assert!(
                !marks.refuses(right.peer(), UpstreamProtocol::Tls, now),
                "{one} and {other}"
            );
        }
        // Random sockets: the text is that of the socket, and equality is that of the sockets.
        let mut state = 0x9e37_79b9_7f4a_7c15_u64;
        let mut next = move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        let mut random = || -> SocketAddr {
            let port = u16::try_from(next() % 4).unwrap() + 53;
            match next() % 3 {
                0 => SocketAddr::from((
                    std::net::Ipv4Addr::from(u32::try_from(next() % 4).unwrap() + 0xc000_0201),
                    port,
                )),
                1 => SocketAddr::V6(SocketAddrV6::new(
                    Ipv6Addr::from(0x2001_0db8_u128 << 96 | u128::from(next() % 4)),
                    port,
                    u32::try_from(next() % 2).unwrap(),
                    u32::try_from(next() % 2).unwrap(),
                )),
                _ => SocketAddr::V6(SocketAddrV6::new(
                    std::net::Ipv4Addr::from(u32::try_from(next() % 4).unwrap() + 0xc000_0201)
                        .to_ipv6_mapped(),
                    port,
                    0,
                    0,
                )),
            }
        };
        for _ in 0..10_000 {
            let (one, other) = (random(), random());
            let (left, right) = (Upstream::udp([one]), Upstream::udp([other]));
            let (left, right) = (left.addresses()[0].peer(), right.addresses()[0].peer());
            assert_eq!(left.to_string(), one.to_string());
            assert_eq!(left == right, one == other, "{one} and {other}");
        }
    }
}
