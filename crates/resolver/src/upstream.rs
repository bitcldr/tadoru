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
//!
//! See `docs/02-forwarder-and-cache/01-upstream-client.md`.

use std::net::SocketAddr;

use rustls::pki_types::ServerName;

/// How to speak to an upstream.
///
/// A `Copy` enum, because it is a metric label and a key of the latency table. What an encrypted
/// protocol needs beyond it, the name and the path, sits on [`UpstreamAddress`]
/// (`08-encrypted-transports/04-encrypted-forwarders.md`).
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
/// The socket address is always present, including for the encrypted
/// protocols. `cloudflare-dns.com (1.1.1.1:853)` carries both because
/// connecting to a resolver by hostname alone needs a resolver, which is the
/// problem this server exists to solve.
///
/// The fields are private, and the constructors of [`Upstream`] are the way to make one for an
/// encrypted protocol. So a TLS, HTTPS or QUIC address always carries the name its certificate
/// must hold, and an HTTPS one its path (ADR-011).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct UpstreamAddress {
    socket: SocketAddr,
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
}

impl UpstreamAddress {
    /// An address for a protocol that authenticates nothing.
    pub const fn plain(socket: SocketAddr) -> Self {
        Self {
            socket,
            server_name: None,
            path: None,
            reused: false,
        }
    }

    /// Whether a TCP query to this address goes on the pooled connection of a `tcp://` upstream.
    pub fn reused(&self) -> bool {
        self.reused
    }

    /// Where to connect.
    pub fn socket(&self) -> SocketAddr {
        self.socket
    }

    /// The name the certificate must hold, or `None` for a plain address.
    pub fn server_name(&self) -> Option<&ServerName<'static>> {
        self.server_name.as_ref()
    }

    /// The URL path of a DoH upstream, or `None` for every other protocol.
    pub fn path(&self) -> Option<&str> {
        self.path.as_ref().map(tadoru_core::UrlPath::as_str)
    }
}

/// One upstream resolver: how to speak to it, and where it lives.
///
/// The fields are private. [`Upstream::udp`], [`Upstream::tls`], [`Upstream::https`] and
/// [`Upstream::quic`] make one, so an encrypted upstream without its name cannot exist.
///
/// The addresses are alternates for one operator, usually a primary and a
/// secondary. They are separate machines that fail separately, so
/// `05-latency-based-selection.md` measures each one on its own rather than
/// averaging them together.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Upstream {
    protocol: UpstreamProtocol,
    addresses: Vec<UpstreamAddress>,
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
    /// address (`08-encrypted-transports/04-encrypted-forwarders.md`). The upstreams of an
    /// encrypted entry share its name, its port and, for HTTPS, its path.
    #[must_use]
    pub fn of(forwarder: &tadoru_core::Forwarder) -> Vec<Self> {
        match forwarder {
            tadoru_core::Forwarder::Plain(address) => vec![Self::udp([*address])],
            tadoru_core::Forwarder::Tcp(address) => vec![Self::tcp([*address])],
            tadoru_core::Forwarder::Encrypted(entry) => {
                // `PeerName` holds a host name or an IP address, and both parse. Should one ever
                // not, the entry is said, rather than left out without a word.
                let Ok(name) = ServerName::try_from(entry.name().to_string()) else {
                    tracing::error!(%entry, "a forwarder name is not one TLS can check, so it is not asked");
                    return Vec::new();
                };
                entry
                    .sockets()
                    .map(|socket| match entry.protocol() {
                        tadoru_core::Encryption::Tls => Self::tls(name.clone(), [socket]),
                        tadoru_core::Encryption::Https { path } => {
                            Self::https(name.clone(), path.clone(), [socket])
                        }
                        tadoru_core::Encryption::Quic => Self::quic(name.clone(), [socket]),
                        tadoru_core::Encryption::Http3 { path } => {
                            Self::http3(name.clone(), path.clone(), [socket])
                        }
                    })
                    .collect()
            }
        }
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
                .map(|socket| UpstreamAddress {
                    socket,
                    server_name: Some(name.clone()),
                    path: path.clone(),
                    reused: false,
                })
                .collect(),
        }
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
        let tcp = Upstream::of(&tadoru_core::Forwarder::parse("tcp://192.0.2.1:5353").unwrap());
        assert_eq!(tcp.len(), 1);
        assert_eq!(tcp[0].protocol(), UpstreamProtocol::Tcp);
        assert_eq!(
            tcp[0].addresses()[0].socket(),
            "192.0.2.1:5353".parse::<SocketAddr>().unwrap()
        );
        assert!(tcp[0].addresses()[0].reused());
        let plain = Upstream::of(&tadoru_core::Forwarder::parse("192.0.2.1").unwrap());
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
}
