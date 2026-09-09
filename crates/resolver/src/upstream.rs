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

/// How to speak to an upstream.
///
/// Only [`UpstreamProtocol::Udp`] and [`UpstreamProtocol::Tcp`] work in phase
/// 02. The rest are here because the address format follows from the protocol,
/// so adding one later would mean a new field on every caller rather than a new
/// arm here. Phase 08 fills them in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum UpstreamProtocol {
    /// Plain DNS over UDP, port 53 by default.
    Udp,
    /// Plain DNS over TCP, used when an answer does not fit a datagram.
    Tcp,
    /// DNS over TLS (RFC 7858). Phase 08.
    Tls,
    /// DNS over HTTPS (RFC 8484). Phase 08.
    Https,
    /// DNS over QUIC (RFC 9250). Phase 08.
    Quic,
}

impl UpstreamProtocol {
    /// The port used when an address does not name one.
    pub const fn default_port(self) -> u16 {
        match self {
            Self::Udp | Self::Tcp => 53,
            Self::Tls | Self::Quic => 853,
            Self::Https => 443,
        }
    }

    /// Can this server speak it yet?
    ///
    /// A configured upstream we cannot reach is a configuration error worth
    /// reporting, not a query-time surprise.
    pub const fn is_supported(self) -> bool {
        matches!(self, Self::Udp | Self::Tcp)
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
        }
    }
}

/// One address of an upstream.
///
/// The socket address is always present, including for the encrypted
/// protocols. `cloudflare-dns.com (1.1.1.1:853)` carries both because
/// connecting to a resolver by hostname alone needs a resolver, which is the
/// problem this server exists to solve.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct UpstreamAddress {
    pub socket: SocketAddr,
    /// The name to expect on the certificate. `None` for UDP and TCP, which
    /// authenticate nothing. Unused until phase 08.
    pub server_name: Option<String>,
}

impl UpstreamAddress {
    /// An address for a protocol that authenticates nothing.
    pub const fn plain(socket: SocketAddr) -> Self {
        Self {
            socket,
            server_name: None,
        }
    }
}

/// One upstream resolver: how to speak to it, and where it lives.
///
/// The addresses are alternates for one operator, usually a primary and a
/// secondary. They are separate machines that fail separately, so
/// `05-latency-based-selection.md` measures each one on its own rather than
/// averaging them together.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Upstream {
    pub protocol: UpstreamProtocol,
    pub addresses: Vec<UpstreamAddress>,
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
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    /// Hand-written from the RFCs rather than derived from the enum, so a
    /// mistyped constant shows up here.
    #[test]
    fn each_protocol_has_its_assigned_port() {
        assert_eq!(UpstreamProtocol::Udp.default_port(), 53);
        assert_eq!(UpstreamProtocol::Tcp.default_port(), 53);
        assert_eq!(UpstreamProtocol::Tls.default_port(), 853); // RFC 7858
        assert_eq!(UpstreamProtocol::Quic.default_port(), 853); // RFC 9250
        assert_eq!(UpstreamProtocol::Https.default_port(), 443); // RFC 8484
    }

    /// Phase 02 speaks two protocols. This test fails when phase 08 adds one,
    /// which is the reminder to widen it deliberately rather than by accident.
    #[test]
    fn only_the_plain_protocols_are_supported_yet() {
        assert!(UpstreamProtocol::Udp.is_supported());
        assert!(UpstreamProtocol::Tcp.is_supported());
        for encrypted in [
            UpstreamProtocol::Tls,
            UpstreamProtocol::Https,
            UpstreamProtocol::Quic,
        ] {
            assert!(
                !encrypted.is_supported(),
                "{} is phase 08",
                encrypted.label()
            );
        }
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
        assert_eq!(upstream.protocol, UpstreamProtocol::Udp);
        assert_eq!(upstream.addresses.len(), 1);
        assert!(
            upstream.addresses[0].server_name.is_none(),
            "plain UDP has no certificate to check a name against"
        );
    }
}
