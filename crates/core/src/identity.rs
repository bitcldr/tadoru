//! Who asked, and how sure this server is about it.
//!
//! An identity has three parts that never mix, because they are three kinds of
//! evidence. What the socket saw is a fact. What a sender claimed inside the
//! request is a claim. What another store says about the address is a lookup.
//! Only the first one exists in phase 04, and the other two are in the type so
//! that whoever adds one has to say which kind it is.
//!
//! See `docs/04-blocking-and-first-deploy/05-client-identity.md`.

use std::net::{IpAddr, SocketAddr};

use crate::Transport;

/// Who asked, as far as this server knows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Identity {
    /// What the transport saw. Always present.
    pub observed: Observed,
    /// What a trusted party claimed in the request. Empty in phase 04.
    pub delegated: Delegated,
    /// What another store says about the observed address. Empty in phase 04.
    pub derived: Derived,
}

impl Identity {
    /// The identity of a query this server received, with nothing claimed and
    /// nothing looked up.
    ///
    /// Nothing in phase 04 claims an identity or looks one up, so every identity
    /// comes from here. A later phase fills a part rather than replacing this
    /// constructor, so a reader can tell which part an address came from.
    /// The same, with what a trusted sender claimed.
    #[must_use]
    pub const fn with_delegated(mut self, delegated: Delegated) -> Self {
        self.delegated = delegated;
        self
    }

    pub const fn from_observed(observed: Observed) -> Self {
        Self {
            observed,
            delegated: Delegated {
                client_subnet: None,
                client_address: None,
            },
            derived: Derived {},
        }
    }
}

/// What the socket and the packet say, which is what this server saw itself.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Observed {
    /// The source address and port of the packet.
    pub client: PeerAddress,
    /// The local address the packet was sent to, which names the listener.
    ///
    /// A selector on this address is how an operator says "the guest link"
    /// rather than "this machine". The address is the one the listener is bound
    /// to, so a wildcard bind has nothing honest to report here.
    pub arrived_on: SocketAddr,
    pub transport: Transport,
}

/// The source address and port of a packet, as a socket of this server reported it, where the
/// address is not in the IPv4-mapped range `::ffff:0:0/96` (RFC 4291 section 2.5.5.2).
///
/// Every listener of this server is IPv4, or IPv6 only, so the kernel never reports a real IPv4
/// client in the mapped form. A peer in that form is an IPv6 packet whose source was written to
/// look like an IPv4 address. Unmapping it would give that source the rules of the IPv4 address,
/// so [`PeerAddress::new`] refuses it, and a transport drops it at the read. Every rule that reads
/// the peer reads this type, so none of them can meet the mapped form
/// (`04-blocking-and-first-deploy/05-client-identity.md`).
///
/// Only that range is refused. The NAT64 prefixes `64:ff9b::/96` and `64:ff9b:1::/48`, the
/// translated form `::ffff:0:0:0/96` and the deprecated compatible form `::a.b.c.d` are IPv6
/// addresses, which an IPv6 peer can hold, and they stay as they are. The value is never changed,
/// so the port, the flow label and the scope id are the ones the socket gave.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct PeerAddress(SocketAddr);

impl PeerAddress {
    /// The peer a socket reported, or `None` where its address is in `::ffff:0:0/96`.
    #[must_use]
    pub const fn new(reported: SocketAddr) -> Option<Self> {
        match reported {
            SocketAddr::V6(six) if six.ip().to_ipv4_mapped().is_some() => None,
            _ => Some(Self(reported)),
        }
    }

    /// The address of the peer.
    #[must_use]
    pub const fn ip(self) -> IpAddr {
        self.0.ip()
    }

    /// The port of the peer.
    #[must_use]
    pub const fn port(self) -> u16 {
        self.0.port()
    }
}

impl std::fmt::Display for PeerAddress {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.0.fmt(f)
    }
}

/// What a sender claimed about the client inside the request.
///
/// Empty in phase 04, and it is the door two later phases come through: the
/// trusted EDNS Client Subnet option of phase 05, and the PROXY protocol header
/// of phase 08. A claim is usable only where the sender is trusted to make it,
/// which is why it never lands in [`Observed`]. RFC 7871 section 11 says why.
///
/// Nothing outside this crate can write it as a literal, so the phase that adds a
/// field adds a constructor beside it. That constructor is where "who claimed
/// this" gets a name.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub struct Delegated {
    /// The client subnet a trusted sender claimed in an EDNS Client Subnet option (RFC 7871).
    client_subnet: Option<dns_proto::IpNet>,
    /// The client address a trusted proxy claimed in an HTTP header, or a PROXY protocol header
    /// named (`08-encrypted-transports/02-doh.md`, `07-proxy-protocol.md`).
    client_address: Option<IpAddr>,
}

impl Delegated {
    /// The same, with a claim of `subnet` from a sender the operator trusts
    /// (`05-recursive-resolver/08-ecs.md`).
    #[must_use]
    pub const fn with_client_subnet(mut self, subnet: dns_proto::IpNet) -> Self {
        self.client_subnet = Some(subnet);
        self
    }

    /// The subnet a trusted sender claimed, where one did.
    pub const fn client_subnet(&self) -> Option<dns_proto::IpNet> {
        self.client_subnet
    }

    /// The same, with the address of the client behind a trusted proxy. An IPv4 address written as
    /// IPv6 (`::ffff:192.0.2.1`) is kept as the IPv4 address, which is what a client table holds.
    #[must_use]
    pub const fn with_client_address(mut self, address: IpAddr) -> Self {
        self.client_address = Some(address.to_canonical());
        self
    }

    /// The address a trusted proxy claimed for the client, where one did.
    pub const fn client_address(&self) -> Option<IpAddr> {
        self.client_address
    }
}

/// What another store of this server says about the observed address.
///
/// Empty in phase 04, and it is the door phase 15 comes through with a MAC
/// address from the lease table. Nobody claimed it in the request, and this
/// server looked it up, so it is neither observed nor delegated. A lookup also
/// goes stale, and a lease that ended an hour ago says nothing about the machine
/// at that address now.
///
/// Closed to a literal from outside this crate, the same as [`Delegated`], so the
/// phase that fills it says how stale an answer can be.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub struct Derived {}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    fn observed() -> Observed {
        Observed {
            client: PeerAddress::new("192.0.2.10:53535".parse().expect("a valid address"))
                .expect("not mapped"),
            arrived_on: "10.0.5.53:53".parse().expect("a valid address"),
            transport: Transport::Udp,
        }
    }

    /// Nothing in this phase claims an identity or looks one up, so both other
    /// parts are empty. A phase that fills one has to change this test.
    #[test]
    fn an_identity_from_a_packet_has_only_the_observed_part() {
        let identity = Identity::from_observed(observed());
        assert_eq!(identity.observed, observed());
        assert_eq!(identity.delegated, Delegated::default());
        assert_eq!(identity.derived, Derived::default());
    }

    /// The bits of an IPv6 address above the IPv4 address it would hold, written by hand: 80 zero
    /// bits and then `ffff`.
    const MAPPED_TOP: u128 = 0xffff << 32;

    fn reported(text: &str) -> SocketAddr {
        text.parse().expect("an address")
    }

    /// A peer is refused exactly where its address is in `::ffff:0:0/96`, and is otherwise kept
    /// as the socket gave it, port and scope id included. A sample of IPv4 addresses, each in its
    /// mapped form, and of the IPv6 space, beside the ends of the range and its neighbours.
    #[test]
    fn a_peer_in_the_mapped_form_is_refused_and_any_other_is_kept() {
        for step in 0..4098u32 {
            let four = match step {
                4096 => 0,
                4097 => u32::MAX,
                _ => step.wrapping_mul(0x0010_0001),
            };
            let plain = SocketAddr::new(IpAddr::from(four.to_be_bytes()), 53535);
            assert_eq!(
                PeerAddress::new(plain).map(PeerAddress::ip),
                Some(plain.ip())
            );
            let six = std::net::Ipv6Addr::from(MAPPED_TOP | u128::from(four));
            assert_eq!(
                PeerAddress::new(SocketAddr::new(six.into(), 53535)),
                None,
                "{six}"
            );
        }
        let mut walk: u128 = 1;
        for _ in 0..4096 {
            walk = walk.wrapping_mul(0x2545_f491_4f6c_dd1d_9e37_79b9_7f4a_7c15) ^ (walk >> 61);
            let six = SocketAddr::new(std::net::Ipv6Addr::from(walk).into(), 443);
            let mapped = walk >> 32 == MAPPED_TOP >> 32;
            assert_eq!(PeerAddress::new(six).is_none(), mapped, "{six}");
        }
        for refused in [
            "[::ffff:0:0]:53",
            "[::ffff:ffff:ffff]:53",
            "[::ffff:192.0.2.1]:0",
        ] {
            assert_eq!(PeerAddress::new(reported(refused)), None, "{refused}");
        }
        for kept in [
            "[::fffe:ffff:ffff]:53",
            "[::1:0:0:0]:53",
            "[::1:ffff:c000:201]:53",
            "[::ffff:0:c000:201]:53",
            "[::c000:201]:53",
            "[64:ff9b::c000:201]:53",
            "[64:ff9b:1::1]:53",
            "[::]:53",
            "[::1]:53",
            "[2001:db8::1]:65535",
            "[fe80::1%3]:53",
            "192.0.2.1:53",
        ] {
            let peer = PeerAddress::new(reported(kept)).expect(kept);
            assert_eq!(peer.to_string(), reported(kept).to_string(), "{kept}");
            assert_eq!(
                (peer.ip(), peer.port()),
                (reported(kept).ip(), reported(kept).port())
            );
        }
    }
}
