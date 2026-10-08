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
    pub client: SocketAddr,
    /// The local address the packet was sent to, which names the listener.
    ///
    /// A selector on this address is how an operator says "the guest link"
    /// rather than "this machine". The address is the one the listener is bound
    /// to, so a wildcard bind has nothing honest to report here.
    pub arrived_on: SocketAddr,
    pub transport: Transport,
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
/// Empty in phase 04, and it is the door phase 13 comes through with a MAC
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
            client: "192.0.2.10:53535".parse().expect("a valid address"),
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
}
