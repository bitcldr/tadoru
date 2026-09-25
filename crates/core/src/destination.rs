//! Which addresses this server sends a query to on its own initiative.
//!
//! In `core` because two crates hold the same rule. The recursive walk refuses to ask a name
//! server at such an address, and the configuration reader refuses a root hint at one. A second
//! copy of the list is how the two come to disagree, and then a hint the reader took is one the
//! walk never asks. See `docs/05-recursive-resolver/01-iterative-resolution.md`.

use std::net::IpAddr;

/// Whether `address` is a host somewhere on a network, which is what a query can go to.
///
/// Never, in either family, to:
///
/// - unspecified, and the rest of 0.0.0.0/8, which is "this network" (RFC 6890 section 2.2.2);
/// - loopback, which is this machine, and this server among it;
/// - link-local, which needs an interface to mean anything and holds the metadata service of
///   most clouds at 169.254.169.254;
/// - multicast, and the IPv4 broadcast address.
///
/// An IPv4 address in its IPv6 form is read as the IPv4 address. Any zone can name any address
/// for its server, and a zone that names 127.0.0.1 turns the walk on this server itself or on a
/// service on this machine. A private address is allowed, because a zone delegated to a server
/// inside the network the operator runs is real. The rebinding check is about answers, and this
/// rule is about the servers asked.
pub fn sendable(address: IpAddr) -> bool {
    match address.to_canonical() {
        IpAddr::V4(four) => {
            !(four.octets()[0] == 0
                || four.is_loopback()
                || four.is_link_local()
                || four.is_multicast()
                || four.is_broadcast())
        }
        IpAddr::V6(six) => {
            !(six.is_unspecified()
                || six.is_loopback()
                || six.is_unicast_link_local()
                || six.is_multicast())
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn a_query_goes_to_no_address_that_is_not_a_host_on_a_network() {
        let refused = [
            "0.0.0.0",
            "0.1.2.3",
            "127.0.0.53",
            "169.254.169.254",
            "224.0.0.251",
            "255.255.255.255",
            "::",
            "::1",
            "fe80::1",
            "ff02::fb",
            "::ffff:127.0.0.1",
        ];
        for address in refused {
            assert!(!sendable(address.parse().unwrap()), "{address}");
        }
        for address in ["192.0.2.1", "10.0.0.53", "2001:db8::53", "::ffff:192.0.2.1"] {
            assert!(sendable(address.parse().unwrap()), "{address}");
        }
    }
}
