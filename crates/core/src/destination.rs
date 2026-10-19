//! Which addresses this server sends a query to on its own initiative.
//!
//! The rule itself, [`sendable`], lives in `dns-proto` beside `IpNet`, because the recursive walk,
//! the configuration reader and the static stubs of `zone` hold the same rule, and `zone` depends
//! on `dns-proto` alone (ADR-073). A second copy of the list is how two of them come to disagree,
//! and then a hint the reader took is one the walk never asks. This module names it for the
//! crates that read `core`, and adds the rule of an address that routes on the internet. See
//! `docs/05-recursive-resolver/01-iterative-resolution.md`.

use std::net::IpAddr;

/// Whether `address` is a host somewhere on a network, which is what a query can go to. The rule
/// lives in `dns-proto`, so `zone` holds a static stub to it too (ADR-073).
pub use dns_proto::ip_net::sendable;

/// Whether `address` routes on the internet, which is what an EDNS Client Subnet option can
/// carry (RFC 7871 sections 10 and 11.3).
///
/// An authoritative server is told to ignore an address that does not route and to answer from
/// the resolver's own address instead, so sending one tells a stranger about the inside of a
/// network and changes nothing. Refused: every range [`sendable`] refuses, the private IPv4
/// ranges, shared address space, the documentation ranges, benchmarking, unique-local IPv6, and
/// the IPv6 documentation prefix.
pub fn routes_publicly(address: IpAddr) -> bool {
    if !sendable(address) {
        return false;
    }
    match address.to_canonical() {
        IpAddr::V4(four) => {
            let [a, b, c, _] = four.octets();
            !(four.is_private()
                || (a == 100 && (64..128).contains(&b))
                || (a == 192 && b == 0 && c == 0)
                || (a == 192 && b == 0 && c == 2)
                || (a == 198 && b == 51 && c == 100)
                || (a == 203 && b == 0 && c == 113)
                || (a == 198 && (18..20).contains(&b))
                || a >= 240)
        }
        IpAddr::V6(six) => {
            let first = six.segments()[0];
            !((first & 0xfe00) == 0xfc00 || (first == 0x2001 && six.segments()[1] == 0x0db8))
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn only_an_address_on_the_internet_routes_publicly() {
        for inside in [
            "10.1.2.3",
            "172.16.0.1",
            "192.168.1.10",
            "100.64.0.1",
            "192.0.2.10",
            "198.51.100.1",
            "203.0.113.5",
            "127.0.0.1",
            "fd00::1",
            "2001:db8::1",
            "fe80::1",
        ] {
            assert!(!routes_publicly(inside.parse().unwrap()), "{inside}");
        }
        for outside in ["93.184.216.34", "8.8.8.8", "2606:4700::1111"] {
            assert!(routes_publicly(outside.parse().unwrap()), "{outside}");
        }
    }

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
