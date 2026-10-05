//! The encrypted endpoints this node names at `_dns.resolver.arpa`, built from `node.toml` once
//! per revision (`08-encrypted-transports/08-discovery-of-designated-resolvers.md`).
//!
//! `pipeline` builds the records from what each plain address has. This module reads which
//! encrypted listener sits on which plain address, because the listener lists belong to the
//! binary's reading of `node.toml`.

use std::net::IpAddr;

use pipeline::designation::{self, Designation, Listening};

/// The designation of the node of `snapshot`, or `None` where it names no host or turned advertising off.
///
/// The set of one plain address alone: the one address that the local zones of the node answer
/// for `tls_server_name`. A client that follows the records can look the name up again and use any
/// address of the answer, so the server builds the designation from its own answer, and the
/// client lands on the address it asked. No local record, two addresses, one A and one AAAA
/// record, and an address with no set each give no designation.
pub(crate) fn of(snapshot: &config::Snapshot) -> Option<Designation> {
    let node = &snapshot.node;
    let target = node.tls_server_name()?;
    if !node.advertise_encrypted() {
        return None;
    }
    let [address] = designation::local_answer(&snapshot.zones, target)[..] else {
        return None;
    };
    Designation::new(target, &listening(node), node.http_path()).keeping(address)
}

/// What each plain address has: the ports of every encrypted listener on that same address.
///
/// A listener with an IPv6 scope, such as `fe80::1%7`, has no set. A record and a local AAAA
/// record carry no scope, so a client could not tell the link of the listener from them, and
/// `fe80::1%7` and `fe80::1%8` are two listeners on two links.
fn listening(node: &config::Node) -> Vec<Listening> {
    let mut plain: Vec<IpAddr> = node
        .listen()
        .iter()
        .filter(|address| unscoped(address))
        .map(std::net::SocketAddr::ip)
        .collect();
    plain.sort_unstable();
    plain.dedup();
    plain
        .into_iter()
        .map(|address| Listening {
            address,
            dot: ports(node.tls_listen(), address),
            https: ports(node.https_listen(), address),
            doq: ports(node.quic_listen(), address),
            http3: ports(node.http3_listen(), address),
        })
        .collect()
}

/// The ports of the listeners in `list` on `address`, scoped ones left out.
fn ports(list: &[std::net::SocketAddr], address: IpAddr) -> Vec<u16> {
    list.iter()
        .filter(|listener| unscoped(listener) && listener.ip() == address)
        .map(std::net::SocketAddr::port)
        .collect()
}

/// Whether `address` names no IPv6 scope.
fn unscoped(address: &std::net::SocketAddr) -> bool {
    match address {
        std::net::SocketAddr::V4(_) => true,
        std::net::SocketAddr::V6(six) => six.scope_id() == 0,
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    /// The plain and encrypted listeners of the tests: plain on A and B, DoT on both.
    const BOTH: &str = "listen = [\"192.168.1.2:53\", \"192.168.1.3:53\"]\n\
                        tls_listen = [\"192.168.1.2:853\", \"192.168.1.3:853\"]\n\
                        tls_server_name = \"dns.home.arpa\"";

    /// A revision of the node `text`, with the two certificate files every encrypted listener
    /// needs, and a zone of `home.arpa` that holds `lines`.
    fn snapshot(text: &str, lines: &str) -> config::Snapshot {
        let text = format!(
            "{text}\ntls_certificate_file = \"/etc/tadoru/cert.pem\"\n\
             tls_private_key_file = \"/etc/tadoru/key.pem\"\n"
        );
        let raw: config::raw::Node = toml::from_str(&text).unwrap();
        let node = config::Node::validate(raw, std::path::Path::new("node.toml")).unwrap();
        let zone = zone::Zone::read(
            zone::ZoneId::new("home").unwrap(),
            dns_proto::Name::from_text("home.arpa").unwrap(),
            &format!("$TTL 300\n@ IN SOA ns admin ( 1 3600 600 604800 300 )\n@ IN NS ns\n{lines}"),
        )
        .unwrap();
        config::Snapshot::new(
            1,
            node,
            config::Server::default(),
            config::Blocking::default(),
            config::clients::Checked::default(),
            std::collections::BTreeMap::new(),
            std::sync::Arc::new(zone::Zones::new(vec![zone], zone::Served::Locally).unwrap()),
        )
    }

    /// The plain addresses of the sets of a designation.
    fn addresses(designation: &Designation) -> Vec<IpAddr> {
        designation.sets().iter().map(|set| set.address()).collect()
    }

    /// Two plain addresses and a DoT listener on one of them give one set, for that address.
    #[test]
    fn a_dot_listener_gives_the_set_of_its_own_address() {
        let designation = of(&snapshot(
            "listen = [\"192.168.1.2:53\", \"192.168.1.3:53\"]\n\
             tls_listen = [\"192.168.1.2:853\"]\n\
             tls_server_name = \"dns.home.arpa\"",
            "dns IN A 192.168.1.2\n",
        ))
        .expect("a designation");
        assert_eq!(
            addresses(&designation),
            ["192.168.1.2".parse::<IpAddr>().unwrap()]
        );
    }

    /// No host name, or advertising off, gives no designation.
    #[test]
    fn no_name_or_advertising_off_gives_none() {
        let listeners = "listen = [\"192.168.1.2:53\"]\ntls_listen = [\"192.168.1.2:853\"]";
        assert!(of(&snapshot(listeners, "dns IN A 192.168.1.2\n")).is_none());
        assert!(
            of(&snapshot(
                &format!(
                    "{listeners}\ntls_server_name = \"dns.home.arpa\"\nadvertise_encrypted = false"
                ),
                "dns IN A 192.168.1.2\n",
            ))
            .is_none()
        );
    }

    /// With a local answer of A, the designation holds the set of A alone, so a query on the plain
    /// address B finds no set and gets NODATA.
    #[test]
    fn the_local_answer_keeps_the_set_of_its_address() {
        let designation = of(&snapshot(BOTH, "dns IN A 192.168.1.2\n")).expect("a designation");
        assert_eq!(
            addresses(&designation),
            ["192.168.1.2".parse::<IpAddr>().unwrap()]
        );
        assert!(
            designation
                .for_address("192.168.1.3".parse().unwrap())
                .is_none()
        );
    }

    /// A local answer that is not exactly one address with a set gives no designation: no
    /// record, two A records, one A and one AAAA record, and one address with no set.
    #[test]
    fn a_local_answer_of_anything_but_one_address_gives_none() {
        for lines in [
            "",
            "dns IN A 192.168.1.2\ndns IN A 192.168.1.3\n",
            "dns IN A 192.168.1.2\ndns IN AAAA 2001:db8::2\n",
            "dns IN A 192.168.1.9\n",
            "dns IN CNAME nas\nnas IN A 192.168.1.2\n",
        ] {
            assert!(of(&snapshot(BOTH, lines)).is_none(), "{lines:?}");
        }
    }

    /// A scoped listener has no set, plain or encrypted, because no record carries its link.
    #[test]
    fn a_scoped_listener_gives_no_set() {
        for text in [
            "listen = [\"[fe80::1%7]:53\"]\ntls_listen = [\"[fe80::1%8]:853\"]",
            "listen = [\"[fe80::1%7]:53\"]\ntls_listen = [\"[fe80::1%7]:853\"]",
        ] {
            let designation = of(&snapshot(
                &format!("{text}\ntls_server_name = \"dns.home.arpa\""),
                "dns IN AAAA fe80::1\n",
            ));
            assert!(designation.is_none(), "{text}");
        }
    }

    /// No listener list takes a wildcard address, so no set can stand on `0.0.0.0`.
    #[test]
    fn a_wildcard_listener_is_refused_before_it_could_make_a_set() {
        for text in [
            "listen = [\"0.0.0.0:53\"]",
            "tls_listen = [\"0.0.0.0:853\"]",
            "https_listen = [\"[::]:443\"]",
        ] {
            let raw: config::raw::Node = toml::from_str(&format!(
                "{text}\ntls_certificate_file = \"/etc/tadoru/cert.pem\"\n\
                 tls_private_key_file = \"/etc/tadoru/key.pem\"\n"
            ))
            .unwrap();
            assert!(
                config::Node::validate(raw, std::path::Path::new("node.toml")).is_err(),
                "{text}"
            );
        }
    }
}
