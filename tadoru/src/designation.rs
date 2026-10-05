//! The encrypted endpoints this node names at `_dns.resolver.arpa`, built from `node.toml` once
//! per revision (`08-encrypted-transports/08-discovery-of-designated-resolvers.md`).
//!
//! `pipeline` builds the records from what each plain address has. This module reads which
//! encrypted listener sits on which plain address, because the listener lists belong to the
//! binary's reading of `node.toml`.

use std::net::IpAddr;

use pipeline::designation::{Designation, Listening};

/// The designation of `node`, or `None` where it names no host or turned advertising off.
pub(crate) fn of(node: &config::Node) -> Option<Designation> {
    let target = node.tls_server_name()?;
    if !node.advertise_encrypted() {
        return None;
    }
    Some(Designation::new(target, &listening(node), node.http_path()))
}

/// What each plain address has: the ports of every encrypted listener on that same address.
fn listening(node: &config::Node) -> Vec<Listening> {
    let mut plain: Vec<IpAddr> = node.listen().iter().map(|address| address.ip()).collect();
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

/// The ports of the listeners in `list` on `address`.
fn ports(list: &[std::net::SocketAddr], address: IpAddr) -> Vec<u16> {
    list.iter()
        .filter(|listener| listener.ip() == address)
        .map(std::net::SocketAddr::port)
        .collect()
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    /// A checked node from `text`, with the two certificate files every encrypted listener needs.
    fn node(text: &str) -> config::Node {
        let text = format!(
            "{text}\ntls_certificate_file = \"/etc/tadoru/cert.pem\"\n\
             tls_private_key_file = \"/etc/tadoru/key.pem\"\n"
        );
        let raw: config::raw::Node = toml::from_str(&text).unwrap();
        config::Node::validate(raw, std::path::Path::new("node.toml")).unwrap()
    }

    /// Two plain addresses and a DoT listener on one of them give one set, for that address.
    #[test]
    fn a_dot_listener_gives_the_set_of_its_own_address() {
        let designation = of(&node(
            "listen = [\"192.168.1.2:53\", \"192.168.1.3:53\"]\n\
             tls_listen = [\"192.168.1.2:853\"]\n\
             tls_server_name = \"dns.example.net\"",
        ))
        .expect("a designation");
        let addresses: Vec<IpAddr> = designation.sets().iter().map(|set| set.address()).collect();
        assert_eq!(addresses, ["192.168.1.2".parse::<IpAddr>().unwrap()]);
    }

    /// No host name, or advertising off, gives no designation.
    #[test]
    fn no_name_or_advertising_off_gives_none() {
        let listeners = "listen = [\"192.168.1.2:53\"]\ntls_listen = [\"192.168.1.2:853\"]";
        assert!(of(&node(listeners)).is_none());
        assert!(
            of(&node(&format!(
                "{listeners}\ntls_server_name = \"dns.example.net\"\nadvertise_encrypted = false"
            )))
            .is_none()
        );
    }
}
