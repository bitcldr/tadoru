//! The names of the certificate that the node makes, in one spelling
//! (`11-console-parity/07-web-service.md`, "A certificate that the server makes", ADR-344 point 2).
//!
//! The set holds `tls_server_name` where it is set, `localhost`, and each IP address of the
//! encrypted listeners and of the doors of the console and the API. Names are lowercase and
//! addresses canonical, so one set has one spelling. The certificate writes `tls_server_name`
//! first, then the other DNS names sorted, then the addresses sorted, and two sets compare as sets.
//! The configuration refuses an unspecified address, such as `0.0.0.0`, in each of these lists,
//! so every address is one that a client can reach. The set leaves such an address out anyway,
//! because it names no address of a certificate.

use std::collections::BTreeSet;
use std::net::IpAddr;

/// The DNS name that every certificate of the node holds.
const LOCALHOST: &str = "localhost";

/// The names of a certificate of the node.
#[derive(Debug, Clone)]
pub(crate) struct Names {
    /// `tls_server_name`, lowercase, which the certificate names first.
    server: Option<String>,
    /// Every DNS name, `server` among them.
    dns: BTreeSet<String>,
    ips: BTreeSet<IpAddr>,
}

/// Two sets of names are the same where they hold the same names, whatever their order.
impl PartialEq for Names {
    fn eq(&self, other: &Self) -> bool {
        self.dns == other.dns && self.ips == other.ips
    }
}

impl Eq for Names {}

impl Names {
    /// The names that `node` asks for: its name, `localhost`, and the address of each entry of
    /// `tls_listen`, `https_listen`, `quic_listen`, `http3_listen`, `console_listen` and
    /// `api_listen`.
    pub(crate) fn of_node(node: &config::Node) -> Self {
        let server = node.tls_server_name().map(|name| {
            let text = name.to_string();
            text.strip_suffix('.').unwrap_or(&text).to_owned()
        });
        let entries = [
            node.tls_listen(),
            node.https_listen(),
            node.quic_listen(),
            node.http3_listen(),
        ];
        let addresses = entries
            .into_iter()
            .flatten()
            .map(|entry| entry.address().ip())
            .chain(node.console_listen().iter().map(std::net::SocketAddr::ip))
            .chain(node.api_listen().iter().map(std::net::SocketAddr::ip));
        Self::of_parts(server.as_deref(), addresses)
    }

    /// The names of `server` and of `addresses`, with `localhost`, in their one spelling.
    pub(crate) fn of_parts(
        server: Option<&str>,
        addresses: impl IntoIterator<Item = IpAddr>,
    ) -> Self {
        let server = server.map(str::to_ascii_lowercase);
        let mut dns = BTreeSet::from([String::from(LOCALHOST)]);
        dns.extend(server.clone());
        let ips = addresses
            .into_iter()
            .map(|address| address.to_canonical())
            .filter(|address| !address.is_unspecified())
            .collect();
        Self { server, dns, ips }
    }

    /// The names of the leaf `der`, read by `x509-parser` (ADR-061): its `dNSName` entries,
    /// lowercase, and its `iPAddress` entries, canonical. `None` where the leaf does not read, has
    /// no `subjectAltName`, or holds a name of another kind or an address of another length, so
    /// such a leaf equals no set that the node asks for.
    pub(crate) fn of_leaf(der: &[u8]) -> Option<Self> {
        use x509_parser::extensions::GeneralName;
        let (_, parsed) = x509_parser::parse_x509_certificate(der).ok()?;
        let names = parsed.subject_alternative_name().ok()??;
        let mut dns = BTreeSet::new();
        let mut ips = BTreeSet::new();
        for name in &names.value.general_names {
            match name {
                GeneralName::DNSName(name) => {
                    dns.insert(name.to_ascii_lowercase());
                }
                GeneralName::IPAddress(octets) => {
                    let address = match octets.len() {
                        4 => IpAddr::from(<[u8; 4]>::try_from(*octets).ok()?),
                        16 => IpAddr::from(<[u8; 16]>::try_from(*octets).ok()?),
                        _ => return None,
                    };
                    ips.insert(address.to_canonical());
                }
                _ => return None,
            }
        }
        Some(Self {
            server: None,
            dns,
            ips,
        })
    }

    /// The DNS names in the order of the certificate: `tls_server_name` first, then the others
    /// sorted.
    pub(crate) fn dns(&self) -> Vec<String> {
        self.server
            .iter()
            .cloned()
            .chain(
                self.dns
                    .iter()
                    .filter(|name| Some(*name) != self.server.as_ref())
                    .cloned(),
            )
            .collect()
    }

    /// The addresses in the order of the certificate: sorted, IPv4 before IPv6.
    pub(crate) fn ips(&self) -> Vec<IpAddr> {
        self.ips.iter().copied().collect()
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn node(text: &str) -> config::Node {
        let raw: config::raw::Node = toml::from_str(text).unwrap();
        config::Node::validate(raw, std::path::Path::new("node.toml")).unwrap()
    }

    /// The names of a node: its name in lowercase and first, `localhost` always, and the address
    /// of each entry of the six lists, with a duplicate folded. Break: leave out one list.
    #[test]
    fn the_names_of_a_node_come_from_its_six_lists() {
        let node = node(
            r#"
            listen = ["127.0.0.1:5300"]
            metrics_listen = ""
            tls_server_name = "DNS.Example.NET"
            tls_certificate_file = "/etc/tadoru/tls/server.crt"
            tls_private_key_file = "/etc/tadoru/tls/server.key"
            tls_listen = ["192.0.2.1:853"]
            https_listen = ["192.0.2.2:443", "192.0.2.1:8443"]
            quic_listen = ["192.0.2.3:853"]
            http3_listen = ["[2001:db8::4]:443"]
            console_listen = ["192.0.2.5:8080"]
            api_listen = ["192.0.2.6:8443"]
            "#,
        );
        let names = Names::of_node(&node);
        assert_eq!(names.dns(), ["dns.example.net", "localhost"]);
        let ips: Vec<String> = names.ips().iter().map(ToString::to_string).collect();
        assert_eq!(
            ips,
            [
                "192.0.2.1",
                "192.0.2.2",
                "192.0.2.3",
                "192.0.2.5",
                "192.0.2.6",
                "2001:db8::4"
            ]
        );
    }

    /// A node with no name has `localhost` alone among its DNS names, an unspecified address is
    /// left out, and a v4-mapped address reads as IPv4. The configuration refuses both in a listen
    /// list. Break: no filter of the unspecified addresses, or no canonical form.
    #[test]
    fn a_node_with_no_name_has_localhost() {
        let names = Names::of_parts(
            None,
            [
                IpAddr::from([127, 0, 0, 1]),
                IpAddr::from([0, 0, 0, 0]),
                "::".parse().unwrap(),
                "::ffff:192.0.2.3".parse().unwrap(),
            ],
        );
        assert_eq!(names.dns(), ["localhost"]);
        assert_eq!(
            names.ips(),
            [IpAddr::from([127, 0, 0, 1]), IpAddr::from([192, 0, 2, 3])]
        );
    }

    /// The names that a leaf reads back equal the names it was made of, also where the leaf holds
    /// them in another order or another case, and a leaf with one more address does not. Break:
    /// compare the lists in their order, or keep the case of a name of the leaf.
    #[test]
    fn the_names_of_a_leaf_compare_as_a_set() {
        let (key, _) = acme::der::CertificateKey::generate().unwrap();
        let wanted = Names::of_parts(
            Some("dns.example.net"),
            [IpAddr::from([192, 0, 2, 1]), "2001:db8::1".parse().unwrap()],
        );
        let leaf = |dns: &[&str], ips: &[IpAddr]| {
            let dns: Vec<String> = dns.iter().map(|name| (*name).to_owned()).collect();
            acme::der::node_certificate(
                &key,
                &acme::der::NodeCertificate {
                    dns: &dns,
                    ips,
                    not_before: 1_788_532_472,
                    not_after: 1_788_532_472 + 86_400,
                    from_floor: false,
                },
            )
            .unwrap()
        };
        let made = leaf(
            &wanted.dns().iter().map(String::as_str).collect::<Vec<_>>(),
            &wanted.ips(),
        );
        assert_eq!(Names::of_leaf(&made), Some(wanted.clone()));
        let other_order = leaf(
            &["localhost", "DNS.example.net"],
            &["2001:db8::1".parse().unwrap(), IpAddr::from([192, 0, 2, 1])],
        );
        assert_eq!(Names::of_leaf(&other_order), Some(wanted.clone()));
        let more = leaf(
            &["dns.example.net", "localhost"],
            &[
                IpAddr::from([192, 0, 2, 1]),
                IpAddr::from([192, 0, 2, 9]),
                "2001:db8::1".parse().unwrap(),
            ],
        );
        assert_ne!(Names::of_leaf(&more), Some(wanted));
        assert_eq!(Names::of_leaf(b"not a certificate"), None);
    }
}
