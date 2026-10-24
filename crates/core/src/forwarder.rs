//! One destination of `forwarders` or of the `to` of a `[[forward]]`: a plain resolver, or one
//! reached over TLS, HTTPS or QUIC.
//!
//! In `core` because `config` checks a written entry and `resolver::Upstream::of` turns it into
//! upstreams, and `config` may not depend on `resolver`. The split of [`crate::Recursion`] and
//! [`crate::Forwards`] (`08-encrypted-transports/04-encrypted-forwarders.md`).

use std::net::{IpAddr, SocketAddr};

/// The port of plain DNS, which RFC 7858 section 3.1 and RFC 9250 section 4.1.1 keep away from
/// DNS over TLS and DNS over QUIC.
const PLAIN_PORT: u16 = 53;

/// One destination of `forwarders` or of the `to` of a `[[forward]]`.
///
/// An encrypted entry holds its own rules, through [`EncryptedForwarder::new`]. A plain entry is
/// the socket address of phase 02, and `config` checks it there: no wildcard, no port zero, and no
/// address of this machine. Those checks need the listeners of the revision, which `core` does not
/// see.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Forwarder {
    /// Plain UDP, with TCP for an answer that does not fit. The form of phase 02.
    Plain(SocketAddr),
    /// A resolver reached over an encrypted transport, by a name its certificate holds.
    Encrypted(EncryptedForwarder),
}

impl Forwarder {
    /// How many upstream addresses a list holds: one for a plain entry, and the addresses in the
    /// parentheses of an encrypted one. Each is an upstream of its own.
    #[must_use]
    pub fn addresses_in(list: &[Self]) -> usize {
        list.iter()
            .map(|entry| match entry {
                Self::Plain(_) => 1,
                Self::Encrypted(entry) => entry.addresses().len(),
            })
            .sum()
    }
}

/// The encrypted transport of an entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Encryption {
    /// DNS over TLS, RFC 7858.
    Tls,
    /// DNS over HTTPS, RFC 8484, at this URL path.
    Https {
        /// The path of the URL, such as `/dns-query`.
        path: UrlPath,
    },
    /// DNS over QUIC, RFC 9250.
    Quic,
}

impl Encryption {
    /// DNS over HTTPS at `path`, or the refusal of a path that does not start with `/`, or that
    /// holds a query, a fragment or a space.
    pub fn https(path: &str) -> Result<Self, ForwarderError> {
        UrlPath::parse(path)
            .map(|path| Self::Https { path })
            .ok_or_else(|| ForwarderError::BadPath(path.to_owned()))
    }

    /// The port an entry of this transport takes where it names none: 853 for TLS and QUIC, 443
    /// for HTTPS.
    #[must_use]
    pub fn default_port(&self) -> u16 {
        match self {
            Self::Tls | Self::Quic => 853,
            Self::Https { .. } => 443,
        }
    }

    /// The scheme an entry of this transport starts with: `tls`, `https` or `quic`.
    #[must_use]
    pub fn scheme(&self) -> &'static str {
        match self {
            Self::Tls => "tls",
            Self::Https { .. } => "https",
            Self::Quic => "quic",
        }
    }
}

/// The path of a DoH URL: it starts with `/`, and holds the characters of a path of RFC 3986
/// section 3.3 alone, so no query, no fragment and no space.
///
/// The field is private and [`UrlPath::parse`] is the one way to make one, so a path that breaks
/// the rule cannot reach an [`EncryptedForwarder`].
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct UrlPath(String);

impl UrlPath {
    /// The path, or `None` for text that breaks the rule. A `%` must start an escape of two hex
    /// digits, and every other octet must be unreserved, a sub-delimiter, `:`, `@` or `/`.
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        let octets = text.as_bytes();
        if octets.first() != Some(&b'/') {
            return None;
        }
        let mut at = 0;
        while at < octets.len() {
            match octets[at] {
                b'%' => {
                    let escape = octets.get(at + 1..at + 3)?;
                    if !escape.iter().all(u8::is_ascii_hexdigit) {
                        return None;
                    }
                    at += 3;
                }
                octet
                    if octet.is_ascii_alphanumeric() || b"-._~!$&'()*+,;=:@/".contains(&octet) =>
                {
                    at += 1;
                }
                _ => return None,
            }
        }
        Some(Self(text.to_owned()))
    }

    /// The path as written.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// A host name: 1 to 253 octets of labels of letters, digits and hyphens, in lower case.
///
/// The field is private and [`PeerName::parse`] is the one way to make one.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct HostName(String);

impl HostName {
    /// The name, in lower case and with no trailing dot.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// The name the certificate of an encrypted resolver must hold.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PeerName {
    /// A host name.
    Host(HostName),
    /// An IP address, which the certificate must list. No server name goes in the handshake,
    /// because an address cannot be one.
    Address(IpAddr),
}

impl PeerName {
    /// Read a host name or an IP address, or `None` for anything else.
    ///
    /// A host name is 1 to 253 octets of labels split by dots. Each label is 1 to 63 octets of
    /// letters, digits and hyphens, and starts and ends with a letter or a digit. A trailing dot
    /// is dropped. The name is kept in lower case, because a certificate compares names without
    /// case. A name in another script is written in its ASCII form, the `xn--` labels of IDNA,
    /// because that is the form a certificate holds. Its Unicode form is refused. The parser checks
    /// the syntax of each label alone, not the encoding inside an `xn--` label. A label that is not
    /// valid IDNA matches no certificate, so the handshake refuses it.
    ///
    /// The last label is not all digits, so `resolver.123` is refused. rustls does not take such a
    /// name as the name of a certificate. An entry with that name would have no way to connect.
    /// Found by review.
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        if let Ok(address) = text.parse::<IpAddr>() {
            return Some(Self::Address(address));
        }
        let name = text.strip_suffix('.').unwrap_or(text);
        if name.is_empty() || name.len() > 253 {
            return None;
        }
        if name
            .rsplit('.')
            .next()
            .is_some_and(|last| last.bytes().all(|byte| byte.is_ascii_digit()))
        {
            return None;
        }
        let labels_ok = name.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && label
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
                && !label.starts_with('-')
                && !label.ends_with('-')
        });
        labels_ok.then(|| Self::Host(HostName(name.to_ascii_lowercase())))
    }
}

impl std::fmt::Display for PeerName {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Host(name) => f.write_str(name.as_str()),
            Self::Address(address) => write!(f, "{address}"),
        }
    }
}

/// An encrypted resolver: its transport, the name its certificate holds, its port, and the 1 to 8
/// addresses this server connects to.
///
/// The fields are private and [`EncryptedForwarder::new`] is the one way to make one, so a value
/// of this type always holds its invariants: one to eight addresses, each once, a port that is not
/// zero, and no port 53 for TLS or QUIC. The name and the path hold their own rules, by
/// [`PeerName::parse`] and [`UrlPath::parse`] (ADR-011).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EncryptedForwarder {
    protocol: Encryption,
    name: PeerName,
    port: u16,
    addresses: Vec<IpAddr>,
}

/// Why an encrypted entry cannot be built. Each message follows the entry it refuses, as in
/// `tls://dns.example.net:53 names port 53, which carries plain DNS`.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ForwarderError {
    /// The entry names no address to connect to.
    #[error("names no address. Write the addresses to connect to in parentheses after the name")]
    NoAddress,
    /// The entry names more addresses than one entry takes.
    #[error("names {0} addresses, and one entry takes {most} at most", most = EncryptedForwarder::MOST_ADDRESSES)]
    TooManyAddresses(usize),
    /// The entry names one address twice.
    #[error("names {0} twice")]
    SameAddressTwice(IpAddr),
    /// The port is zero.
    #[error("names port 0, which no server listens on")]
    PortZero,
    /// A TLS or QUIC entry names the port of plain DNS.
    #[error(
        "names port 53, which carries plain DNS. DNS over {0} takes another port, 853 by default"
    )]
    PlainPort(&'static str),
    /// An HTTPS path that does not start with `/`, or that holds a query, a fragment or a space.
    #[error("has the path {0:?}, and a path starts with / and holds no ?, # or space")]
    BadPath(String),
}

impl EncryptedForwarder {
    /// The most addresses one entry takes.
    pub const MOST_ADDRESSES: usize = 8;

    /// Build an entry, or say which rule it breaks. `port` is `None` where the entry names none,
    /// and the transport's own port applies.
    pub fn new(
        protocol: Encryption,
        name: PeerName,
        port: Option<u16>,
        addresses: Vec<IpAddr>,
    ) -> Result<Self, ForwarderError> {
        let port = port.unwrap_or_else(|| protocol.default_port());
        if port == 0 {
            return Err(ForwarderError::PortZero);
        }
        match &protocol {
            Encryption::Tls if port == PLAIN_PORT => return Err(ForwarderError::PlainPort("TLS")),
            Encryption::Quic if port == PLAIN_PORT => {
                return Err(ForwarderError::PlainPort("QUIC"));
            }
            _ => {}
        }
        if addresses.is_empty() {
            return Err(ForwarderError::NoAddress);
        }
        if addresses.len() > Self::MOST_ADDRESSES {
            return Err(ForwarderError::TooManyAddresses(addresses.len()));
        }
        for (index, address) in addresses.iter().enumerate() {
            if addresses[..index].contains(address) {
                return Err(ForwarderError::SameAddressTwice(*address));
            }
        }
        Ok(Self {
            protocol,
            name,
            port,
            addresses,
        })
    }

    /// The transport, with the path of an HTTPS entry.
    #[must_use]
    pub fn protocol(&self) -> &Encryption {
        &self.protocol
    }

    /// The name the certificate must hold.
    #[must_use]
    pub fn name(&self) -> &PeerName {
        &self.name
    }

    /// The port, the transport's own where the entry named none.
    #[must_use]
    pub fn port(&self) -> u16 {
        self.port
    }

    /// The addresses to connect to, in the order the entry wrote them. One to eight.
    #[must_use]
    pub fn addresses(&self) -> &[IpAddr] {
        &self.addresses
    }

    /// The socket addresses to connect to: each address with the port.
    pub fn sockets(&self) -> impl Iterator<Item = SocketAddr> + '_ {
        self.addresses
            .iter()
            .map(|address| SocketAddr::new(*address, self.port))
    }
}

/// The form a file writes: `scheme://name[:port][path] (address, address)`. The port is written
/// only where it is not the transport's own, and an IPv6 name goes in brackets then.
impl std::fmt::Display for EncryptedForwarder {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}://", self.protocol.scheme())?;
        match (&self.name, self.port == self.protocol.default_port()) {
            (PeerName::Address(std::net::IpAddr::V6(address)), false) => write!(f, "[{address}]")?,
            (name, _) => write!(f, "{name}")?,
        }
        if self.port != self.protocol.default_port() {
            write!(f, ":{}", self.port)?;
        }
        if let Encryption::Https { path } = &self.protocol {
            f.write_str(path.as_str())?;
        }
        f.write_str(" (")?;
        for (at, address) in self.addresses.iter().enumerate() {
            if at > 0 {
                f.write_str(", ")?;
            }
            write!(f, "{address}")?;
        }
        f.write_str(")")
    }
}

/// The form a file writes: a plain entry as its socket address, and an encrypted one as above.
impl std::fmt::Display for Forwarder {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Plain(address) => write!(f, "{address}"),
            Self::Encrypted(entry) => write!(f, "{entry}"),
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    fn host(text: &str) -> PeerName {
        PeerName::parse(text).unwrap()
    }

    fn addresses(texts: &[&str]) -> Vec<IpAddr> {
        texts.iter().map(|text| text.parse().unwrap()).collect()
    }

    fn https(path: &str) -> Encryption {
        Encryption::https(path).unwrap()
    }

    /// Each transport takes its own port where the entry names none, and a written port wins.
    #[test]
    fn the_port_comes_from_the_transport_unless_written() {
        let one = addresses(&["9.9.9.9"]);
        let tls =
            EncryptedForwarder::new(Encryption::Tls, host("dns.quad9.net"), None, one.clone())
                .unwrap();
        assert_eq!(tls.port(), 853);
        let quic =
            EncryptedForwarder::new(Encryption::Quic, host("dns.quad9.net"), None, one.clone())
                .unwrap();
        assert_eq!(quic.port(), 853);
        let doh = EncryptedForwarder::new(
            https("/dns-query"),
            host("dns.quad9.net"),
            None,
            one.clone(),
        )
        .unwrap();
        assert_eq!(doh.port(), 443);
        let written =
            EncryptedForwarder::new(Encryption::Tls, host("dns.quad9.net"), Some(8853), one)
                .unwrap();
        assert_eq!(written.port(), 8853);
        assert_eq!(
            written.sockets().collect::<Vec<_>>(),
            ["9.9.9.9:8853".parse::<SocketAddr>().unwrap()]
        );
    }

    /// Port 53 is refused for TLS and QUIC, and allowed for HTTPS. Port 0 is refused for all.
    #[test]
    fn port_53_is_refused_for_tls_and_quic() {
        let one = addresses(&["192.0.2.1"]);
        let name = host("dns.example.net");
        assert_eq!(
            EncryptedForwarder::new(Encryption::Tls, name.clone(), Some(53), one.clone()),
            Err(ForwarderError::PlainPort("TLS"))
        );
        assert_eq!(
            EncryptedForwarder::new(Encryption::Quic, name.clone(), Some(53), one.clone()),
            Err(ForwarderError::PlainPort("QUIC"))
        );
        assert!(
            EncryptedForwarder::new(https("/dns-query"), name.clone(), Some(53), one.clone())
                .is_ok()
        );
        for protocol in [Encryption::Tls, Encryption::Quic, https("/dns-query")] {
            assert_eq!(
                EncryptedForwarder::new(protocol, name.clone(), Some(0), one.clone()),
                Err(ForwarderError::PortZero)
            );
        }
    }

    /// One to eight addresses, each once.
    #[test]
    fn an_entry_holds_one_to_eight_addresses() {
        let name = host("dns.example.net");
        assert_eq!(
            EncryptedForwarder::new(Encryption::Tls, name.clone(), None, Vec::new()),
            Err(ForwarderError::NoAddress)
        );
        let eight: Vec<IpAddr> = (1..=8)
            .map(|last| IpAddr::from([192, 0, 2, last]))
            .collect();
        assert!(
            EncryptedForwarder::new(Encryption::Tls, name.clone(), None, eight.clone()).is_ok()
        );
        let mut nine = eight;
        nine.push(IpAddr::from([192, 0, 2, 9]));
        assert_eq!(
            EncryptedForwarder::new(Encryption::Tls, name.clone(), None, nine),
            Err(ForwarderError::TooManyAddresses(9))
        );
        assert_eq!(
            EncryptedForwarder::new(
                Encryption::Tls,
                name,
                None,
                addresses(&["192.0.2.1", "192.0.2.1"])
            ),
            Err(ForwarderError::SameAddressTwice(
                "192.0.2.1".parse().unwrap()
            ))
        );
    }

    /// An HTTPS path starts with `/` and holds no query, fragment or space.
    #[test]
    fn an_https_path_is_a_path() {
        for path in [
            "dns-query",
            "/dns-query?dns",
            "/dns#query",
            "/dns query",
            "",
            "/%ZZ",
            "/%2",
            "/<tag>",
            "/dns\\query",
        ] {
            assert_eq!(
                Encryption::https(path),
                Err(ForwarderError::BadPath(path.to_owned())),
                "{path:?}"
            );
        }
        assert_eq!(UrlPath::parse("/").unwrap().as_str(), "/");
        assert!(UrlPath::parse("/a/b%2Fc/dns-query;v=1").is_some());
        assert_eq!(
            Encryption::https("/dns-query").unwrap(),
            Encryption::Https {
                path: UrlPath::parse("/dns-query").unwrap()
            }
        );
    }

    /// A host name of letters, digits and hyphens, in lower case, or an IP address.
    #[test]
    fn a_peer_name_is_a_host_name_or_an_address() {
        assert_eq!(host("Dns.Quad9.NET.").to_string(), "dns.quad9.net");
        // IDNA: the ASCII form passes, and the Unicode form is refused.
        assert_eq!(
            host("xn--bcher-kva.example").to_string(),
            "xn--bcher-kva.example"
        );
        assert_eq!(PeerName::parse("bücher.example"), None);
        assert_eq!(
            PeerName::parse("1.1.1.1"),
            Some(PeerName::Address("1.1.1.1".parse().unwrap()))
        );
        assert_eq!(
            PeerName::parse("2606:4700:4700::1111"),
            Some(PeerName::Address("2606:4700:4700::1111".parse().unwrap()))
        );
        let long_label = "a".repeat(64);
        let long_name = vec!["a".repeat(63); 4].join(".");
        for bad in [
            "",
            ".",
            "dns..example",
            "-dns.example",
            "dns-.example",
            "dns_example.net",
            "dns.example.net/dns-query",
            "resolver.123",
            "Resolver.123.",
            "123",
            "1.2.3",
            "10.0.0.256",
            long_label.as_str(),
            long_name.as_str(),
        ] {
            assert_eq!(PeerName::parse(bad), None, "{bad:?}");
        }
        assert_eq!(host("dns.google").to_string(), "dns.google");
        // Digits go anywhere but in the whole of the last label.
        assert_eq!(host("123.example").to_string(), "123.example");
        assert_eq!(host("dns.123a").to_string(), "dns.123a");
    }

    /// The written form names the port only where it is not the transport's own.
    #[test]
    fn the_written_form_is_the_form_of_the_file() {
        let quad9 = EncryptedForwarder::new(
            Encryption::Tls,
            host("dns.quad9.net"),
            None,
            addresses(&["9.9.9.9", "149.112.112.112"]),
        )
        .unwrap();
        assert_eq!(
            quad9.to_string(),
            "tls://dns.quad9.net (9.9.9.9, 149.112.112.112)"
        );
        let doh = EncryptedForwarder::new(
            https("/dns-query"),
            host("cloudflare-dns.com"),
            Some(8443),
            addresses(&["1.1.1.1"]),
        )
        .unwrap();
        assert_eq!(
            doh.to_string(),
            "https://cloudflare-dns.com:8443/dns-query (1.1.1.1)"
        );
        let v6 = EncryptedForwarder::new(
            Encryption::Quic,
            host("2001:db8::1"),
            Some(8853),
            addresses(&["2001:db8::1"]),
        )
        .unwrap();
        assert_eq!(v6.to_string(), "quic://[2001:db8::1]:8853 (2001:db8::1)");
        assert_eq!(
            Forwarder::Plain("9.9.9.9:53".parse().unwrap()).to_string(),
            "9.9.9.9:53"
        );
    }
}
