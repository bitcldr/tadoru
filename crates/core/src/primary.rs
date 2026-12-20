//! One encrypted entry of `primaries` of a secondary zone: a primary that the secondary asks over
//! DNS over TLS or DNS over QUIC alone, never over plain DNS (RFC 9103, RFC 9250 section 5.7).
//!
//! Two forms. `tls://NAME[:PORT] (ADDRESS)` names the host that the certificate of the primary
//! holds, and the one address to connect to: the server never looks a primary up.
//! `tls://ADDRESS[:PORT]` names the address alone, which the certificate must list. `quic://` takes
//! both forms. The port is 853 where the entry names none.
//!
//! In `core` because `config` reads the entry and the client of a transfer builds its connection
//! from it, and that client cannot depend on `config`. The readers of a name, a port and a path are
//! those of an encrypted forwarder, so a part of an entry means one thing in both.

use std::net::{IpAddr, Ipv6Addr, SocketAddr};

use crate::forwarder::{self, Encryption, ForwarderError, PeerName};

/// The encrypted transport of a primary.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PrimaryProtocol {
    /// DNS over TLS (RFC 7858), with the ALPN `dot` of RFC 9103 section 7.1.
    Tls,
    /// DNS over QUIC (RFC 9250).
    Quic,
}

impl PrimaryProtocol {
    /// The scheme of an entry of this transport: `tls` or `quic`.
    #[must_use]
    pub fn scheme(self) -> &'static str {
        match self {
            Self::Tls => "tls",
            Self::Quic => "quic",
        }
    }

    /// The name of the transport in the words of an operator: `TLS` or `QUIC`.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Tls => "TLS",
            Self::Quic => "QUIC",
        }
    }

    fn encryption(self) -> Encryption {
        match self {
            Self::Tls => Encryption::Tls,
            Self::Quic => Encryption::Quic,
        }
    }
}

/// A primary over TLS or QUIC: its transport, the name that its certificate must hold, and the one
/// address and port to connect to.
///
/// The fields are private and [`EncryptedPrimary::parse`] is the one way to make one, so a value
/// always holds its rules: a port that is neither 0 nor 53, an address that is neither the wildcard
/// nor link-local, and a name of [`PeerName::parse`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EncryptedPrimary {
    protocol: PrimaryProtocol,
    name: PeerName,
    address: SocketAddr,
}

/// Why an encrypted entry of `primaries` does not read. Each message follows the entry, which the
/// caller shows by its scheme and its host alone, so no message names a part of the entry that can
/// hold a credential.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PrimaryError {
    /// The scheme is not `tls` or `quic`.
    #[error(
        "has a scheme other than tls and quic. A primary is an IP address, or a tls:// or \
         quic:// entry"
    )]
    Scheme,
    /// The list of addresses is not closed.
    #[error("opens a list of addresses and does not close it. End the entry with )")]
    UnclosedList,
    /// An item of the list is not an IP address with no port.
    #[error("names something in its parentheses that is not an IP address with no port")]
    BadAddress,
    /// An address is the wildcard.
    #[error("names {0}, which is every address rather than one. Name the address of the primary")]
    Wildcard(IpAddr),
    /// An address is link-local, which needs the number of its link.
    #[error(
        "names {0}, a link-local address. Such an address names a primary only with the number \
         of its link, and an encrypted entry carries none. Write another address of the primary"
    )]
    LinkLocal(Ipv6Addr),
    /// The name is missing, or a space stands inside it.
    #[error(
        "has a space or nothing where the name goes. Write the name or the address right after ://"
    )]
    NoName,
    /// The entry has a path.
    #[error("has a path, and a primary over TLS or QUIC has none")]
    Path,
    /// The port is not a number from 1 to 65535.
    #[error("names a port that does not read, and a port is a number from 1 to 65535")]
    BadPort,
    /// A host in brackets that is not an IPv6 address.
    #[error("names a host in brackets that is not an IPv6 address")]
    BracketedName,
    /// The host is neither a host name nor an IP address.
    #[error(
        "names a host that is neither a host name nor an IP address. A host name holds letters, \
         digits and hyphens, and its last label is not digits alone"
    )]
    BadName,
    /// The port is zero.
    #[error("names port 0, which no server listens on")]
    PortZero,
    /// The port of plain DNS (RFC 7858 section 3.1, RFC 9250 section 4.1.1).
    #[error(
        "names port 53, which carries plain DNS. DNS over {0} takes another port, 853 by default"
    )]
    DnsPort(&'static str),
    /// A host name with no address.
    #[error(
        "names a host and no address. The server never looks a primary up, so write its address \
         in parentheses after the name, as in tls://ns1.corp.example (10.0.0.53)"
    )]
    NoAddress,
    /// An address with a list.
    #[error(
        "names an address and a list. An entry by address takes no list: write tls://192.0.2.53"
    )]
    AddressWithList,
    /// A list of no address, or of more than one.
    #[error(
        "names {0} addresses, and an encrypted primary names one. Write one entry for each primary"
    )]
    Count(usize),
}

impl EncryptedPrimary {
    /// Read an encrypted entry of `primaries`: `scheme://NAME[:PORT] (ADDRESS)` or
    /// `scheme://ADDRESS[:PORT]`, with `scheme` of `tls` or `quic`.
    ///
    /// The checks run in the order of the reader of an encrypted forwarder, with the scheme first:
    /// the scheme, the list and each address in it, a space or nothing where the name goes, the
    /// path, the port as text, a name in brackets, the name, the port as a number, then the count
    /// of addresses for the form.
    pub fn parse(text: &str) -> Result<Self, PrimaryError> {
        let (scheme, rest) = text.split_once("://").ok_or(PrimaryError::Scheme)?;
        let protocol = match scheme {
            "tls" => PrimaryProtocol::Tls,
            "quic" => PrimaryProtocol::Quic,
            _ => return Err(PrimaryError::Scheme),
        };
        let (head, list) = match rest.rsplit_once('(') {
            None => (rest, None),
            Some((head, list)) => {
                let list = list
                    .trim_end()
                    .strip_suffix(')')
                    .ok_or(PrimaryError::UnclosedList)?;
                let mut addresses = Vec::new();
                for item in list.split(',') {
                    let address = item
                        .trim()
                        .parse::<IpAddr>()
                        .map_err(|_| PrimaryError::BadAddress)?;
                    addresses.push(checked(address)?);
                }
                (head, Some(addresses))
            }
        };
        let (_, name, port) =
            forwarder::encrypted_head(protocol.scheme(), head).map_err(head_error)?;
        // `split_port` takes any text in brackets, and only an IPv6 address stands there.
        if head.trim_start().starts_with('[') && !matches!(name, PeerName::Address(IpAddr::V6(_))) {
            return Err(PrimaryError::BracketedName);
        }
        let port = forwarder::encrypted_port(&protocol.encryption(), port).map_err(head_error)?;
        let address = match (&name, list.as_deref()) {
            (PeerName::Host(_), None) => return Err(PrimaryError::NoAddress),
            (PeerName::Host(_), Some([one])) => *one,
            (PeerName::Host(_), Some(many)) => return Err(PrimaryError::Count(many.len())),
            (PeerName::Address(_), Some(_)) => return Err(PrimaryError::AddressWithList),
            (PeerName::Address(address), None) => checked(*address)?,
        };
        Ok(Self {
            protocol,
            name,
            address: SocketAddr::new(address, port),
        })
    }

    /// The transport of the entry.
    #[must_use]
    pub fn protocol(&self) -> PrimaryProtocol {
        self.protocol
    }

    /// The name that the certificate of the primary must hold: a host name, which also goes in the
    /// handshake as its server name, or the address of the entry, which goes as no server name.
    #[must_use]
    pub fn name(&self) -> &PeerName {
        &self.name
    }

    /// The address and the port that the secondary connects to.
    #[must_use]
    pub fn address(&self) -> &SocketAddr {
        &self.address
    }
}

/// An address of an entry, checked: not the wildcard, which as a destination means this machine,
/// and not link-local, which names a host only with the number of its link.
fn checked(address: IpAddr) -> Result<IpAddr, PrimaryError> {
    // `to_canonical`, because `::ffff:0.0.0.0` is the IPv4 wildcard too.
    if address.to_canonical().is_unspecified() {
        return Err(PrimaryError::Wildcard(address));
    }
    if let IpAddr::V6(six) = address
        && six.is_unicast_link_local()
    {
        return Err(PrimaryError::LinkLocal(six));
    }
    Ok(address)
}

/// The refusal of a part that the reader of an encrypted forwarder refused, in the words of a
/// primary. The reader is given `tls` or `quic` alone, so the refusals of DoH never come.
fn head_error(error: ForwarderError) -> PrimaryError {
    match error {
        ForwarderError::NoName => PrimaryError::NoName,
        ForwarderError::PathOnNonHttps(_)
        | ForwarderError::NoPath
        | ForwarderError::QueryInPath
        | ForwarderError::BadPath(_)
        | ForwarderError::ParenthesisInPath(_) => PrimaryError::Path,
        ForwarderError::BadPort(_) => PrimaryError::BadPort,
        ForwarderError::PortZero | ForwarderError::PlainPortZero(..) => PrimaryError::PortZero,
        ForwarderError::DnsPort(word) => PrimaryError::DnsPort(word),
        ForwarderError::BadScheme(_) => PrimaryError::Scheme,
        ForwarderError::BadName(_)
        | ForwarderError::NoAddress
        | ForwarderError::TooManyAddresses(_)
        | ForwarderError::SameAddressTwice(_)
        | ForwarderError::PlainNotAnAddress(_)
        | ForwarderError::PlainWildcard(_)
        | ForwarderError::TcpNotAnAddress(_)
        | ForwarderError::NoAddressList
        | ForwarderError::UnclosedList
        | ForwarderError::BadAddress(_)
        | ForwarderError::WildcardAddress(_) => PrimaryError::BadName,
    }
}

impl std::fmt::Display for EncryptedPrimary {
    /// The entry in its written form, which [`EncryptedPrimary::parse`] reads back to the same
    /// value: `tls://ns1.corp.example (10.0.0.53)`, `quic://ns2.corp.example:8853 (10.0.0.54)`,
    /// `tls://192.0.2.53` or `tls://[2001:db8::53]:8853`. The port shows where it is not 853.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let scheme = self.protocol.scheme();
        let port = self.address.port();
        let default = port == forwarder::ENCRYPTED_PORT;
        match &self.name {
            PeerName::Host(name) if default => {
                write!(f, "{scheme}://{} ({})", name.as_str(), self.address.ip())
            }
            PeerName::Host(name) => {
                write!(
                    f,
                    "{scheme}://{}:{port} ({})",
                    name.as_str(),
                    self.address.ip()
                )
            }
            PeerName::Address(address) if default => write!(f, "{scheme}://{address}"),
            PeerName::Address(IpAddr::V6(address)) => write!(f, "{scheme}://[{address}]:{port}"),
            PeerName::Address(address) => write!(f, "{scheme}://{address}:{port}"),
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
#[path = "primary/tests.rs"]
mod tests;
