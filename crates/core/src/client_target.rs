//! The server that a query of the DNS client goes to, as the request or `tadoru dig` writes it.
//!
//! In `core` beside [`Forwarder::parse`], because the route of `api` and `tadoru dig` read one
//! syntax, and the forms that the two share with an entry of `forwarders` mean one thing in each
//! (`11-console-parity/03-dns-client.md`, "The form of a target", ADR-338). Which addresses a query
//! may then go to is the rule of [`crate::destination::client_allowed`], not of this reader.

use std::net::{IpAddr, SocketAddr};

use crate::forwarder::{self, PLAIN_PORT};
use crate::route::under;
use crate::{EncryptedForwarder, Encryption, Forwarder, ForwarderError, HostName, PeerName};
use crate::{Transport, UrlPath, Withheld};

/// A transport of plain DNS.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PlainTransport {
    /// UDP, with TCP after a reply cut short where the query asks for it.
    Udp,
    /// TCP alone.
    Tcp,
}

impl PlainTransport {
    /// The transport of the first attempt.
    #[must_use]
    pub const fn transport(self) -> Transport {
        match self {
            Self::Udp => Transport::Udp,
            Self::Tcp => Transport::Tcp,
        }
    }
}

/// The encrypted transports that the DNS client sends: DNS over TLS, DNS over HTTPS on HTTP/2 or on
/// HTTP/3 at its path, and DNS over QUIC. Every map from this to a [`Transport`] is total (review
/// H3-K-001). Since task 21 of `11-console-parity/05-resolver-and-forwarders.md` it holds HTTP/3,
/// so it mirrors [`Encryption`]; task 27 of that file folds the two together.
///
/// `ClientEncryption::from` is the one way from an [`Encryption`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClientEncryption {
    /// DNS over TLS.
    Tls,
    /// DNS over HTTPS on HTTP/2, at this path.
    Https {
        /// The path of the URL.
        path: UrlPath,
    },
    /// DNS over QUIC.
    Quic,
    /// DNS over HTTPS on HTTP/3, at this path.
    Http3 {
        /// The path of the URL.
        path: UrlPath,
    },
}

impl From<&Encryption> for ClientEncryption {
    /// The transport of `protocol` that the DNS client sends.
    fn from(protocol: &Encryption) -> Self {
        match protocol {
            Encryption::Tls => Self::Tls,
            Encryption::Https { path } => Self::Https { path: path.clone() },
            Encryption::Quic => Self::Quic,
            Encryption::Http3 { path } => Self::Http3 { path: path.clone() },
        }
    }
}

impl ClientEncryption {
    /// The same transport as an [`Encryption`].
    #[must_use]
    pub fn encryption(&self) -> Encryption {
        match self {
            Self::Tls => Encryption::Tls,
            Self::Https { path } => Encryption::Https { path: path.clone() },
            Self::Quic => Encryption::Quic,
            Self::Http3 { path } => Encryption::Http3 { path: path.clone() },
        }
    }

    /// The transport of an attempt.
    #[must_use]
    pub const fn transport(&self) -> Transport {
        match self {
            Self::Tls => Transport::Tls,
            Self::Https { .. } => Transport::Https,
            Self::Quic => Transport::Quic,
            Self::Http3 { .. } => Transport::Http3,
        }
    }

    /// The scheme of the transport: `tls`, `https`, `quic` or `h3`.
    #[must_use]
    pub fn scheme(&self) -> &'static str {
        self.encryption().scheme()
    }

    /// The port that a target of this transport takes where it names none.
    #[must_use]
    pub fn default_port(&self) -> u16 {
        self.encryption().default_port()
    }

    /// The path of DoH, on either version of HTTP.
    #[must_use]
    pub fn path(&self) -> Option<&UrlPath> {
        match self {
            Self::Https { path } | Self::Http3 { path } => Some(path),
            Self::Tls | Self::Quic => None,
        }
    }
}

/// An encrypted entry with its addresses, as a target of the DNS client: an [`EncryptedForwarder`]
/// whose transport the DNS client sends.
///
/// The fields are private, and `ClientEntry::from` is the one way to make one, so the transport
/// always agrees with the entry. The rule of decision 659 Q1: no `Deserialize` for this type,
/// [`ClientEncryption`] or [`ClientTarget`]. A value comes from [`ClientTarget::parse`] or the
/// conversion alone, and a test of `api` holds that the three have none.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientEntry {
    entry: EncryptedForwarder,
    protocol: ClientEncryption,
}

impl From<EncryptedForwarder> for ClientEntry {
    /// The entry as a target.
    fn from(entry: EncryptedForwarder) -> Self {
        Self {
            protocol: ClientEncryption::from(entry.protocol()),
            entry,
        }
    }
}

impl ClientEntry {
    /// The entry, as `forwarders` holds it.
    #[must_use]
    pub fn entry(&self) -> &EncryptedForwarder {
        &self.entry
    }

    /// The transport, with the path of DoH.
    #[must_use]
    pub fn protocol(&self) -> &ClientEncryption {
        &self.protocol
    }

    /// The name the certificate must hold.
    #[must_use]
    pub fn name(&self) -> &PeerName {
        self.entry.name()
    }

    /// The port.
    #[must_use]
    pub fn port(&self) -> u16 {
        self.entry.port()
    }

    /// The addresses to connect to.
    #[must_use]
    pub fn addresses(&self) -> &crate::Addresses {
        self.entry.addresses()
    }
}

/// How the DNS client asks a server that it names by its host name: plain, or over an encrypted
/// transport with the path of DoH.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClientTransport {
    /// Plain DNS over UDP or TCP.
    Plain(PlainTransport),
    /// DNS over TLS, HTTPS on either version, or QUIC.
    Encrypted(ClientEncryption),
}

impl ClientTransport {
    /// The transport of the first attempt.
    #[must_use]
    pub fn transport(&self) -> Transport {
        match self {
            Self::Plain(plain) => plain.transport(),
            Self::Encrypted(protocol) => protocol.transport(),
        }
    }

    /// The port that a target of this transport takes where it names none: 53 for UDP and TCP, 853
    /// for TLS and QUIC, and 443 for HTTPS.
    #[must_use]
    pub fn default_port(&self) -> u16 {
        match self {
            Self::Plain(_) => PLAIN_PORT,
            Self::Encrypted(protocol) => protocol.default_port(),
        }
    }
}

/// A server named by its host name, which waits for its lookup: the name, the port and the
/// transport.
///
/// The fields are private and [`ClientTarget::parse`] is the one way to make one, so a value always
/// holds a port that is not zero, and no port 53 for TLS or QUIC.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NamedTarget {
    name: HostName,
    port: u16,
    protocol: ClientTransport,
}

impl NamedTarget {
    /// The host name, which the lookup reads, and which the certificate of an encrypted transport
    /// must hold.
    #[must_use]
    pub fn name(&self) -> &HostName {
        &self.name
    }

    /// The port, the transport's own where the target named none.
    #[must_use]
    pub fn port(&self) -> u16 {
        self.port
    }

    /// The transport, with the path of DoH.
    #[must_use]
    pub fn protocol(&self) -> &ClientTransport {
        &self.protocol
    }
}

/// A plain address and its port, asked over UDP or TCP.
///
/// The fields are private and [`ClientTarget::parse`] is the one way to make one, so a value always
/// holds an address that is not the wildcard and a port that is not zero, the rules of a plain
/// entry of [`Forwarder::parse`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PlainTarget {
    address: SocketAddr,
    transport: PlainTransport,
}

impl PlainTarget {
    /// The address and the port, 53 where the text named none.
    #[must_use]
    pub fn address(&self) -> SocketAddr {
        self.address
    }

    /// The transport of the first attempt.
    #[must_use]
    pub fn transport(&self) -> PlainTransport {
        self.transport
    }
}

/// The server of one query of the DNS client (`11-console-parity/03-dns-client.md`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClientTarget {
    /// A plain address and its port, which [`Forwarder::parse`] reads, asked over UDP or TCP.
    Plain(PlainTarget),
    /// An encrypted entry that [`Forwarder::parse`] reads, with its one to eight addresses, of a
    /// transport that the DNS client sends.
    Encrypted(ClientEntry),
    /// A host name with no addresses, which waits for its lookup.
    Named(NamedTarget),
}

impl ClientTarget {
    /// Read the `server` of a query, with its `transport` where the request names one.
    ///
    /// [`Forwarder::parse`] reads it first, so each form of an entry of `forwarders` reads here as
    /// it reads there, and keeps its refusals. Where that reader refuses the text because it names
    /// no address, this reads a host name: `dns.google`, `dns.google:5353`, `tcp://dns.google`,
    /// `tls://dns.google`, `https://dns.google/dns-query`, `quic://dns.google:8853` or
    /// `h3://dns.google/dns-query`. The name follows the rule of the name of a certificate,
    /// [`PeerName::parse`], so `resolver.123` is refused.
    ///
    /// The transport agrees with the text. A scheme names its transport, so `transport` is absent
    /// or the same. A plain address is asked over UDP, the default, or TCP. `tcp://` and an
    /// address or a host name is asked over TCP, and a `tcp://` entry with a list of addresses keeps
    /// the refusal of `forwarders`. A host name with no scheme is asked over UDP, the default, TCP,
    /// TLS or QUIC. An `https` or an `h3` target needs its path, so it is written as a URL.
    ///
    /// The default port is 53 for UDP and TCP, 853 for TLS and QUIC, and 443 for HTTPS on either
    /// version. Port 0 is refused, and so is port 53 for TLS and QUIC, as RFC 7858 and RFC 9250 keep
    /// it for plain DNS.
    ///
    /// A path of DoH can hold parentheses, so `https://dns.example/dns-query(v1)` is a host name
    /// with that path. [`Forwarder::parse`] reads the last parenthesis as a list of addresses, so
    /// where that list holds no address, the text is read again as a host name. Text with a space,
    /// a parenthesis that is not closed, or a list with an address in it keeps the refusal of the
    /// list.
    ///
    /// An `h3://` target, with addresses or without, reads by every rule of an `https://` one, and
    /// is asked over HTTP/3 (11.05 task 21).
    ///
    /// A name under `onion` is refused in every form, with addresses or without, because such a
    /// name is reached through Tor alone and the DNS client goes direct (ADR-346, RFC 7686).
    pub fn parse(text: &str, transport: Option<Transport>) -> Result<Self, ClientTargetError> {
        let target = match Forwarder::parse(text) {
            Ok(Forwarder::Plain(address)) => match transport {
                None | Some(Transport::Udp) => Self::Plain(PlainTarget {
                    address,
                    transport: PlainTransport::Udp,
                }),
                Some(Transport::Tcp) => Self::Plain(PlainTarget {
                    address,
                    transport: PlainTransport::Tcp,
                }),
                Some(other) => return Err(ClientTargetError::PlainEncrypted(other)),
            },
            // `tcp://` and an address: TCP alone, so a transport other than `tcp` disagrees with
            // the scheme.
            Ok(Forwarder::Tcp(address)) => match transport {
                None | Some(Transport::Tcp) => Self::Plain(PlainTarget {
                    address,
                    transport: PlainTransport::Tcp,
                }),
                Some(other) => {
                    return Err(ClientTargetError::SchemeDisagrees {
                        scheme: "tcp",
                        transport: other,
                    });
                }
            },
            Ok(Forwarder::Encrypted(entry)) => {
                let entry = ClientEntry::from(entry);
                agrees(entry.protocol(), transport)?;
                Self::Encrypted(entry)
            }
            Err(ForwarderError::PlainNotAnAddress(_)) => named_plain(text, transport)?,
            Err(error @ ForwarderError::TcpNotAnAddress(_)) => named_tcp(text, transport, error)?,
            Err(ForwarderError::NoAddressList) => named_encrypted(text, transport)?,
            Err(error @ ForwarderError::BadAddress(_)) if !lists_an_address(text) => {
                // A path with parentheses, or a list with no address in it. A refusal of the
                // reader of the path, such as for a space before the parenthesis, keeps the
                // refusal of the list, and every other refusal says its own rule.
                match named_encrypted(text, transport) {
                    Ok(target) => target,
                    Err(ClientTargetError::Entry(_)) => return Err(error.into()),
                    Err(other) => return Err(other),
                }
            }
            Err(other) => return Err(ClientTargetError::Entry(other)),
        };
        match target.host_name() {
            Some(name) if under(name, "onion") => Err(ClientTargetError::UnderOnion(name.clone())),
            _ => Ok(target),
        }
    }

    /// The host name that the target names: the name of the certificate of an encrypted entry
    /// where it is a host name, or the name that waits for its lookup.
    fn host_name(&self) -> Option<&HostName> {
        match self {
            Self::Plain(_) => None,
            Self::Encrypted(entry) => match entry.name() {
                PeerName::Host(name) => Some(name),
                PeerName::Address(_) => None,
            },
            Self::Named(named) => Some(&named.name),
        }
    }

    /// The transport of the first attempt.
    #[must_use]
    pub fn transport(&self) -> Transport {
        match self {
            Self::Plain(plain) => plain.transport.transport(),
            Self::Encrypted(entry) => entry.protocol().transport(),
            Self::Named(named) => named.protocol.transport(),
        }
    }

    /// The port the query goes to.
    #[must_use]
    pub fn port(&self) -> u16 {
        match self {
            Self::Plain(plain) => plain.address.port(),
            Self::Encrypted(entry) => entry.port(),
            Self::Named(named) => named.port,
        }
    }

    /// The path of DoH, for an `https` or an `h3` target.
    #[must_use]
    pub fn path(&self) -> Option<&UrlPath> {
        match self {
            Self::Plain(_) => None,
            Self::Encrypted(entry) => entry.protocol().path(),
            Self::Named(named) => match &named.protocol {
                ClientTransport::Plain(_) => None,
                ClientTransport::Encrypted(protocol) => protocol.path(),
            },
        }
    }

    /// The addresses that the text names, in its order. None for a host name, whose addresses
    /// come from its lookup, and none for an encrypted entry of [`crate::Addresses::ByProxy`],
    /// which [`ClientTarget::parse`] never makes, because the DNS client goes direct.
    pub fn addresses(&self) -> impl Iterator<Item = IpAddr> + '_ {
        let (one, many): (Option<IpAddr>, &[IpAddr]) = match self {
            Self::Plain(plain) => (Some(plain.address.ip()), &[]),
            Self::Encrypted(entry) => (None, entry.addresses().listed()),
            Self::Named(_) => (None, &[]),
        };
        one.into_iter().chain(many.iter().copied())
    }
}

/// Why the `server` of a query of the DNS client cannot be read.
///
/// The message of [`ClientTargetError::UnderOnion`] starts with its own words, as the plain
/// refusals of [`ForwarderError`] do. The rest follow the text they refuse.
/// [`ClientTargetError::follows_entry`] says which.
///
/// No message and no `Debug` shows the text that was refused, past an address, a port or a host
/// name that it read. The text can hold a user and a password, or a token in the path of a DoH URL,
/// and the text of a refusal passed no check that proves it holds none (review CC-P-001).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ClientTargetError {
    /// The text breaks a rule of an entry of `forwarders`, which a target shares.
    #[error(transparent)]
    Entry(#[from] ForwarderError),
    /// The text names one transport by its scheme, and the request another.
    #[error(
        "names the scheme {scheme}, and the transport {transport}. Leave the transport out, or \
         name {scheme}",
        transport = .transport.label()
    )]
    SchemeDisagrees {
        /// The scheme of the text.
        scheme: &'static str,
        /// The transport of the request.
        transport: Transport,
    },
    /// A plain address, with an encrypted transport.
    #[error(
        "is an address alone, which is asked over udp or tcp. To ask over {transport}, write the \
         name of its certificate and the address after a scheme, as in {example}",
        transport = .0.label(),
        example = example(*.0)
    )]
    PlainEncrypted(Transport),
    /// A host name with no scheme, asked over HTTPS on either version, whose scheme this names.
    #[error(
        "names no scheme, and an {scheme} target is a URL with its path, as in \
         {scheme}://dns.example/dns-query"
    )]
    WithoutUrl {
        /// `https` or `h3`.
        scheme: &'static str,
    },
    /// A scheme with an address where the name goes, and no list of addresses. The example of the
    /// message is built from the scheme, the address and the port alone, never from the path.
    #[error(
        "names the address {address} where the name goes, and no addresses. Write the address in \
         parentheses after the entry too, as in {example}",
        example = address_example(.scheme, *.address, *.port)
    )]
    AddressWithNoList {
        /// The scheme of the text.
        scheme: &'static str,
        /// The address where the name goes.
        address: IpAddr,
        /// The port that the text names, where it names one.
        port: Option<u16>,
    },
    /// Text with no scheme, or after `tcp://`, that is neither an address nor a host name. The
    /// text is withheld.
    #[error(
        "is neither an address nor a host name. A host name holds letters, digits and hyphens, \
         and its last label is not digits alone. Write an IP address or a host name, with a port \
         after it or left out, or an entry that starts with tcp://, tls://, https://, quic:// or \
         h3://"
    )]
    PlainNotATarget(Withheld),
    /// A host name under `onion`, which the DNS client never looks up or asks (ADR-346).
    #[error(
        "{} is a name under onion, which is reached through Tor alone, and the DNS client goes \
         direct",
        .0.as_str()
    )]
    UnderOnion(HostName),
}

impl ClientTargetError {
    /// Whether the message follows the text it refuses (`dns.example:53 names port 53, ...`). A
    /// message of a plain refusal starts with its own words.
    #[must_use]
    pub fn follows_entry(&self) -> bool {
        match self {
            Self::Entry(error) => error.follows_entry(),
            Self::UnderOnion(_) => false,
            Self::PlainNotATarget(_)
            | Self::SchemeDisagrees { .. }
            | Self::PlainEncrypted(_)
            | Self::WithoutUrl { .. }
            | Self::AddressWithNoList { .. } => true,
        }
    }
}

/// An entry that asks over `transport`, for the message of [`ClientTargetError::PlainEncrypted`].
fn example(transport: Transport) -> &'static str {
    match transport {
        Transport::Https => "https://dns.example/dns-query (192.0.2.1)",
        Transport::Quic => "quic://dns.example (192.0.2.1)",
        Transport::Http3 => "h3://dns.example/dns-query (192.0.2.1)",
        Transport::Udp | Transport::Tcp | Transport::Tls => "tls://dns.example (192.0.2.1)",
    }
}

/// The entry of the message of [`ClientTargetError::AddressWithNoList`]: the address after the
/// scheme, with the port where the text named one, and `/dns-query` for the path of an `https` or
/// an `h3` entry, so no part of the path that the text wrote comes back.
fn address_example(scheme: &str, address: IpAddr, port: Option<u16>) -> String {
    let host = match address {
        IpAddr::V4(four) => four.to_string(),
        IpAddr::V6(six) => format!("[{six}]"),
    };
    let port = port.map(|port| format!(":{port}")).unwrap_or_default();
    let path = if matches!(scheme, "https" | "h3") {
        "/dns-query"
    } else {
        ""
    };
    format!("{scheme}://{host}{port}{path} ({address})")
}

/// Whether the last parenthesis of `text`, which [`Forwarder::parse`] reads as the list of
/// addresses, holds an IP address, with a port or without. Such text is a list that is written
/// wrong, not a path.
fn lists_an_address(text: &str) -> bool {
    text.rsplit_once('(').is_some_and(|(_, list)| {
        // A space can follow the list, as `Forwarder::parse` reads it, so it goes before the `)`.
        let list = list.trim_end();
        list.strip_suffix(')')
            .unwrap_or(list)
            .split(',')
            .map(str::trim)
            .any(|item| item.parse::<IpAddr>().is_ok() || item.parse::<SocketAddr>().is_ok())
    })
}

/// Refuse a `transport` that is not the one of the scheme of the text.
fn agrees(
    protocol: &ClientEncryption,
    transport: Option<Transport>,
) -> Result<(), ClientTargetError> {
    let own = protocol.transport();
    match transport {
        Some(transport) if transport != own => Err(ClientTargetError::SchemeDisagrees {
            scheme: protocol.scheme(),
            transport,
        }),
        _ => Ok(()),
    }
}

/// Read a host name with no scheme, `name[:port]`.
fn named_plain(
    text: &str,
    transport: Option<Transport>,
) -> Result<ClientTarget, ClientTargetError> {
    let protocol = match transport {
        None | Some(Transport::Udp) => ClientTransport::Plain(PlainTransport::Udp),
        Some(Transport::Tcp) => ClientTransport::Plain(PlainTransport::Tcp),
        Some(Transport::Tls) => ClientTransport::Encrypted(ClientEncryption::Tls),
        Some(Transport::Quic) => ClientTransport::Encrypted(ClientEncryption::Quic),
        Some(Transport::Https) => return Err(ClientTargetError::WithoutUrl { scheme: "https" }),
        Some(Transport::Http3) => return Err(ClientTargetError::WithoutUrl { scheme: "h3" }),
    };
    let (name, port) =
        forwarder::split_port(text).ok_or_else(|| ForwarderError::BadPort(text.into()))?;
    // A name in brackets is an IPv6 address or nothing. Text that `Forwarder::parse` did not read
    // as an address is no address, so it is refused too.
    let Some(PeerName::Host(name)) = PeerName::parse(name).filter(|_| !text.starts_with('['))
    else {
        return Err(ClientTargetError::PlainNotATarget(text.into()));
    };
    let port = match &protocol {
        ClientTransport::Plain(_) => match port.unwrap_or(PLAIN_PORT) {
            0 => return Err(ForwarderError::PortZero.into()),
            port => port,
        },
        ClientTransport::Encrypted(encryption) => {
            forwarder::encrypted_port(&encryption.encryption(), port)?
        }
    };
    Ok(ClientTarget::Named(NamedTarget {
        name,
        port,
        protocol,
    }))
}

/// Read a host name after `tcp://`, `tcp://name[:port]`, which [`Forwarder::parse`] refused with
/// `refusal` because it names no address. It is asked over TCP alone, on port 53 by default. Text
/// with a space or a parenthesis, such as a list of addresses, keeps `refusal`, because plain DNS
/// has no name of a certificate for a list to follow.
fn named_tcp(
    text: &str,
    transport: Option<Transport>,
    refusal: ForwarderError,
) -> Result<ClientTarget, ClientTargetError> {
    let rest = text.strip_prefix("tcp://").unwrap_or(text);
    if rest.contains(|c: char| c.is_whitespace() || c == '(' || c == ')') {
        return Err(refusal.into());
    }
    let (name, port) =
        forwarder::split_port(rest).ok_or_else(|| ForwarderError::BadPort(rest.into()))?;
    // A name in brackets is an IPv6 address or nothing, as for the plain form.
    let Some(PeerName::Host(name)) = PeerName::parse(name).filter(|_| !rest.starts_with('['))
    else {
        return Err(ClientTargetError::PlainNotATarget(rest.into()));
    };
    if let Some(other) = transport.filter(|transport| *transport != Transport::Tcp) {
        return Err(ClientTargetError::SchemeDisagrees {
            scheme: "tcp",
            transport: other,
        });
    }
    let port = match port.unwrap_or(PLAIN_PORT) {
        0 => return Err(ForwarderError::PortZero.into()),
        port => port,
    };
    Ok(ClientTarget::Named(NamedTarget {
        name,
        port,
        protocol: ClientTransport::Plain(PlainTransport::Tcp),
    }))
}

/// Read a host name after a scheme, `scheme://name[:port][/path]`, with no list of addresses.
fn named_encrypted(
    text: &str,
    transport: Option<Transport>,
) -> Result<ClientTarget, ClientTargetError> {
    let Some((scheme, rest)) = text.split_once("://") else {
        return Err(ClientTargetError::PlainNotATarget(text.into()));
    };
    let (encryption, name, port) = forwarder::encrypted_head(scheme, rest)?;
    let encryption = ClientEncryption::from(&encryption);
    agrees(&encryption, transport)?;
    let name = match name {
        PeerName::Host(name) => name,
        PeerName::Address(address) => {
            return Err(ClientTargetError::AddressWithNoList {
                scheme: encryption.scheme(),
                address,
                port,
            });
        }
    };
    let port = forwarder::encrypted_port(&encryption.encryption(), port)?;
    Ok(ClientTarget::Named(NamedTarget {
        name,
        port,
        protocol: ClientTransport::Encrypted(encryption),
    }))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests;
