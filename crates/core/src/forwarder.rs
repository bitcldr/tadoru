//! One destination of `forwarders` or of the `to` of a `[[forward]]`: a plain resolver, one asked
//! over plain TCP alone, or one reached over TLS, HTTPS on HTTP/2 or HTTP/3, or QUIC.
//!
//! An `h3://` entry, DNS over HTTPS on HTTP/3, is read by every rule of an `https://` entry.
//!
//! In `core` because `config` checks a written entry and `resolver::Upstream::routed` turns it
//! into upstreams, and `config` may not depend on `resolver`. The split of [`crate::Recursion`] and
//! [`crate::Forwards`].

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use crate::Transport;

/// The port of plain DNS, which RFC 7858 section 3.1 and RFC 9250 section 4.1.1 keep away from
/// DNS over TLS and DNS over QUIC.
pub(crate) const PLAIN_PORT: u16 = 53;

/// The port of DNS over TLS and over QUIC where an entry names none (RFC 7858, RFC 9250).
pub(crate) const ENCRYPTED_PORT: u16 = 853;

/// The port of DNS over HTTPS, on HTTP/2 or HTTP/3, where an entry names none.
const HTTPS_PORT: u16 = 443;

/// One destination of `forwarders` or of the `to` of a `[[forward]]`.
///
/// An encrypted entry holds its own rules, through its two constructors:
/// [`EncryptedForwarder::new`] for an entry with its addresses, and
/// [`EncryptedForwarder::by_proxy`] for one with none, which a SOCKS5 proxy resolves
/// ([`Addresses::ByProxy`]). A plain entry is a socket address, and [`Forwarder::parse`] checks it
/// for the wildcard and port zero. `config` keeps the check for an address of this machine, because
/// that needs the listeners of the revision, which `core` does not see.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Forwarder {
    /// Plain UDP, with TCP for an answer that does not fit. The first form of a forwarder.
    Plain(SocketAddr),
    /// Plain DNS over TCP alone, with no datagram first: `tcp://192.0.2.1` or
    /// `tcp://192.0.2.1:5353`, port 53 by default. It serves a network that blocks UDP to a
    /// forwarder. Like a plain entry, it is clear text, and nothing proves who answers.
    Tcp(SocketAddr),
    /// A resolver reached over an encrypted transport, by a name its certificate holds.
    Encrypted(EncryptedForwarder),
}

impl Forwarder {
    /// How many upstream addresses a list holds: one for a plain or a `tcp://` entry, the
    /// addresses in the parentheses of an encrypted one, and one for an encrypted entry that a
    /// SOCKS5 proxy resolves. Each is an upstream of its own.
    #[must_use]
    pub fn addresses_in(list: &[Self]) -> usize {
        list.iter()
            .map(|entry| match entry {
                Self::Plain(_) | Self::Tcp(_) => 1,
                Self::Encrypted(entry) => entry.addresses().upstreams(),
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
    /// DNS over HTTPS on HTTP/3, RFC 8484 and RFC 9114, at this URL path: an `h3://` entry, with
    /// the URI of `https`. It never falls back to HTTP/2.
    Http3 {
        /// The path of the URL, such as `/dns-query`.
        path: UrlPath,
    },
}

impl Encryption {
    /// DNS over HTTPS at `path`, or the refusal of a path that does not start with `/`, or that
    /// holds a query, a fragment or a space.
    pub fn https(path: &str) -> Result<Self, ForwarderError> {
        UrlPath::parse(path)
            .map(|path| Self::Https { path })
            .ok_or_else(|| ForwarderError::BadPath(path.into()))
    }

    /// DNS over HTTPS on HTTP/3 at `path`, by the rule of [`Encryption::https`].
    pub fn http3(path: &str) -> Result<Self, ForwarderError> {
        UrlPath::parse(path)
            .map(|path| Self::Http3 { path })
            .ok_or_else(|| ForwarderError::BadPath(path.into()))
    }

    /// The port an entry of this transport takes where it names none: 853 for TLS and QUIC, 443
    /// for HTTPS on HTTP/2 or HTTP/3.
    #[must_use]
    pub fn default_port(&self) -> u16 {
        match self {
            Self::Tls | Self::Quic => ENCRYPTED_PORT,
            Self::Https { .. } | Self::Http3 { .. } => HTTPS_PORT,
        }
    }

    /// The transport of an attempt: TLS, HTTPS, QUIC or HTTP/3. The map is total, so a new
    /// encryption says its transport.
    #[must_use]
    pub const fn transport(&self) -> Transport {
        match self {
            Self::Tls => Transport::Tls,
            Self::Https { .. } => Transport::Https,
            Self::Quic => Transport::Quic,
            Self::Http3 { .. } => Transport::Http3,
        }
    }

    /// The scheme an entry of this transport starts with: `tls`, `https`, `quic` or `h3`.
    #[must_use]
    pub fn scheme(&self) -> &'static str {
        match self {
            Self::Tls => "tls",
            Self::Https { .. } => "https",
            Self::Quic => "quic",
            Self::Http3 { .. } => "h3",
        }
    }

    /// The path of the URL of DoH, on HTTP/2 or HTTP/3, and `None` for TLS and QUIC. A `match`
    /// with every arm, so a new transport says whether it has one: the checks of a path read it.
    #[must_use]
    pub fn path(&self) -> Option<&UrlPath> {
        match self {
            Self::Https { path } | Self::Http3 { path } => Some(path),
            Self::Tls | Self::Quic => None,
        }
    }
}

/// The path of a DoH URL: it starts with `/`, and holds the characters of a path of RFC 3986
/// section 3.3 alone, so no query, no fragment and no space.
///
/// The field is private and [`UrlPath::parse`] is the one way to make one, so a path that breaks
/// the rule cannot reach an [`EncryptedForwarder`]. Its `Debug` withholds the path, which can hold a
/// token, so a forwarder or a target of the DNS client that reaches a log line through `Debug`
/// does not show it.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct UrlPath(String);

impl std::fmt::Debug for UrlPath {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("UrlPath(..)")
    }
}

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
/// The field is private and [`PeerName::parse`] is the one way to make one. The text is shared, so
/// a clone is a count and no copy: the upstream of each answer that a proxy reached by this name
/// takes one.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct HostName(Arc<str>);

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
        labels_ok.then(|| Self::Host(HostName(Arc::from(name.to_ascii_lowercase()))))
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

/// The addresses an encrypted entry connects to.
///
/// [`EncryptedForwarder::new`] makes [`Addresses::Listed`], and [`EncryptedForwarder::by_proxy`]
/// makes [`Addresses::ByProxy`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Addresses {
    /// The one to eight addresses that the entry writes in parentheses, each once, in its order.
    Listed(ListedAddresses),
    /// No address. The entry goes through a SOCKS5 proxy, which resolves its name, so this machine
    /// looks nothing up. Its one destination is its name at its port, and it is one
    /// upstream. [`Forwarder::parse`] never makes it: the cross-file check of `config` does, for an
    /// entry whose route is SOCKS5.
    ByProxy,
}

impl Addresses {
    /// The addresses in the parentheses, in the order of the entry. None for [`Self::ByProxy`].
    #[must_use]
    pub fn listed(&self) -> &[IpAddr] {
        match self {
            Self::Listed(list) => list.as_slice(),
            Self::ByProxy => &[],
        }
    }

    /// How many upstreams these make, in the limit of a list of forwarders: one for each listed
    /// address, and one for [`Self::ByProxy`].
    #[must_use]
    pub fn upstreams(&self) -> usize {
        match self {
            Self::Listed(list) => list.as_slice().len(),
            Self::ByProxy => 1,
        }
    }
}

/// The one to eight addresses of an encrypted entry, each once, in the order the entry wrote them.
///
/// The field is private and [`EncryptedForwarder::new`] is the one way to make one, so a value
/// always holds that rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListedAddresses(Vec<IpAddr>);

impl ListedAddresses {
    /// The addresses, in the order the entry wrote them.
    #[must_use]
    pub fn as_slice(&self) -> &[IpAddr] {
        &self.0
    }
}

/// An encrypted resolver: its transport, the name its certificate holds, its port, and the 1 to 8
/// addresses this server connects to, or none where a SOCKS5 proxy resolves the name.
///
/// The fields are private, and [`EncryptedForwarder::new`] and [`EncryptedForwarder::by_proxy`]
/// are the two ways to make one, so a value of this type always holds its invariants: one to eight
/// addresses, each once, or a host name for [`Addresses::ByProxy`]; a port that is not zero, and no
/// port 53 for TLS or QUIC. The name and the path hold their own rules, by [`PeerName::parse`] and
/// [`UrlPath::parse`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EncryptedForwarder {
    protocol: Encryption,
    name: PeerName,
    port: u16,
    addresses: Addresses,
}

/// Why an entry of `forwarders` cannot be read or built.
///
/// The message of an entry with a scheme follows the entry it refuses, as in
/// `tls://dns.example.net:53 names port 53, which carries plain DNS`. The message of a plain entry
/// starts with its own words. [`ForwarderError::follows_entry`] says which. A variant named
/// `Plain...` refuses a plain entry or the address of a `tcp://` one, `TcpNotAnAddress` refuses
/// the rest of a `tcp://` entry, and the others refuse an encrypted one.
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
    DnsPort(&'static str),
    /// An HTTPS path that does not start with `/`, or that holds a query, a fragment or a space.
    /// The text names no part of the path, which can hold a token.
    #[error("has a path that does not read, and a path starts with / and holds no ?, # or space")]
    BadPath(Withheld),
    /// A `tcp://` entry whose rest is not an IP address, with a port or without. The text names no
    /// part of the entry, which can hold a user and a password before its address.
    #[error(
        "names no IP address. A tcp entry is tcp:// and an IP address, with a port after it or \
         left out to use 53. A name is not accepted, because resolving one needs the resolver \
         this file configures"
    )]
    TcpNotAnAddress(Withheld),
    /// A plain entry that is not an IP address, with a port or without. The text names no part of
    /// the entry, which can hold a user and a password.
    #[error(
        "is not an address. Write an IP address, with a port after it or left out to use 53. A \
         name is not accepted, because resolving one needs the resolver this file configures"
    )]
    PlainNotAnAddress(Withheld),
    /// A plain entry that is the wildcard address.
    #[error(
        "{0} is every address rather than one. As a destination it means this machine, so a \
         query sent there comes back here and waits for itself. Name the resolver to ask"
    )]
    PlainWildcard(SocketAddr),
    /// A plain entry that names port zero.
    #[error(
        "{0} asks for port zero, which nothing listens on. Write the port the resolver holds, or \
         leave the port out to use {1}"
    )]
    PlainPortZero(SocketAddr, u16),
    /// The scheme is not `tcp`, `tls`, `https`, `quic` or `h3`. The text names no part of it: the
    /// text before `://` can hold a user and a password.
    #[error(
        "has a scheme other than tcp, tls, https, quic and h3. tcp:// asks over plain TCP, which \
         is not encrypted, and tls://, https://, quic:// and h3:// are the encrypted forms"
    )]
    BadScheme(Withheld),
    /// The entry has no list of addresses in parentheses.
    #[error(
        "names no addresses. The server never looks a forwarder up, because at a cold start the \
         forwarder is the resolver it would ask. Write the addresses after the name, as in \
         tls://dns.quad9.net (9.9.9.9, 149.112.112.112)"
    )]
    NoAddressList,
    /// The list of addresses is not closed.
    #[error("opens a list of addresses and does not close it. End the entry with )")]
    UnclosedList,
    /// An item of the list is not an IP address with no port. The text names no part of it.
    #[error(
        "names something in its addresses that is not an IP address with no port, and each one \
         is an IP address with no port"
    )]
    BadAddress(Withheld),
    /// An item of the list is the wildcard address.
    #[error("names {0}, which is every address rather than one. Name the address of the resolver")]
    WildcardAddress(IpAddr),
    /// The name is missing, or a space stands inside the part before the list.
    #[error("has a space or nothing where the name goes. Write the name right after ://")]
    NoName,
    /// A `tls` or `quic` entry with a path.
    #[error("has a path, and a {0} entry has none. Only an https or an h3 entry takes a path")]
    PathOnNonHttps(String),
    /// An `https` entry with no path.
    #[error("has no path. A DoH resolver answers at a path, most often /dns-query")]
    NoPath,
    /// An `https` entry with a query in its path.
    #[error(
        "has a query in its path. The server writes the query of each request itself, so write \
         the path alone"
    )]
    QueryInPath,
    /// The port is not a number from 1 to 65535. The text names no part of the entry, which can
    /// hold a user and a password before its host.
    #[error("names a port that does not read, and a port is a number from 1 to 65535")]
    BadPort(Withheld),
    /// An entry with no addresses, through a SOCKS5 proxy, whose HTTPS path holds a `(`.
    #[error(
        "has a path that holds a (. An entry with no addresses takes no ( in its path, because \
         the last ( of an entry starts its list of addresses"
    )]
    ParenthesisInPath(Withheld),
    /// The name is neither a host name nor an IP address.
    #[error(
        "names a host that is neither a host name nor an IP address. A host name holds letters, \
         digits and hyphens, and its last label is not digits alone"
    )]
    BadName(Withheld),
}

/// The text of an entry that a [`ForwarderError`] refused, kept for a test to compare. Neither its
/// `Display` nor its `Debug` shows it: an entry can hold a user, a password or a path token, and an
/// error can reach a log line through either.
#[derive(Clone, PartialEq, Eq)]
pub struct Withheld(String);

impl std::fmt::Debug for Withheld {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Withheld(..)")
    }
}

impl From<&str> for Withheld {
    fn from(text: &str) -> Self {
        Self(text.to_owned())
    }
}

impl ForwarderError {
    /// Whether the message follows the entry (`tls://x names port 0`), as the messages of an
    /// encrypted entry do. A message of a plain entry starts with its own words.
    #[must_use]
    pub fn follows_entry(&self) -> bool {
        match self {
            Self::PlainWildcard(_) | Self::PlainPortZero(..) => false,
            Self::PlainNotAnAddress(_)
            | Self::NoAddress
            | Self::TooManyAddresses(_)
            | Self::SameAddressTwice(_)
            | Self::PortZero
            | Self::DnsPort(_)
            | Self::BadPath(_)
            | Self::BadScheme(_)
            | Self::NoAddressList
            | Self::UnclosedList
            | Self::BadAddress(_)
            | Self::WildcardAddress(_)
            | Self::NoName
            | Self::PathOnNonHttps(_)
            | Self::NoPath
            | Self::QueryInPath
            | Self::BadPort(_)
            | Self::ParenthesisInPath(_)
            | Self::BadName(_)
            | Self::TcpNotAnAddress(_) => true,
        }
    }
}

impl Forwarder {
    /// Read one entry of `forwarders`: a plain address, with a port or without, `tcp://` and such
    /// an address, or an encrypted entry that starts with a scheme,
    /// `scheme://name[:port][/path] (address, address)`.
    ///
    /// An `h3://` entry is read by the rules of `https://`, in the same order.
    ///
    /// The checks of one entry alone are here: no wildcard, no port zero. The checks that need
    /// the listeners of the revision stay in `config`.
    pub fn parse(text: &str) -> Result<Self, ForwarderError> {
        match text.split_once("://") {
            None => plain(text).map(Self::Plain),
            Some(("tcp", rest)) => tcp(rest).map(Self::Tcp),
            Some((scheme, rest)) => encrypted(scheme, rest).map(Self::Encrypted),
        }
    }

    /// Read an entry of the named form, `scheme://name[:port][/path]` with no list, as
    /// [`Addresses::ByProxy`]. Only the check across the files calls it, once it
    /// knows that the route of the entry is a SOCKS5 proxy, which resolves the name.
    ///
    /// Any text that [`Forwarder::parse`] does not refuse for [`ForwarderError::NoAddressList`]
    /// gives what [`Forwarder::parse`] gives. A host that is an address keeps that refusal, because
    /// an address is written in the parentheses. Every other part is read by the rules of an
    /// encrypted entry with a list, through `encrypted_head` and [`EncryptedForwarder::by_proxy`].
    /// [`Forwarder::parse`] itself keeps refusing the form, so the DNS client still reads such a
    /// target as a name to look up.
    pub fn parse_by_proxy(text: &str) -> Result<Self, ForwarderError> {
        match Self::parse(text) {
            Err(ForwarderError::NoAddressList) => {}
            read => return read,
        }
        let Some((scheme, rest)) = text.split_once("://") else {
            return Err(ForwarderError::NoAddressList);
        };
        match encrypted_head(scheme, rest)? {
            (protocol, PeerName::Host(name), port) => {
                EncryptedForwarder::by_proxy(protocol, name, port).map(Self::Encrypted)
            }
            (_, PeerName::Address(_), _) => Err(ForwarderError::NoAddressList),
        }
    }
}

/// A plain entry: an address with an optional port, which is 53 where it is left out.
fn plain(text: &str) -> Result<SocketAddr, ForwarderError> {
    let address = match text.parse::<IpAddr>() {
        Ok(ip) => SocketAddr::new(ip, PLAIN_PORT),
        Err(_) => text
            .parse::<SocketAddr>()
            .map_err(|_| ForwarderError::PlainNotAnAddress(text.into()))?,
    };
    destination(address, PLAIN_PORT)
}

/// The rest of a `tcp://` entry: the plain form, an address with an optional port, which is 53
/// where it is left out. Its wildcard and its port zero have the refusals of a plain entry, and any
/// other text is [`ForwarderError::TcpNotAnAddress`].
fn tcp(rest: &str) -> Result<SocketAddr, ForwarderError> {
    match plain(rest) {
        Err(ForwarderError::PlainNotAnAddress(_)) => {
            Err(ForwarderError::TcpNotAnAddress(rest.into()))
        }
        read => read,
    }
}

/// The two rules of a place to send a query to: not the wildcard, which as a destination means
/// this machine, and not port zero. `default_port` is only the port the message names for an entry
/// that leaves its port out. `config` calls this for the other addresses it sends queries to.
pub fn destination(address: SocketAddr, default_port: u16) -> Result<SocketAddr, ForwarderError> {
    if is_wildcard(address) {
        return Err(ForwarderError::PlainWildcard(address));
    }
    if address.port() == 0 {
        return Err(ForwarderError::PlainPortZero(address, default_port));
    }
    Ok(address)
}

/// Whether this address is every address rather than one.
///
/// `::ffff:0.0.0.0` is the IPv4 wildcard written as an IPv6 address, and a socket bound to it
/// takes every IPv4 address the way `0.0.0.0` does. `Ipv6Addr::is_unspecified` answers no to it,
/// because it is not `::`. So the mapped form is asked separately, or one spelling of the wildcard
/// walks through a rule written for it. Found by review.
#[must_use]
pub fn is_wildcard(address: SocketAddr) -> bool {
    match address.ip() {
        IpAddr::V4(ip) => ip.is_unspecified(),
        IpAddr::V6(ip) => {
            ip.is_unspecified() || ip.to_ipv4_mapped().is_some_and(|ip| ip.is_unspecified())
        }
    }
}

/// Split `name[:port]`, with an IPv6 name in brackets when a port follows. `None` for a port that
/// is not a number.
pub(crate) fn split_port(authority: &str) -> Option<(&str, Option<u16>)> {
    if let Some(inner) = authority.strip_prefix('[') {
        let (address, after) = inner.split_once(']')?;
        return match after.strip_prefix(':') {
            None if after.is_empty() => Some((address, None)),
            None => None,
            Some(port) => Some((address, Some(port.parse().ok()?))),
        };
    }
    // A bare IPv6 address has colons of its own and no port.
    if authority.parse::<std::net::Ipv6Addr>().is_ok() {
        return Some((authority, None));
    }
    match authority.rsplit_once(':') {
        None => Some((authority, None)),
        Some((name, port)) => Some((name, Some(port.parse().ok()?))),
    }
}

/// The scheme of an entry with a list of addresses, as the text before `://` names it, in lower
/// case alone.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Scheme {
    Tls,
    Https,
    Quic,
    /// DoH over HTTP/3, read by the rules of [`Scheme::Https`].
    Http3,
}

impl Scheme {
    /// The scheme `text` names, or the refusal of any other text, which it does not show.
    fn read(text: &str) -> Result<Self, ForwarderError> {
        match text {
            "tls" => Ok(Self::Tls),
            "https" => Ok(Self::Https),
            "quic" => Ok(Self::Quic),
            "h3" => Ok(Self::Http3),
            other => Err(ForwarderError::BadScheme(other.into())),
        }
    }
}

/// Read an encrypted entry, `scheme://name[:port][/path] (address, address)`. `scheme` and `rest`
/// are the two sides of `://`. An `h3` entry takes the form and the URI of `https://`, with
/// [`Encryption::Http3`].
///
/// The checks run in this order, for each scheme: the scheme, the list and each address in it, a
/// space or nothing where the name goes, the path, the port as text, the name, the port as a
/// number, the count of addresses, and an address twice.
fn encrypted(scheme: &str, rest: &str) -> Result<EncryptedForwarder, ForwarderError> {
    // The scheme is refused before the list is read, so its refusal wins over the others.
    let scheme = Scheme::read(scheme)?;
    // The addresses: the server never looks the name up, so they are written here. The list
    // is the last parenthesis, because a DoH path can hold one and an address cannot. Found by
    // review.
    let Some((head_text, list)) = rest.rsplit_once('(') else {
        return Err(ForwarderError::NoAddressList);
    };
    let Some(list) = list.trim_end().strip_suffix(')') else {
        return Err(ForwarderError::UnclosedList);
    };
    let mut addresses = Vec::new();
    for item in list.split(',') {
        let item = item.trim();
        let Ok(address) = item.parse::<IpAddr>() else {
            return Err(ForwarderError::BadAddress(item.into()));
        };
        // `to_canonical`, because `::ffff:0.0.0.0` is the IPv4 wildcard too. Found by review.
        if address.to_canonical().is_unspecified() {
            return Err(ForwarderError::WildcardAddress(address));
        }
        addresses.push(address);
    }
    let (protocol, name, port) = head(scheme, head_text)?;
    EncryptedForwarder::new(protocol, name, port, addresses)
}

/// Read the part of an encrypted entry before its list of addresses, `name[:port][/path]`, for a
/// `scheme` of `tls`, `https`, `quic` or `h3`. The port is `None` where the part names none, and
/// the caller checks it.
///
/// The reader of an entry of `forwarders` and the reader of a target of the DNS client share it,
/// so a name, a port and a path mean one thing in both (`crate::client_target`).
pub(crate) fn encrypted_head(
    scheme: &str,
    head_text: &str,
) -> Result<(Encryption, PeerName, Option<u16>), ForwarderError> {
    head(Scheme::read(scheme)?, head_text)
}

/// The name and the port of an entry of the named form, `scheme://name[:port][/path]`, with no
/// check of its path: the port of its transport where it names none (`route::Target::of_named`).
/// The refusal of a scheme, a name or a port that does not read.
pub(crate) fn named_place(text: &str) -> Result<(PeerName, u16), ForwarderError> {
    let Some((scheme, rest)) = text.split_once("://") else {
        return Err(ForwarderError::NoAddressList);
    };
    let default = match Scheme::read(scheme)? {
        Scheme::Tls | Scheme::Quic => ENCRYPTED_PORT,
        Scheme::Https | Scheme::Http3 => HTTPS_PORT,
    };
    let rest = rest.trim_end();
    let authority = rest.find('/').map_or(rest, |at| &rest[..at]);
    if authority.is_empty() || authority.contains(char::is_whitespace) {
        return Err(ForwarderError::NoName);
    }
    let (name, port) =
        split_port(authority).ok_or_else(|| ForwarderError::BadPort(authority.into()))?;
    let Some(name) = PeerName::parse(name) else {
        return Err(ForwarderError::BadName(name.into()));
    };
    Ok((name, port.unwrap_or(default)))
}

/// [`encrypted_head`] with the scheme read. An `h3` part is read by the rules of an `https` part.
fn head(scheme: Scheme, head: &str) -> Result<(Encryption, PeerName, Option<u16>), ForwarderError> {
    // A space can stand before the parenthesis, and nowhere else in this part.
    let head = head.trim_end();
    if head.contains(char::is_whitespace) || head.is_empty() {
        return Err(ForwarderError::NoName);
    }
    let (authority, path) = match head.find('/') {
        Some(at) => (&head[..at], Some(&head[at..])),
        None => (head, None),
    };
    let protocol = match (scheme, path) {
        (Scheme::Tls, None) => Encryption::Tls,
        (Scheme::Quic, None) => Encryption::Quic,
        (Scheme::Tls, Some(_)) => return Err(ForwarderError::PathOnNonHttps("tls".to_owned())),
        (Scheme::Quic, Some(_)) => return Err(ForwarderError::PathOnNonHttps("quic".to_owned())),
        (Scheme::Https | Scheme::Http3, None) => return Err(ForwarderError::NoPath),
        (Scheme::Https | Scheme::Http3, Some(path)) => {
            // Operators publish the template of RFC 8484 with `{?dns}` at the end, so it is
            // dropped. Any other query is refused, because the server writes the query itself.
            let path = path.strip_suffix("{?dns}").unwrap_or(path);
            if path.contains('?') {
                return Err(ForwarderError::QueryInPath);
            }
            match scheme {
                Scheme::Http3 => Encryption::http3(path)?,
                _ => Encryption::https(path)?,
            }
        }
    };
    let (name, port) =
        split_port(authority).ok_or_else(|| ForwarderError::BadPort(authority.into()))?;
    let Some(name) = PeerName::parse(name) else {
        return Err(ForwarderError::BadName(name.into()));
    };
    Ok((protocol, name, port))
}

/// The port of an encrypted transport: the transport's own where `port` is `None`, and never zero,
/// nor 53 for TLS or QUIC.
pub(crate) fn encrypted_port(
    protocol: &Encryption,
    port: Option<u16>,
) -> Result<u16, ForwarderError> {
    let port = port.unwrap_or_else(|| protocol.default_port());
    if port == 0 {
        return Err(ForwarderError::PortZero);
    }
    match protocol {
        Encryption::Tls if port == PLAIN_PORT => Err(ForwarderError::DnsPort("TLS")),
        Encryption::Quic if port == PLAIN_PORT => Err(ForwarderError::DnsPort("QUIC")),
        _ => Ok(port),
    }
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
        let port = encrypted_port(&protocol, port)?;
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
            addresses: Addresses::Listed(ListedAddresses(addresses)),
        })
    }

    /// Build an entry with no address, [`Addresses::ByProxy`], or refuse its port. `port` is `None`
    /// where the entry names none, and the transport's own port applies.
    ///
    /// The name is a host name, because a SOCKS5 proxy resolves it. An address where the name goes
    /// is written in the parentheses instead. Only a caller that knows the route of the entry is
    /// SOCKS5 makes one: the cross-file check of `config`.
    ///
    /// A path of HTTPS with a `(` is refused. The entry is written with no list, and the reader of
    /// an entry takes its last parenthesis for the list of addresses, so such a path would not read
    /// back as the path it is.
    pub fn by_proxy(
        protocol: Encryption,
        name: HostName,
        port: Option<u16>,
    ) -> Result<Self, ForwarderError> {
        let port = encrypted_port(&protocol, port)?;
        if let Some(path) = protocol.path()
            && path.as_str().contains('(')
        {
            return Err(ForwarderError::ParenthesisInPath(path.as_str().into()));
        }
        Ok(Self {
            protocol,
            name: PeerName::Host(name),
            port,
            addresses: Addresses::ByProxy,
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

    /// The addresses to connect to: one to eight in the order the entry wrote them, or none where
    /// a SOCKS5 proxy resolves the name.
    #[must_use]
    pub fn addresses(&self) -> &Addresses {
        &self.addresses
    }

    /// The socket addresses to connect to: each listed address with the port. None for
    /// [`Addresses::ByProxy`], whose one destination is its name at its port.
    pub fn sockets(&self) -> impl Iterator<Item = SocketAddr> + '_ {
        self.addresses
            .listed()
            .iter()
            .map(|address| SocketAddr::new(*address, self.port))
    }
}

/// The form a file writes: `scheme://name[:port][path] (address, address)`. The port is written
/// only where it is not the transport's own, and an IPv6 name goes in brackets then. An entry of
/// [`Addresses::ByProxy`] is its name and port alone, `scheme://name[:port][path]`, with no list.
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
        if let Some(path) = self.protocol.path() {
            f.write_str(path.as_str())?;
        }
        let addresses = match &self.addresses {
            Addresses::Listed(list) => list.as_slice(),
            Addresses::ByProxy => return Ok(()),
        };
        f.write_str(" (")?;
        for (at, address) in addresses.iter().enumerate() {
            if at > 0 {
                f.write_str(", ")?;
            }
            write!(f, "{address}")?;
        }
        f.write_str(")")
    }
}

/// The form a file writes: a plain entry as its socket address, a `tcp://` entry as `tcp://` and
/// its socket address, with its port always, and an encrypted one as above.
impl std::fmt::Display for Forwarder {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Plain(address) => write!(f, "{address}"),
            Self::Tcp(address) => write!(f, "tcp://{address}"),
            Self::Encrypted(entry) => write!(f, "{entry}"),
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod http3_tests;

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

    /// A clone of a host name shares its text, so the upstream of an answer that a proxy reached by
    /// its name is a count and no copy. Breaks: hold a `String` again.
    #[test]
    fn a_clone_of_a_host_name_shares_its_text() {
        let PeerName::Host(name) = host("dns.example") else {
            panic!("a host name");
        };
        assert_eq!(name.clone().as_str().as_ptr(), name.as_str().as_ptr());
        assert_eq!(name.as_str(), "dns.example");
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
            Err(ForwarderError::DnsPort("TLS"))
        );
        assert_eq!(
            EncryptedForwarder::new(Encryption::Quic, name.clone(), Some(53), one.clone()),
            Err(ForwarderError::DnsPort("QUIC"))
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
                Err(ForwarderError::BadPath(path.into())),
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

    /// The reader moved from `config`, and it keeps every word of its refusals.
    #[test]
    fn parse_reads_each_form_and_keeps_its_refusals() {
        assert_eq!(
            Forwarder::parse("9.9.9.9").unwrap(),
            Forwarder::Plain("9.9.9.9:53".parse().unwrap())
        );
        assert_eq!(
            Forwarder::parse("[2001:db8::1]:5353").unwrap().to_string(),
            "[2001:db8::1]:5353"
        );
        assert_eq!(
            Forwarder::parse("https://dns.google/dns-query{?dns} (8.8.8.8)")
                .unwrap()
                .to_string(),
            "https://dns.google/dns-query (8.8.8.8)"
        );
        let refused = |text: &str| Forwarder::parse(text).unwrap_err();
        assert_eq!(
            refused("dns.example").to_string(),
            "is not an address. Write an IP address, with a port after it or \
             left out to use 53. A name is not accepted, because resolving one needs the \
             resolver this file configures"
        );
        assert!(refused("dns.example").follows_entry());
        assert!(matches!(
            refused("::ffff:0.0.0.0"),
            ForwarderError::PlainWildcard(_)
        ));
        assert!(matches!(
            refused("9.9.9.9:0"),
            ForwarderError::PlainPortZero(..)
        ));
        assert_eq!(
            refused("udp://x (192.0.2.1)"),
            ForwarderError::BadScheme("udp".into())
        );
        assert_eq!(refused("tls://x"), ForwarderError::NoAddressList);
        assert_eq!(refused("tls://x (192.0.2.1"), ForwarderError::UnclosedList);
        assert_eq!(
            refused("tls://x (192.0.2.1:853)"),
            ForwarderError::BadAddress("192.0.2.1:853".into())
        );
        assert_eq!(refused("tls:// (192.0.2.1)"), ForwarderError::NoName);
        assert_eq!(refused("https://x (192.0.2.1)"), ForwarderError::NoPath);
        assert_eq!(
            refused("https://x/p?a=b (192.0.2.1)"),
            ForwarderError::QueryInPath
        );
        assert_eq!(
            refused("tls://x:53 (192.0.2.1)"),
            ForwarderError::DnsPort("TLS")
        );
        assert!(refused("tls://x:53 (192.0.2.1)").follows_entry());
    }

    /// A host name, which [`EncryptedForwarder::by_proxy`] takes.
    fn host_name(text: &str) -> HostName {
        match host(text) {
            PeerName::Host(name) => name,
            PeerName::Address(address) => panic!("{address} is not a host name"),
        }
    }

    /// An entry that a SOCKS5 proxy resolves is one upstream in the limit of a list, beside one
    /// for each listed address and one for a plain entry.
    #[test]
    fn a_named_entry_through_a_proxy_counts_as_one_upstream() {
        let named = Forwarder::Encrypted(
            EncryptedForwarder::by_proxy(Encryption::Tls, host_name("dns.example"), None).unwrap(),
        );
        let listed =
            Forwarder::parse("tls://dns.quad9.net (9.9.9.9, 149.112.112.112, 2620:fe::fe)")
                .unwrap();
        let plain = Forwarder::parse("192.0.2.1").unwrap();
        assert_eq!(Forwarder::addresses_in(std::slice::from_ref(&named)), 1);
        assert_eq!(Forwarder::addresses_in(&[named.clone(), named.clone()]), 2);
        assert_eq!(Forwarder::addresses_in(&[listed, named, plain]), 5);
        assert_eq!(Forwarder::addresses_in(&[]), 0);
    }

    /// An entry that a SOCKS5 proxy resolves writes its name and port alone, with no list, and
    /// the reader of an entry still refuses that text for its missing addresses.
    #[test]
    fn a_named_entry_writes_its_name_and_port_and_the_reader_still_refuses_it() {
        let onion = "dns4torpnlfs2ifuz2s2yf3fc7rdmsbhm6rw75euj35pac6ap25zgqad.onion";
        let cases = [
            (Encryption::Tls, "dns.example", None, "tls://dns.example"),
            (
                Encryption::Tls,
                "dns.example",
                Some(8853),
                "tls://dns.example:8853",
            ),
            (
                Encryption::Quic,
                "Dns.Example.",
                Some(853),
                "quic://dns.example",
            ),
            (
                https("/dns-query"),
                onion,
                None,
                "https://dns4torpnlfs2ifuz2s2yf3fc7rdmsbhm6rw75euj35pac6ap25zgqad.onion/dns-query",
            ),
            (
                https("/dns-query"),
                "dns.example",
                Some(8443),
                "https://dns.example:8443/dns-query",
            ),
        ];
        for (protocol, name, port, written) in cases {
            let entry = EncryptedForwarder::by_proxy(protocol, host_name(name), port).unwrap();
            assert_eq!(entry.addresses(), &Addresses::ByProxy, "{written}");
            assert_eq!(entry.to_string(), written);
            assert_eq!(Forwarder::Encrypted(entry).to_string(), written);
            assert_eq!(
                Forwarder::parse(written),
                Err(ForwarderError::NoAddressList),
                "{written}"
            );
        }
    }

    /// The named form keeps the rules of the port of every encrypted entry.
    #[test]
    fn a_named_entry_keeps_the_rules_of_its_port() {
        let name = || host_name("dns.example");
        assert_eq!(
            EncryptedForwarder::by_proxy(Encryption::Tls, name(), Some(53)),
            Err(ForwarderError::DnsPort("TLS"))
        );
        assert_eq!(
            EncryptedForwarder::by_proxy(Encryption::Quic, name(), Some(53)),
            Err(ForwarderError::DnsPort("QUIC"))
        );
        for protocol in [Encryption::Tls, Encryption::Quic, https("/dns-query")] {
            assert_eq!(
                EncryptedForwarder::by_proxy(protocol, name(), Some(0)),
                Err(ForwarderError::PortZero)
            );
        }
        // The control: HTTPS takes port 53, and the default port of each transport holds.
        let doh = EncryptedForwarder::by_proxy(https("/dns-query"), name(), Some(53)).unwrap();
        assert_eq!(doh.port(), 53);
        let dot = EncryptedForwarder::by_proxy(Encryption::Tls, name(), None).unwrap();
        assert_eq!(dot.port(), 853);
    }

    /// A path with a `(` is refused for a named entry, which writes no list, and kept for an entry
    /// with its addresses.
    #[test]
    fn a_named_entry_refuses_a_parenthesis_in_its_path() {
        for path in ["/dns-query(v1)", "/(", "/a(b)c"] {
            assert_eq!(
                EncryptedForwarder::by_proxy(https(path), host_name("dns.example"), None),
                Err(ForwarderError::ParenthesisInPath(path.into())),
                "{path}"
            );
        }
        // The controls: a `)` alone, and a `(` in the path of an entry with its list.
        let closing =
            EncryptedForwarder::by_proxy(https("/dns-query)"), host_name("dns.example"), None)
                .unwrap();
        assert_eq!(closing.to_string(), "https://dns.example/dns-query)");
        let listed = Forwarder::parse("https://dns.example/dns-query(v1) (192.0.2.1)").unwrap();
        assert_eq!(
            listed.to_string(),
            "https://dns.example/dns-query(v1) (192.0.2.1)"
        );
    }

    /// The written form of each named entry reads back, through the reader of the part before the
    /// list, as the same entry.
    #[test]
    fn the_written_form_of_a_named_entry_reads_back_as_itself() {
        let paths = ["/dns-query", "/", "/a%2Fb;v=1", "/dns-query)", "/x:y@z"];
        let names = ["dns.example", "Dns.Example.", "a.onion", "123.example"];
        let mut checked = 0;
        for name in names {
            for port in [None, Some(1), Some(53), Some(443), Some(853), Some(8853)] {
                let mut protocols = vec![Encryption::Tls, Encryption::Quic];
                protocols.extend(paths.iter().map(|path| https(path)));
                for protocol in protocols {
                    let Ok(entry) = EncryptedForwarder::by_proxy(protocol, host_name(name), port)
                    else {
                        continue;
                    };
                    let written = entry.to_string();
                    let (scheme, rest) = written.split_once("://").unwrap();
                    let (protocol, PeerName::Host(name), port) =
                        encrypted_head(scheme, rest).unwrap()
                    else {
                        panic!("{written} reads an address for its name");
                    };
                    assert_eq!(
                        EncryptedForwarder::by_proxy(protocol, name, port),
                        Ok(entry),
                        "{written}"
                    );
                    assert_eq!(
                        Forwarder::parse(&written),
                        Err(ForwarderError::NoAddressList),
                        "{written}"
                    );
                    checked += 1;
                }
            }
        }
        // Port 53 is refused for TLS and QUIC alone: 4 names, 6 ports and 7 transports, less 8.
        assert_eq!(checked, 160);
    }

    /// One input for each variant of `ForwarderError`, and which side of the entry its message
    /// stands on. A new variant has to choose a side in `follows_entry`, and this loop names it.
    #[test]
    fn every_refusal_says_whether_its_message_follows_the_entry() {
        let host = || PeerName::parse("x.example").unwrap();
        let built = |error: Result<EncryptedForwarder, ForwarderError>| error.unwrap_err();
        let cases = [
            (Forwarder::parse("dns.example").unwrap_err(), true),
            (Forwarder::parse("0.0.0.0").unwrap_err(), false),
            (Forwarder::parse("9.9.9.9:0").unwrap_err(), false),
            (Forwarder::parse("udp://x (192.0.2.1)").unwrap_err(), true),
            (Forwarder::parse("tls://x").unwrap_err(), true),
            (Forwarder::parse("tls://x (192.0.2.1").unwrap_err(), true),
            (Forwarder::parse("tls://x (1.1.1.1:1)").unwrap_err(), true),
            (Forwarder::parse("tls://x (0.0.0.0)").unwrap_err(), true),
            (Forwarder::parse("tls:// (192.0.2.1)").unwrap_err(), true),
            (Forwarder::parse("tls://x/p (192.0.2.1)").unwrap_err(), true),
            (Forwarder::parse("https://x (192.0.2.1)").unwrap_err(), true),
            (
                Forwarder::parse("https://x/p?a (192.0.2.1)").unwrap_err(),
                true,
            ),
            (Forwarder::parse("tls://x:y (192.0.2.1)").unwrap_err(), true),
            (Forwarder::parse("tls://a_b (192.0.2.1)").unwrap_err(), true),
            (
                Forwarder::parse("https://x/a b (192.0.2.1)").unwrap_err(),
                true,
            ),
            (
                built(EncryptedForwarder::new(
                    Encryption::Tls,
                    host(),
                    None,
                    Vec::new(),
                )),
                true,
            ),
            (
                built(EncryptedForwarder::new(
                    Encryption::Tls,
                    host(),
                    None,
                    addresses(&[
                        "192.0.2.1",
                        "192.0.2.2",
                        "192.0.2.3",
                        "192.0.2.4",
                        "192.0.2.5",
                        "192.0.2.6",
                        "192.0.2.7",
                        "192.0.2.8",
                        "192.0.2.9",
                    ]),
                )),
                true,
            ),
            (
                built(EncryptedForwarder::new(
                    Encryption::Tls,
                    host(),
                    None,
                    addresses(&["192.0.2.1", "192.0.2.1"]),
                )),
                true,
            ),
            (
                built(EncryptedForwarder::new(
                    Encryption::Tls,
                    host(),
                    Some(0),
                    addresses(&["192.0.2.1"]),
                )),
                true,
            ),
            (
                built(EncryptedForwarder::new(
                    Encryption::Tls,
                    host(),
                    Some(53),
                    addresses(&["192.0.2.1"]),
                )),
                true,
            ),
            (Encryption::https("dns").unwrap_err(), true),
            (Forwarder::parse("tcp://dns.example").unwrap_err(), true),
            (Forwarder::parse("h3://x (192.0.2.1)").unwrap_err(), true),
            (
                EncryptedForwarder::by_proxy(https("/q(v1)"), host_name("x.example"), None)
                    .unwrap_err(),
                true,
            ),
        ];
        for (error, follows) in cases {
            assert_eq!(error.follows_entry(), follows, "{error}");
        }
    }

    /// A refused entry holds a sentinel in each part that a refusal keeps, and neither the
    /// `Display` nor the `Debug` of the refusal shows it, though the refusal still compares by it.
    /// Break: `Withheld` with a derived `Debug`.
    #[test]
    fn a_refusal_shows_no_part_of_its_entry_in_either_form() {
        for (entry, refused) in [
            (
                "user:hunter2-a@://dns.example (192.0.2.1)",
                ForwarderError::BadScheme("user:hunter2-a@".into()),
            ),
            (
                "tls://dns.example:hunter2-b (192.0.2.1)",
                ForwarderError::BadPort("dns.example:hunter2-b".into()),
            ),
            (
                "tls://hunter2-c_x (192.0.2.1)",
                ForwarderError::BadName("hunter2-c_x".into()),
            ),
            (
                "https://dns.example/a#hunter2-d (192.0.2.1)",
                ForwarderError::BadPath("/a#hunter2-d".into()),
            ),
            (
                "tls://dns.example (hunter2-e)",
                ForwarderError::BadAddress("hunter2-e".into()),
            ),
        ] {
            let error = Forwarder::parse(entry).unwrap_err();
            assert_eq!(error, refused, "{entry}");
            for shown in [error.to_string(), format!("{error:?}")] {
                assert!(!shown.contains("hunter2"), "{entry}: {shown}");
            }
        }
        let error = ForwarderError::ParenthesisInPath("/hunter2-f(".into());
        assert!(!format!("{error:?} {error}").contains("hunter2"));
    }

    /// `tcp://` and an address, with a port or without, is TCP alone at that socket address, with
    /// port 53 where it names none, written by hand.
    #[test]
    fn a_tcp_entry_reads_to_its_socket_address() {
        for (text, socket) in [
            ("tcp://192.0.2.1", "192.0.2.1:53"),
            ("tcp://192.0.2.1:5353", "192.0.2.1:5353"),
            ("tcp://2001:db8::1", "[2001:db8::1]:53"),
            ("tcp://[2001:db8::1]:5353", "[2001:db8::1]:5353"),
            ("tcp://[::ffff:192.0.2.1]:53", "[::ffff:192.0.2.1]:53"),
        ] {
            assert_eq!(
                Forwarder::parse(text),
                Ok(Forwarder::Tcp(socket.parse().unwrap())),
                "{text}"
            );
        }
        // The control: the same address with no scheme is a plain entry.
        assert_eq!(
            Forwarder::parse("192.0.2.1"),
            Ok(Forwarder::Plain("192.0.2.1:53".parse().unwrap()))
        );
    }

    /// The rules of a plain entry hold for `tcp://`, and every other text after the scheme is
    /// `TcpNotAnAddress`. The scheme is read in lower case alone, as `tls` is.
    #[test]
    fn a_tcp_entry_keeps_the_refusals_of_a_plain_entry() {
        for text in ["tcp://0.0.0.0", "tcp://[::]:53", "tcp://::ffff:0.0.0.0"] {
            assert!(
                matches!(
                    Forwarder::parse(text),
                    Err(ForwarderError::PlainWildcard(_))
                ),
                "{text}"
            );
        }
        assert_eq!(
            Forwarder::parse("tcp://192.0.2.1:0"),
            Err(ForwarderError::PlainPortZero(
                "192.0.2.1:0".parse().unwrap(),
                53
            ))
        );
        for rest in [
            "dns.example",
            "192.0.2.1 (192.0.2.1)",
            "192.0.2.1/dns-query",
            " 192.0.2.1",
            "192.0.2.1:",
            "[2001:db8::1]",
            "",
        ] {
            let text = format!("tcp://{rest}");
            assert_eq!(
                Forwarder::parse(&text),
                Err(ForwarderError::TcpNotAnAddress(rest.into())),
                "{text}"
            );
        }
        assert_eq!(
            Forwarder::parse("TCP://192.0.2.1"),
            Err(ForwarderError::BadScheme("TCP".into()))
        );
    }

    /// A refused plain entry shows no part of its text, which can hold a user and a password.
    /// Break: carry the text in `PlainNotAnAddress`.
    #[test]
    fn a_refused_plain_entry_shows_no_part_of_its_text() {
        for text in [
            "admin:hunter2@dns.example",
            "https:/admin:hunter2@dns.example/tok3n (192.0.2.1)",
        ] {
            let error = Forwarder::parse(text).unwrap_err();
            assert!(
                matches!(error, ForwarderError::PlainNotAnAddress(_)),
                "{text}"
            );
            assert!(!error.to_string().contains("hunter2"), "{error}");
            assert!(!format!("{error:?}").contains("hunter2"), "{error:?}");
            assert!(error.follows_entry());
        }
    }

    /// A refused `tcp://` entry shows no part of its text, which can hold a user and a password.
    #[test]
    fn a_refused_tcp_entry_shows_no_part_of_its_text() {
        let error = Forwarder::parse("tcp://user:hunter2@192.0.2.1").unwrap_err();
        assert_eq!(
            error,
            ForwarderError::TcpNotAnAddress("user:hunter2@192.0.2.1".into())
        );
        assert!(error.follows_entry());
        for shown in [error.to_string(), format!("{error:?}")] {
            assert!(!shown.contains("hunter2"), "{shown}");
        }
    }

    /// For every address of a grid of both families and ports, the written form of a `tcp://`
    /// entry reads back as itself, and never as a plain entry. A property of the reader and the
    /// writer together, over 72 cases. Break: write an IPv6 address with no brackets.
    #[test]
    fn the_written_form_of_a_tcp_entry_reads_back_as_itself() {
        let addresses = [
            "192.0.2.1",
            "127.0.0.1",
            "255.255.255.255",
            "1.2.3.4",
            "::1",
            "2001:db8::53",
            "fe80::1",
            "::ffff:192.0.2.1",
            "2620:fe::fe",
            "10.0.0.1",
            "fd00::1",
            "100.64.0.1",
        ];
        let mut checked = 0;
        for address in addresses {
            for port in [1, 53, 853, 5353, 8053, 65535] {
                let entry = Forwarder::Tcp(SocketAddr::new(address.parse().unwrap(), port));
                let written = entry.to_string();
                assert!(written.starts_with("tcp://"), "{written}");
                assert_eq!(Forwarder::parse(&written), Ok(entry), "{written}");
                checked += 1;
            }
        }
        assert_eq!(checked, 72);
        assert_eq!(
            Forwarder::Tcp("[2001:db8::1]:53".parse().unwrap()).to_string(),
            "tcp://[2001:db8::1]:53"
        );
        assert_eq!(
            Forwarder::Tcp("192.0.2.1:53".parse().unwrap()).to_string(),
            "tcp://192.0.2.1:53"
        );
    }

    /// Text after `tcp://` from a fixed sequence of random octets of an alphabet that an address,
    /// a port, a name, a list and a user hold never panics the reader. Each that reads is a `Tcp`
    /// entry whose written form reads back as itself. A bounded property in place of a fuzz
    /// target, because `core` has no fuzz workspace.
    #[test]
    fn the_reader_of_a_tcp_entry_never_panics_on_any_text() {
        const ALPHABET: &[u8] = b"0123456789abcdef:.[]()@/ %,xyz";
        // A xorshift generator with a fixed seed, so each run reads the same 20000 texts.
        let mut state: u64 = 0x9E37_79B9_7F4A_7C15;
        let mut next = || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        let mut read = 0;
        for _ in 0..20_000 {
            let length = usize::try_from(next() % 24).unwrap();
            let rest: String = (0..length)
                .map(|_| {
                    let at = usize::try_from(next() % ALPHABET.len() as u64).unwrap();
                    char::from(ALPHABET[at])
                })
                .collect();
            let text = format!("tcp://{rest}");
            match Forwarder::parse(&text) {
                Ok(entry @ Forwarder::Tcp(_)) => {
                    assert_eq!(Forwarder::parse(&entry.to_string()), Ok(entry), "{text}");
                    read += 1;
                }
                Ok(other) => panic!("{text} read as {other:?}"),
                Err(_) => {}
            }
        }
        // The alphabet makes some addresses: the loop reads both kinds of text.
        assert!(read > 0);
    }

    /// A `tcp://` entry is one upstream in the limit of a list, as a plain entry is.
    #[test]
    fn a_tcp_entry_counts_as_one_upstream() {
        let tcp = Forwarder::parse("tcp://192.0.2.1").unwrap();
        let listed = Forwarder::parse("tls://dns.example (192.0.2.2, 192.0.2.3)").unwrap();
        let plain = Forwarder::parse("192.0.2.4").unwrap();
        assert_eq!(Forwarder::addresses_in(&[tcp.clone(), listed, plain]), 4);
        assert_eq!(Forwarder::addresses_in(&[tcp.clone(), tcp]), 2);
    }

    /// The named form is read by [`Forwarder::parse_by_proxy`] alone: [`Forwarder::parse`] keeps
    /// refusing it, so the DNS client still reads `tls://dns.google` as a name to look up, and
    /// refuses a target under `onion`. An address with no list keeps the refusal of today, and
    /// every text with a list reads as [`Forwarder::parse`] reads it. Break: make the named form
    /// in [`Forwarder::parse`], or take an address where the name goes.
    #[test]
    fn the_named_form_is_read_apart_from_an_entry() {
        assert_eq!(
            Forwarder::parse("tls://dns.google"),
            Err(ForwarderError::NoAddressList)
        );
        assert!(matches!(
            crate::ClientTarget::parse("tls://dns.google", None),
            Ok(crate::ClientTarget::Named(_))
        ));
        assert!(matches!(
            crate::ClientTarget::parse("tls://resolver.onion", None),
            Err(crate::ClientTargetError::UnderOnion(_))
        ));
        let Ok(Forwarder::Encrypted(named)) = Forwarder::parse_by_proxy("tls://dns.google") else {
            panic!("tls://dns.google is not the named form");
        };
        assert_eq!(named.addresses(), &Addresses::ByProxy);
        assert_eq!(named.port(), 853);
        let Ok(Forwarder::Encrypted(named)) =
            Forwarder::parse_by_proxy("https://dns.example:8443/dns-query{?dns}")
        else {
            panic!("an https entry is not the named form");
        };
        assert_eq!(named.to_string(), "https://dns.example:8443/dns-query");
        for (text, error) in [
            ("tls://192.0.2.1", ForwarderError::NoAddressList),
            ("tls://[2001:db8::1]:853", ForwarderError::NoAddressList),
            ("tls://dns.example:53", ForwarderError::DnsPort("TLS")),
            (
                "tls://dns.example/path",
                ForwarderError::PathOnNonHttps("tls".to_owned()),
            ),
            ("ftp://dns.example", ForwarderError::BadScheme("ftp".into())),
        ] {
            assert_eq!(Forwarder::parse_by_proxy(text), Err(error), "{text}");
        }
        for text in [
            "192.0.2.1",
            "tcp://192.0.2.1",
            "tls://dns.example (192.0.2.1)",
            "dns.example",
        ] {
            assert_eq!(
                Forwarder::parse_by_proxy(text),
                Forwarder::parse(text),
                "{text}"
            );
        }
    }
}
