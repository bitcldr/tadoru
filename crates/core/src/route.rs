//! Which requests of the server go through the outbound proxy, and which go direct.
//!
//! `11-console-parity/08-outbound-proxy.md`, "The pure types", and ADR-346 point 3. One selector,
//! [`Routes::select`], gives one route for a whole [`Target`]. The check of a revision and each
//! connection call it on the same target, so the two cannot disagree (plan review OP-P-005). This
//! module does no IO and looks up no name. The reader of `node.toml` in `config` makes its four
//! settings into a [`Routes`] (task 14), with [`Proxy::parse`], [`Bypass::parse`] and
//! [`ProxyKind::carries_user`].

use std::fmt;
use std::net::{IpAddr, SocketAddr};

use dns_proto::IpNet;

use crate::Secret;
use crate::forwarder::{
    Addresses, Forwarder, ForwarderError, HostName, PeerName, is_wildcard, named_place,
};

/// The kind of proxy that `outbound_proxy` names.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ProxyKind {
    /// HTTP `CONNECT`, RFC 9110 section 9.3.6.
    Http,
    /// SOCKS version 5, RFC 1928, which resolves a name that it is given.
    Socks5,
}

impl ProxyKind {
    /// The scheme of the setting: `http` or `socks5`.
    #[must_use]
    pub fn scheme(self) -> &'static str {
        match self {
            Self::Http => "http",
            Self::Socks5 => "socks5",
        }
    }

    /// Whether this kind can carry `password` to the proxy (`08-outbound-proxy.md`, "The proxy and
    /// its user"). This is the check of the wire, not of the store: the store keeps
    /// [`NodeSecret::check`](crate::NodeSecret::check) on every write. SOCKS5 carries 1 to 255
    /// bytes (RFC 1929), counted in bytes. Basic carries an empty password, which it sends where
    /// none is stored, and no control character (RFC 7617 section 2).
    pub fn carries_password(self, password: &Secret) -> Result<(), PasswordMisfit> {
        let text = password.expose();
        match self {
            Self::Socks5 if text.is_empty() => Err(PasswordMisfit::Socks5Empty),
            Self::Socks5 if text.len() > SOCKS5_LARGEST => Err(PasswordMisfit::Socks5TooLong),
            Self::Http if text.chars().any(char::is_control) => Err(PasswordMisfit::BasicControl),
            Self::Socks5 | Self::Http => Ok(()),
        }
    }

    /// Whether this kind can carry `user` to the proxy (`08-outbound-proxy.md`, "The proxy and its
    /// user"). Both kinds carry 1 to 255 bytes, [`user_bounds`], counted in bytes. Basic also
    /// carries no colon, which ends the user in `user:password`, and no control character (RFC
    /// 7617 section 2).
    pub fn carries_user(self, user: &str) -> Result<(), UserMisfit> {
        user_bounds(user)?;
        match self {
            Self::Http if user.contains(':') => Err(UserMisfit::BasicColon),
            Self::Http if user.chars().any(char::is_control) => Err(UserMisfit::BasicControl),
            Self::Socks5 | Self::Http => Ok(()),
        }
    }
}

/// The bounds of `outbound_proxy_user` that both kinds hold: 1 to 255 bytes, counted in bytes. The
/// one length byte of RFC 1929 counts 255, and Basic gets the same bound, so a change of kind
/// keeps a user that fits. [`ProxyKind::carries_user`] adds the rules of Basic.
pub fn user_bounds(user: &str) -> Result<(), UserMisfit> {
    match user.len() {
        0 => Err(UserMisfit::Empty),
        length if length > SOCKS5_LARGEST => Err(UserMisfit::TooLong),
        _ => Ok(()),
    }
}

/// The longest password and user that SOCKS5 carries, in bytes (RFC 1929).
const SOCKS5_LARGEST: usize = 255;

/// Why a kind of proxy cannot carry a user. No variant holds a byte or a length of it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum UserMisfit {
    /// An empty user, which neither kind sends.
    #[error("the user is empty, and a proxy takes 1 to 255 bytes")]
    Empty,
    /// More than 255 bytes, which the one length byte of RFC 1929 cannot count.
    #[error("the user is longer than a proxy takes, which is 255 bytes")]
    TooLong,
    /// A colon, which ends the user in the `user:password` of Basic.
    #[error("the user holds a colon, which Basic reads as the end of the user")]
    BasicColon,
    /// A control character, which Basic does not carry.
    #[error("the user holds a character that Basic does not carry")]
    BasicControl,
}

/// Why a kind of proxy cannot carry a password. No variant holds a byte or a length of it.
///
/// The words are those of the refusals of `outbound` for the same cases, so a refusal of the
/// route of a secret and the failure of a request say the same.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum PasswordMisfit {
    /// The method of RFC 1929 has no empty password.
    #[error("the password is empty, and SOCKS5 carries 1 to 255 bytes")]
    Socks5Empty,
    /// More than 255 bytes, which the one length byte of RFC 1929 cannot count.
    #[error("the password is longer than SOCKS5 carries, which is 255 bytes")]
    Socks5TooLong,
    /// A control character, which Basic does not carry.
    #[error("the password holds a character that Basic does not carry")]
    BasicControl,
}

/// A proxy: its kind, and the IP address and port to reach it on.
///
/// The fields are private and [`Proxy::new`] is the one way to make one. The address is never a
/// name, because a lookup of this machine can loop to this server at a cold start (ADR-346 point
/// 8).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Proxy {
    kind: ProxyKind,
    address: SocketAddr,
}

impl Proxy {
    /// The proxy of `kind` at `address`, or `None` for port zero or the wildcard address, which
    /// as a destination means this machine. An IPv4-mapped IPv6 address is kept in its IPv4 form.
    #[must_use]
    pub fn new(kind: ProxyKind, address: SocketAddr) -> Option<Self> {
        let address = canonical(address);
        (address.port() != 0 && !is_wildcard(address)).then_some(Self { kind, address })
    }

    /// The kind of the proxy.
    #[must_use]
    pub fn kind(&self) -> ProxyKind {
        self.kind
    }

    /// The address and port of the proxy. The connector opens its socket to it direct.
    #[must_use]
    pub fn address(&self) -> SocketAddr {
        self.address
    }
}

impl Proxy {
    /// Read the value of `outbound_proxy`: `http://` or `socks5://`, in lower case, then an IP
    /// address and a port, with an IPv6 address in brackets. Nothing else: no user part, so a
    /// password never sits in the file, no path, no query and no fragment, and no default port.
    /// A host name is refused, because a lookup of this machine can loop to this server at a cold
    /// start (ADR-346 point 8). No refusal holds a byte of `text`, which can hold a password.
    pub fn parse(text: &str) -> Result<Self, ProxyProblem> {
        let Some((scheme, rest)) = text.split_once("://") else {
            return Err(ProxyProblem::NoScheme);
        };
        let kind = match scheme {
            "http" => ProxyKind::Http,
            "socks5" => ProxyKind::Socks5,
            _ => return Err(ProxyProblem::Scheme),
        };
        // The user part first: `user:password@host` holds a colon and a port-like tail, and it
        // must be named for what it is, whatever else is wrong.
        if rest.contains('@') {
            return Err(ProxyProblem::UserPart);
        }
        if rest.contains(['/', '?', '#']) {
            return Err(ProxyProblem::Path);
        }
        let address = rest
            .parse::<SocketAddr>()
            .map_err(|_| unread_authority(rest))?;
        if address.port() == 0 {
            return Err(ProxyProblem::Port);
        }
        Self::new(kind, address).ok_or(ProxyProblem::Wildcard)
    }
}

/// Why an authority that is not a socket address is refused: an address with no port, a port that
/// is not a number from 1 to 65535, or a name.
fn unread_authority(rest: &str) -> ProxyProblem {
    let bare = rest
        .strip_prefix('[')
        .and_then(|inner| inner.strip_suffix(']'))
        .unwrap_or(rest);
    if bare.parse::<IpAddr>().is_ok() {
        return ProxyProblem::NoPort;
    }
    let host = match rest.strip_prefix('[') {
        Some(inner) => inner.split_once(']').map(|(host, _)| host),
        None => rest.rsplit_once(':').map(|(host, _)| host),
    };
    match host {
        Some(host) if host.parse::<IpAddr>().is_ok() => ProxyProblem::Port,
        _ => ProxyProblem::Name,
    }
}

/// Why the value of `outbound_proxy` is refused. No variant holds a byte of the value, which can
/// hold a user and a password.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ProxyProblem {
    /// No `://`.
    #[error(
        "the proxy has no scheme. Write http:// or socks5:// and an IP address with its port, \
         such as socks5://127.0.0.1:9050"
    )]
    NoScheme,
    /// A scheme other than `http` and `socks5` in lower case.
    #[error(
        "the proxy has a scheme other than http and socks5. Write http:// or socks5://, in lower case"
    )]
    Scheme,
    /// A user part, `user@` or `user:password@`.
    #[error(
        "the proxy holds a user part, and a password never sits in this file. Put the user in \
         outbound_proxy_user and the password in the node secret outbound_proxy_password"
    )]
    UserPart,
    /// A path, a query or a fragment.
    #[error(
        "the proxy holds a path, a query or a fragment, and a proxy is an IP address and a port \
         alone"
    )]
    Path,
    /// An address with no port.
    #[error(
        "the proxy names no port, and a proxy has no default port. Write it after the address, \
         as 127.0.0.1:9050 or [2001:db8::1]:3128"
    )]
    NoPort,
    /// A port that is not a number from 1 to 65535.
    #[error("the proxy names a port that is not a number from 1 to 65535")]
    Port,
    /// A host name, or text that is not an address.
    #[error(
        "the proxy is not an IP address. Write an address, as 127.0.0.1:9050: a name needs a \
         lookup, and the lookup of this machine can be this server, whose forwarders can go \
         through the same proxy, so it loops at a cold start"
    )]
    Name,
    /// The wildcard address, which as a destination means this machine.
    #[error("the proxy names every address rather than one. Name the address of the proxy")]
    Wildcard,
}

/// The form of the setting, as in `socks5://127.0.0.1:9050` or `http://[2001:db8::1]:3128`.
impl fmt::Display for Proxy {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(out, "{}://{}", self.kind.scheme(), self.address)
    }
}

/// A kind of request that `outbound_proxy_for` can name.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RequestKind {
    /// The download of a list, and each hop of a redirect of it.
    Blocklists,
    /// Each request of the ACME client.
    Acme,
    /// The update check.
    Updates,
    /// A connection to a forwarder.
    Forwarders,
}

impl RequestKind {
    /// Every kind, in the order of [`RequestKind::WORDS`].
    pub const ALL: [Self; 4] = [
        Self::Blocklists,
        Self::Acme,
        Self::Updates,
        Self::Forwarders,
    ];

    /// Every word of `outbound_proxy_for`, for a refusal and a schema that offer the choices.
    pub const WORDS: [&str; 4] = ["blocklists", "acme", "updates", "forwarders"];

    /// The kind that `word` names, in lower case alone.
    #[must_use]
    pub fn parse(word: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|kind| kind.word() == word)
    }

    /// The word of the setting.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Blocklists => "blocklists",
            Self::Acme => "acme",
            Self::Updates => "updates",
            Self::Forwarders => "forwarders",
        }
    }
}

/// Where one connection goes: an address, or a name that a proxy resolves.
///
/// Each constructor of [`Target`] writes an IPv4-mapped address in its IPv4 form, so
/// `::ffff:192.0.2.1` is `192.0.2.1`. Any other address keeps its scope and flow label. The host of
/// a name is lower case with no final dot, by [`PeerName::parse`].
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Destination {
    /// An IP address and a port.
    Address(SocketAddr),
    /// A host name and a port. Only a proxy resolves it: the connector never looks it up.
    Name {
        /// The host, lower case and with no final dot.
        host: HostName,
        /// The port.
        port: u16,
    },
}

impl Destination {
    /// The destination of `peer` at `port`: an address where the peer is one, else its name.
    #[must_use]
    pub fn of(peer: &PeerName, port: u16) -> Self {
        match peer {
            PeerName::Address(address) => Self::Address(canonical(SocketAddr::new(*address, port))),
            PeerName::Host(host) => Self::Name {
                host: host.clone(),
                port,
            },
        }
    }

    /// This destination with its address in canonical form.
    fn canonical(self) -> Self {
        match self {
            Self::Address(address) => Self::Address(canonical(address)),
            name @ Self::Name { .. } => name,
        }
    }
}

/// The form `192.0.2.1:853`, `[2001:db8::1]:853` or `dns.lan:853`.
impl fmt::Display for Destination {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Address(address) => write!(out, "{address}"),
            Self::Name { host, port } => write!(out, "{}:{port}", host.as_str()),
        }
    }
}

/// What a request or an entry reaches: the name that TLS and HTTP check, and every destination of
/// it.
///
/// The fields are private, and each constructor goes through [`Target::of_parts`], which takes a
/// first destination. So a target always has one: "every destination matches the bypass list"
/// holds for an empty list, and such a target would go direct. A name destination is the host of
/// the identity, so a suffix entry tests the one name that the target has.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Target {
    identity: PeerName,
    destinations: Vec<Destination>,
}

impl Target {
    /// The target named `identity` at `destinations`, or `None` where there is no destination, or
    /// where a name destination is not the host of the identity.
    #[must_use]
    pub fn new(identity: PeerName, destinations: Vec<Destination>) -> Option<Self> {
        let foreign = destinations.iter().any(|place| match (place, &identity) {
            (Destination::Name { host, .. }, PeerName::Host(name)) => host != name,
            (Destination::Name { .. }, PeerName::Address(_)) => true,
            (Destination::Address(_), _) => false,
        });
        let mut destinations = destinations.into_iter();
        let first = destinations.next()?;
        (!foreign).then(|| Self::of_parts(identity, first, destinations))
    }

    /// The target of one host at `port`, such as the host of a URL: the host is its identity and
    /// its one destination.
    #[must_use]
    pub fn host(peer: PeerName, port: u16) -> Self {
        let destination = Destination::of(&peer, port);
        Self::of_parts(peer, destination, std::iter::empty())
    }

    /// The target of an entry of `forwarders` or of the `to` of a `[[forward]]`.
    ///
    /// A plain or a `tcp://` entry is its address. An encrypted entry is its name, at each of its
    /// addresses. The
    /// connection to each address uses the route of the whole entry, and never selects again for
    /// one address. An encrypted entry of [`Addresses::ByProxy`], which has no address, is its name
    /// at its port.
    #[must_use]
    pub fn forwarder(entry: &Forwarder) -> Self {
        match entry {
            Forwarder::Plain(address) | Forwarder::Tcp(address) => Self::of_parts(
                PeerName::Address(address.ip()),
                Destination::Address(*address),
                std::iter::empty(),
            ),
            Forwarder::Encrypted(entry) => {
                let named = || Destination::of(entry.name(), entry.port());
                match entry.addresses() {
                    Addresses::ByProxy => {
                        Self::of_parts(entry.name().clone(), named(), std::iter::empty())
                    }
                    // A list is never empty, and an empty one would still be its name.
                    Addresses::Listed(_) => {
                        let mut sockets = entry.sockets().map(Destination::Address);
                        let first = sockets.next().unwrap_or_else(named);
                        Self::of_parts(entry.name().clone(), first, sockets)
                    }
                }
            }
        }
    }

    /// The target of an encrypted entry of the named form, `scheme://name[:port][/path]` with no
    /// list of addresses, for a text that [`Forwarder::parse`] refused for no list alone: its name
    /// at its port, the transport's own where it names none. It is the target of the entry that
    /// [`Forwarder::parse_by_proxy`] makes of the same text. The check across the files selects the
    /// route on it before it makes the entry, so an entry whose route is not SOCKS5 keeps the
    /// refusal of no list, whatever else it holds (reviews PS-X-001 and PS-Y-001).
    ///
    /// It reads the scheme, the name and the port alone. The path, and the rules of a port for its
    /// transport, are checked where the entry is made. The refusal of a name or a port that does not
    /// read, and [`ForwarderError::NoAddressList`] for an address where the name goes, which is
    /// written in the parentheses.
    pub fn of_named(text: &str) -> Result<Self, ForwarderError> {
        match named_place(text)? {
            (peer @ PeerName::Host(_), port) => Ok(Self::host(peer, port)),
            (PeerName::Address(_), _) => Err(ForwarderError::NoAddressList),
        }
    }

    /// The one constructor: `first` and then `rest`, each address in its canonical form.
    fn of_parts(
        identity: PeerName,
        first: Destination,
        rest: impl Iterator<Item = Destination>,
    ) -> Self {
        let destinations = std::iter::once(first)
            .chain(rest)
            .map(Destination::canonical)
            .collect();
        Self {
            identity,
            destinations,
        }
    }

    /// The name that TLS and HTTP check.
    #[must_use]
    pub fn identity(&self) -> &PeerName {
        &self.identity
    }

    /// Every destination, in the order of the entry. Never empty.
    #[must_use]
    pub fn destinations(&self) -> &[Destination] {
        &self.destinations
    }

    /// The first name of the target under `onion`: its identity, or the host of a destination.
    fn onion_name(&self) -> Option<&HostName> {
        let identity = match &self.identity {
            PeerName::Host(host) => Some(host),
            PeerName::Address(_) => None,
        };
        let names = self.destinations.iter().filter_map(|place| match place {
            Destination::Name { host, .. } => Some(host),
            Destination::Address(_) => None,
        });
        identity
            .into_iter()
            .chain(names)
            .find(|host| under(host, "onion"))
    }
}

/// How a connection goes: direct, or through the proxy with its user.
///
/// A fact of the revision. It holds no password and no generation of one: the pool adds the
/// generation (`08-outbound-proxy.md`, "The pools keep each route apart").
#[derive(Clone, PartialEq, Eq, Hash)]
pub enum Route {
    /// A connection of this machine to the destination.
    Direct,
    /// A tunnel through the proxy.
    Proxy {
        /// The proxy.
        proxy: Proxy,
        /// The user of `outbound_proxy_user`, where one is set.
        user: Option<String>,
    },
}

/// The proxy, and whether a user is set, never the user. A route travels in the key of a pool and
/// in a refusal, and no output of a connection holds a part of the credential (task 6).
impl fmt::Debug for Route {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Direct => out.write_str("Direct"),
            Self::Proxy { proxy, user } => out
                .debug_struct("Proxy")
                .field("proxy", proxy)
                .field("user", &user.as_ref().map(|_| "set"))
                .finish(),
        }
    }
}

/// One entry of `outbound_proxy_bypass`: a host suffix, or an address or a subnet.
///
/// [`Bypass::parse`] gives each entry its normal form: lower case, no final dot, and the IPv4 form
/// of an IPv4-mapped IPv6 range. [`Routes::new`] brings each entry to that form again, so an entry
/// built by hand matches the same as one that was read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Bypass {
    /// A suffix such as `lan`, which holds the name `lan` and every name under it, by labels.
    Suffix(HostName),
    /// An address or a subnet, which holds an address destination in it. An address is a range of
    /// one.
    Range(IpNet),
}

impl Bypass {
    /// Read one entry, in its normal form.
    ///
    /// An address or a subnet is read as [`IpNet::parse`] reads it, so a subnet with a bit set past
    /// its prefix, such as `10.1.2.3/8`, is refused rather than rounded down. A rounded entry would
    /// send more requests direct than the operator wrote. A suffix is read as [`PeerName::parse`]
    /// reads a host name.
    pub fn parse(text: &str) -> Result<Self, BypassProblem> {
        if text.starts_with('.') {
            return Err(BypassProblem::LeadingDot(text.to_owned()));
        }
        let entry = match (IpNet::parse(text), PeerName::parse(text)) {
            (Some(net), _) => Self::Range(net),
            (None, Some(PeerName::Host(host))) => Self::Suffix(host),
            (None, _) => return Err(BypassProblem::NotAnEntry(text.to_owned())),
        };
        entry.normal()
    }

    /// This entry in its normal form, or the refusal of a suffix under `onion`.
    fn normal(self) -> Result<Self, BypassProblem> {
        match self {
            Self::Suffix(host) if under(&host, "onion") => Err(BypassProblem::UnderOnion(host)),
            Self::Range(net) => Ok(Self::Range(ipv4_form(net))),
            suffix @ Self::Suffix(_) => Ok(suffix),
        }
    }

    /// Whether this entry holds `destination`: a range holds an address in it. A suffix tests the
    /// identity of a target alone, in [`Routes::select`], so it holds no destination. A name is
    /// never tested against a range, because that needs a lookup, and the lookup is the leak that
    /// a proxy is there to stop.
    fn holds(&self, destination: &Destination) -> bool {
        match (self, destination) {
            (Self::Range(net), Destination::Address(address)) => net.contains(address.ip()),
            (Self::Range(_), Destination::Name { .. }) | (Self::Suffix(_), _) => false,
        }
    }
}

/// The normal form, which [`Bypass::parse`] reads back to the same entry.
impl fmt::Display for Bypass {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Suffix(host) => out.write_str(host.as_str()),
            Self::Range(net) => write!(out, "{net}"),
        }
    }
}

/// Why an entry of `outbound_proxy_bypass`, or the list, is refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum BypassProblem {
    /// The entry starts with a dot, so one form means one thing.
    #[error(
        "{0:?} starts with a dot. Write the suffix with no dot, as lan, which holds lan and every \
         name under it"
    )]
    LeadingDot(String),
    /// A suffix under `onion`, which has no direct way.
    #[error("{} is under onion, and a name under onion is reached through Tor alone", .0.as_str())]
    UnderOnion(HostName),
    /// The entry is neither a host suffix, nor an address, nor a subnet.
    #[error(
        "{0:?} is not a host suffix, an address or a subnet. Write a name such as lan, an address \
         such as 192.0.2.1, or a subnet with no bit set past its prefix, such as 10.0.0.0/8"
    )]
    NotAnEntry(String),
    /// Two entries are the same after their normal form.
    #[error(
        "{0} is named twice. Case, a final dot and the IPv6 form of an IPv4 address do not make \
         two entries"
    )]
    NamedTwice(Bypass),
}

/// Why [`Routes::select`] gives no route for a target.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum RouteProblem {
    /// Some destinations of the target go direct and some take the proxy, and its identity does
    /// not match the bypass list. The message gives the way out of its cause: an address of this
    /// machine, an identity that is an address, or a name.
    #[error("{}", split_message(.identity, .direct, .proxied))]
    Split {
        /// The identity of the target.
        identity: PeerName,
        /// A destination that goes direct: one on loopback where the target has one.
        direct: Destination,
        /// A destination that takes the proxy.
        proxied: Destination,
    },
    /// A name under `onion` whose route is direct.
    #[error(
        "{} is a name under onion, which is reached through Tor alone, so it cannot go direct",
        .0.as_str()
    )]
    OnionDirect(HostName),
}

/// The message of [`RouteProblem::Split`], from its cause.
fn split_message(identity: &PeerName, direct: &Destination, proxied: &Destination) -> String {
    let head = format!("{identity} splits between two routes");
    match (on_loopback(direct), identity) {
        (true, _) => format!(
            "{head}: {direct} is on this machine and stays direct, and {proxied} takes the proxy. \
             An address of this machine always stays direct, so remove it from the entry, or put \
             the other addresses in outbound_proxy_bypass"
        ),
        (false, PeerName::Address(_)) => format!(
            "{head}: {direct} goes direct by outbound_proxy_bypass, and {proxied} takes the proxy. \
             One target takes one route, so put all of its addresses in outbound_proxy_bypass, or \
             none of them"
        ),
        (false, PeerName::Host(_)) => format!(
            "{head}: {direct} goes direct by outbound_proxy_bypass, and {proxied} takes the proxy. \
             One target takes one route, so put the name in outbound_proxy_bypass, or all of its \
             addresses, or none of them"
        ),
    }
}

/// The checked proxy settings of a revision: the proxy, the kinds of request that use it, the
/// bypass list and the user.
///
/// The binary hands each caller the routes of the revision, not a route. The caller selects for
/// each connection, on that connection's own target.
#[derive(Clone, PartialEq, Eq, Default)]
pub struct Routes {
    proxy: Option<Proxy>,
    kinds: Vec<RequestKind>,
    bypass: Vec<Bypass>,
    user: Option<String>,
}

/// Every setting, and whether a user is set, never the user, as the `Debug` form of [`Route`].
impl fmt::Debug for Routes {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        out.debug_struct("Routes")
            .field("proxy", &self.proxy)
            .field("kinds", &self.kinds)
            .field("bypass", &self.bypass)
            .field("user", &self.user.as_ref().map(|_| "set"))
            .finish()
    }
}

impl Routes {
    /// Routes with no proxy, so every target goes direct. Names under `onion` are refused.
    #[must_use]
    pub fn direct() -> Self {
        Self::default()
    }

    /// The routes of these settings, or the refusal of an entry that is named twice after its
    /// normal form, or of a suffix under `onion`.
    ///
    /// The checks of a file stay with its reader: the limit of 64 entries, an empty
    /// `outbound_proxy_for` with a proxy, and the bounds of the user for its kind.
    pub fn new(
        proxy: Option<Proxy>,
        kinds: Vec<RequestKind>,
        bypass: Vec<Bypass>,
        user: Option<String>,
    ) -> Result<Self, BypassProblem> {
        let bypass = bypass
            .into_iter()
            .map(Bypass::normal)
            .collect::<Result<Vec<_>, _>>()?;
        for (at, entry) in bypass.iter().enumerate() {
            if bypass[..at].contains(entry) {
                return Err(BypassProblem::NamedTwice(entry.clone()));
            }
        }
        Ok(Self {
            proxy,
            kinds,
            bypass,
            user,
        })
    }

    /// The proxy, where one is set.
    #[must_use]
    pub fn proxy(&self) -> Option<&Proxy> {
        self.proxy.as_ref()
    }

    /// The kinds of request that use the proxy.
    #[must_use]
    pub fn kinds(&self) -> &[RequestKind] {
        &self.kinds
    }

    /// The bypass list, each entry in its normal form, in the order of the file.
    #[must_use]
    pub fn bypass(&self) -> &[Bypass] {
        &self.bypass
    }

    /// The user of the proxy, where one is set.
    #[must_use]
    pub fn user(&self) -> Option<&str> {
        self.user.as_deref()
    }

    /// The one route of a request of `kind` to `target`.
    ///
    /// 1. A kind outside `outbound_proxy_for`, or no proxy, is `Direct`.
    /// 2. An identity that a suffix entry holds is `Direct`, for every destination of the target.
    /// 3. A destination stays direct where it is on this machine, or where an address or a subnet
    ///    entry holds it. On this machine is an address of loopback, the wildcard address, or the
    ///    name `localhost` or a name under it. It is the one exception that no list writes. The
    ///    address of the proxy has no exception, and a suffix entry holds no destination.
    /// 4. Where every destination stays direct, the route is `Direct`. Where none does, it is the
    ///    proxy. Where some do and some do not, the target splits, and it is refused.
    ///
    /// A target with no destination, which no constructor makes, takes the proxy after step 1 and
    /// before any entry is read, so neither step 2 nor step 4 can send it direct.
    /// 5. A name under `onion` whose route is `Direct` is refused (RFC 7686).
    pub fn select(&self, kind: RequestKind, target: &Target) -> Result<Route, RouteProblem> {
        let route = self.route_of(kind, target)?;
        match (&route, target.onion_name()) {
            (Route::Direct, Some(name)) => Err(RouteProblem::OnionDirect(name.clone())),
            _ => Ok(route),
        }
    }

    /// Steps 1 to 4 of [`Routes::select`].
    fn route_of(&self, kind: RequestKind, target: &Target) -> Result<Route, RouteProblem> {
        let Some(proxy) = self.proxy.filter(|_| self.kinds.contains(&kind)) else {
            return Ok(Route::Direct);
        };
        let through = Route::Proxy {
            proxy,
            user: self.user.clone(),
        };
        // No constructor makes a target with no destination. Where one exists all the same, it
        // takes the proxy before any entry is read, so no rule below can send it direct.
        if target.destinations.is_empty() {
            return Ok(through);
        }
        if let PeerName::Host(identity) = &target.identity
            && self.bypass.iter().any(|entry| match entry {
                Bypass::Suffix(suffix) => under(identity, suffix.as_str()),
                Bypass::Range(_) => false,
            })
        {
            return Ok(Route::Direct);
        }
        let stays = |destination: &&Destination| {
            on_loopback(destination) || self.bypass.iter().any(|entry| entry.holds(destination))
        };
        let mut places = target.destinations.iter();
        let direct = places
            .clone()
            .find(|place| on_loopback(place))
            .or_else(|| places.clone().find(stays));
        let proxied = places.find(|place| !stays(place));
        match (direct, proxied) {
            (Some(_), None) => Ok(Route::Direct),
            (None, _) => Ok(through),
            (Some(direct), Some(proxied)) => Err(RouteProblem::Split {
                identity: target.identity.clone(),
                direct: direct.clone(),
                proxied: proxied.clone(),
            }),
        }
    }
}

/// Whether `host` is `suffix` or a name under it, by whole labels: `nas.lan` is under `lan`, and
/// `plan` is not. Both are lower case with no final dot.
pub(crate) fn under(host: &HostName, suffix: &str) -> bool {
    let host = host.as_str();
    host == suffix
        || host
            .strip_suffix(suffix)
            .is_some_and(|head| head.ends_with('.'))
}

/// Whether a destination is on this machine: a loopback address, the wildcard address, which as a
/// destination means this machine, as for [`Proxy::new`], or `localhost` or a name under it.
fn on_loopback(destination: &Destination) -> bool {
    match destination {
        Destination::Address(address) => address.ip().is_loopback() || is_wildcard(*address),
        Destination::Name { host, .. } => under(host, "localhost"),
    }
}

/// `address` with an IPv4-mapped IPv6 address in its IPv4 form. Every other address is kept as it
/// is, with the scope and the flow label of an IPv6 one, so a link-local address keeps its link.
fn canonical(address: SocketAddr) -> SocketAddr {
    match address {
        SocketAddr::V6(six) => match six.ip().to_ipv4_mapped() {
            Some(four) => SocketAddr::new(IpAddr::V4(four), six.port()),
            None => address,
        },
        SocketAddr::V4(_) => address,
    }
}

/// `net` in its IPv4 form where it is a range of IPv4-mapped IPv6 addresses.
///
/// A range whose first address is mapped has a prefix of 96 or more, because [`IpNet`] holds no
/// bit past its prefix, and the 16 bits of `ffff` end at bit 96.
fn ipv4_form(net: IpNet) -> IpNet {
    let IpAddr::V6(six) = net.address() else {
        return net;
    };
    match (six.to_ipv4_mapped(), net.prefix().checked_sub(96)) {
        (Some(four), Some(prefix)) => IpNet::new(IpAddr::V4(four), prefix).unwrap_or(net),
        _ => net,
    }
}

#[cfg(test)]
mod tests;
