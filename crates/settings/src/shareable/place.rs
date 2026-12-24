//! An address and the place of a URL, as they go out.

use std::net::{IpAddr, SocketAddr};

use dns_proto::ip_net::IpNet;

use super::stand_ins::{Kind, StandIn, StandIns};

/// The addresses and the ranges that are the same on every network, so they name none. They go out
/// as they are.
const KNOWN: [&str; 16] = [
    "0.0.0.0",
    "::",
    "127.0.0.1",
    "::1",
    "0.0.0.0/0",
    "::/0",
    "127.0.0.0/8",
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "100.64.0.0/10",
    "169.254.0.0/16",
    "fe80::/10",
    "fc00::/7",
    "2000::/3",
    "64:ff9b::/96",
];

/// What goes out for an address: itself where it is in [`KNOWN`], else its stand-in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Shown {
    Known(&'static str),
    StandIn(StandIn),
}

impl Shown {
    fn of(range: IpNet, stand_ins: &mut StandIns) -> Self {
        KNOWN
            .iter()
            .find(|known| IpNet::parse(known) == Some(range))
            .map_or_else(
                || {
                    let prefix = (!range.is_one_address()).then_some(range.prefix());
                    Self::StandIn(stand_ins.address(range.address(), prefix))
                },
                |known| Self::Known(known),
            )
    }
}

impl std::fmt::Display for Shown {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Known(text) => formatter.write_str(text),
            Self::StandIn(stand_in) => stand_in.fmt(formatter),
        }
    }
}

/// An address or a range of a list, such as `private4-1:53@device-1`, `private4-2/24` or
/// `!private4-3`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SharedAddress {
    /// The entry starts with `!`, so it takes its range out of a wider one.
    denied: bool,
    shown: Shown,
    /// The prefix length of a range that has a stand-in.
    prefix: Option<u8>,
    port: Option<u16>,
    device: Option<StandIn>,
}

impl SharedAddress {
    /// The entry `text` of a list, or `None` where it is no address.
    pub(super) fn of(text: &str, stand_ins: &mut StandIns) -> Option<Self> {
        let (denied, rest) = match text.strip_prefix('!') {
            Some(rest) => (true, rest),
            None => (false, text),
        };
        let (rest, device) = match rest.split_once('@') {
            Some((rest, device)) => (rest, Some(device)),
            None => (rest, None),
        };
        let (range, port) = range_of(rest)?;
        let shown = Shown::of(range, stand_ins);
        let prefix = match shown {
            Shown::StandIn(_) if !range.is_one_address() => Some(range.prefix()),
            _ => None,
        };
        Some(Self {
            denied,
            shown,
            prefix,
            port,
            device: device.map(|device| stand_ins.name(Kind::Device, device)),
        })
    }
}

/// The range of `text` and its port: an address, a range, or an address with a port.
fn range_of(text: &str) -> Option<(IpNet, Option<u16>)> {
    if let Some(range) = IpNet::parse(text) {
        return Some((range, None));
    }
    let address: SocketAddr = text.parse().ok()?;
    Some((one(address.ip())?, Some(address.port())))
}

fn one(address: IpAddr) -> Option<IpNet> {
    IpNet::new(address, if address.is_ipv4() { 32 } else { 128 })
}

impl std::fmt::Display for SharedAddress {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.denied {
            formatter.write_str("!")?;
        }
        match (self.shown, self.port) {
            (Shown::Known(text), Some(port)) if text.contains(':') => {
                write!(formatter, "[{text}]:{port}")?;
            }
            (shown, Some(port)) => write!(formatter, "{shown}:{port}")?,
            (shown, None) => shown.fmt(formatter)?,
        }
        if let Some(prefix) = self.prefix {
            write!(formatter, "/{prefix}")?;
        }
        if let Some(device) = self.device {
            write!(formatter, "@{device}")?;
        }
        Ok(())
    }
}

/// The schemes of the settings that hold a URL.
const SCHEMES: [&str; 7] = ["tcp", "tls", "https", "quic", "h3", "http", "socks5"];

/// The place of a URL, such as `tls://host-1:853 (public4-1)`: its scheme, its host and its port,
/// and the addresses that a forwarder names after it. A user, a password, a path and a query can
/// each hold a secret or an account, so none of them goes out.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SharedPlace {
    scheme: &'static str,
    host: Host,
    port: Option<u16>,
    addresses: Vec<SharedAddress>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Host {
    Name(StandIn),
    Address(Shown),
}

impl SharedPlace {
    /// The place of `text`, or `None` where it has no scheme.
    pub(super) fn of(text: &str, stand_ins: &mut StandIns) -> Option<Self> {
        let (scheme, rest) = text.split_once("://")?;
        // The user can hold a space or a `(`, so it goes before the list of addresses is cut off.
        let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
        let place = authority
            .rsplit_once('@')
            .map_or(authority, |(_, place)| place);
        let place = place
            .split(|c: char| c.is_whitespace() || c == '(')
            .next()
            .unwrap_or_default();
        let (host, port) = host_of(place, stand_ins);
        Some(Self {
            scheme: SCHEMES
                .into_iter()
                .find(|known| *known == scheme)
                .unwrap_or("other"),
            host,
            port,
            addresses: listed(rest)
                .iter()
                .filter_map(|address| SharedAddress::of(address, stand_ins))
                .collect(),
        })
    }
}

/// The addresses in the last parentheses of an entry, or none where they hold anything else, as the
/// end of a path can.
fn listed(rest: &str) -> Vec<&str> {
    let inside = rest
        .strip_suffix(')')
        .and_then(|rest| rest.rsplit_once('('))
        .map_or("", |(_, inside)| inside);
    let entries: Vec<&str> = inside.split(',').map(str::trim).collect();
    match entries.iter().all(|entry| entry.parse::<IpAddr>().is_ok()) {
        true => entries,
        false => Vec::new(),
    }
}

/// The host and the port of the authority `place`.
fn host_of(place: &str, stand_ins: &mut StandIns) -> (Host, Option<u16>) {
    let bare = place
        .strip_prefix('[')
        .and_then(|rest| rest.strip_suffix(']'))
        .unwrap_or(place);
    if let Some((range, port)) = range_of(bare) {
        return (Host::Address(Shown::of(range, stand_ins)), port);
    }
    let (name, port) = match place.rsplit_once(':') {
        Some((name, port)) => (name, port.parse().ok()),
        None => (place, None),
    };
    (Host::Name(stand_ins.name(Kind::Host, name)), port)
}

impl std::fmt::Display for SharedPlace {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "{}://", self.scheme)?;
        match self.host {
            Host::Name(name) => name.fmt(formatter)?,
            Host::Address(Shown::Known(text)) if text.contains(':') => {
                write!(formatter, "[{text}]")?;
            }
            Host::Address(shown) => shown.fmt(formatter)?,
        }
        if let Some(port) = self.port {
            write!(formatter, ":{port}")?;
        }
        for (at, address) in self.addresses.iter().enumerate() {
            formatter.write_str(if at == 0 { " (" } else { ", " })?;
            address.fmt(formatter)?;
        }
        if !self.addresses.is_empty() {
            formatter.write_str(")")?;
        }
        Ok(())
    }
}
