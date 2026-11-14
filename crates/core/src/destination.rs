//! Which addresses this server sends a query to on its own initiative.
//!
//! The rule itself, [`sendable`], lives in `dns-proto` beside `IpNet`, because the recursive walk,
//! the configuration reader and the static stubs of `zone` hold the same rule, and `zone` depends
//! on `dns-proto` alone (ADR-073). A second copy of the list is how two of them come to disagree,
//! and then a hint the reader took is one the walk never asks. This module names it for the
//! crates that read `core`, and adds the rule of an address that routes on the internet. See
//! `docs/05-recursive-resolver/01-iterative-resolution.md`.
//!
//! It also holds the rule of a target of the DNS client, [`client_allowed`], which `resolver` and
//! the binary run before each attempt, and the reader of an IPv4 address inside a NAT64 address,
//! [`embedded_ipv4`], which [`crate::Rebinding`] reads too (`11-console-parity/03-dns-client.md`,
//! ADR-338).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use dns_proto::IpNet;
use dns_proto::ip_net::embeds_ipv4_address;

use crate::Transport;

/// Whether `address` is a host somewhere on a network, which is what a query can go to. The rule
/// lives in `dns-proto`, so `zone` holds a static stub to it too (ADR-073).
pub use dns_proto::ip_net::sendable;

/// Whether `address` routes on the internet, which is what an EDNS Client Subnet option can
/// carry (RFC 7871 sections 10 and 11.3).
///
/// An authoritative server can ignore an address that does not route and answer from the
/// resolver's own address instead, so sending one tells a stranger about the inside of a network
/// and changes nothing. Refused: every range [`sendable`] refuses, every entry of the IANA
/// special-purpose registries that is not globally reachable ([`NOT_GLOBAL_V4`],
/// [`NOT_GLOBAL_V6`]) outside the entries inside them that are ([`GLOBAL_V4`], [`GLOBAL_V6`]), and
/// the deprecated site-local prefix `fec0::/10` (RFC 3879). Only the client subnet option reads it:
/// the check of `ecs_network` and the option a query of the walk carries
/// (`11-console-parity/05-resolver-and-forwarders.md`, reviews EN-C-001 and EN-C2-001).
pub fn routes_publicly(address: IpAddr) -> bool {
    if !sendable(address) {
        return false;
    }
    match address.to_canonical() {
        IpAddr::V4(four) => {
            let bits = four.to_bits();
            let listed = |blocks: &[(Ipv4Addr, u8)]| {
                blocks
                    .iter()
                    .any(|(net, len)| bits & mask_v4(*len) == net.to_bits())
            };
            !listed(NOT_GLOBAL_V4) || listed(GLOBAL_V4)
        }
        IpAddr::V6(six) => {
            let bits = six.to_bits();
            let listed = |blocks: &[(Ipv6Addr, u8)]| {
                blocks
                    .iter()
                    .any(|(net, len)| bits & mask_v6(*len) == net.to_bits())
            };
            !listed(NOT_GLOBAL_V6) || listed(GLOBAL_V6)
        }
    }
}

/// The entries of the IANA IPv4 Special-Purpose Address Registry, as updated on 2025-10-09, whose
/// Globally Reachable is False. `0.0.0.0/32`, `127.0.0.0/8`, `169.254.0.0/16` and
/// `255.255.255.255/32` are refused by [`sendable`] as well. The deprecated `192.88.99.0/24` has no
/// value, so only its `192.88.99.2/32` is here.
const NOT_GLOBAL_V4: &[(Ipv4Addr, u8)] = &[
    (Ipv4Addr::new(0, 0, 0, 0), 8),
    (Ipv4Addr::new(10, 0, 0, 0), 8),
    (Ipv4Addr::new(100, 64, 0, 0), 10),
    (Ipv4Addr::new(127, 0, 0, 0), 8),
    (Ipv4Addr::new(169, 254, 0, 0), 16),
    (Ipv4Addr::new(172, 16, 0, 0), 12),
    (Ipv4Addr::new(192, 0, 0, 0), 24),
    (Ipv4Addr::new(192, 0, 2, 0), 24),
    (Ipv4Addr::new(192, 88, 99, 2), 32),
    (Ipv4Addr::new(192, 168, 0, 0), 16),
    (Ipv4Addr::new(198, 18, 0, 0), 15),
    (Ipv4Addr::new(198, 51, 100, 0), 24),
    (Ipv4Addr::new(203, 0, 113, 0), 24),
    (Ipv4Addr::new(240, 0, 0, 0), 4),
    (Ipv4Addr::new(255, 255, 255, 255), 32),
];

/// The entries of that registry inside one of [`NOT_GLOBAL_V4`] whose Globally Reachable is True:
/// the anycast addresses of PCP and TURN in `192.0.0.0/24`.
const GLOBAL_V4: &[(Ipv4Addr, u8)] = &[
    (Ipv4Addr::new(192, 0, 0, 9), 32),
    (Ipv4Addr::new(192, 0, 0, 10), 32),
];

/// The entries of the IANA IPv6 Special-Purpose Address Registry, as updated on 2025-10-09, whose
/// Globally Reachable is False, and `fec0::/10`, which RFC 3879 deprecated. `::ffff:0:0/96` is
/// read as its IPv4 address before this list, and `::/128`, `::1/128` and `fe80::/10` are refused
/// by [`sendable`] as well.
const NOT_GLOBAL_V6: &[(Ipv6Addr, u8)] = &[
    (Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 0), 128),
    (Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 1), 128),
    (Ipv6Addr::new(0x64, 0xff9b, 1, 0, 0, 0, 0, 0), 48),
    (Ipv6Addr::new(0x100, 0, 0, 0, 0, 0, 0, 0), 64),
    (Ipv6Addr::new(0x100, 0, 0, 1, 0, 0, 0, 0), 64),
    (Ipv6Addr::new(0x2001, 0, 0, 0, 0, 0, 0, 0), 23),
    (Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0), 32),
    (Ipv6Addr::new(0x3fff, 0, 0, 0, 0, 0, 0, 0), 20),
    (Ipv6Addr::new(0x5f00, 0, 0, 0, 0, 0, 0, 0), 16),
    (Ipv6Addr::new(0xfc00, 0, 0, 0, 0, 0, 0, 0), 7),
    (Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0), 10),
    (Ipv6Addr::new(0xfec0, 0, 0, 0, 0, 0, 0, 0), 10),
];

/// The entries of that registry inside `2001::/23` whose Globally Reachable is True, and Teredo
/// (`2001::/32`), whose value is N/A because its addresses are global (RFC 4380 section 5).
/// `2001:10::/28` was deprecated and has no value, so it stays inside the refused `/23`.
const GLOBAL_V6: &[(Ipv6Addr, u8)] = &[
    (Ipv6Addr::new(0x2001, 0, 0, 0, 0, 0, 0, 0), 32),
    (Ipv6Addr::new(0x2001, 1, 0, 0, 0, 0, 0, 1), 128),
    (Ipv6Addr::new(0x2001, 1, 0, 0, 0, 0, 0, 2), 128),
    (Ipv6Addr::new(0x2001, 1, 0, 0, 0, 0, 0, 3), 128),
    (Ipv6Addr::new(0x2001, 3, 0, 0, 0, 0, 0, 0), 32),
    (Ipv6Addr::new(0x2001, 4, 0x112, 0, 0, 0, 0, 0), 48),
    (Ipv6Addr::new(0x2001, 0x20, 0, 0, 0, 0, 0, 0), 28),
    (Ipv6Addr::new(0x2001, 0x30, 0, 0, 0, 0, 0, 0), 28),
];

/// The mask of the first `len` bits of an IPv4 address.
fn mask_v4(len: u8) -> u32 {
    u32::MAX
        .checked_shl(32 - u32::from(len.min(32)))
        .unwrap_or(0)
}

/// The mask of the first `len` bits of an IPv6 address.
fn mask_v6(len: u8) -> u128 {
    u128::MAX
        .checked_shl(128 - u32::from(len.min(128)))
        .unwrap_or(0)
}

/// The IPv4 address that a NAT64 address carries, where `prefix` bits of `address` are the prefix
/// of the translator (RFC 6052 section 2.2).
///
/// A translator puts the four octets of an IPv4 address inside a prefix, and the section says where
/// they go for each of the six prefix lengths it allows: 32, 40, 48, 56, 64 and 96. Bits 64 to 71
/// are the octet that the section reserves, so the octets skip it. That octet is read for no
/// length: an address that fills it carries the same IPv4 address as one that leaves it clear.
///
/// Another length answers `None`, so a prefix that walked past the configuration reads no octet in
/// the wrong place. The caller says what `None` means for its rule.
#[must_use]
pub fn embedded_ipv4(address: Ipv6Addr, prefix: u8) -> Option<Ipv4Addr> {
    let octet = address.octets();
    let four = match prefix {
        32 => [octet[4], octet[5], octet[6], octet[7]],
        40 => [octet[5], octet[6], octet[7], octet[9]],
        48 => [octet[6], octet[7], octet[9], octet[10]],
        56 => [octet[7], octet[9], octet[10], octet[11]],
        64 => [octet[9], octet[10], octet[11], octet[12]],
        96 => [octet[12], octet[13], octet[14], octet[15]],
        _ => return None,
    };
    Some(Ipv4Addr::from(four))
}

/// Whether this address is in the well-known NAT64 prefix, `64:ff9b::/96` (RFC 6052 section 2.1).
///
/// Written out rather than parsed, because a prefix that every reader reads should not depend on a
/// string being read back correctly.
pub(crate) fn is_well_known_nat64(address: Ipv6Addr) -> bool {
    let parts = address.segments();
    parts[0] == 0x0064 && parts[1] == 0xff9b && parts[2..6] == [0, 0, 0, 0]
}

/// Whether this address is in the local-use NAT64 prefix, `64:ff9b:1::/48` (RFC 8215).
fn is_local_use_nat64(address: Ipv6Addr) -> bool {
    let parts = address.segments();
    parts[0] == 0x0064 && parts[1] == 0xff9b && parts[2] == 0x0001
}

/// The prefix lengths of RFC 6052 that fit inside the local-use prefix `64:ff9b:1::/48`.
///
/// The lengths 32 and 40 are left out. They put the `1` of the prefix into the IPv4 address, so
/// they read `0.1.x.x` for every address (Zeus decision 280, review DC-C-001).
const LOCAL_USE_LAYOUTS: [u8; 4] = [48, 56, 64, 96];

/// One DNS listener that this server holds bound now: its address and port, and its transport.
///
/// The binary publishes the list after each bind and each close, and the rule of the target of the
/// DNS client reads it (`11-console-parity/03-dns-client.md`, review DC-C-002). A listener of the
/// wildcard address counts as loopback: `0.0.0.0` as `127.0.0.1`, and `::` as `::1`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DnsListener {
    /// The address and the port the listener is bound to.
    pub address: SocketAddr,
    /// The transport it answers.
    pub transport: Transport,
}

impl DnsListener {
    /// Whether this listener answers `transport` at `address` and `port`. `address` is canonical.
    fn answers(&self, address: IpAddr, port: u16, transport: Transport) -> bool {
        let bound = match self.address.ip().to_canonical() {
            IpAddr::V4(four) if four.is_unspecified() => IpAddr::V4(Ipv4Addr::LOCALHOST),
            IpAddr::V6(six) if six.is_unspecified() => IpAddr::V6(Ipv6Addr::LOCALHOST),
            bound => bound,
        };
        self.transport == transport && self.address.port() == port && bound == address
    }
}

/// What an address is, where [`sendable`] refuses it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Unsendable {
    /// `0.0.0.0` or `::`, which is no host.
    Unspecified,
    /// The rest of `0.0.0.0/8`, which is "this network" (RFC 6890 section 2.2.2).
    ThisNetwork,
    /// `127.0.0.0/8` or `::1`, which is this machine.
    Loopback,
    /// `169.254.0.0/16` or `fe80::/10`, which needs an interface, and holds the metadata service of
    /// most clouds at `169.254.169.254`.
    LinkLocal,
    /// `224.0.0.0/4` or `ff00::/8`.
    Multicast,
    /// `255.255.255.255`.
    Broadcast,
    /// An address that [`sendable`] refuses and that none of the others names. It cannot arise
    /// while the two lists agree, and a test holds them to it. It is here so that a range added to
    /// [`sendable`] is refused, under this name, before this list learns it.
    NotAHost,
}

impl Unsendable {
    /// What `address` is, or `None` where [`sendable`] takes it. The verdict is the one of
    /// [`sendable`], so the rule of the DNS client and the rule of the walk never differ. This only
    /// names it.
    #[must_use]
    pub fn of(address: IpAddr) -> Option<Self> {
        if sendable(address) {
            return None;
        }
        let named = match address.to_canonical() {
            IpAddr::V4(four) => {
                if four.is_unspecified() {
                    Self::Unspecified
                } else if four.octets()[0] == 0 {
                    Self::ThisNetwork
                } else if four.is_loopback() {
                    Self::Loopback
                } else if four.is_link_local() {
                    Self::LinkLocal
                } else if four.is_multicast() {
                    Self::Multicast
                } else if four.is_broadcast() {
                    Self::Broadcast
                } else {
                    Self::NotAHost
                }
            }
            IpAddr::V6(six) => {
                if six.is_unspecified() {
                    Self::Unspecified
                } else if six.is_loopback() {
                    Self::Loopback
                } else if six.is_unicast_link_local() {
                    Self::LinkLocal
                } else if six.is_multicast() {
                    Self::Multicast
                } else {
                    Self::NotAHost
                }
            }
        };
        Some(named)
    }

    /// The name of this kind of address in a refusal and a log line. A fixed string rather than
    /// `Debug`, for the reason [`Transport::label`] gives.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Unspecified => "unspecified",
            Self::ThisNetwork => "this-network",
            Self::Loopback => "loopback",
            Self::LinkLocal => "link-local",
            Self::Multicast => "multicast",
            Self::Broadcast => "broadcast",
            Self::NotAHost => "not-a-host",
        }
    }
}

impl std::fmt::Display for Unsendable {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Unspecified => "is the unspecified address, which is no host",
            Self::ThisNetwork => "is in 0.0.0.0/8, which means this network and is no host",
            Self::Loopback => "is loopback, which is this machine",
            Self::LinkLocal => {
                "is link-local, which needs an interface to mean anything, and holds the \
                 metadata service of most clouds"
            }
            Self::Multicast => "is multicast, which is a group and no host",
            Self::Broadcast => "is the broadcast address, which is every host of the link",
            Self::NotAHost => "is no host that a query can go to",
        })
    }
}

/// A form of IPv6 address that holds an IPv4 address, which a network can translate to it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Translation {
    /// The well-known NAT64 prefix `64:ff9b::/96` (RFC 6052 section 2.1).
    WellKnown,
    /// A prefix of `rebind_nat64`, read at its own length.
    Configured(IpNet),
    /// The local-use prefix `64:ff9b:1::/48` (RFC 8215), read as a prefix of this length.
    LocalUse(u8),
    /// The translated form `::ffff:0:a.b.c.d` (RFC 2765 section 2.1).
    Translated,
    /// The compatible form `::a.b.c.d` (RFC 4291 section 2.5.5.1), apart from `::` and `::1`.
    Compatible,
    /// 6to4, `2002::/16`, with the IPv4 address in bits 16 to 47 (RFC 3056 section 2).
    SixToFour,
}

impl std::fmt::Display for Translation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::WellKnown => f.write_str("the well-known NAT64 prefix 64:ff9b::/96"),
            Self::Configured(prefix) => write!(f, "the NAT64 prefix {prefix} of rebind_nat64"),
            Self::LocalUse(length) => {
                write!(
                    f,
                    "the local-use NAT64 prefix 64:ff9b:1::/48, read as a /{length}"
                )
            }
            Self::Translated => f.write_str("the translated form ::ffff:0:a.b.c.d"),
            Self::Compatible => f.write_str("the compatible form ::a.b.c.d"),
            Self::SixToFour => f.write_str("the 6to4 prefix 2002::/16"),
        }
    }
}

/// Why the rule of the target of the DNS client refuses an address. Its message follows the
/// address, as in `169.254.169.254 is link-local, ...`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    /// [`sendable`] refuses the address itself.
    Address(Unsendable),
    /// A form of translation holds an IPv4 address that [`sendable`] refuses.
    Carried {
        /// The form that holds it.
        form: Translation,
        /// The IPv4 address it holds.
        carried: Ipv4Addr,
        /// What that IPv4 address is.
        why: Unsendable,
    },
    /// A prefix of `rebind_nat64` holds the address, and RFC 6052 does not allow its length, so the
    /// IPv4 address inside cannot be read. The rule refuses every address of such a prefix, so it
    /// fails closed (Zeus decision 378, review CT-A-009).
    UnreadablePrefix(IpNet),
}

impl Refusal {
    /// What the refused address is, or what the IPv4 address inside it is: the name of the rule
    /// that refuses it, as [`Unsendable::label`] writes it. An address inside a prefix that cannot
    /// be read is `unreadable-nat64-prefix`.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Address(why) | Self::Carried { why, .. } => why.label(),
            Self::UnreadablePrefix(_) => "unreadable-nat64-prefix",
        }
    }
}

impl std::fmt::Display for Refusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Address(Unsendable::Loopback) => write!(
                f,
                "{}. Only a DNS listener of this server there, for the transport of the attempt, \
                 is taken",
                Unsendable::Loopback
            ),
            Self::Address(why) => write!(f, "{why}"),
            Self::Carried { form, carried, why } => write!(
                f,
                "carries {carried} in {form}, which a network translates to it, and {carried} {why}"
            ),
            Self::UnreadablePrefix(prefix) => write!(
                f,
                "is inside the NAT64 prefix {prefix} of rebind_nat64, whose length RFC 6052 does \
                 not allow, so the IPv4 address that it carries cannot be read"
            ),
        }
    }
}

/// Whether the DNS client may send an attempt over `transport` to `address` at `port`
/// (`11-console-parity/03-dns-client.md`, "The rule of the target", ADR-338).
///
/// The five steps:
///
/// 1. The address is read in its canonical form, so `::ffff:a.b.c.d` is the IPv4 address.
/// 2. Each form of translation that holds an IPv4 address gives it, and that address must pass
///    [`sendable`]. The forms are the well-known NAT64 prefix, each prefix of `nat64` (the
///    `rebind_nat64` of the snapshot that runs) at its own length, the local-use prefix of RFC
///    8215 at the four lengths that fit in it, the translated form, the compatible form and 6to4.
///    Where a prefix of `nat64` of a length of RFC 6052 holds a local-use address, that prefix
///    decides its layout, and the four lengths are not read.
/// 3. The address itself must pass [`sendable`]. A private address passes.
/// 4. A loopback address passes where `listeners` holds a DNS listener of this server bound there,
///    at `port`, for `transport`. No other address that the rule refuses passes for a listener.
/// 5. The caller asks for each attempt, with the transport of that attempt.
///
/// A prefix of `nat64` whose length RFC 6052 does not allow cannot be read, so every address inside
/// it is refused, and the rule fails closed. The configuration refuses such a prefix, so only a
/// value that walked past it meets this.
pub fn client_allowed(
    address: IpAddr,
    port: u16,
    transport: Transport,
    listeners: &[DnsListener],
    nat64: &[IpNet],
) -> Result<(), Refusal> {
    let address = address.to_canonical();
    if let IpAddr::V6(six) = address {
        if let Some(prefix) = nat64.iter().find(|prefix| {
            prefix.contains(address) && embedded_ipv4(six, prefix.prefix()).is_none()
        }) {
            return Err(Refusal::UnreadablePrefix(*prefix));
        }
        for (form, carried) in carried_ipv4(six, nat64) {
            if let Some(why) = Unsendable::of(IpAddr::V4(carried)) {
                return Err(Refusal::Carried { form, carried, why });
            }
        }
    }
    match Unsendable::of(address) {
        None => Ok(()),
        Some(Unsendable::Loopback)
            if listeners
                .iter()
                .any(|listener| listener.answers(address, port, transport)) =>
        {
            Ok(())
        }
        Some(why) => Err(Refusal::Address(why)),
    }
}

/// Each form of translation that holds an IPv4 address in `address`, with that address. One address
/// can be in more than one form, and each one is given.
fn carried_ipv4(address: Ipv6Addr, nat64: &[IpNet]) -> Vec<(Translation, Ipv4Addr)> {
    let mut carried = Vec::new();
    let six = IpAddr::V6(address);
    if is_well_known_nat64(address)
        && let Some(four) = embedded_ipv4(address, 96)
    {
        carried.push((Translation::WellKnown, four));
    }
    let mut layout_named = false;
    for prefix in nat64.iter().filter(|prefix| prefix.contains(six)) {
        if let Some(four) = embedded_ipv4(address, prefix.prefix()) {
            layout_named = true;
            carried.push((Translation::Configured(*prefix), four));
        }
    }
    if is_local_use_nat64(address) && !layout_named {
        for length in LOCAL_USE_LAYOUTS {
            if let Some(four) = embedded_ipv4(address, length) {
                carried.push((Translation::LocalUse(length), four));
            }
        }
    }
    let parts = address.segments();
    let octet = address.octets();
    let last = Ipv4Addr::from([octet[12], octet[13], octet[14], octet[15]]);
    if parts[..4] == [0, 0, 0, 0] && parts[4] == 0xffff && parts[5] == 0 {
        carried.push((Translation::Translated, last));
    }
    // The mapped form is the IPv4 address already, by step 1, so this is the compatible form.
    if address.to_ipv4_mapped().is_none() && embeds_ipv4_address(six) {
        carried.push((Translation::Compatible, last));
    }
    if parts[0] == 0x2002 {
        carried.push((
            Translation::SixToFour,
            Ipv4Addr::from([octet[2], octet[3], octet[4], octet[5]]),
        ));
    }
    carried
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn only_an_address_on_the_internet_routes_publicly() {
        // The first and the last address of each entry of the IANA special-purpose registries
        // (2025-10-09) that is not globally reachable, and of fec0::/10.
        for inside in [
            "0.0.0.0",
            "0.255.255.255",
            "10.0.0.0",
            "10.255.255.255",
            "100.64.0.0",
            "100.127.255.255",
            "127.0.0.1",
            "169.254.0.0",
            "169.254.255.255",
            "172.16.0.0",
            "172.31.255.255",
            "192.0.0.0",
            "192.0.0.8",
            "192.0.0.170",
            "192.0.0.255",
            "192.0.2.0",
            "192.0.2.255",
            "192.88.99.2",
            "192.168.0.0",
            "192.168.255.255",
            "198.18.0.0",
            "198.19.255.255",
            "198.51.100.0",
            "198.51.100.255",
            "203.0.113.0",
            "203.0.113.255",
            "240.0.0.0",
            "255.255.255.254",
            "255.255.255.255",
            "::",
            "::1",
            "::ffff:10.0.0.1",
            "64:ff9b:1::",
            "64:ff9b:1:ffff:ffff:ffff:ffff:ffff",
            "100::",
            "100::ffff:ffff:ffff:ffff",
            "100:0:0:1::",
            "100:0:0:1:ffff:ffff:ffff:ffff",
            "2001:1::",
            "2001:1::4",
            "2001:2::",
            "2001:2:0:ffff:ffff:ffff:ffff:ffff",
            "2001:2:1::1",
            "2001:4::1",
            "2001:4:113::1",
            "2001:10::1",
            "2001:40::1",
            "2001:1ff:ffff:ffff:ffff:ffff:ffff:ffff",
            "2001:db8::",
            "2001:db8:ffff:ffff:ffff:ffff:ffff:ffff",
            "3fff::",
            "3fff:fff:ffff:ffff:ffff:ffff:ffff:ffff",
            "5f00::",
            "5f00:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
            "fc00::",
            "fdff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
            "fe80::1",
            "fec0::",
            "feff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
        ] {
            assert!(!routes_publicly(inside.parse().unwrap()), "{inside}");
        }
        // The entries inside those that are globally reachable, Teredo, the neighbours of each
        // refused entry, and the well-known NAT64 prefix.
        for outside in [
            "93.184.216.34",
            "8.8.8.8",
            "1.0.0.0",
            "9.255.255.255",
            "11.0.0.0",
            "100.63.255.255",
            "100.128.0.0",
            "172.15.255.255",
            "172.32.0.0",
            "192.0.0.9",
            "192.0.0.10",
            "192.0.1.0",
            "192.88.99.1",
            "192.88.99.3",
            "192.167.255.255",
            "192.169.0.0",
            "198.17.255.255",
            "198.20.0.0",
            "223.255.255.255",
            "2606:4700::1111",
            "64:ff9b::808:808",
            "64:ff9b:2::1",
            "100:0:0:2::",
            "ff::1",
            "2000:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
            "2001::1",
            "2001:0:ffff:ffff:ffff:ffff:ffff:ffff",
            "2001:1::1",
            "2001:1::2",
            "2001:1::3",
            "2001:3::",
            "2001:3:ffff:ffff:ffff:ffff:ffff:ffff",
            "2001:4:112::",
            "2001:4:112:ffff:ffff:ffff:ffff:ffff",
            "2001:20::",
            "2001:2f:ffff:ffff:ffff:ffff:ffff:ffff",
            "2001:30::",
            "2001:3f:ffff:ffff:ffff:ffff:ffff:ffff",
            "2001:200::",
            "2001:db7:ffff:ffff:ffff:ffff:ffff:ffff",
            "2001:db9::",
            "2002::1",
            "3ffe:ffff::1",
            "3fff:1000::",
            "5eff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
            "5f01::",
            "fbff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
            "fe7f::1",
        ] {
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

    fn v6(text: &str) -> Ipv6Addr {
        text.parse().unwrap()
    }

    fn net(text: &str) -> IpNet {
        IpNet::parse(text).unwrap()
    }

    fn listener(address: &str, transport: Transport) -> DnsListener {
        DnsListener {
            address: address.parse().unwrap(),
            transport,
        }
    }

    /// The rule with no listener and no prefix of `rebind_nat64`, over UDP at port 53.
    fn allowed(address: &str) -> Result<(), Refusal> {
        client_allowed(address.parse().unwrap(), 53, Transport::Udp, &[], &[])
    }

    fn carried(form: Translation, carried: &str, why: Unsendable) -> Result<(), Refusal> {
        Err(Refusal::Carried {
            form,
            carried: carried.parse().unwrap(),
            why,
        })
    }

    /// The examples of RFC 6052 section 2.4: `192.0.2.33` inside each prefix length.
    #[test]
    fn the_ipv4_address_is_read_at_each_length_of_rfc_6052() {
        let examples = [
            ("2001:db8:c000:221::", 32),
            ("2001:db8:1c0:2:21::", 40),
            ("2001:db8:122:c000:2:2100::", 48),
            ("2001:db8:122:3c0:0:221::", 56),
            ("2001:db8:122:344:c0:2:2100::", 64),
            ("2001:db8:122:344::192.0.2.33", 96),
        ];
        for (address, length) in examples {
            assert_eq!(
                embedded_ipv4(v6(address), length),
                Some(Ipv4Addr::new(192, 0, 2, 33)),
                "{address} at /{length}"
            );
        }
        // The reserved octet, bits 64 to 71, is skipped: filled, it changes nothing.
        assert_eq!(
            embedded_ipv4(v6("2001:db8:122:c000:ff02:2100::"), 48),
            Some(Ipv4Addr::new(192, 0, 2, 33))
        );
        for length in [0, 33, 80, 95, 97, 128] {
            assert_eq!(
                embedded_ipv4(v6("2001:db8:122:344::192.0.2.33"), length),
                None
            );
        }
    }

    /// Each kind of address that `sendable` refuses, named, and a private and a public address
    /// taken.
    #[test]
    fn each_address_that_sendable_refuses_is_refused_with_its_rule() {
        let refused = [
            ("0.0.0.0", Unsendable::Unspecified),
            ("::", Unsendable::Unspecified),
            ("0.1.2.3", Unsendable::ThisNetwork),
            ("127.0.0.1", Unsendable::Loopback),
            ("127.0.0.53", Unsendable::Loopback),
            ("::1", Unsendable::Loopback),
            ("::ffff:127.0.0.1", Unsendable::Loopback),
            ("169.254.169.254", Unsendable::LinkLocal),
            ("fe80::1", Unsendable::LinkLocal),
            ("224.0.0.1", Unsendable::Multicast),
            ("ff02::fb", Unsendable::Multicast),
            ("255.255.255.255", Unsendable::Broadcast),
        ];
        for (address, why) in refused {
            assert_eq!(allowed(address), Err(Refusal::Address(why)), "{address}");
        }
        for address in [
            "192.168.1.1",
            "10.0.0.53",
            "172.16.0.1",
            "100.100.100.200",
            "fd00:ec2::254",
            "8.8.8.8",
            "2001:4860:4860::8888",
            "::ffff:192.168.1.1",
        ] {
            assert_eq!(allowed(address), Ok(()), "{address}");
        }
    }

    /// Each form of translation, with an allowed and a refused IPv4 address inside.
    #[test]
    fn the_ipv4_address_inside_each_form_of_translation_meets_the_rule() {
        let six_four = [net("2001:db8:122:344::/64")];
        let with = |address: &str| {
            client_allowed(address.parse().unwrap(), 53, Transport::Udp, &[], &six_four)
        };
        // The well-known prefix.
        assert_eq!(allowed("64:ff9b::808:808"), Ok(()));
        assert_eq!(
            allowed("64:ff9b::a9fe:a9fe"),
            carried(
                Translation::WellKnown,
                "169.254.169.254",
                Unsendable::LinkLocal
            )
        );
        // A /64 prefix of `rebind_nat64`: 192.0.2.33 and 169.254.169.254 in the layout of 64.
        assert_eq!(with("2001:db8:122:344:c0:2:2100::"), Ok(()));
        assert_eq!(
            with("2001:db8:122:344:a9:fea9:fe00:0"),
            carried(
                Translation::Configured(six_four[0]),
                "169.254.169.254",
                Unsendable::LinkLocal
            )
        );
        // The control: without the prefix, the same address is a global IPv6 address.
        assert_eq!(allowed("2001:db8:122:344:a9:fea9:fe00:0"), Ok(()));
        // The translated form.
        assert_eq!(allowed("::ffff:0:808:808"), Ok(()));
        assert_eq!(
            allowed("::ffff:0:7f00:1"),
            carried(Translation::Translated, "127.0.0.1", Unsendable::Loopback)
        );
        // The compatible form.
        assert_eq!(allowed("::808:808"), Ok(()));
        assert_eq!(
            allowed("::a9fe:a9fe"),
            carried(
                Translation::Compatible,
                "169.254.169.254",
                Unsendable::LinkLocal
            )
        );
        // 6to4.
        assert_eq!(allowed("2002:808:808::1"), Ok(()));
        assert_eq!(
            allowed("2002:a9fe:a9fe::1"),
            carried(
                Translation::SixToFour,
                "169.254.169.254",
                Unsendable::LinkLocal
            )
        );
        assert_eq!(
            allowed("2002:e000:1::53"),
            carried(Translation::SixToFour, "224.0.0.1", Unsendable::Multicast)
        );
    }

    /// Inside `64:ff9b:1::/48`, each of the four layouts must give an allowed address, unless a
    /// prefix of `rebind_nat64` names the layout (review DC-C-001).
    #[test]
    fn a_local_use_address_meets_the_rule_in_each_of_four_layouts() {
        // 8.8.8.8 in each of the layouts of 48, 56, 64 and 96.
        assert_eq!(allowed("64:ff9b:1:808:8:808:808:808"), Ok(()));
        assert_eq!(
            allowed("64:ff9b:1:a9fe:a9:fe00:808:808"),
            carried(
                Translation::LocalUse(48),
                "169.254.169.254",
                Unsendable::LinkLocal
            )
        );
        // 8.8.8.8 at 96, and 0.0.0.0 at 48, which the network may use too.
        assert_eq!(
            allowed("64:ff9b:1::808:808"),
            carried(
                Translation::LocalUse(48),
                "0.0.0.0",
                Unsendable::Unspecified
            )
        );
        // Each layout refuses on its own: in each address one layout alone reads a refused
        // address, and the other three read addresses that pass.
        let alone = [
            (
                "64:ff9b:1:7f08:8:808:808:808",
                48,
                "127.8.8.8",
                Unsendable::Loopback,
            ),
            (
                "64:ff9b:1:8e0:8:808:808:808",
                56,
                "224.8.8.8",
                Unsendable::Multicast,
            ),
            (
                "64:ff9b:1:808:7f:808:808:808",
                64,
                "127.8.8.8",
                Unsendable::Loopback,
            ),
            (
                "64:ff9b:1:808:8:808:a9fe:808",
                96,
                "169.254.8.8",
                Unsendable::LinkLocal,
            ),
        ];
        for (address, length, inside, why) in alone {
            assert_eq!(
                allowed(address),
                carried(Translation::LocalUse(length), inside, why),
                "{address}"
            );
        }
        let named = [net("64:ff9b:1::/96")];
        let with = |address: &str, nat64: &[IpNet]| {
            client_allowed(address.parse().unwrap(), 53, Transport::Udp, &[], nat64)
        };
        assert_eq!(with("64:ff9b:1::808:808", &named), Ok(()));
        assert_eq!(
            with("64:ff9b:1::a9fe:a9fe", &named),
            carried(
                Translation::Configured(named[0]),
                "169.254.169.254",
                Unsendable::LinkLocal
            )
        );
        // A prefix of a length that RFC 6052 does not allow cannot be read, so the address is
        // refused, and the four layouts do not decide it.
        let odd = [net("64:ff9b:1::/80")];
        assert_eq!(
            with("64:ff9b:1::808:808", &odd),
            Err(Refusal::UnreadablePrefix(odd[0]))
        );
    }

    /// `::` and `::1` are not the compatible form, so `::1` stays the IPv6 loopback, and a listener
    /// there takes it.
    #[test]
    fn the_unspecified_and_loopback_ipv6_addresses_are_not_read_as_compatible() {
        assert_eq!(
            allowed("::"),
            Err(Refusal::Address(Unsendable::Unspecified))
        );
        assert_eq!(allowed("::1"), Err(Refusal::Address(Unsendable::Loopback)));
        assert_eq!(
            allowed("::2"),
            carried(Translation::Compatible, "0.0.0.2", Unsendable::ThisNetwork)
        );
        let here = [listener("[::1]:53", Transport::Udp)];
        assert_eq!(
            client_allowed("::1".parse().unwrap(), 53, Transport::Udp, &here, &[]),
            Ok(())
        );
    }

    /// A loopback listener of this server is taken for its own transport and port alone, and not
    /// once it is gone from the list.
    #[test]
    fn a_loopback_listener_is_taken_for_its_own_transport_alone() {
        let listeners = [
            listener("127.0.0.1:53", Transport::Udp),
            listener("127.0.0.1:853", Transport::Tls),
        ];
        let ask = |address: &str, port: u16, transport: Transport, listeners: &[DnsListener]| {
            client_allowed(address.parse().unwrap(), port, transport, listeners, &[])
        };
        let loopback = Err(Refusal::Address(Unsendable::Loopback));
        assert_eq!(ask("127.0.0.1", 53, Transport::Udp, &listeners), Ok(()));
        assert_eq!(
            ask("::ffff:127.0.0.1", 53, Transport::Udp, &listeners),
            Ok(())
        );
        assert_eq!(ask("127.0.0.1", 853, Transport::Tls, &listeners), Ok(()));
        assert_eq!(ask("127.0.0.1", 53, Transport::Tcp, &listeners), loopback);
        assert_eq!(ask("127.0.0.1", 853, Transport::Quic, &listeners), loopback);
        assert_eq!(ask("127.0.0.1", 5353, Transport::Udp, &listeners), loopback);
        assert_eq!(ask("127.0.0.2", 53, Transport::Udp, &listeners), loopback);
        assert_eq!(ask("::1", 53, Transport::Udp, &listeners), loopback);
        assert_eq!(
            ask("127.0.0.1", 53, Transport::Udp, &listeners[1..]),
            loopback
        );
        assert_eq!(ask("127.0.0.1", 53, Transport::Udp, &[]), loopback);
    }

    /// A wildcard listener counts as `127.0.0.1` or `::1`, and no other refused address passes
    /// because a listener names it.
    #[test]
    fn a_wildcard_listener_counts_as_loopback_and_nothing_else() {
        let ask = |address: &str, listeners: &[DnsListener]| {
            client_allowed(address.parse().unwrap(), 53, Transport::Udp, listeners, &[])
        };
        let four = [listener("0.0.0.0:53", Transport::Udp)];
        let six = [listener("[::]:53", Transport::Udp)];
        let mapped = [listener("[::ffff:0.0.0.0]:53", Transport::Udp)];
        assert_eq!(ask("127.0.0.1", &four), Ok(()));
        assert_eq!(ask("127.0.0.1", &mapped), Ok(()));
        assert_eq!(ask("::1", &six), Ok(()));
        let loopback = Err(Refusal::Address(Unsendable::Loopback));
        assert_eq!(ask("127.0.0.2", &four), loopback);
        assert_eq!(ask("::1", &four), loopback);
        assert_eq!(ask("127.0.0.1", &six), loopback);
        assert_eq!(
            ask("0.0.0.0", &four),
            Err(Refusal::Address(Unsendable::Unspecified))
        );
        assert_eq!(
            ask("169.254.1.1", &[listener("169.254.1.1:53", Transport::Udp)]),
            Err(Refusal::Address(Unsendable::LinkLocal))
        );
        assert_eq!(
            ask(
                "64:ff9b::7f00:1",
                &[listener("127.0.0.1:53", Transport::Udp)]
            ),
            carried(Translation::WellKnown, "127.0.0.1", Unsendable::Loopback)
        );
    }

    /// The words of a refusal, which follow the address.
    #[test]
    fn a_refusal_names_the_address_it_carries_and_its_rule() {
        let refusal = allowed("64:ff9b::a9fe:a9fe").unwrap_err();
        assert_eq!(refusal.label(), "link-local");
        assert_eq!(
            refusal.to_string(),
            "carries 169.254.169.254 in the well-known NAT64 prefix 64:ff9b::/96, which a network \
             translates to it, and 169.254.169.254 is link-local, which needs an interface to \
             mean anything, and holds the metadata service of most clouds"
        );
        let local = allowed("64:ff9b:1::808:808").unwrap_err();
        assert_eq!(local.label(), "unspecified");
        assert!(
            local
                .to_string()
                .contains("the local-use NAT64 prefix 64:ff9b:1::/48, read as a /48"),
            "{local}"
        );
        let labels = [
            ("0.0.0.0", "unspecified"),
            ("0.0.0.1", "this-network"),
            ("127.0.0.1", "loopback"),
            ("fe80::1", "link-local"),
            ("ff02::1", "multicast"),
            ("255.255.255.255", "broadcast"),
        ];
        for (address, label) in labels {
            assert_eq!(allowed(address).unwrap_err().label(), label, "{address}");
        }
    }

    /// A generator of the property tests, xorshift, so each seed gives one run.
    struct Draws(u64);

    impl Draws {
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0
        }
    }

    /// An address drawn near the ranges and the forms the rule reads: random bits under one of
    /// their prefixes, or none.
    fn draw_address(draws: &mut Draws) -> IpAddr {
        let bits = (u128::from(draws.next()) << 64) | u128::from(draws.next());
        let (prefix, length): (u128, u32) = match draws.next() % 12 {
            0 => (0, 96),                                           // compatible, and :: and ::1
            1 => (0xffff << 32, 96),                                // mapped
            2 => (0xffff_0000 << 32, 96),                           // translated
            3 => (0x0064_ff9b << 96, 96),                           // well-known
            4 => (0x0064_ff9b_0001 << 80, 48),                      // local use
            5 => (0x2002 << 112, 16),                               // 6to4
            6 => (0xfe80 << 112, 10),                               // link-local
            7 => (0xff << 120, 8),                                  // multicast
            8 => ((0xffff << 32) | (127 << 24), 104),               // mapped loopback
            9 => ((0xffff << 32) | (169 << 24) | (254 << 16), 112), // mapped link-local
            10 => (0x2001_0db8_0122_0344 << 64, 64),                // a configured prefix
            _ => (0, 0),
        };
        let mask = u128::MAX.checked_shr(length).unwrap_or(0);
        let six = Ipv6Addr::from(prefix | (bits & mask));
        match draws.next() % 3 {
            0 => IpAddr::V4(Ipv4Addr::from(draws.next() as u32)),
            _ => IpAddr::V6(six),
        }
    }

    /// Every address that `sendable` refuses has a name of its own, so `NotAHost` never arises.
    #[test]
    fn every_address_that_sendable_refuses_has_its_own_name() {
        let edges = [
            "0.0.0.0",
            "0.255.255.255",
            "127.255.255.255",
            "169.254.0.0",
            "224.0.0.0",
            "223.255.255.255",
            "255.255.255.255",
            "255.255.255.254",
            "::",
            "::1",
            "fe80::",
            "febf:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
            "fec0::1",
            "ff00::",
            "::ffff:255.255.255.255",
        ];
        let mut draws = Draws(0x0123_4567_89ab_cdef);
        let drawn = (0..200_000).map(|_| draw_address(&mut draws));
        for address in edges.iter().map(|text| text.parse().unwrap()).chain(drawn) {
            assert_ne!(
                Unsendable::of(address),
                Some(Unsendable::NotAHost),
                "{address}"
            );
        }
    }

    /// A prefix of `rebind_nat64` whose length RFC 6052 does not allow refuses every address inside
    /// it, wherever it is, and nothing outside it (review CT-A-009).
    #[test]
    fn an_unreadable_configured_prefix_refuses_every_address_inside_it() {
        let odd = [net("2001:db8:64::/80")];
        let ask =
            |address: &str| client_allowed(address.parse().unwrap(), 53, Transport::Udp, &[], &odd);
        for inside in [
            "2001:db8:64::a9fe:a9fe",
            "2001:db8:64::808:808",
            "2001:db8:64::",
        ] {
            assert_eq!(
                ask(inside),
                Err(Refusal::UnreadablePrefix(odd[0])),
                "{inside}"
            );
        }
        // The control: an address outside the prefix, and the same address with no prefix.
        assert_eq!(ask("2001:db8:65::a9fe:a9fe"), Ok(()));
        assert_eq!(allowed("2001:db8:64::a9fe:a9fe"), Ok(()));
        let refusal = ask("2001:db8:64::1").unwrap_err();
        assert_eq!(refusal.label(), "unreadable-nat64-prefix");
        assert_eq!(
            refusal.to_string(),
            "is inside the NAT64 prefix 2001:db8:64::/80 of rebind_nat64, whose length RFC 6052 \
             does not allow, so the IPv4 address that it carries cannot be read"
        );
    }

    /// A loopback address refused itself names the way through a listener. A loopback address
    /// inside a form of translation does not, because no listener takes it (review CT-A-001).
    #[test]
    fn only_a_loopback_address_itself_names_the_way_through_a_listener() {
        assert_eq!(
            allowed("127.0.0.1").unwrap_err().to_string(),
            "is loopback, which is this machine. Only a DNS listener of this server there, for \
             the transport of the attempt, is taken"
        );
        assert_eq!(
            allowed("64:ff9b::7f00:1").unwrap_err().to_string(),
            "carries 127.0.0.1 in the well-known NAT64 prefix 64:ff9b::/96, which a network \
             translates to it, and 127.0.0.1 is loopback, which is this machine"
        );
        assert_eq!(
            allowed("::ffff:0:7f00:1").unwrap_err().to_string(),
            "carries 127.0.0.1 in the translated form ::ffff:0:a.b.c.d, which a network \
             translates to it, and 127.0.0.1 is loopback, which is this machine"
        );
    }

    /// The prefixes of `rebind_nat64` of the oracle: one at each length of RFC 6052, one inside the
    /// local-use prefix, and one of a length that the RFC does not allow, none overlapping. Each is
    /// the value of its bits and its length.
    const PREFIXES: [(u128, u32); 8] = [
        (0x3fff_0100_0000_0000_0000_0000_0000_0000, 32),
        (0x3fff_0200_0100_0000_0000_0000_0000_0000, 40),
        (0x3fff_0300_0001_0000_0000_0000_0000_0000, 48),
        (0x3fff_0400_0001_0100_0000_0000_0000_0000, 56),
        (0x3fff_0500_0001_0001_0000_0000_0000_0000, 64),
        (0x3fff_0600_0001_0001_0000_0000_0000_0000, 96),
        (0x0064_ff9b_0001_ab00_0000_0000_0000_0000, 56),
        (0x3fff_0700_0001_0001_0001_0000_0000_0000, 80),
    ];

    /// The bits `from` to `to` of `address`, counted from 0 at the left as the RFCs count them.
    fn bits(address: u128, from: u32, to: u32) -> u128 {
        (address >> (128 - to)) & ((1 << (to - from)) - 1)
    }

    /// The IPv4 address inside `address` for a prefix of `length` bits, from the table of RFC 6052
    /// section 2.2: the bits of the address go around bits 64 to 71, which the RFC reserves.
    fn rfc_6052(address: u128, length: u32) -> Option<u32> {
        let four = match length {
            32 => bits(address, 32, 64),
            40 => (bits(address, 40, 64) << 8) | bits(address, 72, 80),
            48 => (bits(address, 48, 64) << 16) | bits(address, 72, 88),
            56 => (bits(address, 56, 64) << 24) | bits(address, 72, 96),
            64 => bits(address, 72, 104),
            96 => bits(address, 96, 128),
            _ => return None,
        };
        u32::try_from(four).ok()
    }

    /// Whether the IPv4 address is one that no query goes to, from the ranges of RFC 6890 that the
    /// design names: 0.0.0.0/8, 127.0.0.0/8, 169.254.0.0/16, 224.0.0.0/4 and 255.255.255.255.
    fn refused_ipv4(four: u32) -> bool {
        four >> 24 == 0
            || four >> 24 == 127
            || four >> 16 == 0xa9fe
            || four >> 28 == 0xe
            || four == u32::MAX
    }

    /// Whether the rule refuses `address`, with no listener and the prefixes above, by the text of
    /// the design and of each RFC alone. No function of this module is called.
    fn oracle_refuses(address: u128) -> bool {
        // The mapped form is the IPv4 address (RFC 4291 section 2.5.5.2).
        if address >> 32 == 0xffff {
            return refused_ipv4(address as u32);
        }
        // `::`, `::1`, `fe80::/10` and `ff00::/8`.
        if address <= 1 || address >> 118 == 0x3fa || address >> 120 == 0xff {
            return true;
        }
        let mut carried = Vec::new();
        // The well-known prefix 64:ff9b::/96 (RFC 6052 section 2.1).
        if address >> 32 == 0x0064_ff9b_0000_0000_0000_0000 {
            carried.push(bits(address, 96, 128) as u32);
        }
        let mut layout_named = false;
        for (prefix, length) in PREFIXES {
            if address >> (128 - length) != prefix >> (128 - length) {
                continue;
            }
            match rfc_6052(address, length) {
                Some(four) => {
                    layout_named = true;
                    carried.push(four);
                }
                None => return true,
            }
        }
        // 64:ff9b:1::/48 (RFC 8215), at the four lengths that fit inside it.
        if address >> 80 == 0x0064_ff9b_0001 && !layout_named {
            for length in [48, 56, 64, 96] {
                carried.extend(rfc_6052(address, length));
            }
        }
        // The translated form ::ffff:0:a.b.c.d (RFC 2765 section 2.1).
        if address >> 32 == 0xffff_0000 {
            carried.push(address as u32);
        }
        // The compatible form ::a.b.c.d (RFC 4291 section 2.5.5.1), `::` and `::1` left above.
        if address >> 32 == 0 {
            carried.push(address as u32);
        }
        // 6to4, 2002::/16, with the IPv4 address in bits 16 to 47 (RFC 3056 section 2).
        if address >> 112 == 0x2002 {
            carried.push(bits(address, 16, 48) as u32);
        }
        carried.into_iter().any(refused_ipv4)
    }

    /// One octet, drawn so that the octets that start a refused range come often.
    fn draw_octet(draws: &mut Draws) -> u128 {
        let roll = draws.next();
        match roll % 4 {
            0 => u128::from([0u8, 127, 169, 254, 224, 255, 8, 10][(roll >> 8) as usize % 8]),
            _ => u128::from((roll >> 16) as u8),
        }
    }

    /// An address under one of the forms the oracle reads, or under none, with its octets drawn
    /// by `draw_octet`.
    fn draw_form(draws: &mut Draws) -> u128 {
        let mut random = 0u128;
        for _ in 0..16 {
            random = (random << 8) | draw_octet(draws);
        }
        let (prefix, length): (u128, u32) = match draws.next() % 14 {
            0 => (0, 96),
            1 => (0xffff << 32, 96),
            2 => (0xffff_0000 << 32, 96),
            3 => (0x0064_ff9b << 96, 96),
            4 => (0x0064_ff9b_0001 << 80, 48),
            5 => (0x2002 << 112, 16),
            6 => (0xfe80 << 112, 10),
            7 => (0xff << 120, 8),
            8 => (0, 128),
            9 => (1, 128),
            10..=12 => PREFIXES[(draws.next() % 8) as usize],
            _ => (0, 0),
        };
        let keep = u128::MAX.checked_shr(length).unwrap_or(0);
        prefix | (random & keep)
    }

    /// Over drawn addresses near every form, the rule refuses exactly what the oracle refuses. The
    /// oracle reads each form with shifts and masks from the text of its RFC, so a form that the
    /// rule leaves out, or a layout that it reads in the wrong place, fails this (reviews CT-C-003
    /// and CT-A-002).
    #[test]
    fn the_rule_refuses_what_the_rfcs_of_each_form_refuse() {
        let nat64: Vec<IpNet> = PREFIXES
            .iter()
            .map(|(prefix, length)| {
                IpNet::new(IpAddr::V6(Ipv6Addr::from(*prefix)), *length as u8).unwrap()
            })
            .collect();
        let mut draws = Draws(0xdead_beef_cafe_f00d);
        let (mut refused, mut taken) = (0, 0);
        for _ in 0..300_000 {
            let address = draw_form(&mut draws);
            let ip = match draws.next() % 4 {
                0 => IpAddr::V4(Ipv4Addr::from(address as u32)),
                _ => IpAddr::V6(Ipv6Addr::from(address)),
            };
            let expected = match ip {
                IpAddr::V4(four) => refused_ipv4(u32::from(four)),
                IpAddr::V6(_) => oracle_refuses(address),
            };
            let verdict = client_allowed(ip, 53, Transport::Udp, &[], &nat64);
            assert_eq!(verdict.is_err(), expected, "{ip}: {verdict:?}");
            match expected {
                true => refused += 1,
                false => taken += 1,
            }
        }
        // The controls: the draws reach both verdicts often.
        assert!(
            refused > 30_000 && taken > 30_000,
            "{refused} refused, {taken} taken"
        );
    }

    /// The rule never takes what `sendable` refuses, apart from a loopback address where a
    /// listener stands.
    #[test]
    fn the_rule_takes_nothing_that_sendable_refuses_but_a_loopback_listener() {
        let nat64 = [net("2001:db8:122:344::/64")];
        let mut draws = Draws(0x5eed_5eed_5eed_5eed);
        for _ in 0..200_000 {
            let address = draw_address(&mut draws);
            let canonical = address.to_canonical();
            let everywhere = [
                DnsListener {
                    address: SocketAddr::new(address, 53),
                    transport: Transport::Udp,
                },
                DnsListener {
                    address: SocketAddr::new(canonical, 53),
                    transport: Transport::Udp,
                },
            ];
            let alone = client_allowed(address, 53, Transport::Udp, &[], &nat64);
            let listened = client_allowed(address, 53, Transport::Udp, &everywhere, &nat64);
            if alone.is_ok() {
                assert!(sendable(address), "{address}");
            }
            if listened.is_ok() && !sendable(address) {
                assert!(canonical.is_loopback(), "{address}");
            }
        }
    }
}
