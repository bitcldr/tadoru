//! Which addresses a hop of a fetch may connect to: one classifier for an address and for every
//! address it carries.
//!
//! Three classes, worst first. `Never` is an address no source reaches, `private` or not: the
//! unspecified address and `0.0.0.0/8` (a connection to `0.0.0.0` reaches this machine), link-local
//! (`169.254.169.254` is the metadata service of most clouds, and `fe80::/10` needs an interface),
//! multicast, broadcast and the reserved `240.0.0.0/4`. `Inside` is an address of this network or of
//! no network between networks, which a source reaches only with `private = true`: loopback, the
//! private ranges, carrier-grade NAT, the documentation and benchmarking ranges, unique-local IPv6,
//! every IPv6 address outside `2000::/3`, and every prefix of `rebind_inside`. `Public` is the rest.
//!
//! An address that carries another is judged by both, and the worse class wins: an IPv4 address in
//! its mapped or compatible IPv6 form, an address of the well-known NAT64 prefix or of a prefix of
//! `rebind_nat64`, 6to4 and both IPv4 addresses of Teredo. The outer address of 6to4 and Teredo is
//! `Inside` at least, so neither is ever public. An address of the local-use NAT64 prefix
//! `64:ff9b:1::/48` that no prefix of `rebind_nat64` lays out is `Never`, because its layout is the
//! network's own and it could carry any address (fail closed).
//!
//! A host that reads as a number in another form than four decimal parts goes nowhere
//! ([`ambiguous_number`]): a proxy or a resolver can read `0xa9fea9fe` as `169.254.169.254`.
//!
//! The limits, which the manual states: this is a filter of special and declared addresses. A
//! global address of the house that no prefix of `rebind_inside` names is public to it, and so is an
//! address of a translation prefix that nobody declared.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use tadoru_core::Rebinding;
use tadoru_core::destination::embedded_ipv4;

/// What a hop may do with an address, worst last so that `max` is the worse.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Class {
    /// An address on the internet.
    Public,
    /// An address of this network, which a hop reaches only where its source is `private`.
    Inside,
    /// An address no hop reaches.
    Never,
}

impl Class {
    /// Whether a hop connects to an address of this class, where `private` says whether the hop
    /// may reach inside.
    pub(crate) fn allowed(self, private: bool) -> bool {
        match self {
            Self::Public => true,
            Self::Inside => private,
            Self::Never => false,
        }
    }
}

/// The prefixes that an operator declared: those of `rebind_inside`, and those of `rebind_nat64` with
/// the length that lays out the address they carry.
#[derive(Debug, Clone, Default)]
pub(crate) struct Declared {
    inside: Vec<(IpAddr, u8)>,
    nat64: Vec<(Ipv6Addr, u8)>,
}

impl Declared {
    /// The prefixes of `rebinding`.
    pub(crate) fn of(rebinding: &Rebinding) -> Self {
        Self {
            inside: rebinding
                .inside()
                .iter()
                .map(|net| (net.address(), net.prefix()))
                .collect(),
            nat64: rebinding
                .nat64()
                .iter()
                .filter_map(|net| match net.address() {
                    IpAddr::V6(six) => Some((six, net.prefix())),
                    IpAddr::V4(_) => None,
                })
                .collect(),
        }
    }

    /// These prefixes, as a test names them.
    #[cfg(test)]
    pub(crate) fn new(inside: Vec<(IpAddr, u8)>, nat64: Vec<(Ipv6Addr, u8)>) -> Self {
        Self { inside, nat64 }
    }

    /// Whether a prefix of `rebind_inside` holds `address`, in its own family.
    fn inside(&self, address: IpAddr) -> bool {
        self.inside
            .iter()
            .any(|(net, length)| within(address, *net, *length))
    }

    /// The length of the first prefix of `rebind_nat64` that holds `address`.
    fn nat64(&self, address: Ipv6Addr) -> Option<u8> {
        self.nat64
            .iter()
            .find(|(net, length)| within(IpAddr::V6(address), IpAddr::V6(*net), *length))
            .map(|(_, length)| *length)
    }
}

/// Whether `address` is inside the prefix `net`/`length` of the same family.
fn within(address: IpAddr, net: IpAddr, length: u8) -> bool {
    match (address, net) {
        (IpAddr::V4(address), IpAddr::V4(net)) => {
            let mask = u32::MAX
                .checked_shl(32 - u32::from(length.min(32)))
                .unwrap_or(0);
            address.to_bits() & mask == net.to_bits() & mask
        }
        (IpAddr::V6(address), IpAddr::V6(net)) => {
            let mask = u128::MAX
                .checked_shl(128 - u32::from(length.min(128)))
                .unwrap_or(0);
            address.to_bits() & mask == net.to_bits() & mask
        }
        _ => false,
    }
}

/// The class of `address`, with the prefixes of `rebind_inside` and `rebind_nat64` of `rebinding`.
pub(crate) fn class(address: IpAddr, rebinding: &Rebinding) -> Class {
    class_in(address, &Declared::of(rebinding))
}

/// The class of `address`, with the prefixes of `declared`.
pub(crate) fn class_in(address: IpAddr, declared: &Declared) -> Class {
    match address {
        IpAddr::V4(four) => of_four(four, declared),
        IpAddr::V6(six) => of_six(six, declared),
    }
}

fn of_four(address: Ipv4Addr, declared: &Declared) -> Class {
    let [a, b, c, _] = address.octets();
    if a == 0 || address.is_link_local() || address.is_multicast() || a >= 240 {
        return Class::Never;
    }
    let inside = address.is_loopback()
        || address.is_private()
        || address.is_documentation()
        // `100.64.0.0/10`, between the customers of one provider.
        || (a == 100 && (64..128).contains(&b))
        // `192.0.0.0/24`, which IETF protocol assignments use.
        || (a == 192 && b == 0 && c == 0)
        // `192.88.99.0/24`, the 6to4 relay range nobody runs any more.
        || (a == 192 && b == 88 && c == 99)
        // `198.18.0.0/15`, which is for measuring a router rather than reaching one.
        || (a == 198 && (b == 18 || b == 19))
        || declared.inside(IpAddr::V4(address));
    match inside {
        true => Class::Inside,
        false => Class::Public,
    }
}

/// The class of an IPv6 address: the worst of every reading of it. A
/// declared NAT64 prefix does not end the reading, so an address that is also 6to4, Teredo, in
/// `2001::/23` or in a documentation range keeps the class of that reading too.
fn of_six(address: Ipv6Addr, declared: &Declared) -> Class {
    if address.is_unspecified() || address.is_multicast() || address.is_unicast_link_local() {
        return Class::Never;
    }
    // An IPv4 address in an IPv6 coat is that IPv4 address, in either spelling. `::1` is loopback
    // and not the compatible form of `0.0.0.1`.
    if let Some(four) = address.to_ipv4_mapped() {
        return of_four(four, declared);
    }
    if !address.is_loopback()
        && let Some(four) = address.to_ipv4()
    {
        return of_four(four, declared);
    }
    let groups = address.segments();
    let bytes = address.octets();
    let mut worst = match declared.inside(IpAddr::V6(address)) {
        true => Class::Inside,
        false => Class::Public,
    };
    // A translator's prefix: the address it carries is a reading, and a length that carries no
    // address fails closed. The well-known prefix `64:ff9b::/96` (RFC 6052) and each declared one.
    let translated = match declared.nat64(address) {
        Some(length) => Some(length),
        None => (groups[..6] == [0x64, 0xff9b, 0, 0, 0, 0]).then_some(96),
    };
    match translated {
        Some(length) => {
            let carried =
                embedded_ipv4(address, length).map_or(Class::Never, |four| of_four(four, declared));
            worst = worst.max(carried);
        }
        // Not a translated address: global unicast alone is public. Loopback, unique-local and
        // every range outside `2000::/3` are inside.
        None if bytes[0] & 0xe0 != 0x20 => worst = worst.max(Class::Inside),
        None => {}
    }
    // The local-use NAT64 prefix `64:ff9b:1::/48` (RFC 8215), whose layout no prefix declared.
    if translated.is_none() && groups[..3] == [0x64, 0xff9b, 1] {
        worst = Class::Never;
    }
    // 6to4 (`2002::/16`, RFC 3056) carries an IPv4 address in its next 32 bits.
    if groups[0] == 0x2002 {
        let four = Ipv4Addr::new(bytes[2], bytes[3], bytes[4], bytes[5]);
        worst = worst.max(of_four(four, declared)).max(Class::Inside);
    }
    // Teredo (`2001::/32`, RFC 4380) carries the address of its server and, inverted, the address
    // of its client.
    if groups[0] == 0x2001 && groups[1] == 0 {
        let server = Ipv4Addr::new(bytes[4], bytes[5], bytes[6], bytes[7]);
        let client = Ipv4Addr::new(!bytes[12], !bytes[13], !bytes[14], !bytes[15]);
        worst = worst
            .max(of_four(server, declared))
            .max(of_four(client, declared))
            .max(Class::Inside);
    }
    let documentation = (groups[0] == 0x2001 && groups[1] == 0x0db8)
        // `3fff::/20`, for documentation (RFC 9637).
        || (groups[0] == 0x3fff && groups[1] < 0x1000);
    // `2001::/23` is not global, apart from the entries of the IANA registry that are (the table of
    // `tadoru_core::destination`, as of 2025-10-09).
    let special = groups[0] == 0x2001 && groups[1] < 0x0200 && !global_in_special(groups);
    if documentation || special {
        worst = worst.max(Class::Inside);
    }
    worst
}

/// Whether an address of `2001::/23` is one of its globally reachable entries: `2001:1::1/128` to
/// `2001:1::3/128`, `2001:3::/32`, `2001:4:112::/48`, `2001:20::/28` and `2001:30::/28`.
fn global_in_special(groups: [u16; 8]) -> bool {
    match groups[1] {
        0x0001 => groups[2..7] == [0, 0, 0, 0, 0] && (1..=3).contains(&groups[7]),
        0x0003 => true,
        0x0004 => groups[2] == 0x0112,
        0x0020..=0x003f => true,
        _ => false,
    }
}

/// Whether a host reads as a number in a form other than four decimal parts: a decimal, octal or
/// hexadecimal integer such as `0xa9fea9fe`, a short dotted form such as `169.254`, or a part with a
/// leading zero. A resolver or a proxy with the reading of `inet_aton` takes such
/// a host as an IPv4 address, which this server may not see, so no hop sends it anywhere, `private`
/// or not. A plain dotted quad reads as an address and meets the classifier instead.
pub(crate) fn ambiguous_number(host: &str) -> bool {
    let name = host.strip_suffix('.').unwrap_or(host);
    // A plain dotted quad, and an IPv6 literal, `::ffff:10.0.0.1` among them, read as an address.
    if name.parse::<IpAddr>().is_ok() {
        return false;
    }
    name.rsplit('.').next().is_some_and(ends_in_a_number)
}

/// Whether a host name of a hop through the proxy names the house by its form, so the proxy could
/// connect inside where this server cannot see it: a single label, `localhost` and the names under
/// it (RFC 6761), the names under `local` (RFC 6762), `home.arpa` (RFC 8375) and `internal`, and a
/// name that ends in a number, which a proxy can read as an IPv4 address (`0x7f000001`, `a.0x1`: the
/// rule of the WHATWG URL standard). A heuristic: an ordinary name still reaches the proxy, and the
/// grant of an admin is the control for that.
pub(crate) fn names_the_house(host: &str) -> bool {
    let name = host.strip_suffix('.').unwrap_or(host).to_ascii_lowercase();
    let Some(last) = name.rsplit('.').next() else {
        return true;
    };
    if !name.contains('.') || ends_in_a_number(last) {
        return true;
    }
    ["localhost", "local", "home.arpa", "internal"]
        .iter()
        .any(|suffix| name == *suffix || name.ends_with(&format!(".{suffix}")))
}

/// Whether a label reads as a number: digits alone, or `0x` and hexadecimal digits alone, empty
/// included (WHATWG URL, "ends in a number checker").
fn ends_in_a_number(label: &str) -> bool {
    if !label.is_empty() && label.bytes().all(|byte| byte.is_ascii_digit()) {
        return true;
    }
    label
        .strip_prefix("0x")
        .or_else(|| label.strip_prefix("0X"))
        .is_some_and(|rest| rest.bytes().all(|byte| byte.is_ascii_hexdigit()))
}

#[cfg(test)]
#[path = "tests/reach.rs"]
mod tests;
