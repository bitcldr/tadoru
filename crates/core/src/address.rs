//! What an address is for, as the special-purpose address registries of RFC 6890 say, and whether
//! a list of ranges holds every public address of a family.
//!
//! Two readings, for two questions. [`is_global`] reads the column "Global" of the IANA
//! special-purpose address registries: whether a datagram to or from the address crosses the
//! internet. The tables follow the registries as they stand, which RFC 6890 began and later RFCs
//! added to, not RFC 6890 alone. A listener at a global address
//! takes datagrams from anywhere, and a source that is not global comes from the internet only
//! where somebody forged it. [`holds_every_public_address`] reads a list of ranges that an operator
//! trusts or allows, so that a list that lets in every machine of the internet is named.
//!
//! In `core` because the binary and `api` both warn about such lists. The refusals of `config` of
//! a list of proxies hold a copy of the same check, and the two must read a list alike.

use std::net::IpAddr;

use dns_proto::IpNet;

/// One special-purpose block: its first address as a number of its family, the bits of its prefix,
/// and whether an address of it is global.
struct Block {
    first: u128,
    prefix: u8,
    global: bool,
}

/// A block of IPv4.
const fn four(octets: [u8; 4], prefix: u8, global: bool) -> Block {
    Block {
        first: u32::from_be_bytes(octets) as u128,
        prefix,
        global,
    }
}

/// A block of IPv6, from its eight groups.
const fn six(groups: [u16; 8], prefix: u8, global: bool) -> Block {
    let mut first = 0u128;
    let mut at = 0;
    while at < 8 {
        first = (first << 16) | groups[at] as u128;
        at += 1;
    }
    Block {
        first,
        prefix,
        global,
    }
}

/// The IPv4 special-purpose blocks of the IANA registry, which RFC 6890 section 2.2.2 began, and
/// multicast, which has a registry of its own. The block with the longest prefix that holds an
/// address decides, and an address that no block holds is global.
const V4: [Block; 19] = [
    // "This host on this network" (RFC 1122 section 3.2.1.3).
    four([0, 0, 0, 0], 8, false),
    // Private-Use (RFC 1918).
    four([10, 0, 0, 0], 8, false),
    // Shared Address Space, the inside of a carrier-grade NAT (RFC 6598).
    four([100, 64, 0, 0], 10, false),
    // Loopback (RFC 1122 section 3.2.1.3).
    four([127, 0, 0, 0], 8, false),
    // Link Local (RFC 3927).
    four([169, 254, 0, 0], 16, false),
    // Private-Use (RFC 1918).
    four([172, 16, 0, 0], 12, false),
    // IETF Protocol Assignments (RFC 6890 section 2.1).
    four([192, 0, 0, 0], 24, false),
    // DS-Lite (RFC 6333).
    four([192, 0, 0, 0], 29, false),
    // Port Control Protocol Anycast (RFC 7723).
    four([192, 0, 0, 9], 32, true),
    // Traversal Using Relays around NAT Anycast (RFC 8155).
    four([192, 0, 0, 10], 32, true),
    // Documentation, TEST-NET-1 (RFC 5737).
    four([192, 0, 2, 0], 24, false),
    // 6to4 Relay Anycast (RFC 3068).
    four([192, 88, 99, 0], 24, true),
    // Private-Use (RFC 1918).
    four([192, 168, 0, 0], 16, false),
    // Benchmarking (RFC 2544).
    four([198, 18, 0, 0], 15, false),
    // Documentation, TEST-NET-2 (RFC 5737).
    four([198, 51, 100, 0], 24, false),
    // Documentation, TEST-NET-3 (RFC 5737).
    four([203, 0, 113, 0], 24, false),
    // Multicast (RFC 5771): a group, and no host of the internet.
    four([224, 0, 0, 0], 4, false),
    // Reserved (RFC 1112 section 4).
    four([240, 0, 0, 0], 4, false),
    // Limited Broadcast (RFC 919 section 7).
    four([255, 255, 255, 255], 32, false),
];

/// The IPv6 special-purpose blocks of the IANA registry, which RFC 6890 section 2.2.3 began, and
/// multicast. The longest prefix decides, as in [`V4`], so the global anycast blocks inside
/// `2001::/23` read as global.
///
/// The registry gives Teredo and 6to4 no answer ("N/A"). Each is the address of a host that the
/// internet reaches through a relay, so each reads as global here.
const V6: [Block; 24] = [
    // Loopback Address (RFC 4291).
    six([0, 0, 0, 0, 0, 0, 0, 1], 128, false),
    // Unspecified Address (RFC 4291).
    six([0, 0, 0, 0, 0, 0, 0, 0], 128, false),
    // IPv4-mapped Address (RFC 4291). [`is_global`] reads the IPv4 address inside one instead.
    six([0, 0, 0, 0, 0, 0xffff, 0, 0], 96, false),
    // IPv4-IPv6 Translation (RFC 6052).
    six([0x64, 0xff9b, 0, 0, 0, 0, 0, 0], 96, true),
    // IPv4-IPv6 Translation of a local network (RFC 8215).
    six([0x64, 0xff9b, 1, 0, 0, 0, 0, 0], 48, false),
    // Discard-Only Address Block (RFC 6666).
    six([0x100, 0, 0, 0, 0, 0, 0, 0], 64, false),
    // IETF Protocol Assignments (RFC 2928).
    six([0x2001, 0, 0, 0, 0, 0, 0, 0], 23, false),
    // Port Control Protocol Anycast (RFC 7723).
    six([0x2001, 1, 0, 0, 0, 0, 0, 1], 128, true),
    // Traversal Using Relays around NAT Anycast (RFC 8155).
    six([0x2001, 1, 0, 0, 0, 0, 0, 2], 128, true),
    // DNS-SD Service Registration Protocol Anycast (RFC 9665).
    six([0x2001, 1, 0, 0, 0, 0, 0, 3], 128, true),
    // AMT (RFC 7450).
    six([0x2001, 3, 0, 0, 0, 0, 0, 0], 32, true),
    // AS112-v6 (RFC 7535).
    six([0x2001, 4, 0x112, 0, 0, 0, 0, 0], 48, true),
    // ORCHIDv2 (RFC 7343).
    six([0x2001, 0x20, 0, 0, 0, 0, 0, 0], 28, true),
    // Drone Remote ID Protocol Entity Tags (RFC 9374).
    six([0x2001, 0x30, 0, 0, 0, 0, 0, 0], 28, true),
    // TEREDO (RFC 4380).
    six([0x2001, 0, 0, 0, 0, 0, 0, 0], 32, true),
    // Benchmarking (RFC 5180).
    six([0x2001, 2, 0, 0, 0, 0, 0, 0], 48, false),
    // Documentation (RFC 3849).
    six([0x2001, 0xdb8, 0, 0, 0, 0, 0, 0], 32, false),
    // ORCHID (RFC 4843).
    six([0x2001, 0x10, 0, 0, 0, 0, 0, 0], 28, false),
    // 6to4 (RFC 3056).
    six([0x2002, 0, 0, 0, 0, 0, 0, 0], 16, true),
    // Documentation (RFC 9637).
    six([0x3fff, 0, 0, 0, 0, 0, 0, 0], 20, false),
    // Segment Routing SIDs (RFC 9602).
    six([0x5f00, 0, 0, 0, 0, 0, 0, 0], 16, false),
    // Unique-Local (RFC 4193).
    six([0xfc00, 0, 0, 0, 0, 0, 0, 0], 7, false),
    // Linked-Scoped Unicast (RFC 4291).
    six([0xfe80, 0, 0, 0, 0, 0, 0, 0], 10, false),
    // Multicast (RFC 4291).
    six([0xff00, 0, 0, 0, 0, 0, 0, 0], 8, false),
];

/// Whether `address` is global: no block of the registries that holds it says it is not. Loopback,
/// private, link-local, unique-local, shared, documentation, benchmarking, reserved and multicast
/// addresses are not global. An IPv4-mapped address is read as the IPv4 address that it holds, so
/// `::ffff:10.0.0.5` is `10.0.0.5`.
#[must_use]
pub fn is_global(address: IpAddr) -> bool {
    let (v4, number) = number_of(address.to_canonical());
    global_at(v4, number)
}

/// Whether `range` holds an address that is not global, as [`is_global`] reads it. `0.0.0.0/0`
/// does, and so does `96.0.0.0/4`, which holds `100.64.0.0/10`. `8.0.0.0/7` holds none.
#[must_use]
pub fn holds_non_global(range: IpNet) -> bool {
    let (v4, first) = number_of(range.address());
    let last = last_of(first, range.prefix(), v4);
    // The class of an address changes only where a block starts or ends, so the range holds an
    // address that is not global where its first one, or the first one past a bound of a block
    // inside it, is not global.
    let mut points = vec![first];
    for block in table(v4) {
        let end = last_of(block.first, block.prefix, v4);
        if block.first > first && block.first <= last {
            points.push(block.first);
        }
        if end >= first && end < last {
            points.push(end + 1);
        }
    }
    points.into_iter().any(|point| !global_at(v4, point))
}

/// The blocks of a family.
fn table(v4: bool) -> &'static [Block] {
    match v4 {
        true => &V4,
        false => &V6,
    }
}

/// Whether the address `number` of its family is global: the block with the longest prefix that
/// holds it says so, or no block holds it.
fn global_at(v4: bool, number: u128) -> bool {
    table(v4)
        .iter()
        .filter(|block| block.first <= number && number <= last_of(block.first, block.prefix, v4))
        .max_by_key(|block| block.prefix)
        .is_none_or(|block| block.global)
}

/// Whether `address` is IPv4, and its number.
fn number_of(address: IpAddr) -> (bool, u128) {
    match address {
        IpAddr::V4(four) => (true, u128::from(u32::from(four))),
        IpAddr::V6(six) => (false, u128::from(six)),
    }
}

/// The last address of the range of `prefix` bits from `first`, in a family of 32 bits where `v4`
/// holds and of 128 bits otherwise.
fn last_of(first: u128, prefix: u8, v4: bool) -> u128 {
    let width = if v4 { 32 } else { 128 };
    let host_bits = width - u32::from(prefix);
    first | u128::MAX.checked_shr(128 - host_bits).unwrap_or(0)
}

/// The IPv4 ranges that are not public, which [`holds_every_public_address`] leaves out of
/// `0.0.0.0/0`, as the first and the last number of each, in order: this network
/// `0.0.0.0/8`, the private `10.0.0.0/8`, the shared `100.64.0.0/10`, the loopback `127.0.0.0/8`,
/// the link-local `169.254.0.0/16`, the private `172.16.0.0/12` and `192.168.0.0/16`, and the
/// multicast and reserved `224.0.0.0/3`.
const NOT_PUBLIC_V4: [(u32, u32); 8] = [
    (0x0000_0000, 0x00ff_ffff),
    (0x0a00_0000, 0x0aff_ffff),
    (0x6440_0000, 0x647f_ffff),
    (0x7f00_0000, 0x7fff_ffff),
    (0xa9fe_0000, 0xa9fe_ffff),
    (0xac10_0000, 0xac1f_ffff),
    (0xc0a8_0000, 0xc0a8_ffff),
    (0xe000_0000, 0xffff_ffff),
];

/// The spans of numbers that a list of proxies must not hold together, for IPv4 where `v4` holds:
/// the public IPv4 addresses, which are `0.0.0.0/0` less [`NOT_PUBLIC_V4`], or the IPv6 addresses
/// that the registries allocate, `2000::/4`.
fn public_spans(v4: bool) -> Vec<(u128, u128)> {
    if !v4 {
        return vec![(0x2000_u128 << 112, (0x3000_u128 << 112) - 1)];
    }
    let mut spans = Vec::new();
    let mut next = 0u128;
    for (first, last) in NOT_PUBLIC_V4 {
        let (first, last) = (u128::from(first), u128::from(last));
        if first > next {
            spans.push((next, first - 1));
        }
        next = next.max(last + 1);
    }
    spans
}

/// Whether the entries of `ranges` of one family, IPv4 where `v4` holds, together hold every
/// public address of it: each span of [`public_spans`] whole. A list that holds the
/// whole family, or all of `2000::/3`, holds these too. Each entry is a span of numbers, and for
/// each target span the sorted entries must leave no gap from its first number to its last.
///
/// A list of the private ranges, such as `10.0.0.0/8` and `fd00::/8`, never holds them, nor does
/// `64:ff9b::/96`, which is outside `2000::/4`.
///
/// The public addresses here are wider than the global ones of [`is_global`]: they keep the
/// documentation and benchmarking ranges. A list that leaves those out still lets in every machine
/// of the internet, and this check is about such a list.
#[must_use]
pub fn holds_every_public_address(ranges: &[IpNet], v4: bool) -> bool {
    let mut spans: Vec<(u128, u128)> = ranges
        .iter()
        .filter_map(|range| {
            let (first, width) = match range.address() {
                IpAddr::V4(four) if v4 => (u128::from(u32::from(four)), 32),
                IpAddr::V6(six) if !v4 => (u128::from(six), 128),
                _ => return None,
            };
            let host_bits = width - u32::from(range.prefix());
            let hosts = u128::MAX.checked_shr(128 - host_bits).unwrap_or(0);
            Some((first, first | hosts))
        })
        .collect();
    spans.sort_unstable();
    public_spans(v4)
        .into_iter()
        .all(|(low, last)| holds_span(&spans, low, last))
}

/// Whether the sorted `spans` together hold every number from `low` to `last`.
fn holds_span(spans: &[(u128, u128)], low: u128, last: u128) -> bool {
    // The first number of the target that no span seen so far holds.
    let mut uncovered = low;
    for &(first, end) in spans {
        if end < uncovered {
            continue;
        }
        if first > uncovered {
            return false;
        }
        if end >= last {
            return true;
        }
        uncovered = end + 1;
    }
    false
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
#[path = "address_tests.rs"]
mod tests;
