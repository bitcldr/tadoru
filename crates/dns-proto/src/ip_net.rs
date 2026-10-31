//! An address, or a canonical range of them.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// One address, or one canonical range of them.
///
/// A bare address is a range of one: `192.168.1.10` reads the same as `192.168.1.10/32`, and
/// `::1` the same as `::1/128`. The fields are private and `parse` is the only way to make one,
/// so a value of this type always carries a prefix inside the width of its own family, and an
/// address with no bit set outside that prefix: `192.168.1.0/24` is a value of this type, and
/// `192.168.1.42/24` is refused rather than rounded down to it. Two spellings of one range
/// therefore always compare equal, which `05-client-identity.md` needs to refuse a revision
/// that names one range twice.
///
/// In `dns-proto` because `config`, which checks a written one, `pipeline`, which asks whether a
/// client's address falls inside one, and `zone`, whose update policy names them, need the same
/// shape, and `zone` depends on `dns-proto` alone (ADR-073). `05-client-identity.md` names this
/// shape `IpNet`, so it carries that name here rather than a second one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IpNet {
    address: IpAddr,
    prefix: u8,
}

impl IpNet {
    /// Read one address, or one address followed by `/` and the bits that decide the range.
    ///
    /// The address alone means every bit decides it, which is one address rather than a range.
    /// Returns `None` for anything else: a prefix past the width of the address it follows, an
    /// address that holds a bit outside that prefix, or text that is not an address at all.
    pub fn parse(text: &str) -> Option<Self> {
        let (address, prefix) = match text.split_once('/') {
            Some((address, prefix)) => (address, Some(prefix.parse::<u8>().ok()?)),
            None => (text, None),
        };
        let address = address.parse::<IpAddr>().ok()?;
        let prefix = bits_within(prefix, width_of(address))?;
        (mask(address, prefix) == address).then_some(Self { address, prefix })
    }

    /// The range of `prefix` bits starting at `address`, or `None` where the prefix is past the
    /// width of the address or the address has a bit set past it. The same rules as
    /// [`IpNet::parse`], for a caller that holds the two parts already.
    pub fn new(address: IpAddr, prefix: u8) -> Option<Self> {
        let prefix = bits_within(Some(prefix), width_of(address))?;
        (mask(address, prefix) == address).then_some(Self { address, prefix })
    }

    /// Whether an address falls inside this range.
    ///
    /// An address of the other family never does: a v4 client is never inside a v6 range,
    /// whatever the numbers say.
    pub fn contains(&self, address: IpAddr) -> bool {
        same_family(self.address, address) && mask(address, self.prefix) == self.address
    }

    /// The address this range starts at, which is the address itself for a range of
    /// one.
    ///
    /// `05-client-identity.md` needs it to refuse a client that names an address
    /// another client names as a whole subnet, so `10.0.0.1` and `10.0.0.1/32` are
    /// one rule written twice rather than two rules at two ranks.
    pub fn address(&self) -> IpAddr {
        self.address
    }

    /// How many bits decide the range.
    ///
    /// The client table sorts by this, longest first, so the first range that
    /// contains an address is the most specific one that does
    /// (`05-client-identity.md`).
    pub fn prefix(&self) -> u8 {
        self.prefix
    }

    /// Whether every bit of the address decides the range, which makes it one
    /// address.
    ///
    /// The width depends on the family, so a caller asking "is this a whole subnet"
    /// asks here rather than comparing against 32 or 128 itself.
    pub fn is_one_address(&self) -> bool {
        self.prefix == width_of(self.address)
    }
}

impl IpNet {
    /// The first and the last address of this range as numbers of its family, with whether the
    /// family is IPv6.
    fn bounds(&self) -> (bool, u128, u128) {
        let (six, first, host_bits) = match self.address {
            IpAddr::V4(four) => (
                false,
                u128::from(u32::from(four)),
                32 - u32::from(self.prefix),
            ),
            IpAddr::V6(six) => (true, u128::from(six), 128 - u32::from(self.prefix)),
        };
        let last = match host_bits {
            128 => u128::MAX,
            bits => first | ((1u128 << bits) - 1),
        };
        (six, first, last)
    }

    /// Whether the ranges of `outer`, taken together, hold every address of every range of
    /// `inner`. Two ranges that meet can cover a range that neither holds alone:
    /// `192.168.0.0/25` and `192.168.0.128/25` cover `192.168.0.0/24`. An address of one family
    /// is never held by a range of the other, as [`IpNet::contains`] reads it. An empty `inner` is
    /// covered by anything.
    ///
    /// The one reading of a list of clients inside another, for `config`, which checks a
    /// revision, and `pipeline`, which checks a lookup (`09-authoritative-zones/03-aname.md`).
    pub fn union_covers(outer: &[IpNet], inner: &[IpNet]) -> bool {
        inner.iter().all(|net| {
            let (six, first, last) = net.bounds();
            let mut ranges: Vec<(u128, u128)> = outer
                .iter()
                .map(IpNet::bounds)
                .filter(|(family, _, _)| *family == six)
                .map(|(_, low, high)| (low, high))
                .collect();
            ranges.sort_unstable();
            // The first address of `net` that no range seen so far holds.
            let mut need = first;
            for (low, high) in ranges {
                if low > need {
                    return false;
                }
                if high >= last {
                    return true;
                }
                // `high` is below `last`, so one more fits.
                need = need.max(high + 1);
            }
            false
        })
    }
}

impl std::fmt::Display for IpNet {
    /// The address alone where every bit of it decides the range, and `/` with the number
    /// otherwise, so a host written as a bare address reads back as one.
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.is_one_address() {
            true => write!(out, "{}", self.address),
            false => write!(out, "{}/{}", self.address, self.prefix),
        }
    }
}

/// Whether `address` is an IPv6 address that holds an IPv4 one: the mapped form,
/// `::ffff:192.0.2.1`, or the deprecated compatible form, `::192.0.2.1`.
///
/// `::` and `::1` sit in the compatible space and mean themselves, the unspecified address and
/// loopback, so they are not counted. An IPv4 address is never counted.
///
/// The one rule for every reader that must keep one spelling per client: a list of client rules
/// refuses such an entry, because a client of it arrives as an IPv4 address, and the client
/// address that a proxy or a load balancer names is refused in the compatible form, which no
/// client rule can name (`08-encrypted-transports/07-proxy-protocol.md`).
pub fn embeds_ipv4_address(address: IpAddr) -> bool {
    let IpAddr::V6(six) = address else {
        return false;
    };
    six.to_ipv4_mapped().is_some()
        || (six.to_ipv4().is_some() && !six.is_unspecified() && !six.is_loopback())
}

/// Whether `address` is a host somewhere on a network, which is what a query can go to.
///
/// Never, in either family, to:
///
/// - unspecified, and the rest of 0.0.0.0/8, which is "this network" (RFC 6890 section 2.2.2);
/// - loopback, which is this machine, and this server among it;
/// - link-local, which needs an interface to mean anything and holds the metadata service of
///   most clouds at 169.254.169.254;
/// - multicast, and the IPv4 broadcast address.
///
/// An IPv4 address in its IPv6 form is read as the IPv4 address. Any zone can name any address
/// for its server, and a zone that names 127.0.0.1 turns the walk on this server itself or on a
/// service on this machine. A private address is allowed, because a zone delegated to a server
/// inside the network the operator runs is real. The rebinding check is about answers, and this
/// rule is about the servers asked.
///
/// In `dns-proto`, beside [`IpNet`], because three crates hold the same rule: the recursive walk
/// refuses to ask a name server at such an address, the configuration reader refuses a root hint
/// at one, and `zone` refuses a static stub that names one, and `zone` depends on `dns-proto`
/// alone (ADR-073). `tadoru_core::destination` names it from here. A second copy of the list is
/// how two of them come to disagree (`05-recursive-resolver/01-iterative-resolution.md`).
pub fn sendable(address: IpAddr) -> bool {
    match address.to_canonical() {
        IpAddr::V4(four) => {
            !(four.octets()[0] == 0
                || four.is_loopback()
                || four.is_link_local()
                || four.is_multicast()
                || four.is_broadcast())
        }
        IpAddr::V6(six) => {
            !(six.is_unspecified()
                || six.is_loopback()
                || six.is_unicast_link_local()
                || six.is_multicast())
        }
    }
}

/// The width of the family `address` belongs to, in bits.
fn width_of(address: IpAddr) -> u8 {
    match address {
        IpAddr::V4(_) => 32,
        IpAddr::V6(_) => 128,
    }
}

/// Whether two addresses are of the same family.
fn same_family(a: IpAddr, b: IpAddr) -> bool {
    matches!(
        (a, b),
        (IpAddr::V4(_), IpAddr::V4(_)) | (IpAddr::V6(_), IpAddr::V6(_))
    )
}

/// `address` with every bit outside `prefix` cleared.
fn mask(address: IpAddr, prefix: u8) -> IpAddr {
    match address {
        IpAddr::V4(address) => IpAddr::V4(Ipv4Addr::from(u32::from(address) & mask32(prefix))),
        IpAddr::V6(address) => IpAddr::V6(Ipv6Addr::from(u128::from(address) & mask128(prefix))),
    }
}

/// The prefix `text` named, or the width itself where it named none. `None` past the width.
fn bits_within(prefix: Option<u8>, width: u8) -> Option<u8> {
    match prefix {
        None => Some(width),
        Some(bits) if bits <= width => Some(bits),
        Some(_) => None,
    }
}

/// The top `bits` of a 32 bit address, set. Zero bits is the empty mask, which a shift of 32
/// cannot express, so it is its own case.
fn mask32(bits: u8) -> u32 {
    match bits {
        0 => 0,
        bits => u32::MAX << (32 - u32::from(bits)),
    }
}

/// The same, for a 128 bit address.
fn mask128(bits: u8) -> u128 {
    match bits {
        0 => 0,
        bits => u128::MAX << (128 - u32::from(bits)),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {

    /// The union reading of [`IpNet::union_covers`] agrees with the reading address by address,
    /// for every range inside `10.0.0.0/29` as `inner`, against every set of up to three such
    /// ranges as `outer`: 8,640 cases, the gaps and the ranges that meet included. A range of the
    /// other family covers nothing.
    #[test]
    fn a_union_of_ranges_covers_as_its_addresses_do() {
        let nets: Vec<IpNet> = (29u8..=32)
            .flat_map(|prefix| {
                let size = 1u32 << (32 - u32::from(prefix));
                (0..8 / size).map(move |at| {
                    let address = Ipv4Addr::from(u32::from(Ipv4Addr::new(10, 0, 0, 0)) + at * size);
                    IpNet::new(IpAddr::V4(address), prefix).unwrap()
                })
            })
            .collect();
        assert_eq!(nets.len(), 15);
        let addresses = |net: &IpNet| -> Vec<u32> {
            (0..8u32)
                .filter(|last| net.contains(IpAddr::V4(Ipv4Addr::new(10, 0, 0, *last as u8))))
                .collect()
        };
        let mut sets: Vec<Vec<IpNet>> = vec![Vec::new()];
        for a in 0..nets.len() {
            sets.push(vec![nets[a]]);
            for b in a + 1..nets.len() {
                sets.push(vec![nets[a], nets[b]]);
                for c in b + 1..nets.len() {
                    sets.push(vec![nets[a], nets[b], nets[c]]);
                }
            }
        }
        assert_eq!(sets.len(), 576);
        for outer in &sets {
            let held: Vec<u32> = outer.iter().flat_map(addresses).collect();
            for inner in &nets {
                let expected = addresses(inner)
                    .iter()
                    .all(|address| held.contains(address));
                assert_eq!(
                    IpNet::union_covers(outer, &[*inner]),
                    expected,
                    "{outer:?} over {inner}"
                );
            }
        }
        let halves = [
            IpNet::parse("192.168.0.0/25").unwrap(),
            IpNet::parse("192.168.0.128/25").unwrap(),
        ];
        assert!(IpNet::union_covers(
            &halves,
            &[IpNet::parse("192.168.0.0/24").unwrap()]
        ));
        let every = [
            IpNet::parse("0.0.0.0/0").unwrap(),
            IpNet::parse("::/0").unwrap(),
        ];
        assert!(IpNet::union_covers(&every, &every));
        assert!(
            !IpNet::union_covers(&every[..1], &every[1..]),
            "another family"
        );
        assert!(IpNet::union_covers(&[], &[]));
        // A list that covers nothing is covered by any list, and no list but one that covers it
        // covers a list of two networks. Review asked for each.
        assert!(IpNet::union_covers(&halves, &[]));
        let two = [
            IpNet::parse("10.0.0.0/24").unwrap(),
            IpNet::parse("10.0.1.0/24").unwrap(),
        ];
        assert!(!IpNet::union_covers(&two[..1], &two), "the first alone");
        assert!(!IpNet::union_covers(&two[1..], &two), "the second alone");
        assert!(IpNet::union_covers(&two, &two));
        let both = [
            IpNet::parse("10.0.0.0/8").unwrap(),
            IpNet::parse("2001:db8::/32").unwrap(),
        ];
        assert!(!IpNet::union_covers(&both[..1], &both), "IPv4 alone");
        let six = [
            IpNet::parse("2001:db8::/33").unwrap(),
            IpNet::parse("2001:db8:8000::/33").unwrap(),
        ];
        assert!(IpNet::union_covers(&six, &both[1..]), "two IPv6 halves");
        assert!(!IpNet::union_covers(&six[1..], &both[1..]), "one IPv6 half");
    }

    use super::*;

    /// The four windows of the walk: the low and the high 16 addresses of each family. The low
    /// windows of the two families hold the same numbers, so a reading that mixes the families
    /// shows. The high windows end at the last address of each family.
    fn windows() -> [(IpAddr, u8); 4] {
        [
            (IpAddr::V4(Ipv4Addr::new(0, 0, 0, 0)), 28),
            (IpAddr::V4(Ipv4Addr::new(255, 255, 255, 240)), 28),
            (IpAddr::V6(Ipv6Addr::UNSPECIFIED), 124),
            (IpAddr::V6(Ipv6Addr::from(u128::MAX - 15)), 124),
        ]
    }

    /// The address `offset` past `start`, in its family.
    fn offset(start: IpAddr, offset: u32) -> IpAddr {
        match start {
            IpAddr::V4(four) => IpAddr::V4(Ipv4Addr::from(u32::from(four) + offset)),
            IpAddr::V6(six) => IpAddr::V6(Ipv6Addr::from(u128::from(six) + u128::from(offset))),
        }
    }

    /// Every range inside a window: 31 of them, from the whole window to each address.
    fn inside(start: IpAddr, prefix: u8) -> Vec<IpNet> {
        (prefix..=prefix + 4)
            .flat_map(|bits| {
                let size = 1u32 << (prefix + 4 - bits);
                (0..16 / size).map(move |at| IpNet::new(offset(start, at * size), bits).unwrap())
            })
            .collect()
    }

    /// The ranges above a window: one bit wider, half of the family, a quarter of the bits, and
    /// the whole family.
    fn above(start: IpAddr, prefix: u8) -> Vec<IpNet> {
        let width = prefix + 4;
        [prefix - 1, width / 4, 1, 0]
            .into_iter()
            .map(|bits| IpNet::new(mask(start, bits), bits).unwrap())
            .collect()
    }

    /// `IpNet::union_covers` agrees with a walk of the addresses of each inner range, one by one,
    /// for 20,000 drawn cases at both ends of both families. Each case takes one window. Its inner
    /// ranges are 1 to 3 drawn from inside it, and its outer ranges 0 to 6, most from inside it and
    /// the rest from anywhere: the other windows, the ranges above them, the other family. The walk
    /// reads `IpNet::contains` alone. Some cases only the union of two ranges or more covers.
    #[test]
    fn a_union_covers_as_its_addresses_do_in_both_families_at_both_ends() {
        let inner_pool: Vec<IpNet> = windows()
            .into_iter()
            .flat_map(|(start, prefix)| inside(start, prefix))
            .collect();
        let mut outer_pool = inner_pool.clone();
        for (start, prefix) in windows() {
            outer_pool.extend(above(start, prefix));
        }
        assert_eq!((inner_pool.len(), outer_pool.len()), (124, 140));
        let mut state = 0x2545_f491_4f6c_dd1du64;
        let mut draw = |bound: usize| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            usize::try_from(state >> 33).unwrap() % bound
        };
        let (mut covered, mut refused, mut unions) = (0, 0, 0);
        for case in 0..20_000 {
            // One window for the case, so its ranges meet and nest often. A quarter of the outer
            // ranges come from anywhere: the other windows, the ranges above, the other family.
            let window = &inner_pool[31 * draw(4)..][..31];
            let outer: Vec<IpNet> = (0..draw(7))
                .map(|_| match draw(4) {
                    0 => outer_pool[draw(outer_pool.len())],
                    _ => window[draw(31)],
                })
                .collect();
            let inner: Vec<IpNet> = (0..1 + draw(3)).map(|_| window[draw(31)]).collect();
            let addresses = |net: &IpNet| {
                let size = 1u32 << (u32::from(width_of(net.address())) - u32::from(net.prefix()));
                (0..size)
                    .map(|at| offset(net.address(), at))
                    .collect::<Vec<IpAddr>>()
            };
            let walked = inner.iter().all(|net| {
                addresses(net)
                    .iter()
                    .all(|address| outer.iter().any(|range| range.contains(*address)))
            });
            // A case that only the union covers: an inner range that no outer range holds alone.
            let alone = |net: &IpNet| {
                outer.iter().any(|range| {
                    addresses(net)
                        .iter()
                        .all(|address| range.contains(*address))
                })
            };
            unions += usize::from(walked && !inner.iter().all(alone));
            assert_eq!(
                IpNet::union_covers(&outer, &inner),
                walked,
                "case {case}: {outer:?} over {inner:?}"
            );
            match walked {
                true => covered += 1,
                false => refused += 1,
            }
        }
        assert!(
            covered > 1_000 && refused > 1_000 && unions > 20,
            "{covered} covered, {refused} refused, {unions} by a union alone"
        );
    }

    /// The cases of the warnings of `12-zone-replication/02-axfr.md`, and three that each name a
    /// rule of the sweep: the families apart, a range nested in another, and two ranges that meet.
    #[test]
    fn the_ranges_of_the_warnings_cover_as_the_design_says() {
        let nets = |texts: &[&str]| -> Vec<IpNet> {
            texts
                .iter()
                .map(|text| IpNet::parse(text).unwrap())
                .collect()
        };
        let covers =
            |outer: &[&str], inner: &[&str]| IpNet::union_covers(&nets(outer), &nets(inner));
        assert!(
            covers(&["0.0.0.0/1", "128.0.0.0/1"], &["0.0.0.0/0"]),
            "two halves of IPv4"
        );
        assert!(!covers(&["0.0.0.0/1"], &["0.0.0.0/0"]), "one half");
        assert!(
            covers(&["::/1", "8000::/1"], &["::/0"]),
            "two halves of IPv6"
        );
        assert!(
            !covers(&["10.0.0.0/16"], &["10.0.0.0/8"]),
            "a narrow query_from"
        );
        assert!(
            covers(&["10.0.0.0/8"], &["10.0.0.0/16"]),
            "a wide query_from"
        );
        assert!(covers(
            &["ffff::/16"],
            &["ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"]
        ));
        assert!(
            !covers(&["0.0.0.0/28"], &["::/124"]),
            "the same numbers in another family"
        );
        assert!(covers(&["0.0.0.0/28"], &["0.0.0.0/28"]));
        let nested = ["10.0.0.0/29", "10.0.0.2/31", "10.0.0.8/29"];
        assert!(
            covers(&nested, &["10.0.0.0/28"]),
            "a range nested in the first"
        );
        assert!(
            covers(&["10.0.0.0/25", "10.0.0.128/25"], &["10.0.0.0/24"]),
            "two that meet"
        );
        assert!(
            !covers(&["10.0.0.0/25", "10.0.0.129/32"], &["10.0.0.0/24"]),
            "a gap of one"
        );
    }

    #[test]
    fn a_bare_address_is_a_range_of_one() {
        let net = IpNet::parse("192.168.1.10").expect("an address");
        assert!(net.contains("192.168.1.10".parse().unwrap()));
        assert!(!net.contains("192.168.1.11".parse().unwrap()));
    }

    #[test]
    fn a_prefix_covers_the_addresses_under_it() {
        let net = IpNet::parse("192.168.10.0/24").expect("a subnet");
        assert!(net.contains("192.168.10.1".parse().unwrap()));
        assert!(net.contains("192.168.10.255".parse().unwrap()));
        assert!(!net.contains("192.168.11.1".parse().unwrap()));
    }

    #[test]
    fn a_v6_address_and_prefix_are_read_the_same_way() {
        let net = IpNet::parse("2001:db8:20::/64").expect("a v6 subnet");
        assert!(net.contains("2001:db8:20::1".parse().unwrap()));
        assert!(!net.contains("2001:db8:21::1".parse().unwrap()));
    }

    #[test]
    fn a_v4_range_never_contains_a_v6_address() {
        let net = IpNet::parse("0.0.0.0/0").expect("every v4 address");
        assert!(!net.contains("::1".parse().unwrap()));
    }

    #[test]
    fn zero_bits_is_every_address_of_that_family() {
        let net = IpNet::parse("0.0.0.0/0").expect("every v4 address");
        assert!(net.contains("255.255.255.255".parse().unwrap()));
    }

    /// An address that holds a bit outside its own prefix is refused rather than rounded down
    /// to the network address it named part of, the same reason an inconsistent setting
    /// elsewhere in `blocking.toml` is refused rather than guessed at.
    #[test]
    fn an_address_with_a_bit_outside_its_prefix_is_refused() {
        assert!(IpNet::parse("192.168.1.42/24").is_none());
        assert!(
            IpNet::parse("192.168.10.0/24").is_some(),
            "the network address itself"
        );
        assert!(IpNet::parse("255.255.255.255/0").is_none());
        assert!(IpNet::parse("0.0.0.0/0").is_some());
    }

    /// Two spellings of one range compare equal, because both had to be its canonical address
    /// to be read at all. A version of this compared one spelling with itself, which held
    /// nothing to the rule, so each pair here is written two ways. Each side is parsed with
    /// `expect` rather than compared as an `Option`, because two `None` values are equal and
    /// a pair that stopped parsing would pass. Both found by review.
    #[test]
    fn two_spellings_of_one_range_are_equal() {
        let read = |text: &str| IpNet::parse(text).unwrap_or_else(|| panic!("{text} is a range"));

        // A bare address against the width of its family spelled out.
        assert_eq!(read("10.0.0.1"), read("10.0.0.1/32"));
        assert_eq!(read("::1"), read("0:0:0:0:0:0:0:1/128"));
        // Zeros expanded, and upper case hexadecimal.
        assert_eq!(read("2001:db8:20::/64"), read("2001:0db8:0020:0000::/64"));
        assert_eq!(read("2001:DB8:20::/64"), read("2001:db8:20::/64"));

        // Two ranges, so a different address or a different width is a different value.
        assert_ne!(read("192.168.10.0/24"), read("192.168.11.0/24"));
        assert_ne!(read("10.0.0.0/24"), read("10.0.0.0/25"));
    }

    #[test]
    fn what_is_not_an_address_or_a_subnet() {
        assert!(IpNet::parse("not an address").is_none());
        assert!(
            IpNet::parse("192.168.1.10/33").is_none(),
            "past the v4 width"
        );
        assert!(IpNet::parse("::1/129").is_none(), "past the v6 width");
        assert!(IpNet::parse("192.168.1.10/nope").is_none());
    }

    /// What the client table sorts and compares on: the start of the range, the
    /// bits, and whether the two make it one address.
    #[test]
    fn a_range_says_where_it_starts_and_how_wide_it_is() {
        let net = IpNet::parse("192.168.10.0/24").expect("a subnet");
        assert_eq!(net.address(), "192.168.10.0".parse::<IpAddr>().unwrap());
        assert_eq!(net.prefix(), 24);
        assert!(!net.is_one_address());

        let host = IpNet::parse("10.0.0.1").expect("an address");
        assert_eq!(host.prefix(), 32, "a bare v4 address is every bit of it");
        assert!(host.is_one_address());
        assert_eq!(
            host,
            IpNet::parse("10.0.0.1/32").expect("the same range, spelled out")
        );

        let six = IpNet::parse("2001:db8::1").expect("a v6 address");
        assert_eq!(six.prefix(), 128, "and a bare v6 address is 128 of them");
        assert!(six.is_one_address());
        assert!(
            !IpNet::parse("2001:db8::/64")
                .expect("a v6 subnet")
                .is_one_address()
        );
    }

    #[test]
    fn display_writes_a_host_bare_and_a_range_with_its_bits() {
        assert_eq!(
            IpNet::parse("192.168.1.10").unwrap().to_string(),
            "192.168.1.10"
        );
        assert_eq!(
            IpNet::parse("192.168.10.0/24").unwrap().to_string(),
            "192.168.10.0/24"
        );
        assert_eq!(IpNet::parse("::1").unwrap().to_string(), "::1");
    }

    /// The mapped and the compatible forms hold an IPv4 address. `::`, `::1`, a native IPv6
    /// address and an IPv4 address do not.
    #[test]
    fn an_ipv6_address_that_holds_an_ipv4_one_is_found() {
        let embeds = |text: &str| embeds_ipv4_address(text.parse().expect("an address"));
        assert!(embeds("::ffff:192.0.2.1"));
        assert!(embeds("::192.0.2.1"));
        assert!(embeds("::0.0.0.2"));
        assert!(!embeds("::"));
        assert!(!embeds("::1"));
        assert!(!embeds("2001:db8::1"));
        assert!(!embeds("::1:0:0:1"));
        assert!(!embeds("192.0.2.1"));
    }
}
