//! A list of addresses and subnets that can take some of them away again.
//!
//! An entry that starts with `!` denies its range. For an address, the entry with the longest
//! prefix that holds it decides, so the order of the entries does not count.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use dns_proto::IpNet;

/// Whether an entry allows its range or denies it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Sign {
    /// An entry written with no `!`.
    Allow,
    /// An entry written with `!` in front of its range.
    Deny,
}

/// One entry of an [`AccessList`]: a range, and whether it allows or denies it.
///
/// Any range with either sign is an entry. What a list refuses is a matter of the other entries,
/// so [`AccessList::new`] checks it, not this type.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AccessEntry {
    /// The range that the entry names.
    pub net: IpNet,
    /// Whether the entry allows the range or denies it.
    pub sign: Sign,
}

impl AccessEntry {
    /// An entry that allows `net`.
    #[must_use]
    pub fn allow(net: IpNet) -> Self {
        Self {
            net,
            sign: Sign::Allow,
        }
    }

    /// An entry that denies `net`.
    #[must_use]
    pub fn deny(net: IpNet) -> Self {
        Self {
            net,
            sign: Sign::Deny,
        }
    }

    /// Read one entry: a range as [`IpNet::parse`] reads it, with `!` right in front of it for a
    /// deny entry.
    ///
    /// Returns `None` where the rest is not a range. So `!!10.0.0.0/8`, `! 10.0.0.0/8` and `!`
    /// alone are refused, as `192.168.1.42/24` is.
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        match text.strip_prefix('!') {
            Some(range) => IpNet::parse(range).map(Self::deny),
            None => IpNet::parse(text).map(Self::allow),
        }
    }
}

impl fmt::Display for AccessEntry {
    /// The range as [`IpNet`] writes it, with `!` in front for a deny entry. [`AccessEntry::parse`]
    /// reads it back, so the writer of a generation keeps the sign of every entry.
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.sign {
            Sign::Allow => write!(out, "{}", self.net),
            Sign::Deny => write!(out, "!{}", self.net),
        }
    }
}

/// Why [`AccessList::new`] refused a list.
///
/// A detail error rather than a crate error, the same as `NameProblem`: the caller names the file
/// and the setting, and this says what was wrong with the entries. Each one is a list in which an
/// entry cannot mean what it says, so a typo is the likely cause.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum AccessProblem {
    /// An entry, of either sign, whose range writes IPv4 addresses in the IPv6 form: the mapped
    /// form `::ffff:0:0/96`, the compatible form `::/96`, or a range inside one of them.
    ///
    /// [`AccessList::allows`] reads a mapped address as the IPv4 address that it holds, so such an
    /// entry decides no client at all. `!::ffff:10.1.0.0/112` under `::/0` reads like a deny of
    /// `10.1.0.0/16` and denies nobody. The same rule as `not_a_mapped_range` of `config`, so the
    /// type holds it whatever its caller checks.
    #[error(
        "{0} writes IPv4 addresses in the IPv6 form. A client of them arrives as an IPv4 address, \
         so the entry decides no client. Write each IPv4 range in the IPv4 form"
    )]
    MappedRange(AccessEntry),
    /// One entry is written twice, with the same sign.
    #[error("{0} is named twice, and one range holds a client once")]
    NamedTwice(AccessEntry),
    /// One range is both allowed and denied, so the longest prefix cannot decide between them.
    #[error("{0} is both allowed and denied, so neither entry can decide. Keep one of the two")]
    AllowedAndDenied(IpNet),
    /// Every entry denies, so the list allows nobody.
    #[error(
        "every entry is a deny entry, so the list allows nobody. Name the ranges to allow, and \
         the ranges to deny inside them"
    )]
    DenyAlone,
    /// A deny entry that no shorter entry holds, so it takes away nothing that the list allows.
    #[error(
        "!{0} lies inside no allow entry, so it denies nothing that the list allows. A deny entry \
         takes a range away from a wider allow entry"
    )]
    DenyOutside(IpNet),
    /// A deny entry whose closest shorter entry is a deny entry too, which denies it already.
    #[error("!{deny} lies inside !{outer}, which denies it already")]
    DenyInsideDeny {
        /// The deny entry that changes nothing.
        deny: IpNet,
        /// The closest shorter entry that holds it.
        outer: IpNet,
    },
    /// A deny entry whose every address longer allow entries hold, so the longer entries decide
    /// every address of it, and to remove it changes nothing.
    ///
    /// A deny entry inside one of those allow entries can still deny a part of the range. It is
    /// that deny entry that decides there, not this one.
    #[error(
        "longer entries decide every address of !{0}, so removing it changes nothing. Remove it, \
         or remove the longer allow entries that hold its whole range"
    )]
    DenyGivenBack(IpNet),
}

/// A refusal of [`AccessList::read`]: what is wrong, and which entry it is about.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("{problem}")]
pub struct AccessRefusal {
    /// What is wrong with the list.
    pub problem: AccessProblem,
    /// The index of the entry that the refusal is about, from 0, in the order that `read` took
    /// the entries. `None` for a refusal of the list as a whole, which is a list of deny entries
    /// alone. For a range written twice it is the later of the two entries, and for an allow and
    /// a deny of one range it is the later of the two. For a deny entry that decides nothing it
    /// is that deny entry.
    pub at: Option<usize>,
}

/// A list of addresses and subnets that a server trusts, where an entry can deny a range inside
/// another one.
///
/// `allow_recursion`, `encrypted_allow_recursion`, `api_trust` and `http_trust` read this type.
/// The two recursion lists read it through [`crate::Recursion`].
/// For an address, the entry with the longest prefix that holds it decides, allow or deny. An
/// address that no entry holds is outside the list.
///
/// It has three views, and each reader takes the one it needs:
///
/// - [`AccessList::entries`]: each entry with its sign, in the order of the file. The writer of a
///   generation writes these back.
/// - [`AccessList::allow_entries`]: the ranges of the allow entries, read with no deny applied.
///   The refusal of a list that trusts a whole family reads these, for `api_trust` and
///   `http_trust`, so a deny entry cannot get past it.
/// - [`AccessList::allowed_set`]: the addresses that the list allows, after the longest prefix
///   decides. [`AccessList::allows`] and [`AccessList::covers`] read it.
///
/// [`AccessList::new`] is the one way to make a list other than the empty one, and it refuses a
/// list in which an entry cannot mean what it says. One concrete type for the four lists, and no
/// trait.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct AccessList {
    entries: Vec<AccessEntry>,
    allow_entries: Vec<IpNet>,
    allowed: Vec<IpNet>,
}

impl AccessList {
    /// The list of `entries`, or the first reason it cannot mean what it says.
    ///
    /// Refused, in this order:
    ///
    /// 1. an entry of either sign that writes IPv4 addresses in the IPv6 form;
    /// 2. one range written twice, with one sign or with both;
    /// 3. a list of deny entries alone;
    /// 4. a deny entry that does not change the allowed set. That is a deny whose closest shorter
    ///    entry is not an allow: a deny inside another deny, or inside no entry at all. It is also
    ///    a deny whose whole range longer allow entries hold.
    ///
    /// The empty list is read. It allows nobody, which is what `allow_recursion = []` asks for.
    ///
    /// The checks of a file stay with its reader: a range with a bit outside its prefix, which
    /// [`IpNet`] cannot hold, and the limit of entries. The reader checks the count before it calls
    /// this, so a long list never reaches the comparisons below.
    ///
    /// Each check compares every pair of entries, which is cheap for the 64 entries that a file
    /// takes at most, and runs once at the read of the file.
    pub fn new(entries: Vec<AccessEntry>) -> Result<Self, AccessProblem> {
        Self::read(entries).map_err(|refusal| refusal.problem)
    }

    /// [`AccessList::new`], with the place of the entry that the refusal is about.
    ///
    /// The checks and their order are those of `new`. The caller of a file puts the place in the
    /// setting of its refusal, such as `allow_recursion[2]`, so that a console shows the refusal
    /// under the entry.
    ///
    /// # Errors
    ///
    /// The refusal of `new`, as an [`AccessRefusal`].
    pub fn read(entries: Vec<AccessEntry>) -> Result<Self, AccessRefusal> {
        let refuse = |problem, at| Err(AccessRefusal { problem, at });
        if let Some((at, entry)) = entries
            .iter()
            .enumerate()
            .find(|(_, entry)| in_mapped_space(entry.net))
        {
            return refuse(AccessProblem::MappedRange(*entry), Some(at));
        }
        for (at, entry) in entries.iter().enumerate() {
            if let Some(earlier) = entries[..at].iter().find(|other| other.net == entry.net) {
                return refuse(
                    match earlier.sign == entry.sign {
                        true => AccessProblem::NamedTwice(*entry),
                        false => AccessProblem::AllowedAndDenied(entry.net),
                    },
                    Some(at),
                );
            }
        }
        if !entries.is_empty() && entries.iter().all(|entry| entry.sign == Sign::Deny) {
            return refuse(AccessProblem::DenyAlone, None);
        }
        for (at, deny) in entries
            .iter()
            .enumerate()
            .filter(|(_, entry)| entry.sign == Sign::Deny)
        {
            let deny = deny.net;
            let closest = entries
                .iter()
                .filter(|outer| {
                    outer.net.prefix() < deny.prefix() && outer.net.contains(deny.address())
                })
                .max_by_key(|outer| outer.net.prefix());
            match closest {
                None => return refuse(AccessProblem::DenyOutside(deny), Some(at)),
                Some(outer) if outer.sign == Sign::Deny => {
                    return refuse(
                        AccessProblem::DenyInsideDeny {
                            deny,
                            outer: outer.net,
                        },
                        Some(at),
                    );
                }
                Some(_) => {}
            }
            // Allow entries alone: where a longer deny is part of the cover, that deny is the one
            // inside a deny, and the refusal names it, in whatever order the rows are.
            let longer: Vec<IpNet> = entries
                .iter()
                .filter(|inner| inner.sign == Sign::Allow)
                .map(|inner| inner.net)
                .filter(|inner| inner.prefix() > deny.prefix() && deny.contains(inner.address()))
                .collect();
            if IpNet::union_covers(&longer, &[deny]) {
                return refuse(AccessProblem::DenyGivenBack(deny), Some(at));
            }
        }
        let allow_entries = entries
            .iter()
            .filter(|entry| entry.sign == Sign::Allow)
            .map(|entry| entry.net)
            .collect();
        let allowed = allowed_ranges(&entries);
        Ok(Self {
            entries,
            allow_entries,
            allowed,
        })
    }

    /// Each entry with its sign, in the order of the file.
    #[must_use]
    pub fn entries(&self) -> &[AccessEntry] {
        &self.entries
    }

    /// The ranges of the allow entries, in the order of the file, with no deny applied.
    ///
    /// The refusal of a list that trusts a whole family reads these:
    /// that of `api_trust` and that of `http_trust`. So `["0.0.0.0/0", "!192.168.0.0/16"]` holds
    /// every IPv4 address here, even though its allowed set does not.
    #[must_use]
    pub fn allow_entries(&self) -> &[IpNet] {
        &self.allow_entries
    }

    /// The addresses that the list allows, after the longest prefix decides.
    ///
    /// Disjoint ranges, the IPv4 ones first and then the IPv6 ones, each family in the order of
    /// its addresses. Each run of allowed addresses is cut into the fewest ranges that hold it, so
    /// two lists that allow the same addresses have the same set, whatever their entries.
    ///
    /// The ranges are in the numbers of each family, as the entries are written. An IPv6 range
    /// such as `::/0` holds the IPv4-mapped addresses as numbers, but [`AccessList::allows`] reads
    /// a mapped address as the IPv4 address that it holds.
    #[must_use]
    pub fn allowed_set(&self) -> &[IpNet] {
        &self.allowed
    }

    /// Whether the list allows `address`.
    ///
    /// The entry with the longest prefix that holds the address decides, and an address that no
    /// entry holds is not allowed. The answer comes from the allowed set, which holds the same
    /// decisions, with one search of its sorted ranges.
    ///
    /// The address is read in its canonical form first, so `::ffff:10.1.1.1` is `10.1.1.1`
    /// whatever the caller passes. A caller that forgets that cannot slip past a deny entry with
    /// an IPv4-mapped address.
    #[must_use]
    pub fn allows(&self, address: IpAddr) -> bool {
        let address = address.to_canonical();
        let key = key_of(address);
        let after = self.allowed.partition_point(|range| start_of(range) <= key);
        after
            .checked_sub(1)
            .and_then(|at| self.allowed.get(at))
            .is_some_and(|range| range.contains(address))
    }

    /// Whether the allowed set holds every address of each of `nets`.
    ///
    /// A denied hole inside a net counts as a hole, and an allow entry that fills it again counts
    /// as filled. The two checks of an ANAME ask this of the `query_from` of a zone, through
    /// [`crate::Recursion::covers`]. An empty `nets` is covered by any list.
    ///
    /// A net is read as numbers of the family that it is written in, as [`IpNet::union_covers`]
    /// reads it, so a list that allows `::/0` covers `::/0`, as it does today. That is never looser
    /// than [`AccessList::allows`]. For an IPv4 net, the numbers and the canonical addresses are the
    /// same. An IPv6 net such as `::/0` also holds the numbers of the IPv4-mapped addresses, and
    /// both `allows` and the match of `query_from` (`in_query_from` of `pipeline`) read a mapped
    /// address as IPv4. So no client of an IPv6 net is ever a mapped one, and the check of those
    /// numbers can only refuse more than it must, never less.
    #[must_use]
    pub fn covers(&self, nets: &[IpNet]) -> bool {
        IpNet::union_covers(&self.allowed, nets)
    }
}

/// The disjoint ranges that `entries` allow, after the longest prefix decides, in the order of
/// [`AccessList::allowed_set`].
///
/// Each entry starts and ends a span of numbers of its family. Between two of those bounds every
/// address is held by the same entries, so one longest-prefix search at the first address of each
/// piece decides the whole piece. The allowed pieces are joined where they meet, and each joined
/// span is cut into the fewest ranges that hold it.
///
/// Where one range is written with both signs, the first entry of the longest prefix decides.
/// [`AccessList::new`] refuses such a list before it calls this.
fn allowed_ranges(entries: &[AccessEntry]) -> Vec<IpNet> {
    let mut allowed = Vec::new();
    for six in [false, true] {
        let spans: Vec<(u128, u128, u8, Sign)> = entries
            .iter()
            .filter(|entry| entry.net.address().is_ipv6() == six)
            .map(|entry| {
                let (_, first, last) = bounds(&entry.net);
                (first, last, entry.net.prefix(), entry.sign)
            })
            .collect();
        let last_of_family = match six {
            true => u128::MAX,
            false => u128::from(u32::MAX),
        };
        let mut cuts: Vec<u128> = spans.iter().map(|span| span.0).collect();
        cuts.extend(
            spans
                .iter()
                .filter(|span| span.1 < last_of_family)
                .map(|span| span.1 + 1),
        );
        cuts.sort_unstable();
        cuts.dedup();
        let mut joined: Vec<(u128, u128)> = Vec::new();
        for (at, low) in cuts.iter().copied().enumerate() {
            let high = match cuts.get(at + 1) {
                Some(next) => next - 1,
                None => last_of_family,
            };
            let mut decides: Option<(u8, Sign)> = None;
            for (first, last, prefix, sign) in &spans {
                if *first <= low && low <= *last && decides.is_none_or(|(bits, _)| *prefix > bits) {
                    decides = Some((*prefix, *sign));
                }
            }
            if !matches!(decides, Some((_, Sign::Allow))) {
                continue;
            }
            match joined.last_mut() {
                Some((_, end)) if *end + 1 == low => *end = high,
                _ => joined.push((low, high)),
            }
        }
        for (low, high) in joined {
            cut_into_ranges(six, low, high, &mut allowed);
        }
    }
    allowed
}

/// Whether `net` writes IPv4 addresses in the IPv6 form: it starts at a mapped or a compatible
/// address, or it is `::/96` or a range inside it that holds more than `::` and `::1`.
///
/// The rule of `not_a_mapped_range` in `settings/src/check.rs`. `::/127`, `::` and `::1` mean
/// themselves, and `::1` is a default of `allow_recursion`.
fn in_mapped_space(net: IpNet) -> bool {
    match net.address() {
        IpAddr::V4(_) => false,
        IpAddr::V6(six) => {
            dns_proto::ip_net::embeds_ipv4_address(net.address())
                || ((96..127).contains(&net.prefix()) && six.segments()[..6] == [0; 6])
        }
    }
}

/// Push the fewest ranges that hold every number from `low` to `high` of one family, and nothing
/// else, in order. Each range is the widest one that starts at the next number left and ends at
/// `high` or before.
fn cut_into_ranges(six: bool, mut low: u128, high: u128, out: &mut Vec<IpNet>) {
    let width: u32 = match six {
        true => 128,
        false => 32,
    };
    loop {
        // The host bits of the widest range that can start at `low`.
        let mut host_bits = match low {
            0 => width,
            low => low.trailing_zeros().min(width),
        };
        while host_bits > 0 && hosts(host_bits) > high - low {
            host_bits -= 1;
        }
        let end = low + hosts(host_bits);
        let address = match six {
            true => IpAddr::V6(Ipv6Addr::from(low)),
            false => match u32::try_from(low) {
                Ok(four) => IpAddr::V4(Ipv4Addr::from(four)),
                Err(_) => return,
            },
        };
        // `low` has no bit set below `host_bits` and is inside the family, so the range is
        // always one that `IpNet` holds.
        if let Some(net) = u8::try_from(width - host_bits)
            .ok()
            .and_then(|prefix| IpNet::new(address, prefix))
        {
            out.push(net);
        }
        if end >= high {
            return;
        }
        low = end + 1;
    }
}

/// The count of addresses past the first in a range of `host_bits` host bits.
fn hosts(host_bits: u32) -> u128 {
    u128::MAX.checked_shr(128 - host_bits).unwrap_or(0)
}

/// Whether `net` is IPv6, with its first and its last address as numbers of its family.
fn bounds(net: &IpNet) -> (bool, u128, u128) {
    let (six, first, width) = match net.address() {
        IpAddr::V4(four) => (false, u128::from(u32::from(four)), 32),
        IpAddr::V6(six) => (true, u128::from(six), 128),
    };
    (six, first, first | hosts(width - u32::from(net.prefix())))
}

/// The sort key of an address: its family, the IPv4 one first, then its number.
fn key_of(address: IpAddr) -> (bool, u128) {
    match address {
        IpAddr::V4(four) => (false, u128::from(u32::from(four))),
        IpAddr::V6(six) => (true, u128::from(six)),
    }
}

/// The sort key of the first address of `net`.
fn start_of(net: &IpNet) -> (bool, u128) {
    key_of(net.address())
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    fn entry(text: &str) -> AccessEntry {
        AccessEntry::parse(text).unwrap_or_else(|| panic!("{text} is an entry"))
    }

    fn entries(texts: &[&str]) -> Vec<AccessEntry> {
        texts.iter().map(|text| entry(text)).collect()
    }

    fn list(texts: &[&str]) -> AccessList {
        AccessList::new(entries(texts)).unwrap_or_else(|problem| panic!("{texts:?}: {problem}"))
    }

    fn refusal(texts: &[&str]) -> AccessProblem {
        AccessList::new(entries(texts)).expect_err("the list is refused")
    }

    fn net(text: &str) -> IpNet {
        IpNet::parse(text).unwrap_or_else(|| panic!("{text} is a range"))
    }

    fn address(text: &str) -> IpAddr {
        text.parse()
            .unwrap_or_else(|_| panic!("{text} is an address"))
    }

    fn shown(nets: &[IpNet]) -> Vec<String> {
        nets.iter().map(ToString::to_string).collect()
    }

    /// An exception inside an exception: every address of `10.0.0.0/8` but `10.1.0.0/16`, and
    /// inside that `10.1.2.0/24` again. An address outside every entry is outside the list.
    #[test]
    fn an_exception_inside_an_exception_decides_by_the_longest_prefix() {
        let list = list(&["10.0.0.0/8", "!10.1.0.0/16", "10.1.2.0/24"]);
        assert!(!list.allows(address("10.1.5.1")), "inside the deny");
        assert!(list.allows(address("10.1.2.1")), "inside the allow again");
        assert!(list.allows(address("10.2.0.1")), "outside the deny");
        assert!(!list.allows(address("11.0.0.1")), "outside every entry");
        assert!(!list.allows(address("10.1.3.0")), "next to the allow again");
        assert!(
            list.allows(address("10.0.255.255")),
            "the edge below the deny"
        );
        assert!(list.allows(address("10.2.0.0")), "the edge above the deny");
        assert!(
            !list.allows(address("10.1.0.0")),
            "the first address of the deny"
        );
        assert!(
            !list.allows(address("10.1.255.255")),
            "the last address of the deny"
        );
    }

    /// Every order of the entries of the example gives the same decision for every address, and
    /// the same allowed set, written by hand.
    #[test]
    fn the_order_of_the_entries_does_not_change_a_decision() {
        let texts = ["10.0.0.0/8", "!10.1.0.0/16", "10.1.2.0/24"];
        let orders = [
            [0, 1, 2],
            [0, 2, 1],
            [1, 0, 2],
            [1, 2, 0],
            [2, 0, 1],
            [2, 1, 0],
        ];
        let expected = [
            "10.0.0.0/16",
            "10.1.2.0/24",
            "10.2.0.0/15",
            "10.4.0.0/14",
            "10.8.0.0/13",
            "10.16.0.0/12",
            "10.32.0.0/11",
            "10.64.0.0/10",
            "10.128.0.0/9",
        ];
        for order in orders {
            let written: Vec<&str> = order.iter().map(|at| texts[*at]).collect();
            let list = list(&written);
            assert_eq!(shown(list.allowed_set()), expected, "{written:?}");
            assert!(!list.allows(address("10.1.5.1")), "{written:?}");
            assert!(list.allows(address("10.1.2.1")), "{written:?}");
            assert!(list.allows(address("10.2.0.1")), "{written:?}");
            assert_eq!(
                list.entries()
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>(),
                written,
                "the entries keep the order of the file"
            );
        }
    }

    /// One range with both signs: neither can decide, in either order.
    #[test]
    fn an_allow_and_a_deny_of_one_range_are_refused() {
        for texts in [["10.0.0.0/8", "!10.0.0.0/8"], ["!10.0.0.0/8", "10.0.0.0/8"]] {
            assert_eq!(
                refusal(&texts),
                AccessProblem::AllowedAndDenied(net("10.0.0.0/8")),
                "{texts:?}"
            );
        }
        assert_eq!(
            refusal(&["10.0.0.0/8", "!10.1.0.0/16", "10.1.0.0/16"]),
            AccessProblem::AllowedAndDenied(net("10.1.0.0/16"))
        );
    }

    /// One range with one sign, twice: a typo in one of the two.
    #[test]
    fn a_range_named_twice_is_refused_with_either_sign() {
        assert_eq!(
            refusal(&["10.0.0.0/8", "10.0.0.0/8"]),
            AccessProblem::NamedTwice(entry("10.0.0.0/8"))
        );
        assert_eq!(
            refusal(&["10.0.0.0/8", "!10.1.0.0/16", "!10.1.0.0/16"]),
            AccessProblem::NamedTwice(entry("!10.1.0.0/16"))
        );
        // Two spellings of one range are one range.
        assert_eq!(
            refusal(&["10.0.0.1", "10.0.0.1/32"]),
            AccessProblem::NamedTwice(entry("10.0.0.1"))
        );
    }

    /// A deny inside a deny, a deny inside no entry, and a deny that longer entries give back
    /// whole: each one changes nothing, and each control beside it is read.
    #[test]
    fn a_deny_that_changes_nothing_is_refused() {
        assert_eq!(
            refusal(&["10.0.0.0/8", "!10.1.0.0/16", "!10.1.2.0/24"]),
            AccessProblem::DenyInsideDeny {
                deny: net("10.1.2.0/24"),
                outer: net("10.1.0.0/16"),
            }
        );
        // The control: the inner deny inside an allow inside the deny.
        list(&[
            "10.0.0.0/8",
            "!10.1.0.0/16",
            "10.1.2.0/24",
            "!10.1.2.128/25",
        ]);

        assert_eq!(
            refusal(&["10.0.0.0/8", "!192.168.0.0/16"]),
            AccessProblem::DenyOutside(net("192.168.0.0/16"))
        );
        // A range of the other family holds no address of this one, whatever the numbers say.
        assert_eq!(
            refusal(&["::/0", "!10.0.0.0/8"]),
            AccessProblem::DenyOutside(net("10.0.0.0/8"))
        );
        // A wider deny holds an allow, and it is the allow that sits inside, not the deny.
        assert_eq!(
            refusal(&["10.1.0.0/16", "!10.0.0.0/8"]),
            AccessProblem::DenyOutside(net("10.0.0.0/8"))
        );

        assert_eq!(
            refusal(&["10.0.0.0/8", "!10.1.0.0/16", "10.1.0.0/17", "10.1.128.0/17"]),
            AccessProblem::DenyGivenBack(net("10.1.0.0/16"))
        );
        // The control: one half given back leaves the other half denied.
        let half = list(&["10.0.0.0/8", "!10.1.0.0/16", "10.1.0.0/17"]);
        assert!(!half.allows(address("10.1.128.1")));
        assert!(half.allows(address("10.1.0.1")));
        // A deny of one address that an allow of the same address cannot give back, and one that
        // two allows give back as halves of four.
        assert_eq!(
            refusal(&[
                "10.0.0.0/24",
                "!10.0.0.0/30",
                "10.0.0.0/31",
                "10.0.0.2/32",
                "10.0.0.3/32"
            ]),
            AccessProblem::DenyGivenBack(net("10.0.0.0/30"))
        );
        list(&["10.0.0.0/24", "!10.0.0.0/30", "10.0.0.0/31", "10.0.0.2/32"]);
    }

    /// Where longer entries of both signs hold a deny whole, it is the longer deny that changes
    /// nothing, and the refusal names it in either order of the two deny rows.
    #[test]
    fn a_longer_deny_inside_a_deny_is_named_whatever_the_order() {
        for texts in [
            [
                "10.0.0.0/8",
                "!10.1.0.0/16",
                "10.1.0.0/17",
                "!10.1.128.0/17",
            ],
            [
                "10.0.0.0/8",
                "!10.1.128.0/17",
                "10.1.0.0/17",
                "!10.1.0.0/16",
            ],
        ] {
            assert_eq!(
                refusal(&texts),
                AccessProblem::DenyInsideDeny {
                    deny: net("10.1.128.0/17"),
                    outer: net("10.1.0.0/16"),
                },
                "{texts:?}"
            );
        }
    }

    /// A deny that longer allow entries hold whole is refused as given back, even where a deny
    /// inside one of them still denies a part of its range: removing the outer deny changes no
    /// decision. The message says that the longer entries decide, not that they allow.
    #[test]
    fn a_deny_that_longer_allows_hold_whole_is_refused_with_a_deny_inside_them() {
        let texts = [
            "10.0.0.0/8",
            "!10.1.0.0/16",
            "10.1.0.0/17",
            "10.1.128.0/17",
            "!10.1.2.0/24",
        ];
        let problem = refusal(&texts);
        assert_eq!(problem, AccessProblem::DenyGivenBack(net("10.1.0.0/16")));
        assert!(
            problem.to_string().starts_with(
                "longer entries decide every address of !10.1.0.0/16, so removing it changes nothing"
            ),
            "{problem}"
        );
        let without: Vec<&str> = texts
            .iter()
            .copied()
            .filter(|text| *text != "!10.1.0.0/16")
            .collect();
        let list = list(&without);
        assert!(
            !list.allows(address("10.1.2.1")),
            "the inner deny still decides"
        );
        assert!(list.allows(address("10.1.3.1")));
        assert!(list.allows(address("10.1.200.1")));
    }

    /// An entry of either sign that writes IPv4 addresses in the IPv6 form is refused, as
    /// `not_a_mapped_range` of `config` refuses it. Under `::/0`, `!::ffff:10.1.0.0/112` would read
    /// like a deny of `10.1.0.0/16`, and deny nobody. The ranges that mean themselves,
    /// and a range that holds the mapped space beside others, are read.
    #[test]
    fn an_entry_in_the_mapped_space_is_refused() {
        for (texts, refused) in [
            (
                &["::/0", "10.0.0.0/8", "!::ffff:10.1.0.0/112"][..],
                "!::ffff:10.1.0.0/112",
            ),
            (&["::ffff:10.0.0.0/104"][..], "::ffff:10.0.0.0/104"),
            (&["::ffff:0:0/96"][..], "::ffff:0.0.0.0/96"),
            (&["::ffff:192.0.2.1"][..], "::ffff:192.0.2.1"),
            (&["::192.0.2.1"][..], "::192.0.2.1"),
            (&["::/0", "!::/96"][..], "!::/96"),
            (&["::/0", "!::0.0.0.0/96"][..], "!::/96"),
            (&["::/126"][..], "::/126"),
            (&["::/0", "!::10.1.0.0/112"][..], "!::10.1.0.0/112"),
        ] {
            assert_eq!(
                refusal(texts),
                AccessProblem::MappedRange(entry(refused)),
                "{texts:?}"
            );
        }
        let problem = refusal(&["::/0", "10.0.0.0/8", "!::ffff:10.1.0.0/112"]);
        assert!(
            problem
                .to_string()
                .starts_with("!::ffff:10.1.0.0/112 writes IPv4 addresses"),
            "{problem}"
        );
        for texts in [
            &["::1"][..],
            &["::"][..],
            &["::/127"][..],
            &["::/95"][..],
            &["::/0", "!::fffe:0:0/95"][..],
            &["2001:db8::/32", "!2001:db8::ffff:0:0/96"][..],
        ] {
            list(texts);
        }
    }

    /// A list of deny entries alone allows nobody, so it is refused before each deny is, and the
    /// empty list is read.
    #[test]
    fn a_list_of_deny_entries_alone_is_refused() {
        assert_eq!(refusal(&["!10.0.0.0/8"]), AccessProblem::DenyAlone);
        assert_eq!(
            refusal(&["!10.0.0.0/8", "!192.168.0.0/16"]),
            AccessProblem::DenyAlone
        );
        let empty = list(&[]);
        assert!(!empty.allows(address("127.0.0.1")));
        assert_eq!(empty, AccessList::default());
    }

    /// `allows` reads the canonical form of an address, so an IPv4-mapped address cannot slip past
    /// a deny entry under `::/0`, and an allowed one is allowed in both forms.
    #[test]
    fn a_mapped_address_is_decided_as_its_ipv4_address() {
        let list = list(&["::/0", "10.0.0.0/8", "!10.1.0.0/16"]);
        assert!(!list.allows(address("10.1.1.1")));
        assert!(!list.allows(address("::ffff:10.1.1.1")));
        assert!(list.allows(address("10.2.0.1")));
        assert!(list.allows(address("::ffff:10.2.0.1")));
        // The control: an IPv6 address that is not mapped stays IPv6, and `::/0` allows it.
        assert!(list.allows(address("2001:db8::1")));
        assert!(!list.allows(address("192.0.2.1")));
        assert!(!list.allows(address("::ffff:192.0.2.1")));
    }

    /// A denied hole inside a net is not covered. An allow that fills it is, and one that fills
    /// part of it is not.
    #[test]
    fn covers_reads_a_denied_hole_as_a_hole() {
        let query_from = [net("10.0.0.0/8")];
        assert!(list(&["10.0.0.0/8"]).covers(&query_from), "the control");
        let holed = list(&["10.0.0.0/8", "!10.1.0.0/16"]);
        assert!(!holed.covers(&query_from));
        assert!(holed.covers(&[net("10.2.0.0/16")]), "a net beside the hole");
        assert!(
            !holed.covers(&[net("10.1.0.0/24")]),
            "a net inside the hole"
        );
        assert!(holed.covers(&[]), "no net at all");
        let filled = list(&["10.0.0.0/8", "!10.1.0.0/16", "10.1.0.0/17", "10.1.128.0/18"]);
        assert!(!filled.covers(&query_from), "a quarter of the hole stays");
        assert!(filled.covers(&[net("10.1.0.0/17"), net("10.3.0.0/16")]));
        let refilled = list(&["10.0.0.0/8", "!10.1.0.0/16", "10.1.0.0/17", "10.1.192.0/18"]);
        assert!(!refilled.covers(&query_from), "10.1.128.0/18 stays a hole");
        let holed_again = list(&[
            "10.0.0.0/8",
            "!10.1.0.0/16",
            "10.1.0.0/17",
            "10.1.128.0/18",
            "!10.1.0.0/18",
        ]);
        assert!(
            !holed_again.covers(&[net("10.1.0.0/17")]),
            "a deny inside the allow that fills it"
        );
    }

    /// A net is read in its own family, as `IpNet::union_covers` reads it today: a list of `::/0`
    /// covers `::/0`, and an IPv4 list covers no IPv6 net.
    #[test]
    fn covers_reads_a_net_in_the_family_it_is_written_in() {
        assert!(list(&["::/0"]).covers(&[net("::/0")]));
        assert!(!list(&["0.0.0.0/0"]).covers(&[net("::/0")]));
        assert!(!list(&["::/0"]).covers(&[net("0.0.0.0/0")]));
    }

    /// The three views: the entries with their signs as the file writes them, the allow entries
    /// with no deny applied, and the allowed set with the denies applied.
    #[test]
    fn each_view_holds_what_its_readers_need() {
        let list = list(&[
            "0.0.0.0/1",
            "128.0.0.0/1",
            "!192.168.0.0/16",
            "2001:db8::/32",
        ]);
        assert_eq!(
            list.entries()
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>(),
            [
                "0.0.0.0/1",
                "128.0.0.0/1",
                "!192.168.0.0/16",
                "2001:db8::/32"
            ]
        );
        assert_eq!(
            shown(list.allow_entries()),
            ["0.0.0.0/1", "128.0.0.0/1", "2001:db8::/32"]
        );
        assert_eq!(
            shown(list.allowed_set()),
            [
                "0.0.0.0/1",
                "128.0.0.0/2",
                "192.0.0.0/9",
                "192.128.0.0/11",
                "192.160.0.0/13",
                "192.169.0.0/16",
                "192.170.0.0/15",
                "192.172.0.0/14",
                "192.176.0.0/12",
                "192.192.0.0/10",
                "193.0.0.0/8",
                "194.0.0.0/7",
                "196.0.0.0/6",
                "200.0.0.0/5",
                "208.0.0.0/4",
                "224.0.0.0/3",
                "2001:db8::/32",
            ]
        );
    }

    /// Allow entries that nest or meet make one range of the allowed set, so the set of one set of
    /// addresses is one list of ranges, whatever the entries.
    #[test]
    fn allow_entries_that_nest_or_meet_make_one_range() {
        assert_eq!(
            shown(list(&["10.0.0.0/8", "10.0.0.0/16"]).allowed_set()),
            ["10.0.0.0/8"]
        );
        assert_eq!(
            shown(list(&["10.0.0.128/25", "10.0.0.0/25"]).allowed_set()),
            ["10.0.0.0/24"]
        );
        assert_eq!(
            shown(
                list(&["10.0.0.0/8", "!10.1.0.0/16", "10.1.0.0/17", "10.1.128.0/18"]).allowed_set()
            ),
            [
                "10.0.0.0/16",
                "10.1.0.0/17",
                "10.1.128.0/18",
                "10.2.0.0/15",
                "10.4.0.0/14",
                "10.8.0.0/13",
                "10.16.0.0/12",
                "10.32.0.0/11",
                "10.64.0.0/10",
                "10.128.0.0/9",
            ]
        );
    }

    /// The ends of each family: a whole family, and a deny of its last address.
    #[test]
    fn the_allowed_set_reaches_the_ends_of_each_family() {
        assert_eq!(
            shown(list(&["0.0.0.0/0", "::/0"]).allowed_set()),
            ["0.0.0.0/0", "::/0"]
        );
        let six = list(&["::/0", "!ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"]);
        assert!(!six.allows(address("ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff")));
        assert!(six.allows(address("ffff:ffff:ffff:ffff:ffff:ffff:ffff:fffe")));
        assert!(six.allows(address("::")));
        assert_eq!(six.allowed_set().len(), 128);
        let four = list(&["0.0.0.0/0", "!0.0.0.0"]);
        assert!(!four.allows(address("0.0.0.0")));
        assert!(four.allows(address("0.0.0.1")));
        assert!(four.allows(address("255.255.255.255")));
        assert_eq!(four.allowed_set().len(), 32);
    }

    /// An entry reads back as it is written, and the text of a deny keeps its `!`. Text that is
    /// not one sign and one range is refused.
    #[test]
    fn an_entry_reads_back_as_it_is_written() {
        for text in [
            "10.0.0.0/8",
            "!10.1.0.0/16",
            "::1",
            "!fd00::/8",
            "!192.0.2.1",
        ] {
            assert_eq!(entry(text).to_string(), text);
        }
        assert_eq!(entry("!10.1.0.0/16"), AccessEntry::deny(net("10.1.0.0/16")));
        assert_eq!(entry("10.1.0.0/16"), AccessEntry::allow(net("10.1.0.0/16")));
        for text in [
            "!",
            "!!10.0.0.0/8",
            "! 10.0.0.0/8",
            " !10.0.0.0/8",
            "10.0.0.0/8!",
            "!10.0.0.1/8",
        ] {
            assert_eq!(AccessEntry::parse(text), None, "{text:?}");
        }
    }

    /// A generator of the property tests, xorshift, so each seed gives one run.
    struct Draws(u64);

    impl Draws {
        fn below(&mut self, bound: usize) -> usize {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            usize::try_from(self.0 >> 33).unwrap() % bound
        }
    }

    /// The address `at` past the first of `net`.
    fn nth(net: IpNet, at: u128) -> IpAddr {
        match net.address() {
            IpAddr::V4(four) => {
                IpAddr::V4(Ipv4Addr::from(u32::from(four) + u32::try_from(at).unwrap()))
            }
            IpAddr::V6(six) => IpAddr::V6(Ipv6Addr::from(u128::from(six) + at)),
        }
    }

    /// The first address of the range one bit wider than `net`.
    fn start_of_wider(net: IpNet) -> IpAddr {
        let (six, first, _) = bounds(&net);
        let host_bits = match six {
            true => 128,
            false => 32,
        } - u32::from(net.prefix())
            + 1;
        let first = first & !hosts(host_bits);
        match six {
            true => IpAddr::V6(Ipv6Addr::from(first)),
            false => IpAddr::V4(Ipv4Addr::from(u32::try_from(first).unwrap())),
        }
    }

    /// Every address of a net small enough to walk.
    fn walk(net: IpNet) -> Vec<IpAddr> {
        let (_, first, last) = bounds(&net);
        (0..=last - first).map(|at| nth(net, at)).collect()
    }

    /// Every range inside a window of 32 addresses at `start`: 63 of them, from the window to each
    /// address.
    fn window(start: &str) -> Vec<IpNet> {
        let start = net(start);
        let width = match start.address() {
            IpAddr::V4(_) => 32,
            IpAddr::V6(_) => 128,
        };
        (0..=5u32)
            .flat_map(|host_bits| {
                let size = 1u128 << host_bits;
                (0..32 / size).map(move |at| {
                    IpNet::new(
                        nth(start, at * size),
                        u8::try_from(width - host_bits).unwrap(),
                    )
                    .unwrap()
                })
            })
            .collect()
    }

    /// The pool of entries of a drawn list: the two windows of 32 addresses, and the wider ranges
    /// that hold them, up to a whole family.
    fn pool() -> (Vec<IpNet>, Vec<IpNet>) {
        let windows: Vec<IpNet> = [window("10.0.0.0/27"), window("fd00::/123")].concat();
        let wider: Vec<IpNet> = [
            "10.0.0.0/26",
            "10.0.0.0/8",
            "0.0.0.0/0",
            "fd00::/122",
            "fd00::/8",
            "::/0",
        ]
        .iter()
        .map(|text| net(text))
        .collect();
        (windows, wider)
    }

    /// A drawn list of 1 to 7 entries, of one family most of the time. A third of the entries
    /// deny. Most come from one window, so that they nest and meet.
    ///
    /// In a third of the lists, the halves of one deny entry follow it as allow entries, both or
    /// one, so that a deny given back whole comes up as often as one given back in part.
    fn drawn(draws: &mut Draws, windows: &[IpNet], wider: &[IpNet]) -> Vec<AccessEntry> {
        let family = draws.below(2);
        let count = 1 + draws.below(7);
        let mut entries: Vec<AccessEntry> = (0..count)
            .map(|_| {
                let net = match draws.below(5) {
                    0 => wider[draws.below(wider.len())],
                    1 => windows[draws.below(windows.len())],
                    _ => windows[63 * family + draws.below(63)],
                };
                match draws.below(3) {
                    0 => AccessEntry::deny(net),
                    _ => AccessEntry::allow(net),
                }
            })
            .collect();
        let denies: Vec<IpNet> = entries
            .iter()
            .filter(|entry| entry.sign == Sign::Deny && !entry.net.is_one_address())
            .map(|entry| entry.net)
            .collect();
        if !denies.is_empty() && draws.below(3) == 0 {
            let deny = denies[draws.below(denies.len())];
            let (_, first, last) = bounds(&deny);
            let low = IpNet::new(deny.address(), deny.prefix() + 1).unwrap();
            let high = IpNet::new(nth(deny, (last - first) / 2 + 1), deny.prefix() + 1).unwrap();
            entries.push(AccessEntry::allow(low));
            if draws.below(2) == 0 {
                entries.push(AccessEntry::allow(high));
            }
        }
        entries
    }

    /// The decision for one address by a search of every entry for the longest prefix that holds
    /// its canonical form, with no allowed set.
    fn searched(entries: &[AccessEntry], address: IpAddr) -> bool {
        let address = address.to_canonical();
        entries
            .iter()
            .filter(|entry| entry.net.contains(address))
            .max_by_key(|entry| entry.net.prefix())
            .is_some_and(|entry| entry.sign == Sign::Allow)
    }

    /// The addresses that the property tests ask about: every address of both windows and of the
    /// mapped form of the IPv4 one, both ends of the wider ranges, and addresses outside them all.
    fn asked() -> Vec<IpAddr> {
        let mut asked: Vec<IpAddr> = [
            net("10.0.0.0/26"),
            net("fd00::/122"),
            net("::ffff:10.0.0.0/122"),
        ]
        .into_iter()
        .flat_map(walk)
        .collect();
        for text in [
            "0.0.0.0",
            "9.255.255.255",
            "10.0.0.64",
            "10.255.255.255",
            "11.0.0.0",
            "255.255.255.255",
            "::",
            "fcff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
            "fd00::40",
            "fdff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
            "fe00::",
            "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
            "::ffff:192.0.2.1",
        ] {
            asked.push(address(text));
        }
        asked
    }

    /// For 20,000 drawn lists, an accepted list decides every address asked as a search of every
    /// entry for the longest prefix does. Its allowed set holds disjoint ranges in order, and
    /// `covers` agrees with `allows` on every address of every net of both windows. Many lists
    /// with deny entries are read, and many lists of each refusal come up.
    #[test]
    fn allows_and_covers_agree_with_a_search_of_every_entry() {
        let (windows, wider) = pool();
        assert_eq!(windows.len(), 126);
        let asked = asked();
        let mut draws = Draws(0x9e37_79b9_7f4a_7c15);
        let (mut read, mut with_deny, mut covered, mut refused) = (0, 0, 0, [0usize; 6]);
        for case in 0..20_000 {
            let entries = drawn(&mut draws, &windows, &wider);
            let list = match AccessList::new(entries.clone()) {
                Ok(list) => list,
                Err(problem) => {
                    refused[match problem {
                        AccessProblem::NamedTwice(_) => 0,
                        AccessProblem::AllowedAndDenied(_) => 1,
                        AccessProblem::DenyAlone => 2,
                        AccessProblem::DenyOutside(_) => 3,
                        AccessProblem::DenyInsideDeny { .. } => 4,
                        AccessProblem::DenyGivenBack(_) => 5,
                        AccessProblem::MappedRange(_) => {
                            panic!("case {case}: no drawn range is mapped")
                        }
                    }] += 1;
                    continue;
                }
            };
            read += 1;
            with_deny += usize::from(entries.iter().any(|entry| entry.sign == Sign::Deny));
            for address in &asked {
                assert_eq!(
                    list.allows(*address),
                    searched(&entries, *address),
                    "case {case}: {address} under {entries:?}"
                );
            }
            // The set is the widest ranges that the allowed addresses hold, which is one set for
            // one set of addresses: disjoint, in order, and no range whose range twice as wide is
            // allowed whole.
            let set = list.allowed_set();
            for pair in set.windows(2) {
                let (a, b) = (bounds(&pair[0]), bounds(&pair[1]));
                assert!(
                    (a.0, a.2) < (b.0, b.1),
                    "case {case}: {set:?} is not disjoint and in order"
                );
            }
            for range in set.iter().filter(|range| range.prefix() > 0) {
                let wider = IpNet::new(start_of_wider(*range), range.prefix() - 1).unwrap();
                assert!(
                    !list.covers(&[wider]),
                    "case {case}: {range} of {set:?} is part of {wider}, which is allowed whole"
                );
            }
            for inner in &windows {
                let walked = walk(*inner).iter().all(|address| list.allows(*address));
                assert_eq!(
                    list.covers(&[*inner]),
                    walked,
                    "case {case}: {inner} under {entries:?}"
                );
                covered += usize::from(walked);
            }
        }
        assert!(
            read > 4_000
                && with_deny > 1_000
                && covered > 10_000
                && refused.iter().all(|count| *count > 100),
            "{read} read, {with_deny} with a deny, {covered} covered, refused {refused:?}"
        );
    }

    /// For 20,000 drawn lists, removing any deny entry of an accepted list changes its allowed
    /// set. Removing the deny entry that a list was refused for, inside a deny, outside every
    /// entry or given back, changes nothing: the control, which says the refusals are not wider
    /// than the rule.
    #[test]
    fn removing_an_accepted_deny_entry_changes_the_allowed_set() {
        let (windows, wider) = pool();
        let asked = asked();
        let decisions = |entries: &[AccessEntry]| -> Vec<bool> {
            asked
                .iter()
                .map(|address| searched(entries, *address))
                .collect()
        };
        let mut draws = Draws(0x2545_f491_4f6c_dd1d);
        let (mut removed, mut controls) = (0, [0usize; 3]);
        for case in 0..20_000 {
            let entries = drawn(&mut draws, &windows, &wider);
            match AccessList::new(entries.clone()) {
                Ok(list) => {
                    for (at, _) in entries
                        .iter()
                        .enumerate()
                        .filter(|(_, entry)| entry.sign == Sign::Deny)
                    {
                        let mut fewer = entries.clone();
                        fewer.remove(at);
                        let fewer = AccessList::new(fewer).unwrap_or_else(|problem| {
                            panic!("case {case}: without entry {at} of {entries:?}: {problem}")
                        });
                        assert_ne!(
                            fewer.allowed_set(),
                            list.allowed_set(),
                            "case {case}: entry {at} of {entries:?} changes nothing"
                        );
                        assert_ne!(
                            decisions(fewer.entries()),
                            decisions(&entries),
                            "case {case}: entry {at} of {entries:?} decides no address asked"
                        );
                        removed += 1;
                    }
                }
                Err(
                    problem @ (AccessProblem::DenyOutside(deny)
                    | AccessProblem::DenyInsideDeny { deny, .. }
                    | AccessProblem::DenyGivenBack(deny)),
                ) => {
                    let fewer: Vec<AccessEntry> = entries
                        .iter()
                        .copied()
                        .filter(|entry| *entry != AccessEntry::deny(deny))
                        .collect();
                    assert_eq!(
                        allowed_ranges(&fewer),
                        allowed_ranges(&entries),
                        "case {case}: !{deny} of {entries:?} changes the allowed set"
                    );
                    assert_eq!(
                        decisions(&fewer),
                        decisions(&entries),
                        "case {case}: !{deny} of {entries:?} decides an address asked"
                    );
                    controls[match problem {
                        AccessProblem::DenyOutside(_) => 0,
                        AccessProblem::DenyInsideDeny { .. } => 1,
                        _ => 2,
                    }] += 1;
                }
                Err(_) => {}
            }
        }
        assert!(
            removed > 1_000 && controls.iter().all(|count| *count > 100),
            "{removed} removed, controls {controls:?}"
        );
    }

    /// The index that `read` gives with each refusal, one case at a time, in a list where the
    /// entry that the refusal is about is not the first one. Breaks: the first entry of a pair
    /// named in place of the second (`NamedTwice`, `AllowedAndDenied`); a deny entry counted among
    /// the denies alone (`DenyOutside`, `DenyInsideDeny`, `DenyGivenBack`); the position in the
    /// allow entries; `DenyAlone` given an index.
    #[test]
    fn each_refusal_names_the_entry_that_it_is_about() {
        let at = |texts: &[&str]| -> (AccessProblem, Option<usize>) {
            let refused = AccessList::read(entries(texts)).expect_err("the list is refused");
            (refused.problem, refused.at)
        };
        // An entry in the mapped form, whatever its sign.
        let (problem, place) = at(&["10.0.0.0/8", "!::ffff:10.1.0.0/112", "::/0"]);
        assert!(
            matches!(problem, AccessProblem::MappedRange(_)),
            "{problem}"
        );
        assert_eq!(place, Some(1));
        // A range written twice with one sign: the second of the two.
        let (problem, place) = at(&["10.0.0.0/8", "192.168.0.0/16", "10.0.0.0/8"]);
        assert!(matches!(problem, AccessProblem::NamedTwice(_)), "{problem}");
        assert_eq!(place, Some(2));
        // The same range allowed and denied: the later of the two, in either order.
        let (problem, place) = at(&["10.0.0.0/8", "192.168.0.0/16", "!10.0.0.0/8"]);
        assert!(
            matches!(problem, AccessProblem::AllowedAndDenied(_)),
            "{problem}"
        );
        assert_eq!(place, Some(2));
        let (_, place) = at(&["!10.0.0.0/8", "192.168.0.0/16", "10.0.0.0/8"]);
        assert_eq!(place, Some(2));
        // A list of deny entries alone is a refusal of the list: no index.
        let (problem, place) = at(&["!10.0.0.0/8", "!192.168.0.0/16"]);
        assert_eq!(problem, AccessProblem::DenyAlone);
        assert_eq!(place, None);
        // A deny entry inside no allow entry, after an allow entry that holds another range.
        let (problem, place) = at(&["10.0.0.0/8", "192.168.0.0/16", "!172.16.0.0/12"]);
        assert!(
            matches!(problem, AccessProblem::DenyOutside(_)),
            "{problem}"
        );
        assert_eq!(place, Some(2));
        // A deny entry inside a deny entry: the inner one, whichever is written first.
        let (problem, place) = at(&["10.0.0.0/8", "!10.1.2.0/24", "!10.1.0.0/16"]);
        assert!(
            matches!(problem, AccessProblem::DenyInsideDeny { .. }),
            "{problem}"
        );
        assert_eq!(place, Some(1));
        // A deny entry that the longer allow entries give back.
        let (problem, place) = at(&["10.0.0.0/8", "10.1.0.0/17", "!10.1.0.0/16", "10.1.128.0/17"]);
        assert!(
            matches!(problem, AccessProblem::DenyGivenBack(_)),
            "{problem}"
        );
        assert_eq!(place, Some(2));
        // `new` gives the same problem with no place.
        assert_eq!(refusal(&["!10.0.0.0/8"]), AccessProblem::DenyAlone);
    }
}
