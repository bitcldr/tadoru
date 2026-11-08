//! Who this server resolves names for.

use std::net::IpAddr;

use dns_proto::IpNet;

use crate::access::{AccessEntry, AccessList};

/// The clients this server does work for.
///
/// Recursion means asking somebody else a question on a client's behalf, and answering from what
/// an earlier query put in the cache. Both are work this server does for whoever asks, and an open
/// resolver on the internet is found and abused within hours. So the list is what a client must be
/// in, rather than a list of clients to keep out (RFC 5358).
///
/// A name in a local zone is not in this list's way. This server holds that data, so answering it
/// costs nothing and hides nothing (`04-blocking-and-first-deploy/11-first-deploy-safety.md`).
///
/// It holds an [`AccessList`], so an entry can deny a range inside a wider allowed one, and the
/// entry with the longest prefix decides (ADR-342). `allow_recursion` and
/// `encrypted_allow_recursion` take the same entries (ADR-060).
///
/// In `core` because `config` checks a written list, `pipeline` asks whether a client is in it,
/// and neither crate can depend on the other. It is a separate value from the
/// subnets of the client table, and the two mean different things. The client table says who a
/// client is, and this says what this server will do for them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Recursion {
    list: AccessList,
}

impl Recursion {
    /// The ranges a first start resolves for, as an operator writes them.
    ///
    /// Loopback, the private IPv4 ranges, and the two link-local and unique-local IPv6 ranges. A
    /// home network is somewhere in there, so a box plugged in behind a router answers the house
    /// and nothing beyond it.
    ///
    /// These are not every address a home network uses. A house with a routed IPv6 prefix from its
    /// provider has global addresses inside it, and no default can guess the prefix. That operator
    /// adds their own range, and `manual/configuration.md` says so beside the setting.
    ///
    /// Text rather than parsed values, because the manual page publishes this list and a test holds
    /// the page to it. [`Recursion::default`] parses it.
    ///
    /// Each range is written the way [`IpNet`] writes it back, so loopback is `::1` rather than
    /// `::1/128`. One spelling reaches the default file, the manual row and the API answer, and the
    /// test below holds every entry to it.
    pub const DEFAULTS: [&str; 8] = [
        "127.0.0.0/8",
        "::1",
        "10.0.0.0/8",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "169.254.0.0/16",
        "fe80::/10",
        "fc00::/7",
    ];

    /// The clients that `list` allows, and nobody else.
    ///
    /// An empty list resolves for nobody. That is a server an operator can still use for its own
    /// zones, and it is what `allow_recursion = []` asks for.
    #[must_use]
    pub fn of(list: AccessList) -> Self {
        Self { list }
    }

    /// Whether this server resolves names for this client.
    ///
    /// The entry with the longest prefix that holds the client decides ([`AccessList::allows`]).
    /// The client is read in its canonical form, so `::ffff:10.0.0.5` is `10.0.0.5`, and an
    /// IPv4-mapped address cannot slip past a deny entry. No listener is a mapped address, so a
    /// socket reports its peers in one family, and the rule matters for a client that a proxy
    /// names.
    #[must_use]
    pub fn allows(&self, client: IpAddr) -> bool {
        self.list.allows(client)
    }

    /// Each entry with its sign, in the order it was written. The writer of `node.toml` writes
    /// these back, so a deny entry survives each write of a generation.
    #[must_use]
    pub fn entries(&self) -> &[AccessEntry] {
        self.list.entries()
    }

    /// Whether the clients this list allows hold every address of each of `nets`, deny entries
    /// applied ([`AccessList::covers`]). The two checks of an ANAME ask this of the `query_from`
    /// of a zone (`09-authoritative-zones/03-aname.md`), so a denied subnet inside it is a hole.
    #[must_use]
    pub fn covers(&self, nets: &[IpNet]) -> bool {
        self.list.covers(nets)
    }
}

impl Default for Recursion {
    /// [`Recursion::DEFAULTS`], which is what a file that names nothing gives.
    ///
    /// A range this build cannot read, or a list that [`AccessList::new`] refuses, gives the
    /// empty list rather than a panic, which resolves for nobody. The test below holds every
    /// default to this, so a typo in that list fails the build instead of quietly shrinking what a
    /// first start answers.
    fn default() -> Self {
        let entries = Self::DEFAULTS
            .iter()
            .filter_map(|text| AccessEntry::parse(text))
            .collect();
        Self::of(AccessList::new(entries).unwrap_or_default())
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    /// Every default range is one this build reads.
    ///
    /// `Default` drops what it cannot parse, and gives the empty list for one that
    /// [`AccessList::new`] refuses, so the count is the assertion that matters.
    #[test]
    fn every_default_range_is_read() {
        let recursion = Recursion::default();
        assert_eq!(recursion.entries().len(), Recursion::DEFAULTS.len());
    }

    /// Every default range reads back as it is written.
    ///
    /// `node.toml`, the manual row and the API answer all carry this list, and two of the three get
    /// it from [`IpNet`] rather than from the text. A range written `::1/128` reads back as `::1`,
    /// so a default in that shape makes the file and the answer disagree over one range.
    #[test]
    fn every_default_range_is_written_the_way_it_reads_back() {
        for text in Recursion::DEFAULTS {
            let range = IpNet::parse(text).unwrap_or_else(|| panic!("{text} is a range"));
            assert_eq!(range.to_string(), text, "{text} is not how {range} reads");
        }
    }

    /// The default list holds a home network and holds nothing on the internet.
    #[test]
    fn the_defaults_hold_the_house_and_nobody_else() {
        let recursion = Recursion::default();
        for inside in [
            "127.0.0.1",
            "::1",
            "10.0.0.5",
            "172.16.0.1",
            "172.31.255.254",
            "192.168.1.10",
            "169.254.1.1",
            "fe80::1",
            "fd00::1",
        ] {
            let client: IpAddr = inside.parse().expect("an address");
            assert!(
                recursion.allows(client),
                "{inside} is a client of the house"
            );
        }
        for outside in ["203.0.113.5", "8.8.8.8", "172.32.0.1", "2001:db8::1"] {
            let client: IpAddr = outside.parse().expect("an address");
            assert!(!recursion.allows(client), "{outside} is not in the house");
        }
    }

    /// An empty list resolves for nobody, including loopback.
    ///
    /// It is a value an operator can write, and it means what it says. A server answering its own
    /// zones and nothing else is a use, so this is not refused.
    #[test]
    fn an_empty_list_allows_nobody() {
        let recursion = Recursion::of(AccessList::default());
        let client: IpAddr = "127.0.0.1".parse().expect("an address");
        assert!(!recursion.allows(client));
    }

    /// A list of the entries written as `texts`, which the test holds to be one that
    /// [`AccessList::new`] reads.
    fn list(texts: &[&str]) -> Recursion {
        let entries = texts
            .iter()
            .map(|text| AccessEntry::parse(text).expect("an entry"))
            .collect();
        Recursion::of(AccessList::new(entries).expect("a list"))
    }

    /// A client is read in its canonical form, so an IPv4-mapped one is the IPv4 client it holds.
    ///
    /// ADR-342 point 2: the longest prefix decides on the canonical form. So `::ffff:10.1.1.1`
    /// cannot slip past `!10.1.0.0/16`, and `::ffff:10.2.0.1` is allowed by `10.0.0.0/8`, as
    /// `10.2.0.1` is. An IPv6 range holds no mapped client: `::/0` alone allows `2001:db8::1`, and
    /// not `::ffff:203.0.113.5`, which is the IPv4 client `203.0.113.5`.
    #[test]
    fn a_mapped_client_is_read_as_the_ipv4_client_it_holds() {
        let recursion = list(&["10.0.0.0/8", "!10.1.0.0/16"]);
        for (client, allowed) in [
            ("10.2.0.1", true),
            ("::ffff:10.2.0.1", true),
            ("10.1.1.1", false),
            ("::ffff:10.1.1.1", false),
        ] {
            let address: IpAddr = client.parse().expect("an address");
            assert_eq!(recursion.allows(address), allowed, "{client}");
        }
        let six = list(&["::/0"]);
        assert!(six.allows("2001:db8::1".parse().expect("an address")));
        assert!(!six.allows("::ffff:203.0.113.5".parse().expect("an address")));
    }

    /// A deny entry takes its range out of a wider allow entry, and an allow inside it gives a
    /// part back. The example of `06-transport-settings.md`, "Deny entries".
    #[test]
    fn the_longest_prefix_decides() {
        let recursion = list(&["10.0.0.0/8", "!10.1.0.0/16", "10.1.2.0/24"]);
        for (client, allowed) in [
            ("10.2.0.1", true),
            ("10.1.5.1", false),
            ("10.1.2.1", true),
            ("192.168.1.1", false),
        ] {
            let address: IpAddr = client.parse().expect("an address");
            assert_eq!(recursion.allows(address), allowed, "{client}");
        }
    }

    /// `covers` reads the allowed set: a denied hole inside a net is not covered, and an allow
    /// entry that fills the hole again covers the part that it fills.
    #[test]
    fn a_denied_hole_is_not_covered() {
        let net = |text: &str| IpNet::parse(text).expect("a range");
        let holed = list(&["10.0.0.0/8", "!10.1.0.0/16"]);
        assert!(holed.covers(&[net("10.2.0.0/16")]));
        assert!(!holed.covers(&[net("10.0.0.0/8")]));
        let filled = list(&["10.0.0.0/8", "!10.1.0.0/16", "10.1.2.0/24"]);
        assert!(filled.covers(&[net("10.1.2.0/24")]));
        assert!(!filled.covers(&[net("10.1.2.0/23")]));
        assert!(!filled.covers(&[net("10.1.0.0/16")]));
    }
}
