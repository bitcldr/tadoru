//! Who this server resolves names for.

use std::net::IpAddr;

use crate::ip_net::IpNet;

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
/// In `core` for the reason [`IpNet`] is: `config` checks a written list, `pipeline` asks whether a
/// client is in it, and neither crate can depend on the other. It is a separate value from the
/// subnets of the client table, and the two mean different things. The client table says who a
/// client is, and this says what this server will do for them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Recursion {
    allowed: Vec<IpNet>,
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

    /// The clients these ranges hold, and nobody else.
    ///
    /// An empty list resolves for nobody. That is a server an operator can still use for its own
    /// zones, and it is what `allow_recursion = []` asks for.
    #[must_use]
    pub fn of(allowed: Vec<IpNet>) -> Self {
        Self { allowed }
    }

    /// Whether this server resolves names for this client.
    ///
    /// One pass over a handful of ranges, which is the shape the client table uses for its subnet
    /// selectors. The list is short and read once per query that needs it, so nothing is sorted or
    /// indexed here.
    ///
    /// A client of one family is never inside a range of the other, the IPv4-mapped form included.
    /// The configuration is what keeps that from refusing a client who belongs: it takes no mapped
    /// listen address, so no socket reports its peers in the mapped form.
    #[must_use]
    pub fn allows(&self, client: IpAddr) -> bool {
        self.allowed.iter().any(|range| range.contains(client))
    }

    /// The ranges, in the order they were written.
    #[must_use]
    pub fn allowed(&self) -> &[IpNet] {
        &self.allowed
    }
}

impl Default for Recursion {
    /// [`Recursion::DEFAULTS`], which is what a file that names nothing gives.
    ///
    /// A range this build cannot read is left out rather than a panic. The test below holds every
    /// default to this, so a typo in that list fails the build instead of quietly shrinking what a
    /// first start answers.
    fn default() -> Self {
        Self::of(
            Self::DEFAULTS
                .iter()
                .filter_map(|text| IpNet::parse(text))
                .collect(),
        )
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    /// Every default range is one this build reads.
    ///
    /// `Default` drops what it cannot parse, so the count is the assertion that matters.
    #[test]
    fn every_default_range_is_read() {
        let recursion = Recursion::default();
        assert_eq!(recursion.allowed().len(), Recursion::DEFAULTS.len());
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
        let recursion = Recursion::of(Vec::new());
        let client: IpAddr = "127.0.0.1".parse().expect("an address");
        assert!(!recursion.allows(client));
    }

    /// A client of the other family is not inside a range, whatever the numbers say.
    ///
    /// So a client that arrives as `::ffff:10.0.0.5` is not in `10.0.0.0/8`. That is deliberate.
    /// One question about a client's address gets one answer everywhere: the client table, the
    /// bypass list and this list all read [`IpNet::contains`], and a list that matched the mapped
    /// form would put a client in a group under one name and refuse it recursion under another.
    ///
    /// Every listener here is one family, and no listener is a mapped address: `node.toml` refuses
    /// both a wildcard and an IPv4 address written as an IPv6 one (`11-first-deploy-safety.md`). So
    /// a socket reports its peers in one family, and this rule cannot refuse a client who belongs.
    /// Review found the gap the other way round, when the mapped listener was still accepted.
    #[test]
    fn a_range_of_one_family_holds_no_client_of_the_other() {
        let recursion = Recursion::of(vec![IpNet::parse("10.0.0.0/8").expect("a range")]);
        let client: IpAddr = "::ffff:10.0.0.5".parse().expect("an address");
        assert!(!recursion.allows(client));
    }
}
