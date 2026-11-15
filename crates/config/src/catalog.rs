//! The known lists: the table of published lists that the console offers in "Add a known list".
//!
//! The table is built into the server, and a release changes it. Nothing here fetches a list or
//! reads a file, so whoever controls a host cannot choose the addresses that the console offers
//! (ADR-337, decision 250). The route `GET /api/blocking/catalog` gives the table, with the id of a
//! running source that reads each address.
//!
//! A test holds the rules that a test can hold: each entry is a `[[source]]` that
//! [`crate::Blocking::validate`] takes, the ids and the addresses are unique, each address and home
//! page is `https` with a host, each entry has a title, a publisher, a license, a count of names
//! and a real date that is not ahead, an allow list and no other list has the topic `fixes`, no
//! text names a rival product, and the table holds [`MAX_LISTS`] entries at most. A test cannot prove that a list is a DNS list,
//! that its publisher keeps it, or that its license lets a server read it. So the comment above
//! each entry records the evidence, and the review of a change to the table reads it
//! (`docs/11-console-parity/02-allow-and-block-lists.md`, "The catalog").
//!
//! Beside it, [`FORWARDERS`] is the table of public forwarders that the console offers in "Add a
//! public forwarder", with its own rules (`forwarders.rs`).

use blocklist::{Action, Format};

mod forwarders;

pub use forwarders::{
    FORWARDERS, Filter, ForwarderProfile, MAX_PROFILES, Stated, TransportEntries,
};

/// The most entries the table may hold. The console shows them all in one picker.
pub const MAX_LISTS: usize = 40;

// The bound holds in the build too, so a table past it does not compile.
const _: () = assert!(BLOCKLISTS.len() <= MAX_LISTS);

/// What a known list is for, in one word.
///
/// A closed set: the console has a word for each, and a word for a value it does not know.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Topic {
    /// Ads and tracking.
    Ads,
    /// Telemetry and the collection of data.
    Privacy,
    /// Malware, phishing and scams.
    Security,
    /// Sites for adults.
    Adult,
    /// Betting and casinos.
    Gambling,
    /// Social networks.
    Social,
    /// Names that other lists block by mistake, which an allow list gives back.
    Fixes,
}

impl Topic {
    /// The word that the route gives for this topic: `ads`, `privacy`, `security`, `adult`,
    /// `gambling`, `social` or `fixes`.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Ads => "ads",
            Self::Privacy => "privacy",
            Self::Security => "security",
            Self::Adult => "adult",
            Self::Gambling => "gambling",
            Self::Social => "social",
            Self::Fixes => "fixes",
        }
    }
}

/// One published list that the console can propose as a `[[source]]`.
///
/// The fields are private and [`BLOCKLISTS`] is the only value, so each entry that a caller reads
/// is one that the test of this module held to its rules.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KnownList {
    id: &'static str,
    title: &'static str,
    publisher: &'static str,
    url: &'static str,
    homepage: &'static str,
    license: &'static str,
    topic: Topic,
    action: Action,
    format: Format,
    subtree: bool,
    names: u32,
    as_of: &'static str,
}

impl KnownList {
    /// The source id that the console proposes, unique in the table. The operator can change it.
    pub fn id(&self) -> &'static str {
        self.id
    }

    /// The name of the list, as its publisher writes it.
    pub fn title(&self) -> &'static str {
        self.title
    }

    /// Who keeps the list.
    pub fn publisher(&self) -> &'static str {
        self.publisher
    }

    /// The address of the list, `https`, as the `url` of a source.
    pub fn url(&self) -> &'static str {
        self.url
    }

    /// The page of the project that publishes it, `https`.
    pub fn homepage(&self) -> &'static str {
        self.homepage
    }

    /// The license of the list: an SPDX identifier where it has one, or the name of the license.
    pub fn license(&self) -> &'static str {
        self.license
    }

    /// What the list is for.
    pub fn topic(&self) -> Topic {
        self.topic
    }

    /// What its rules do, as the key `action` of the source says.
    pub fn action(&self) -> Action {
        self.action
    }

    /// Which dialect the source reads it as.
    pub fn format(&self) -> Format {
        self.format
    }

    /// Whether a plain name of it covers the names under it, as the key `subtree` says.
    pub fn subtree(&self) -> bool {
        self.subtree
    }

    /// An estimate of how many names the list held on [`KnownList::as_of`]. Not its size today.
    pub fn names(&self) -> u32 {
        self.names
    }

    /// The date of [`KnownList::names`], `YYYY-MM-DD`.
    pub fn as_of(&self) -> &'static str {
        self.as_of
    }
}

/// The known lists, in the order that the console shows them.
///
/// Each entry has its evidence in the comment above it: the page of its license and the date it
/// was read, and the date and the count of a read of the list.
pub const BLOCKLISTS: &[KnownList] = &[
    // Evidence:
    // - The list: the header of `crates/blocklist/tests/lists/hagezi-pro-onlydomains.txt`, the
    //   publisher's own bytes, gives the title, the home page, the license page and
    //   "Syntax: Domains (without subdomains)". `01-blocklist-engine.md` names this address, and the
    //   nightly job `extended-checks.yml` reads the whole file with the reader of this server.
    // - The publisher: "HaGeZi", as the title ("HaGeZi's Multi PRO") and the home page
    //   (github.com/hagezi) write it, and as `crates/blocklist/tests/lists/README.md` names it.
    // - The read: version 2026.0915.0823.41 of 2026-09-15 declares 224,572 entries, and the whole
    //   file read with nothing invalid that day (`crates/blocklist/tests/lists/README.md`, commit
    //   2bd00b6d).
    // - The license: https://github.com/hagezi/dns-blocklists/blob/main/LICENSE, the page that the
    //   header names. Zeus read it on 2026-11-09 with a web fetch: the GNU GPL version 3 of
    //   29 June 2007, with no notice of the project, no grant of a later version and no other terms.
    //   So `GPL-3.0-only` (decisions 440 and 441).
    // - `subtree`: the same list written as `*.name` is `crates/blocklist/tests/lists/hagezi-pro.txt`,
    //   whose line 11 says "Syntax: Domains Wildcard (without subdomains)", and
    //   `crates/blocklist/tests/real_lists.rs` (about line 185) holds that the two spellings hold the
    //   same rules. So an entry covers the names under it, and "without subdomains" says that the
    //   file lists no name under an entry.
    KnownList {
        id: "hagezi-pro",
        title: "HaGeZi's Multi PRO - extended protection (recommended)",
        publisher: "HaGeZi",
        url: "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/wildcard/pro-onlydomains.txt",
        homepage: "https://github.com/hagezi/dns-blocklists",
        license: "GPL-3.0-only",
        topic: Topic::Ads,
        action: Action::Block,
        format: Format::Auto,
        subtree: true,
        names: 224_572,
        as_of: "2026-09-15",
    },
    // Evidence:
    // - The list: the header of `crates/blocklist/tests/lists/oisd-domainswild2.txt`, the
    //   publisher's own bytes, gives the title, the maintainer, the home page, the license page and
    //   "All domains and their subdomains should be blocked". `01-blocklist-engine.md` names this
    //   address, and the nightly job `extended-checks.yml` reads the whole file with the reader
    //   of this server.
    // - The read: version 202609151217 of 2026-09-15 declares 56,071 entries, and the whole file
    //   read with nothing invalid that day (`crates/blocklist/tests/lists/README.md`, commit
    //   2bd00b6d).
    // - The license: https://github.com/sjhgvr/oisd/blob/main/LICENSE, the page that the header
    //   names. Zeus read it on 2026-11-09 with a web fetch: the GNU GPL version 3 of 29 June 2007,
    //   with no notice of the project, no grant of a later version and no other terms. So
    //   `GPL-3.0-only` (decisions 440 and 441).
    // - `subtree`: lines 12 and 13 of the header say "All domains and their subdomains should be
    //   blocked", with the example of `example.com`, and `crates/blocklist/tests/real_lists.rs`
    //   (about line 204) holds that promise in the words of the header.
    KnownList {
        id: "oisd-small",
        title: "oisd small",
        publisher: "Stephan van Ruth",
        url: "https://small.oisd.nl/domainswild2",
        homepage: "https://oisd.nl",
        license: "GPL-3.0-only",
        topic: Topic::Ads,
        action: Action::Block,
        format: Format::Auto,
        subtree: true,
        names: 56_071,
        as_of: "2026-09-15",
    },
];

#[cfg(test)]
mod tests;
