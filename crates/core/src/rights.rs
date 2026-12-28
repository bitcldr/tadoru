//! What a caller can do, as a set of rights that only adds up.
//!
//! A role, the own rights of an account and each of its groups give rights, and nothing takes one
//! away. So the order of the givers has no meaning. The set is made from the store for one request,
//! and each check asks it here, so one module holds every decision. It is pure: it reads no store
//! and knows no account.
//!
//! Anything that no rule below allows is refused.

use std::cmp::Ordering;
use std::collections::BTreeMap;

use dns_proto::Name;

use crate::account::Role;

/// A part of the server that a right names.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Section {
    /// The zones, their records and the zone clock.
    Zones,
    /// The block lists, their sources and the switch.
    Blocking,
    /// The clients and their groups.
    Clients,
    /// The settings of the resolver, and the catalog of forwarders.
    Resolver,
    /// The settings of this machine.
    Node,
    /// The cache.
    Cache,
    /// The query log and the statistics.
    Queries,
    /// The recent lines of the server log.
    Logs,
    /// The questions that this machine asks a server.
    DnsClient,
    /// The revisions, their differences and the audit.
    History,
}

impl Section {
    /// Every section, in the order of its place in a set.
    pub const ALL: &'static [Self; 10] = &[
        Self::Zones,
        Self::Blocking,
        Self::Clients,
        Self::Resolver,
        Self::Node,
        Self::Cache,
        Self::Queries,
        Self::Logs,
        Self::DnsClient,
        Self::History,
    ];

    /// How the store and a request spell it.
    pub const fn label(self) -> &'static str {
        match self {
            Self::Zones => "zones",
            Self::Blocking => "blocking",
            Self::Clients => "clients",
            Self::Resolver => "resolver",
            Self::Node => "node",
            Self::Cache => "cache",
            Self::Queries => "queries",
            Self::Logs => "logs",
            Self::DnsClient => "dns_client",
            Self::History => "history",
        }
    }

    /// The section that a label names, or `None` for one that this build does not know. A guess
    /// gives a power that nobody granted, or takes one away with no word.
    pub fn from_label(label: &str) -> Option<Self> {
        Self::ALL
            .iter()
            .copied()
            .find(|section| section.label() == label)
    }

    /// The levels that this section has, from the lowest. Every other level is refused for it,
    /// whoever asks.
    pub const fn levels(self) -> &'static [Level] {
        match self {
            Self::Zones => &[Level::View, Level::Modify, Level::Delete],
            Self::Blocking
            | Self::Clients
            | Self::Resolver
            | Self::Node
            | Self::Cache
            | Self::History => &[Level::View, Level::Modify],
            Self::Queries => &[Level::View, Level::Delete],
            Self::Logs => &[Level::View],
            Self::DnsClient => &[Level::Modify],
        }
    }

    /// Whether this section has `level`.
    pub const fn has(self, level: Level) -> bool {
        // `==` of an enum is no const fn, and its place is.
        const fn same(one: Level, other: Level) -> bool {
            one as u8 == other as u8
        }
        match self.levels() {
            [one] => same(*one, level),
            [one, two] => same(*one, level) || same(*two, level),
            [one, two, three] => same(*one, level) || same(*two, level) || same(*three, level),
            _ => false,
        }
    }

    /// The place of this section in a set.
    const fn index(self) -> usize {
        match self {
            Self::Zones => 0,
            Self::Blocking => 1,
            Self::Clients => 2,
            Self::Resolver => 3,
            Self::Node => 4,
            Self::Cache => 5,
            Self::Queries => 6,
            Self::Logs => 7,
            Self::DnsClient => 8,
            Self::History => 9,
        }
    }
}

/// How much a right allows. Each level holds the ones before it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Level {
    View,
    Modify,
    Delete,
}

impl Level {
    /// Every level, from the lowest.
    pub const ALL: &'static [Self; 3] = &[Self::View, Self::Modify, Self::Delete];

    /// How the store and a request spell it.
    pub const fn label(self) -> &'static str {
        match self {
            Self::View => "view",
            Self::Modify => "modify",
            Self::Delete => "delete",
        }
    }

    /// The level that a label names, or `None` for one that this build does not know.
    pub fn from_label(label: &str) -> Option<Self> {
        Self::ALL
            .iter()
            .copied()
            .find(|level| level.label() == label)
    }
}

/// One thing that a request or a change touches.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Touched {
    Section(Section, Level),
    /// The zone with this apex, and no zone below it.
    Zone(Name<'static>, Level),
    /// A setting that only an admin changes. `needs` is what the admin shows beside the role.
    AdminOnly {
        needs: Word,
    },
}

/// How strong the word of a person is for a setting that only an admin changes. Each step holds the ones
/// before it, so the order is the comparison.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Word {
    /// The role alone.
    Role,
    /// A fresh proof of the person: the password again, and a code where a second factor is on. A recovery
    /// code is one.
    Proof,
    /// A fresh proof with a code of the phone. It shows that the phone, the key of the second factors and the
    /// clock of the server work at this moment, which a recovery code does not.
    ProofByPhone,
}

/// The apex of a zone as the key of a map. Its order ignores the case of ASCII letters, as the
/// equality of names does, so two spellings of one name are one key.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Apex(Name<'static>);

impl Ord for Apex {
    fn cmp(&self, other: &Self) -> Ordering {
        self.0.canonical_cmp(&other.0)
    }
}

impl PartialOrd for Apex {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// What one caller can do, whole. The default is no right at all, as the role `limited` gives: the
/// own account and nothing else.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Rights {
    admin: bool,
    sections: [Option<Level>; Section::ALL.len()],
    zones: BTreeMap<Apex, Level>,
}

impl Rights {
    /// The rights that `role` gives.
    pub fn of_role(role: Role) -> Self {
        let mut rights = Self::default();
        match role {
            Role::Admin => {
                rights.admin = true;
                rights.every_level();
            }
            Role::Operator => rights.every_level(),
            Role::Viewer => {
                for section in [
                    Section::Zones,
                    Section::Blocking,
                    Section::Clients,
                    Section::Resolver,
                    Section::Node,
                    Section::Cache,
                    Section::Queries,
                    Section::History,
                ] {
                    rights.raise(section, Level::View);
                }
            }
            Role::Limited => {}
        }
        rights
    }

    /// One right on `section`, or `None` where the section has no such level.
    pub fn on_section(section: Section, level: Level) -> Option<Self> {
        section.has(level).then(|| {
            let mut rights = Self::default();
            rights.raise(section, level);
            rights
        })
    }

    /// One right on the zone with the apex `apex`.
    pub fn on_zone(apex: Name<'static>, level: Level) -> Self {
        Self {
            zones: BTreeMap::from([(Apex(apex), level)]),
            ..Self::default()
        }
    }

    /// Add each right of `other`. Of two levels on one thing, the higher one stays.
    pub fn add(&mut self, other: &Self) {
        self.admin |= other.admin;
        for (held, more) in self.sections.iter_mut().zip(other.sections) {
            *held = (*held).max(more);
        }
        for (apex, level) in &other.zones {
            self.zones
                .entry(apex.clone())
                .and_modify(|held| *held = (*held).max(*level))
                .or_insert(*level);
        }
    }

    /// Whether these rights cover `touched`, with no fresh proof of the person. So a setting that
    /// asks for one is refused here, and [`Authority::allows`] knows whether it was given.
    pub fn allows(&self, touched: &Touched) -> bool {
        match touched {
            Touched::Section(section, level) => self.allows_section(*section, *level),
            // A right on the section holds for each zone.
            Touched::Zone(apex, level) => {
                self.allows_section(Section::Zones, *level)
                    || self
                        .zones
                        .get(&Apex(apex.clone()))
                        .is_some_and(|held| held >= level)
            }
            Touched::AdminOnly { needs } => self.admin && *needs == Word::Role,
        }
    }

    /// Whether these are the rights of an admin.
    pub fn is_admin(&self) -> bool {
        self.admin
    }

    /// The level of each section that has one, in the order of the sections.
    pub fn sections(&self) -> impl Iterator<Item = (Section, Level)> + '_ {
        let every = Section::ALL.iter().copied();
        every.filter_map(|section| Some((section, self.held(section)?)))
    }

    /// Each zone with a right of its own, in the order of the names. A right on the section `zones` holds
    /// for each zone beside these.
    pub fn zones(&self) -> impl Iterator<Item = (&Name<'static>, Level)> + '_ {
        self.zones.iter().map(|(apex, level)| (&apex.0, *level))
    }

    /// Whether one zone at least has a right of its own here that covers `level`. A right on the
    /// section is no such right.
    pub fn on_a_zone(&self, level: Level) -> bool {
        self.zones.values().any(|held| *held >= level)
    }

    fn allows_section(&self, section: Section, level: Level) -> bool {
        section.has(level) && self.held(section).is_some_and(|held| held >= level)
    }

    fn held(&self, section: Section) -> Option<Level> {
        self.sections.get(section.index()).copied().flatten()
    }

    /// Hold at least `level` on `section`.
    fn raise(&mut self, section: Section, level: Level) {
        if let Some(held) = self.sections.get_mut(section.index()) {
            *held = (*held).max(Some(level));
        }
    }

    /// Hold each level of each section.
    fn every_level(&mut self) {
        for section in Section::ALL {
            for level in section.levels() {
                self.raise(*section, *level);
            }
        }
    }
}

/// On whose word a command changes the server. It has no default, so each command says it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Authority {
    /// An account. `word` says which proof of the person was used up for this request.
    /// `read` is a moment before the store was asked for the rights.
    Account {
        rights: Rights,
        word: Word,
        read: std::time::Instant,
    },
    /// The word of the kernel on the socket, for the two users who can write the files already.
    Socket,
    /// No person: the file watcher, a dynamic update, an expiry sweep. Its commands have rules of
    /// their own. Only code of the server makes it, and never for a request to the API.
    Server,
}

impl Authority {
    /// Whether the rights of an account were read `limit` or longer before `now`, so the account can
    /// have lost one since. The two other words hold no rights that somebody can take away.
    pub fn is_past(&self, limit: std::time::Duration, now: std::time::Instant) -> bool {
        match self {
            Self::Account { read, .. } => now.saturating_duration_since(*read) >= limit,
            Self::Socket | Self::Server => false,
        }
    }

    /// Whether a change on this word can touch `touched`.
    pub fn allows(&self, touched: &Touched) -> bool {
        match (self, touched) {
            (Self::Account { rights, word, .. }, Touched::AdminOnly { needs }) => {
                rights.admin && word >= needs
            }
            (Self::Account { rights, .. }, Touched::Section(..) | Touched::Zone(..)) => {
                rights.allows(touched)
            }
            (Self::Socket, Touched::AdminOnly { .. }) => true,
            (Self::Socket, Touched::Section(..) | Touched::Zone(..)) => {
                Rights::of_role(Role::Operator).allows(touched)
            }
            (Self::Server, Touched::Section(section, level)) => section.has(*level),
            (Self::Server, Touched::Zone(..) | Touched::AdminOnly { .. }) => true,
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests;
