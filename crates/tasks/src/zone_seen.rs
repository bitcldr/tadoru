//! Which servers a signed zone has, and what a look at each of them says for a wait.
//!
//! A server that this list does not have can still serve an old key. So each source that can name one
//! counts. What a source cannot say makes the list not whole, and a list that is not whole confirms
//! nothing, but an old thing that a server in it shows still counts.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::{IpAddr, SocketAddr};

use dns_proto::{Dnskey, Name, RData, RecordType};
use resolver::Family;
use resolver::look::{
    Delegated, Heard, KeysReply, Missing, NamedServer, ParentMissing, ParentReply, ParentServers,
    ServerReply, SignedBy, Unasked, ZoneAddresses,
};
use signer::{KeyFile, KeysSeen, SeenServers, SoaSeen, StoredKey, ZoneAnswers, ZoneSeen};
use zone::sign::{Covered, ZoneKey as _};
use zone::{Found, Zone};

/// The most servers that one look asks.
const MOST_SERVERS: usize = 64;

const DNS_PORT: u16 = 53;

/// What the parent says about the servers of a zone.
pub(crate) enum ParentSource<'a> {
    Asked {
        /// The reply of each server of the parent, as the look gave it. A filter of the glue
        /// hides that a reply had more addresses than its reader keeps.
        replies: &'a [ParentReply],
        /// Whether they name each server of the zone.
        naming: Naming,
        /// Whether the look came to its end: each address of the list has its reply here.
        is_ended: bool,
    },
    /// The zone is at or below a name of local use, and no route covers its parent. So no parent
    /// names a server, and the list can be whole without one.
    NoneByRule,
}

/// Whether the servers of a parent name each server of a zone. A server says the same at each of its
/// addresses, so one of them is enough.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Naming {
    Whole,
    /// Only a server lacks that said nothing, or that this host cannot ask at any address: of the parent,
    /// or of the zone above it. A person who speaks for the parent speaks for it.
    Unreached,
    /// A server can be named with nobody to see it.
    Open,
}

/// Whether `reply` says who serves the zone. A denial names no server, as an answer that nobody can read.
fn refers(reply: &ParentReply) -> bool {
    !matches!(reply.delegated, Delegated::Denied | Delegated::Unknown)
}

/// Whether another address of the server of `one`, which this host cannot ask, said what that server says.
pub(crate) fn is_said_beside(
    parent: &ParentServers,
    one: &ParentMissing,
    replies: &[ParentReply],
) -> bool {
    let refers_at = |address| {
        let mut replies = replies.iter();
        replies.any(|reply| reply.address == address && refers(reply))
    };
    match one.is_above {
        true => one.has_answered,
        false => parent.beside(one).into_iter().any(refers_at),
    }
}

/// What `replies`, all replies of one look at the servers of `parent`, say about their own list.
pub(crate) fn naming(parent: &ParentServers, replies: &[ParentReply]) -> Naming {
    if !replies.iter().any(refers) {
        return Naming::Open;
    }
    let mut naming = Naming::Whole;
    for one in &parent.missing {
        let is_said = match one.address {
            Some(_) if one.why.is_of_this_host() => is_said_beside(parent, one, replies),
            _ if one.why == Unasked::NoReply => false,
            _ => return Naming::Open,
        };
        if !is_said {
            naming = Naming::Unreached;
        }
    }
    for reply in replies.iter().filter(|reply| !refers(reply)) {
        if reply.has_spoken {
            return Naming::Open;
        }
        let is_judged = (parent.missing.iter()).any(|one| {
            !one.is_above && one.why.is_of_this_host() && one.address == Some(reply.address)
        });
        if !is_judged {
            naming = Naming::Unreached;
        }
    }
    naming
}

/// Where the servers of one zone are named.
pub(crate) struct ServerSources<'a> {
    pub(crate) parent: ParentSource<'a>,
    /// The version in force.
    pub(crate) version: &'a Zone,
    /// The NOTIFY targets of the zone.
    pub(crate) notify: &'a [SocketAddr],
    /// The servers that the parent named in the last days.
    pub(crate) history: &'a [SocketAddr],
    /// Whether the store lost a server of the history.
    pub(crate) lost: bool,
    pub(crate) family: Family,
}

/// The name servers of a zone, whose addresses the look gets first.
pub(crate) struct ServerNames {
    /// Those that the parent names come first.
    pub(crate) names: Vec<NamedServer>,
    delegated: usize,
}

/// The servers to ask, and what the store has to know of them.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct ServerList {
    /// Each server, and whether the history alone names it.
    servers: BTreeMap<SocketAddr, bool>,
    /// The servers that this host cannot ask, by its settings or because nobody can. A person can say
    /// what they have.
    not_to_ask: BTreeSet<SocketAddr>,
    /// Whether these are all servers of the zone, besides what [`Self::lacks_parent`] says.
    is_listed: bool,
    /// Whether a server of the parent that nobody here reached can name one more.
    lacks_parent: bool,
    /// Whether no bound and no end of the time cut the list.
    is_ended: bool,
    /// The servers that the parent names, for the history. One that the family setting leaves out is
    /// here too, because a resolver can ask it.
    pub(crate) delegated: BTreeSet<SocketAddr>,
    /// Whether a server that the parent names can be missing in `delegated`.
    pub(crate) lost: bool,
}

impl ServerSources<'_> {
    pub(crate) fn names(&self) -> ServerNames {
        let mut names: Vec<NamedServer> = Vec::new();
        let mut at: HashMap<Name<'static>, usize> = HashMap::new();
        let mut place = |name: &Name<'static>, names: &mut Vec<NamedServer>| {
            *at.entry(name.clone()).or_insert_with(|| {
                names.push(NamedServer {
                    name: name.clone(),
                    glue: Vec::new(),
                    own: self.own(name),
                });
                names.len() - 1
            })
        };
        for reply in self.replies() {
            let Delegated::Referral { names: named, glue } = &reply.delegated else {
                continue;
            };
            for name in named {
                place(name, &mut names);
            }
            for (name, address) in glue {
                let at = place(name, &mut names);
                names[at].glue.push(*address);
            }
        }
        let delegated = names.len();
        if let Found::Data(set) = self.version.look_up(self.version.apex(), RecordType::NS) {
            for record in set {
                if let RData::Ns(name) = &record.rdata {
                    place(name, &mut names);
                }
            }
        }
        ServerNames { names, delegated }
    }

    fn replies(&self) -> &[ParentReply] {
        match self.parent {
            ParentSource::Asked { replies, .. } => replies,
            ParentSource::NoneByRule => &[],
        }
    }

    /// The addresses of `name` in the version in force, `None` for a name outside the zone.
    fn own(&self, name: &Name<'static>) -> Option<Vec<IpAddr>> {
        let inside = name.is_subdomain_of(self.version.apex());
        inside.then(|| self.version.addresses_at(name))
    }

    /// The servers to ask, where `found` has the addresses of `names`. The history comes last, so it
    /// is what the bound leaves out first.
    pub(crate) fn listed(&self, names: &ServerNames, found: &ZoneAddresses) -> ServerList {
        let (naming, is_ended) = match &self.parent {
            ParentSource::Asked {
                replies,
                naming,
                is_ended,
            } => (
                *naming,
                *is_ended && replies.iter().all(|reply| reply.all_asked),
            ),
            ParentSource::NoneByRule => (Naming::Whole, true),
        };
        let named = &names.names[..names.delegated];
        let is_named = |one: &Missing| named.iter().any(|server| server.name == one.server);
        // A name that another route knows has no known server at each look, so nobody knows which
        // server goes with it. A lookup that failed can give the server at the next look.
        let loses = |one: &Missing| {
            let is_cut = matches!(
                one.why,
                Unasked::OverBound | Unasked::Spent | Unasked::Elsewhere
            );
            is_cut && is_named(one)
        };
        let mut list = ServerList {
            is_listed: naming != Naming::Open && !self.lost,
            lacks_parent: naming == Naming::Unreached,
            is_ended,
            lost: found.missing.iter().any(loses),
            ..ServerList::default()
        };
        let plain = |address| SocketAddr::new(address, DNS_PORT);
        for (at, addresses) in found.servers.iter().enumerate() {
            for &address in addresses {
                list.add(plain(address), at < names.delegated);
            }
        }
        // A server of the parent that holds the zone too sends no resolver to a delegation.
        for reply in self.replies() {
            if reply.delegated == Delegated::ServesZone {
                list.add(plain(reply.address), true);
            }
        }
        for one in &found.missing {
            match (one.why, one.address) {
                (Unasked::Spent | Unasked::OverBound, _) => list.is_ended = false,
                (Unasked::Family | Unasked::Unsendable | Unasked::NoRoute, Some(address)) => {
                    list.not_to_ask.insert(plain(address));
                    if one.why == Unasked::Family && is_named(one) {
                        list.delegated.insert(plain(address));
                    }
                }
                _ => list.is_listed = false,
            }
        }
        for &server in self.notify {
            match self.reaches(server) {
                true => list.add(server, false),
                false => {
                    list.not_to_ask.insert(server);
                }
            }
        }
        for &server in self.history {
            if list.servers.contains_key(&server) {
                continue;
            }
            if !self.reaches(server) {
                list.not_to_ask.insert(server);
            } else if list.servers.len() < MOST_SERVERS {
                list.servers.insert(server, true);
            } else {
                list.is_ended = false;
            }
        }
        list
    }

    fn reaches(&self, server: SocketAddr) -> bool {
        self.family != Family::Disabled || server.is_ipv4()
    }
}

impl ServerList {
    fn add(&mut self, server: SocketAddr, delegated: bool) {
        if !self.servers.contains_key(&server) && self.servers.len() >= MOST_SERVERS {
            self.is_ended = false;
            self.lost |= delegated;
            return;
        }
        self.servers.insert(server, false);
        if delegated {
            self.delegated.insert(server);
        }
    }

    /// Whether this host can ask each server of the list.
    pub(crate) fn can_ask_all(&self) -> bool {
        (self.not_to_ask.iter()).all(|server| self.servers.contains_key(server))
    }

    pub(crate) fn servers(&self) -> impl Iterator<Item = SocketAddr> {
        self.servers.keys().copied()
    }

    /// What `replies`, all replies of one look at these servers, say about the zone of `file`.
    pub(crate) fn seen(&self, replies: Vec<ServerReply>, file: &KeyFile) -> ZoneSeen {
        let mut of_server: BTreeMap<SocketAddr, ServerReply> = BTreeMap::new();
        for reply in replies {
            match of_server.get_mut(&reply.server) {
                Some(all) => join(all, reply),
                None => {
                    of_server.insert(reply.server, reply);
                }
            }
        }
        let mut seen = ZoneSeen {
            servers: SeenServers {
                is_listed: self.is_listed && !self.lacks_parent,
                is_ended: self.is_ended,
                servers: Vec::new(),
            },
            without_key: Vec::new(),
            not_ended: Vec::new(),
            lacks_parent_alone: self.is_listed && self.lacks_parent,
        };
        for (&server, &only_history) in &self.servers {
            let Some(reply) = of_server.remove(&server) else {
                seen.servers.is_ended = false;
                seen.not_ended.push(server);
                seen.servers.servers.push((server, ZoneAnswers::default()));
                continue;
            };
            // Also for a server that goes: the clock counts for the whole look.
            seen.servers.is_ended &= reply.clock;
            let is_gone = matches!(reply.heard, Heard::NoReply | Heard::Refused);
            // One that this host cannot ask is not gone, because the parent or the zone names it now.
            let is_named = self.not_to_ask.contains(&server);
            if only_history && !is_named && reply.last && is_gone {
                continue;
            }
            // A cache can take "no DNSKEY set" from it, or the set of an older copy.
            if matches!(reply.keys, KeysReply::NoSet | KeysReply::Foreign) {
                seen.without_key.push(server);
            }
            let is_asked = reply.last && reply.all_asked && reply.clock;
            let (answers, ended) = answers(reply, file);
            if !(is_asked && ended) {
                seen.servers.is_ended = false;
                seen.not_ended.push(server);
            }
            seen.servers.servers.push((server, answers));
        }
        for &server in &self.not_to_ask {
            if !self.servers.contains_key(&server) {
                let silent = ZoneAnswers::default();
                seen.servers.servers.push((server, silent));
            }
        }
        seen
    }
}

/// Put `next`, a later reply of the same server, into `all`. The last reply can lack an answer that
/// an earlier one had, where the look failed in between.
fn join(all: &mut ServerReply, next: ServerReply) {
    if next.last {
        (all.last, all.heard, all.all_asked) = (true, next.heard, next.all_asked);
    }
    all.clock &= next.clock;
    let [first, second] = next.soa;
    for (soa, next) in all.soa.iter_mut().zip([first, second]) {
        *soa = next.or(soa.take());
    }
    if next.keys != KeysReply::Missing {
        all.keys = next.keys;
    }
    all.denial = next.denial.or(all.denial.take());
}

/// The answers of one server, and whether the scan of each of its sets ended.
fn answers(reply: ServerReply, file: &KeyFile) -> (ZoneAnswers, bool) {
    let mut all_ended = true;
    // A key that only the server has can have signed the other sets, and without its DNSKEY set
    // nobody tried that key.
    let has_keys = matches!(reply.keys, KeysReply::Set(_));
    // A reply that said something of which nothing counts. A person cannot speak for that server.
    let has_spoken =
        matches!(reply.heard, Heard::Authority | Heard::Other) || reply.keys != KeysReply::Missing;
    let keys = match reply.keys {
        KeysReply::Set(set) => {
            all_ended &= set.ended;
            // Another set that a key of the file signed is old, whoever else signed it.
            signed_by(&set, true, file, Covered::Keys).map(|signed_by| KeysSeen {
                keys: set.what,
                signed_by,
            })
        }
        // Nobody knows which keys such a set has.
        KeysReply::Unjudged => {
            all_ended = false;
            None
        }
        KeysReply::NoSet | KeysReply::Foreign | KeysReply::Missing => None,
    };
    let soa = reply.soa.map(|soa| {
        let soa = soa?;
        all_ended &= soa.ended && has_keys;
        Some(SoaSeen {
            serial: soa.what,
            signed_by: signed_by(&soa, has_keys, file, Covered::Rest)?,
        })
    });
    let denial_signed_by = reply.denial.and_then(|denial| {
        all_ended &= denial.ended && has_keys;
        signed_by(&denial, has_keys, file, Covered::Rest)
    });
    let answers = ZoneAnswers {
        keys,
        denial_signed_by,
        soa,
        has_spoken,
    };
    (answers, all_ended)
}

/// The keys that signed `set`, `None` where no key of the file did.
///
/// A scan that did not end never says that a signature is missing. So its list has the keys that
/// have to sign too, also those that it did not find. A key in it that must not sign still shows an
/// old signer, and the look confirms nothing.
fn signed_by<T>(
    set: &SignedBy<T>,
    has_keys: bool,
    file: &KeyFile,
    covered: Covered,
) -> Option<Vec<Dnskey<'static>>> {
    let mut keys = set.keys.clone();
    if set.ended && has_keys {
        return Some(keys);
    }
    let of_file = |key: &Dnskey<'static>| file.keys().iter().any(|own| own.key().dnskey() == key);
    if !keys.iter().any(of_file) {
        return None;
    }
    for key in signers_of(file, covered) {
        if !keys.contains(key) {
            keys.push(key.clone());
        }
    }
    Some(keys)
}

/// The keys of `file` that have to sign `covered`.
fn signers_of(file: &KeyFile, covered: Covered) -> impl Iterator<Item = &Dnskey<'static>> {
    let signs = move |key: &&StoredKey| key.signs(covered);
    (file.keys().iter().filter(signs)).map(|key| key.key().dnskey())
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests;
