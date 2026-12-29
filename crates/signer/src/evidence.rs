//! What the servers of a zone and of its parent showed at one look, and what that says about a key
//! that has to go.
//!
//! The caller asks the servers and verifies each answer. Nothing here reads a clock, a file or a
//! network. A judgment of all servers takes the worst word of one server, so a server that shows the
//! old thing counts also where another one is silent.

use std::net::SocketAddr;
use std::time::Duration;

use dns_proto::{Dnskey, Ds, Serial};
use zone::sign::{Covered, ZoneKey as _};

use crate::error::DsError;
use crate::key::DsDigest;
use crate::key_file::{KeyFile, StoredKey};
use crate::pace;

const HOUR: Duration = Duration::from_secs(60 * 60);
const DAY: Duration = Duration::from_secs(24 * 60 * 60);

/// What the servers of one zone showed at one look.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SeenServers<T> {
    /// Whether these are all servers. If not, nothing is confirmed, but what a server in the list shows
    /// still counts.
    pub is_listed: bool,
    /// Whether each server was asked in full and each reply was read to its end, under a confirmed
    /// clock. If not, a server can have shown the old thing with nobody to see it. So nothing is
    /// confirmed, whatever a person stated.
    pub is_ended: bool,
    /// An address stands twice where it showed two things, and then the worse one counts. An empty
    /// list confirms nothing.
    pub servers: Vec<(SocketAddr, T)>,
}

impl<T> SeenServers<T> {
    /// Why the look as a whole confirms nothing: `servers` for the list and `not_ended` for its end. A
    /// person can state what the list hides, and nobody can state what a look did not come to.
    fn doubts(
        &self,
        servers: Missing,
        not_ended: Missing,
        is_stated: bool,
    ) -> [Option<(Word, Missing)>; 2] {
        let is_listed = self.is_listed && !self.servers.is_empty();
        [
            (!is_listed && !is_stated).then_some((Word::Silent, servers)),
            (!self.is_ended).then_some((Word::Silent, not_ended)),
        ]
    }

    fn is_whole(&self) -> bool {
        self.is_listed && self.is_ended && !self.servers.is_empty()
    }
}

/// The answers of one server of the signed zone at one look: the SOA, the DNSKEY set, the denial set
/// at the apex, and the SOA again. `None` is an answer that did not come, or that no key of the zone
/// signed. Keys stand here whole, because two keys can share a key tag.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ZoneAnswers {
    pub keys: Option<KeysSeen>,
    /// The keys with a signature over the NSEC or NSEC3PARAM set at the apex that verifies.
    pub denial_signed_by: Option<Vec<Dnskey<'static>>>,
    /// The SOA before the other questions and after them. They differ where the server changed its
    /// copy in between, or where two machines answer.
    pub soa: [Option<SoaSeen>; 2],
    /// Something came back from the server, also where none of it could be judged. A person who states
    /// that the server is current speaks of one that says nothing at all.
    pub has_spoken: bool,
}

impl ZoneAnswers {
    /// Whether the server said nothing at all.
    pub fn is_silent(&self) -> bool {
        let Self {
            keys,
            denial_signed_by,
            soa,
            has_spoken,
        } = self;
        let is_empty = keys.is_none() && denial_signed_by.is_none() && *soa == [None, None];
        is_empty && !has_spoken
    }
}

/// The DNSKEY set of one answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeysSeen {
    pub keys: Vec<Dnskey<'static>>,
    /// The keys with a signature over the set that verifies.
    pub signed_by: Vec<Dnskey<'static>>,
}

/// The SOA of one answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SoaSeen {
    pub serial: Serial,
    /// The keys with a signature over it that verifies.
    pub signed_by: Vec<Dnskey<'static>>,
}

/// What one server of the parent showed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ParentServerSeen {
    /// It gave no answer, or one that does not validate.
    Silent,
    /// It gave one that nobody judged to its end, so it can name each key.
    Unjudged,
    /// It gave a signed set with more records than any zone has, so the set can name each key.
    TooMany,
    Names(DsSet),
    /// A valid proof that no DS exists.
    Absent,
    /// The parent is proved to be unsigned, and this server says that no DS exists.
    AbsentUnsigned,
}

/// The DS set of one answer. It is never empty.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DsSet(Vec<Ds<'static>>);

impl DsSet {
    /// `None` where `set` is empty. The order of the records does not count.
    pub fn new(mut set: Vec<Ds<'static>>) -> Option<Self> {
        set.sort_by(|a, b| order(a).cmp(&order(b)));
        set.dedup();
        (!set.is_empty()).then_some(Self(set))
    }

    pub fn records(&self) -> &[Ds<'static>] {
        &self.0
    }

    /// Whether a record of the set is the whole DS record of `key` at `apex`, with a digest type that
    /// this server computes. A record with the tag of the key and another digest is not one.
    ///
    /// # Errors
    ///
    /// [`DsError`] where the key gives no DS.
    pub fn holds(&self, key: &StoredKey, apex: &dns_proto::Name<'_>) -> Result<bool, DsError> {
        let own = key.key().ds_of_each_type(apex)?;
        Ok(self.0.iter().any(|ds| own.contains(ds)))
    }

    /// Whether each record is the DS of a key of `file` that a DS can name
    /// ([`StoredKey::can_have_a_ds`]). A digest that this server cannot compute is of no key.
    ///
    /// # Errors
    ///
    /// [`DsError`] where a key gives no DS.
    pub fn is_of(&self, file: &KeyFile) -> Result<bool, DsError> {
        let mut own = Vec::new();
        for key in file.keys().iter().filter(|key| key.can_have_a_ds()) {
            own.extend(key.key().ds_of_each_type(file.apex())?);
        }
        Ok(self.0.iter().all(|ds| own.contains(ds)))
    }
}

fn order<'a>(ds: &'a Ds<'static>) -> (u16, u8, u8, &'a [u8]) {
    let (algorithm, digest_type) = (ds.algorithm().value(), ds.digest_type().value());
    (ds.key_tag(), algorithm, digest_type, ds.digest())
}

/// What the parent showed at one look, and the largest TTL that it ever showed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParentSeen {
    pub now: SeenServers<ParentServerSeen>,
    /// The largest TTL of a DS that this server ever saw for this zone, `None` where it saw none.
    pub largest_ttl: Option<u32>,
    /// A DS of this zone was seen whose TTL could not be read, at this look or before.
    pub is_ttl_unknown: bool,
}

/// What the parent as a whole says. One value holds only where every server says the same.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ParentEvidence {
    Names(DsSet),
    Absent,
    /// No DS exists, and nobody signed that answer, because the parent is not signed.
    AbsentUnsigned,
    /// All else, such as a silent server or two answers that differ.
    Unknown,
}

/// What a person changes at the parent: a list of edits, in this order. First `add`, and each server
/// of the parent shows it before anything else is done. Then each edit of `withdraw`, from the first
/// one to the last one. In another order a validator can meet a DS set, or a digest type, that names
/// no key of the zone.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Notice {
    /// The DS of the key that stays, where a server of the parent does not have it.
    pub add: Option<Ds<'static>>,
    /// The DS records that have to go, those of neither key first. Each entry is one edit: one record,
    /// or every record of a digest type that this server cannot compute. Nobody here can say which of
    /// those names a key, so one that has the tag of the key that stays goes too.
    pub withdraw: Vec<Vec<Ds<'static>>>,
    /// The DS that each server of the parent has to show before a record goes. It is here also where
    /// `add` is empty, because a silent server can lack it. `None` where nothing goes.
    pub first: Option<Ds<'static>>,
    /// A record of a digest type that this server cannot compute has to go, and a server of the parent
    /// can have more of that type than this look saw. So `withdraw` has no edit of it, and a person looks
    /// at the records themselves.
    pub look_at_types: bool,
    /// No server of the parent answered, so the parent can be right already. Both lists then say what
    /// it needs, and not what it lacks.
    pub unseen: bool,
}

/// What a look says for a wait. The later one is the worse one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Word {
    /// Every server confirms that the old thing is gone.
    Confirms,
    /// It does not say. The wait is held.
    Silent,
    /// The old thing shows, so the wait begins again.
    OldAgain,
}

/// Why a look does not confirm.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Missing {
    /// The list of the servers of the zone is empty or not whole.
    Servers,
    /// The look at the servers of the zone did not end.
    NotEnded,
    /// The server says nothing.
    Silent(SocketAddr),
    /// The server says something, and an answer that the judgment needs is not there or was not judged.
    Unjudged(SocketAddr),
    /// The serial is before the version that brought the step.
    Behind(SocketAddr),
    /// The DNSKEY set is not that of the key file.
    OtherKeys(SocketAddr),
    /// The keys that signed are not those that have to sign.
    OtherSigner(SocketAddr),
    /// Two serials in one look.
    Changing(SocketAddr),
    /// The list of the servers of the parent is empty or not whole.
    ParentServers,
    /// The look at the servers of the parent did not end.
    ParentNotEnded,
    ParentSilent(SocketAddr),
    ParentUnjudged(SocketAddr),
    ParentTooMany(SocketAddr),
    ParentNamesLeaving(SocketAddr),
    /// No DS of a digest type that a validator can take is one of the key that stays.
    ParentNamesNeither(SocketAddr),
    /// A DS with a digest type that nobody here can compute, so only a person can say whose it is.
    ParentUnreadDigest(SocketAddr),
}

/// The word of all servers, and each server that does not confirm.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    pub word: Word,
    pub missing: Vec<Missing>,
}

impl Finding {
    /// The worst word of `parts`, where `None` confirms.
    fn of(parts: impl Iterator<Item = Option<(Word, Missing)>>) -> Self {
        let mut found = Self {
            word: Word::Confirms,
            missing: Vec::new(),
        };
        for (word, missing) in parts.flatten() {
            found.word = found.word.max(word);
            found.missing.push(missing);
        }
        found
    }
}

/// How long each wait is. A cache keeps a record for its TTL, and a resolver can serve it for up to
/// 3 days more where it cannot reach the servers (RFC 8767 section 5).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Lengths {
    /// Until no cache has the old DNSKEY set, whose TTL is always 1 hour.
    pub dnskey: Duration,
    /// Until no cache has a record with the old signature. A signed zone has no TTL above 4 days.
    pub signature: Duration,
    /// The shortest wait until no cache has the old DS.
    pub ds: Duration,
    /// The shortest wait for a DS whose TTL could not be read: the 7 days that RFC 8767 names as the
    /// cap of a TTL in a cache, and `stale`.
    pub ds_unread: Duration,
    /// How long a resolver serves a record after its TTL.
    pub stale: Duration,
}

impl Default for Lengths {
    fn default() -> Self {
        Self {
            dnskey: pace::of(HOUR + 3 * DAY),
            signature: pace::of(7 * DAY),
            ds: pace::of(7 * DAY),
            ds_unread: pace::of(10 * DAY),
            stale: pace::of(3 * DAY),
        }
    }
}

impl Lengths {
    /// The wait for the old DS. The parent sets the TTL of a DS, so a larger one that was seen makes
    /// the wait longer. A smaller one never makes it shorter, because it can be new. Neither does a
    /// known one where another one could not be read.
    pub fn ds_after(&self, largest_ttl: Option<u32>, is_ttl_unknown: bool) -> Duration {
        let ttl = Duration::from_secs(u64::from(largest_ttl.unwrap_or_default()));
        let shortest = match is_ttl_unknown {
            true => self.ds.max(self.ds_unread),
            false => self.ds,
        };
        shortest.max(ttl.saturating_add(self.stale))
    }
}

impl SeenServers<ZoneAnswers> {
    /// Whether every server has the DNSKEY set of `file`, signed by each key that has to sign it, at
    /// the serial `since` or later. `current` are the servers that a person stated to be current. That
    /// counts for a server that says nothing at all, and never against an answer.
    pub fn shows_keys(&self, file: &KeyFile, since: Serial, current: &[SocketAddr]) -> Finding {
        let keys = dnskeys(file, |_| true);
        let signers = dnskeys(file, |key| key.signs(Covered::Keys));
        self.judged(since, current, |answers| match &answers.keys {
            None => Content::Missing,
            Some(seen) if !same(&seen.keys, &keys) => Content::Old(Missing::OtherKeys),
            Some(seen) if !same(&seen.signed_by, &signers) => Content::Old(Missing::OtherSigner),
            Some(_) => Content::Current,
        })
    }

    /// The same for the signatures over the rest of the zone. The apex stands for the version,
    /// because a transfer gives a whole version.
    pub fn shows_signatures(
        &self,
        file: &KeyFile,
        since: Serial,
        current: &[SocketAddr],
    ) -> Finding {
        let signers = dnskeys(file, |key| key.signs(Covered::Rest));
        self.judged(since, current, |answers| {
            let soa = answers.soa.iter().flatten().map(|soa| &soa.signed_by);
            if soa
                .chain(&answers.denial_signed_by)
                .any(|by| !same(by, &signers))
            {
                Content::Old(Missing::OtherSigner)
            } else if answers.denial_signed_by.is_none() {
                Content::Missing
            } else {
                Content::Current
            }
        })
    }

    /// `content` judges the answers that are there, besides the serials.
    fn judged(
        &self,
        since: Serial,
        current: &[SocketAddr],
        content: impl Fn(&ZoneAnswers) -> Content,
    ) -> Finding {
        let list = self.doubts(Missing::Servers, Missing::NotEnded, false);
        let servers = self.servers.iter().map(|(address, answers)| {
            let [first, second] = [0, 1].map(|at| answers.soa[at].as_ref().map(|soa| soa.serial));
            // A serial with no order to `since` proves nothing about its version.
            let is_behind = |serial: Serial| serial != since && !serial.is_ahead_of(since);
            let content = content(answers);
            // What is old counts before what is missing: a cache can have it from this server.
            if [first, second].into_iter().flatten().any(is_behind) {
                Some((Word::OldAgain, Missing::Behind(*address)))
            } else if let Content::Old(missing) = content {
                Some((Word::OldAgain, missing(*address)))
            } else if first.is_some() && second.is_some() && first != second {
                Some((Word::Silent, Missing::Changing(*address)))
            } else if answers.is_silent() {
                let is_stated = current.contains(address);
                (!is_stated).then_some((Word::Silent, Missing::Silent(*address)))
            } else if first.is_none() || second.is_none() || matches!(content, Content::Missing) {
                Some((Word::Silent, Missing::Unjudged(*address)))
            } else {
                None
            }
        });
        Finding::of(list.into_iter().chain(servers))
    }
}

/// What the answers of one server are, besides their serials.
enum Content {
    Current,
    Missing,
    /// Another content than that of the step, and the name of the difference.
    Old(fn(SocketAddr) -> Missing),
}

fn dnskeys(file: &KeyFile, which: impl Fn(&StoredKey) -> bool) -> Vec<&Dnskey<'static>> {
    let keys = file.keys().iter().filter(|key| which(key));
    keys.map(|key| key.key().dnskey()).collect()
}

/// Whether both lists have the same keys, in any order.
fn same(seen: &[Dnskey<'static>], wanted: &[&Dnskey<'static>]) -> bool {
    seen.iter().all(|key| wanted.contains(&key)) && wanted.iter().all(|key| seen.contains(key))
}

/// The key that has to go and the one that stays, as the parent names them.
#[derive(Debug, Clone)]
pub struct DsKeys {
    leaving: [Ds<'static>; 3],
    staying: [Ds<'static>; 3],
    /// The DS that the server gives out for the key that stays.
    given: Ds<'static>,
}

/// Whose a DS is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Whose {
    Leaving,
    Staying,
    Neither,
    /// Its digest is of a type that this server cannot compute. It says which keys have the tag and
    /// the algorithm of the DS.
    Unread {
        fits_leaving: bool,
        fits_staying: bool,
    },
}

impl DsKeys {
    /// Both are a KSK or a CSK of `file`.
    pub fn new(file: &KeyFile, leaving: &StoredKey, staying: &StoredKey) -> Result<Self, DsError> {
        let of = |key: &StoredKey| key.key().ds_of_each_type(file.apex());
        Ok(Self {
            leaving: of(leaving)?,
            staying: of(staying)?,
            given: staying.key().ds(file.apex())?,
        })
    }

    /// A validator compares the tag and the algorithm before the digest, so a DS with one wrong
    /// field is of neither key.
    fn whose(&self, ds: &Ds<'static>) -> Whose {
        if !is_computed(ds) {
            let fits = |of: &[Ds<'static>; 3]| {
                of[0].key_tag() == ds.key_tag() && of[0].algorithm() == ds.algorithm()
            };
            return Whose::Unread {
                fits_leaving: fits(&self.leaving),
                fits_staying: fits(&self.staying),
            };
        }
        if self.leaving.contains(ds) {
            Whose::Leaving
        } else if self.staying.contains(ds) {
            Whose::Staying
        } else {
            Whose::Neither
        }
    }

    /// Whether `ds` is or can be of the key that goes.
    fn is_of_leaving(&self, ds: &Ds<'static>) -> bool {
        matches!(
            self.whose(ds),
            Whose::Leaving
                | Whose::Unread {
                    fits_leaving: true,
                    ..
                }
        )
    }

    /// Whether `ds` has to go from a server that gave `set`, also after [`Self::given`] is in.
    fn hinders(&self, ds: &Ds<'static>, set: &DsSet) -> bool {
        match self.whose(ds) {
            Whose::Leaving => true,
            Whose::Staying => false,
            // One that fits neither key can be the only one of its type once the other one goes.
            Whose::Unread {
                fits_leaving,
                fits_staying,
            } => {
                let mut others = set.records().iter();
                fits_leaving
                    || !fits_staying
                        && others.any(|other| {
                            other.digest_type() == ds.digest_type() && self.is_of_leaving(other)
                        })
            }
            Whose::Neither => {
                ds.digest_type() != self.given.digest_type()
                    && !(set.records().iter()).any(|other| {
                        other.digest_type() == ds.digest_type()
                            && self.whose(other) == Whose::Staying
                    })
            }
        }
    }

    /// The word of the server at `address` that gave `set`. `stated`: a person said that the parent
    /// names the key that stays, and it alone.
    fn judged(&self, address: SocketAddr, set: &DsSet, stated: bool) -> Option<(Word, Missing)> {
        let whose: Vec<Whose> = set.records().iter().map(|ds| self.whose(ds)).collect();
        if whose.contains(&Whose::Leaving) {
            return Some((Word::OldAgain, Missing::ParentNamesLeaving(address)));
        }
        let computed = |ds: &&Ds<'static>| is_computed(ds);
        let mut types = set.records().iter().filter(computed).peekable();
        // A validator can use the strongest type alone, so each type has to name the key.
        let is_named = types.peek().is_some()
            && types.all(|of| {
                (set.records().iter().zip(&whose)).any(|(ds, whose)| {
                    ds.digest_type() == of.digest_type() && *whose == Whose::Staying
                })
            });
        let fits_leaving = (whose.iter())
            .any(|whose| matches!(whose, Whose::Unread { fits_leaving, .. } if *fits_leaving));
        // No person can say of a DS with the tag of the key that goes alone that it is of the other one.
        let is_against = whose.contains(&Whose::Unread {
            fits_leaving: true,
            fits_staying: false,
        });
        // One statement cannot speak for two keys, so each unread DS has to fit the one that stays.
        let all_fit = (whose.iter())
            .all(|whose| matches!(whose, Whose::Unread { fits_staying, .. } if *fits_staying));
        let can_be_stated = !is_against && (is_named || all_fit);
        if stated && can_be_stated {
            None
        } else if fits_leaving {
            // It can be of the key that goes, and then a cache has it from this look on.
            Some((Word::OldAgain, Missing::ParentUnreadDigest(address)))
        } else if is_named {
            None
        } else if can_be_stated {
            Some((Word::Silent, Missing::ParentUnreadDigest(address)))
        } else {
            Some((Word::Silent, Missing::ParentNamesNeither(address)))
        }
    }
}

fn is_computed(ds: &Ds<'_>) -> bool {
    DsDigest::ALL
        .iter()
        .any(|digest| digest.digest_type() == ds.digest_type())
}

impl ParentSeen {
    /// Whether no server of the parent names the key that goes, and each one names the key that
    /// stays or no key at all. `stated`: a person said that the parent names the key that stays, and
    /// it alone. That fills silence and a list that is not whole, and it says whose an unread DS is that fits
    /// both keys. It counts for no server where one is against it ([`Self::is_against_statement`]). A reply that
    /// nobody judged and a look that did not end stay open with it.
    pub fn left(&self, keys: &DsKeys, stated: bool) -> Finding {
        let stated = stated && !self.is_against_statement(keys);
        let list = (self.now).doubts(Missing::ParentServers, Missing::ParentNotEnded, stated);
        let servers = self.now.servers.iter().map(|(address, seen)| match seen {
            ParentServerSeen::Silent if stated => None,
            ParentServerSeen::Silent => Some((Word::Silent, Missing::ParentSilent(*address))),
            ParentServerSeen::Unjudged => Some((Word::Silent, Missing::ParentUnjudged(*address))),
            // A DS of the key that goes can be among them, and a cache has it from this look on.
            ParentServerSeen::TooMany => Some((Word::OldAgain, Missing::ParentTooMany(*address))),
            ParentServerSeen::Names(set) => keys.judged(*address, set, stated),
            // No DS names the key that goes, and no validator asks for a key where no DS exists.
            ParentServerSeen::Absent | ParentServerSeen::AbsentUnsigned => None,
        });
        Finding::of(list.into_iter().chain(servers))
    }

    /// Whether something that a server of the parent showed is against the statement that the parent names the key
    /// that stays, and it alone. Where it is, that statement counts for nothing in this look, also not for
    /// another server that is silent. Silence, and an answer that nobody judged, are against nothing.
    pub fn is_against_statement(&self, keys: &DsKeys) -> bool {
        self.now.servers.iter().any(|(address, seen)| match seen {
            ParentServerSeen::Names(set) => keys.judged(*address, set, true).is_some(),
            ParentServerSeen::TooMany => true,
            ParentServerSeen::Silent
            | ParentServerSeen::Unjudged
            | ParentServerSeen::Absent
            | ParentServerSeen::AbsentUnsigned => false,
        })
    }

    /// Whether that statement would count now and leave nothing open at the parent.
    pub fn can_be_stated(&self, keys: &DsKeys) -> bool {
        self.left(keys, true).word == Word::Confirms
    }

    /// What a person has to change at the parent, `None` where it is right. A server with no DS needs
    /// one only where the zone had one before. Where no server answers, nobody but the person can end
    /// the wait, so the person hears what the parent needs.
    pub fn notice(&self, keys: &DsKeys, stated: bool) -> Option<Notice> {
        let mut servers = self.now.servers.iter();
        let is_unknown = |seen| {
            matches!(
                seen,
                &ParentServerSeen::Silent | &ParentServerSeen::Unjudged
            )
        };
        if servers.all(|(_, seen)| is_unknown(seen)) {
            let given = |ds: &&Ds<'static>| ds.digest_type() == keys.given.digest_type();
            return (!stated).then(|| Notice {
                add: Some(keys.given.clone()),
                withdraw: (keys.leaving.iter().filter(given))
                    .map(|ds| vec![ds.clone()])
                    .collect(),
                first: Some(keys.given.clone()),
                look_at_types: false,
                unseen: true,
            });
        }
        let mut lacks = false;
        let mut withdraw: Vec<Ds<'static>> = Vec::new();
        for (address, seen) in &self.now.servers {
            match seen {
                ParentServerSeen::Names(set) if keys.judged(*address, set, stated).is_some() => {
                    lacks |= !set.records().contains(&keys.given);
                    let hinders = set.records().iter().filter(|ds| keys.hinders(ds, set));
                    withdraw.extend(hinders.cloned());
                }
                ParentServerSeen::Absent | ParentServerSeen::AbsentUnsigned => {
                    lacks |= self.largest_ttl.is_some() || self.is_ttl_unknown;
                }
                // Nobody can say which records of such a reply have to go, so the report names it.
                ParentServerSeen::Silent
                | ParentServerSeen::Unjudged
                | ParentServerSeen::TooMany
                | ParentServerSeen::Names(_) => {}
            }
        }
        // Each server has to show the given DS before the first one of `withdraw` goes, and one that
        // names the key that stays by another digest alone does not show it.
        lacks |= !withdraw.is_empty()
            && self.now.servers.iter().any(|(_, seen)| {
                matches!(seen, ParentServerSeen::Names(set) if !set.records().contains(&keys.given))
            });
        // Two servers can show the same one.
        let mut withdraw = DsSet::new(withdraw).map_or_else(Vec::new, |set| set.0);
        // While a DS of the key that goes is there, its digest type names a key of the zone. So the
        // ones of neither key go before it.
        withdraw.sort_by_key(|ds| keys.is_of_leaving(ds));
        let first = (!withdraw.is_empty()).then(|| keys.given.clone());
        let (withdraw, look_at_types) = self.edits(withdraw);
        (lacks || first.is_some()).then(|| Notice {
            add: lacks.then(|| keys.given.clone()),
            withdraw,
            first,
            look_at_types,
            unseen: false,
        })
    }

    /// Whether the list of the servers of the parent is whole and this look judged the DS records of each one.
    /// Where not, a server can have a record that no [`Notice`] names.
    pub fn is_judged(&self) -> bool {
        self.now.is_whole()
            && (self.now.servers.iter()).all(|(_, seen)| match seen {
                ParentServerSeen::Names(_)
                | ParentServerSeen::Absent
                | ParentServerSeen::AbsentUnsigned => true,
                ParentServerSeen::Silent
                | ParentServerSeen::Unjudged
                | ParentServerSeen::TooMany => false,
            })
    }

    /// The edits that take `gone` away, in its order. A digest type that this server cannot compute goes as
    /// a whole, where its last record of `gone` stands. The second value says that such an edit is left
    /// out, because a server of the parent can have a record of the type that this look did not see.
    fn edits(&self, gone: Vec<Ds<'static>>) -> (Vec<Vec<Ds<'static>>>, bool) {
        let is_known = self.is_judged();
        let (mut edits, mut is_left_out) = (Vec::new(), false);
        for (at, ds) in gone.iter().enumerate() {
            let of_type = |other: &&Ds<'static>| other.digest_type() == ds.digest_type();
            if is_computed(ds) {
                edits.push(vec![ds.clone()]);
            } else if gone[at + 1..].iter().any(|later| of_type(&later)) {
                // The last one stands for the type.
            } else if is_known {
                let sets = self.now.servers.iter().filter_map(|(_, seen)| match seen {
                    ParentServerSeen::Names(set) => Some(set.records()),
                    _ => None,
                });
                let all = sets.flatten().filter(of_type).cloned().collect();
                edits.extend(DsSet::new(all).map(|set| set.0));
            } else {
                is_left_out = true;
            }
        }
        (edits, is_left_out)
    }

    /// What the parent as a whole says, for a judgment that no rollover needs.
    pub fn evidence(&self) -> ParentEvidence {
        let mut servers = self.now.servers.iter().map(|(_, seen)| seen);
        let Some(first) = servers.next() else {
            return ParentEvidence::Unknown;
        };
        if !self.now.is_whole() || servers.any(|seen| seen != first) {
            return ParentEvidence::Unknown;
        }
        match first {
            ParentServerSeen::Silent | ParentServerSeen::Unjudged | ParentServerSeen::TooMany => {
                ParentEvidence::Unknown
            }
            ParentServerSeen::Names(set) => ParentEvidence::Names(set.clone()),
            ParentServerSeen::Absent => ParentEvidence::Absent,
            ParentServerSeen::AbsentUnsigned => ParentEvidence::AbsentUnsigned,
        }
    }
}
