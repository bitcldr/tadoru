//! A dynamic update applied to a zone: the prerequisites of RFC 2136 section 3.2, the changes of
//! section 3.4, and the rules of this server (`09-authoritative-zones/05-dynamic-updates.md`).
//!
//! Pure: [`Zone::update`] takes a zone and an update and gives the zone after it and the change for
//! the journal, or the reason it does not apply. Nothing here writes, waits or reads a policy. A
//! failed update gives no zone at all, so a caller cannot serve half of one.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::IpAddr;
use std::time::SystemTime;

use dns_proto::{
    Class, Name, Prerequisite, RData, Rcode, Record, RecordType, Ttl, Update, UpdateRecord,
};

use crate::expire::{GroupKey, group_of};
use crate::export::TIME_SLACK;
use crate::journal::Noted;
use crate::notes::NotesAfter;
use crate::serial::is_ahead;
use crate::{
    Aging, AgingNow, Aname, Origin, RecordKey, Refreshed, SerialScheme, UpdatePolicy, Zone,
    ZoneError, ZoneWarning, key_of, record_key,
};

/// WKS, which `dns-proto` names by number alone. An add of it replaces the record of the same
/// address and protocol (RFC 2136 section 3.4.2.2).
pub(crate) const WKS: RecordType = RecordType::new(11);

/// How many records one update holds, in its prerequisite and update sections together. A DHCP
/// server sends three or four. The bound keeps the work of one update small, and more is REFUSED.
pub const MAX_UPDATE_RECORDS: usize = 1_000;

/// What an update did: the zone after it, and the change for the journal.
#[derive(Debug)]
pub struct Applied {
    /// The zone after the update.
    pub zone: Zone,
    /// What changed, for the journal. Empty for an update that changed nothing.
    pub change: Change,
}

/// The records that an update removed and added, against the zone before it.
///
/// A record counts by its owner, its type, its data and its lifetime, each as written. So a record
/// that an update deletes and adds again the same is no change, unless aging moves its time, and a
/// new lifetime is a removal and an add. An add of a record that the set still holds keeps the
/// zone's record, so an add that differs from it in the case of a name alone is no change. A
/// deletion and an add in another case is a change, and the zone takes the case of the add. A
/// change that moves the serial carries the SOA before in `removed` and the SOA after in `added`.
///
/// Both lists are in a fixed order: `removed` in the order of the zone, owner by owner, and `added`
/// in the order of the zone after the update, then the time changes of a refresh of aging, each a
/// record that the zone serves as written, in canonical DNS order ([`Zone::update_aged`]).
///
/// `off_removed` and `off_added` are the records that leave and join the list of records turned
/// off, each an `;off` line (ADR-069, `07-zone-types.md`), counted the same way. A record in
/// `removed` and in `off_added` is turned off, and one in `off_removed` and in `added` is turned
/// on. An update never turns a record off or on, so both lists of its change are empty.
///
/// [`Change::times`] holds the time of each added record that carries one, as the record is
/// written in `added` (ADR-156), one per record in canonical DNS order ([`Times`]). Outside this
/// crate [`Change::with_times`] is the one way to set them, and it refuses a time for a record that
/// the change does not add, and a time on the SOA. A record that the change removes and adds again
/// with the same identity, at a new lifetime or in another case of its owner or of a name in its
/// data, keeps the time it had ([`Change::carry_times`]). An update of a zone with aging through
/// [`Zone::update_aged`] gives each record that it adds new the time of the clock of aging.
/// `journal::Transaction::change` writes each time on its `Addition::New`, and refuses a time that
/// it would drop.
///
/// [`Change::notes`] holds the notes that the change gives records, each the whole notes of its
/// record after the change, or none for a clear, as a frame states them (ADR-334 point 4). A record
/// that no note names keeps the notes that it had, by its identity. Outside this crate
/// [`Change::with_notes`] is the one way to set them. `journal::Transaction::change` writes them as
/// the notes of its frame, and `Document::apply` writes them into the lines of their records.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Change {
    pub removed: Vec<Record<'static>>,
    pub added: Vec<Record<'static>>,
    pub off_removed: Vec<Record<'static>>,
    pub off_added: Vec<Record<'static>>,
    /// Set through [`Change::with_times`]. The crate sets it in its own writers and tests. Review
    /// found a writer outside the checks setting it (B3C-003).
    pub(crate) times: Times,
    /// Set through [`Change::with_notes`], as the times are.
    pub(crate) notes: Vec<Noted>,
}

/// The times that a change gives the records that it adds as new (ADR-156 point 2): one time per
/// record, by its [`RecordKey`], in canonical DNS order, the order of [`Zone::times`]. Built by
/// [`Times::new`], which refuses a record twice, so the order of a list never decides which time a
/// frame writes. Review found two entries of one record writing whichever came last (A1BP-004).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Times(Vec<(Record<'static>, Refreshed)>);

impl Times {
    /// No time.
    pub fn empty() -> Self {
        Self(Vec::new())
    }

    /// `entries` in canonical DNS order. Refused: a record twice by its [`RecordKey`], whatever its
    /// lifetime or the case of its names.
    pub fn new(mut entries: Vec<(Record<'static>, Refreshed)>) -> Result<Self, TimesError> {
        let mut seen: HashSet<RecordKey> = HashSet::with_capacity(entries.len());
        for (record, _) in &entries {
            if !seen.insert(record_key(record)) {
                return Err(TimesError::Twice {
                    name: record.name.clone(),
                    rtype: record.record_type(),
                });
            }
        }
        entries.sort_by(|(one, _), (other, _)| crate::canonical_order(one, other));
        Ok(Self(entries))
    }

    /// The entries, in canonical DNS order.
    pub fn as_slice(&self) -> &[(Record<'static>, Refreshed)] {
        &self.0
    }

    pub fn iter(&self) -> std::slice::Iter<'_, (Record<'static>, Refreshed)> {
        self.0.iter()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }
}

impl<'a> IntoIterator for &'a Times {
    type Item = &'a (Record<'static>, Refreshed);
    type IntoIter = std::slice::Iter<'a, (Record<'static>, Refreshed)>;

    fn into_iter(self) -> Self::IntoIter {
        self.0.iter()
    }
}

/// Why a change of times alone does not apply to a zone ([`Zone::time_change`]).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum TimeChangeError {
    /// A zone that this build serves itself, which takes no transaction (`Zone::update` refuses it
    /// too). Review found its frame refused by the replay (B3N-006).
    #[error("a zone that this server makes itself takes no change of times")]
    BuiltIn,
    /// A record of another class than IN: every zone of this server is of class IN, and the replay
    /// refuses a frame with such a record. Review found it let through (B3C-001).
    #[error("{name} {rtype} is not of class IN, so its time does not change")]
    Class {
        name: Name<'static>,
        rtype: RecordType,
    },
    /// The zone does not serve the record as written: its owner in its case, its type, its data
    /// and its lifetime. A time change is an add of a record that the zone serves (ADR-156 point
    /// 2).
    #[error("the zone does not serve {name} {rtype} as written, so its time does not change")]
    NotServed {
        name: Name<'static>,
        rtype: RecordType,
    },
    /// The SOA never ages (ADR-156 point 1).
    #[error("the SOA never ages, so it takes no time")]
    Soa,
    /// The change names one record twice, by its identity.
    #[error("the change names {name} {rtype} twice")]
    Twice {
        name: Name<'static>,
        rtype: RecordType,
    },
}

/// Why a list of notes does not go with a change.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum NotesError {
    /// The list notes one record twice, by its identity (`ReplayError::NotedTwice`).
    #[error("the notes name {name} {rtype} twice")]
    Twice {
        name: Name<'static>,
        rtype: RecordType,
    },
    /// A note of the SOA, whose comment the zone holds apart (`ReplayError::NotedSoa`).
    #[error("the comment of the SOA follows the SOA, and takes no note")]
    Soa,
}

/// Why a list of times does not go with a change.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum TimesError {
    /// The list gives one record two times, by its identity.
    #[error("the times give {name} {rtype} twice")]
    Twice {
        name: Name<'static>,
        rtype: RecordType,
    },
    /// The list gives a time to a record that the change does not add as written.
    #[error("the times give {name} {rtype} a time, and the change does not add it")]
    NotAdded {
        name: Name<'static>,
        rtype: RecordType,
    },
    /// The list gives a time to the SOA, which never ages (ADR-156 point 1). The replay refuses
    /// such a frame (`ReplayError::TimedSoa`). Review found it let through (B3C-002).
    #[error("the SOA never ages, so it takes no time")]
    Soa,
}

impl Change {
    /// This change with `times` as its times, each of a record that it adds as written in `added`,
    /// and none on the SOA. A time for a record that the change does not add would go unwritten.
    ///
    /// A time on a record that the change turns on is taken: the change of a checkpoint carries
    /// one, for rule 9 of the document. No frame carries it, because a turn on has no time (ADR-156
    /// point 1), so `journal::Transaction::change` refuses such a change. This check does not see
    /// the records that a zone holds off, which the replay refuses a time on: a writer that builds
    /// a change against a zone checks that itself.
    pub fn with_times(mut self, times: Times) -> Result<Self, TimesError> {
        let added: HashSet<Identity> = self.added.iter().map(identity).collect();
        for (record, _) in &times {
            let (name, rtype) = (record.name.clone(), record.record_type());
            if rtype == RecordType::SOA {
                return Err(TimesError::Soa);
            }
            if !added.contains(&identity(record)) {
                return Err(TimesError::NotAdded { name, rtype });
            }
        }
        self.times = times;
        Ok(self)
    }

    /// The times of the change, one per record in canonical DNS order.
    pub fn times(&self) -> &Times {
        &self.times
    }

    /// This change with `notes` as its notes, each the whole notes of its record after the change
    /// by its identity, or none for a clear (ADR-334 point 4). Refused as the replay refuses them:
    /// one identity twice, and a note of the SOA. This check does not see the zone, so the replay
    /// refuses a note of a record that the zone does not hold after the change (`NotedNotHeld`).
    pub fn with_notes(mut self, notes: Vec<Noted>) -> Result<Self, NotesError> {
        let mut seen: HashSet<RecordKey> = HashSet::with_capacity(notes.len());
        for noted in &notes {
            let (name, rtype) = (noted.record.name.clone(), noted.record.record_type());
            if rtype == RecordType::SOA {
                return Err(NotesError::Soa);
            }
            if !seen.insert(record_key(&noted.record)) {
                return Err(NotesError::Twice { name, rtype });
            }
        }
        self.notes = notes;
        Ok(self)
    }

    /// The notes of the change, in the order that it was given them.
    pub fn notes(&self) -> &[Noted] {
        &self.notes
    }

    /// Carry the time of each record of `before` that this change replaces with a record of the
    /// same identity, its [`RecordKey`]: a new lifetime, or another case of the owner or of a name
    /// in the data (ADR-156 point 1). A turn on gives no time, and neither does an add of a record
    /// that the change does not also remove. Review found a replacement that lost its time
    /// (A1P-001, A1P-002).
    pub(crate) fn carry_times(&mut self, before: &Zone) {
        if before.times.is_empty() {
            return;
        }
        let removed: HashSet<RecordKey> = self.removed.iter().map(record_key).collect();
        let turned_on: HashSet<RecordKey> = self.off_removed.iter().map(record_key).collect();
        // One time per identity: a zone serves one record of an identity, so a second add of it
        // takes none.
        let mut carried: HashSet<RecordKey> = HashSet::new();
        let entries = self
            .added
            .iter()
            .filter_map(|record| {
                let key = record_key(record);
                if !removed.contains(&key) || turned_on.contains(&key) {
                    return None;
                }
                let time = *before.times.get(&key)?;
                carried.insert(key).then(|| (record.clone(), time))
            })
            .collect();
        // Each identity once, so `Times::new` takes the list.
        self.times = Times::new(entries).unwrap_or_default();
    }

    /// Whether this change changes the times of records of `zone` and nothing else (ADR-156 point
    /// 3): it removes nothing, turns nothing off or on, and adds only records of class IN that the
    /// zone serves as written, none of them the SOA. Each add is then a set or a clear of a time.
    /// Review found another class read as one (B3C-001).
    pub fn changes_times_alone(&self, zone: &Zone) -> bool {
        if !self.removed.is_empty()
            || !self.off_removed.is_empty()
            || !self.off_added.is_empty()
            || self.added.is_empty()
        {
            return false;
        }
        let served = zone.served_as_written(self.added.iter());
        self.added.iter().all(|record| {
            record.class == Class::IN
                && record.record_type() != RecordType::SOA
                && served.contains(&identity(record))
        })
    }

    /// Whether the change changes nothing, its notes included.
    pub fn is_empty(&self) -> bool {
        self.removed.is_empty()
            && self.added.is_empty()
            && self.off_removed.is_empty()
            && self.off_added.is_empty()
            && self.notes.is_empty()
    }

    /// The owners of the records of the change, served or turned off, as its journal frame names
    /// them: the names of `removed`, `added`, `off_removed` and `off_added`, in that order, each as
    /// it is written, a name more than once where several records hold it. A record turned on or
    /// off changes what a transfer sends at its owner, so the records turned off count too.
    /// `Zone::difference` with `Owners::Of` of these owners is exact for the change
    /// (`docs/12-zone-replication/03-ixfr.md`, "The difference of two versions").
    pub fn owners(&self) -> Vec<Name<'static>> {
        self.removed
            .iter()
            .chain(&self.added)
            .chain(&self.off_removed)
            .chain(&self.off_added)
            .map(|record| record.name.clone())
            .collect()
    }

    /// [`Zone::text_bound`] of the zone after this change, from `zone`, the zone before it, and
    /// `before`, its bound. The zone after is the change replayed onto the zone before, so the
    /// bound is judged as the replay judges, the removals first (ADR-156 point 2):
    ///
    /// - each record that leaves, served or turned off, takes its line away, with its mark where
    ///   the zone before gives it a time;
    /// - an add of a record that the zone before serves as written, that the change neither
    ///   removes as written nor turns on, and that is no SOA, is a time change. Its line stays, and
    ///   only its mark comes or goes: a set on a static record adds [`TIME_SLACK`], a clear takes
    ///   it away, and a new time changes nothing;
    /// - each other record that joins adds its line, with its mark where `times` gives it a time.
    ///   A record turned on has none.
    ///
    /// Each line that leaves or joins carries the comment of its record in the zone before, which
    /// the zone after keeps where it holds the record (ADR-334 point 5). The comment of the SOA
    /// stays with the SOA. A note of the change takes the place of the notes that its record had,
    /// on a line that stays or joins.
    ///
    /// `None` where `before` is less than what leaves, which no bound of the zone before is: the
    /// bound given drifted from the zone. The change carries records alone, so a writer that
    /// changes the ANAME sets of a zone carries their lines too.
    pub fn text_bound_after(&self, zone: &Zone, before: u64) -> Option<u64> {
        let line = |record: &Record<'static>, time: Option<Refreshed>| {
            Zone::record_text_bound(record, time)
                .saturating_add(zone.notes_of(record).map_or(0, crate::Notes::text_bound))
        };
        let mark = |time: Option<Refreshed>| match time {
            Some(_) => TIME_SLACK,
            None => 0,
        };
        let gone = self
            .removed
            .iter()
            .map(|record| line(record, zone.time_of(record)))
            .chain(self.off_removed.iter().map(|record| line(record, None)))
            .fold(0u64, u64::saturating_add);
        let mut after = before.checked_sub(gone)?;
        let removed: HashSet<Identity> = self.removed.iter().map(identity).collect();
        let turned_on: HashSet<RecordKey> = self.off_removed.iter().map(record_key).collect();
        let times: HashMap<Identity, Refreshed> = self
            .times
            .iter()
            .map(|(record, time)| (identity(record), *time))
            .collect();
        // Each record changes its time once in a change, as the replay holds (B1C-003).
        let mut once: HashSet<Identity> = HashSet::new();
        let served = zone.served_as_written(self.added.iter());
        for record in &self.added {
            let on = turned_on.contains(&record_key(record));
            let time = match on {
                true => None,
                false => times.get(&identity(record)).copied(),
            };
            let retimed = !on
                && record.record_type() != RecordType::SOA
                && !removed.contains(&identity(record))
                && served.contains(&identity(record));
            if retimed {
                let first = once.insert(identity(record));
                debug_assert!(first, "a change that retimes one record twice");
            }
            after = match retimed {
                true => after
                    .checked_sub(mark(zone.time_of(record)))?
                    .saturating_add(mark(time)),
                false => after.saturating_add(line(record, time)),
            };
        }
        let after = self
            .off_added
            .iter()
            .map(|record| line(record, None))
            .fold(after, u64::saturating_add);
        // A note takes the place of the notes that its record had, which `before` or a line that
        // joins counted. `None` where they pass the bound, as for a mark (review NW-001).
        self.notes.iter().try_fold(after, |after, noted| {
            let had = zone
                .notes_of(&noted.record)
                .map_or(0, crate::Notes::text_bound);
            let has = noted.notes.as_ref().map_or(0, crate::Notes::text_bound);
            Some(after.checked_sub(had)?.saturating_add(has))
        })
    }
}

/// Why an update does not apply. Each says the code of its answer through [`UpdateError::rcode`].
///
/// A detail enum beside the crate error, [`ZoneError`], which it wraps where the zone after an
/// update breaks a rule (`06-rust-style.md`). It carries what `ZoneError` does not: the response
/// code of each refusal of RFC 2136.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum UpdateError {
    /// The zone section names another zone than this one, or this name in another class than IN.
    /// The answer is the REFUSED of a zone this server does not hold.
    #[error(
        "the update names the zone {named} in class {class}, and this zone is {apex} in class IN"
    )]
    OtherZone {
        apex: Name<'static>,
        named: Name<'static>,
        class: Class,
    },
    /// A zone that this build serves itself, such as the empty `home.arpa`. It takes no update, and
    /// the answer is the REFUSED of a zone this server does not hold.
    #[error("the zone {apex} is one this server serves itself, and it takes no update")]
    BuiltIn { apex: Name<'static> },
    /// A stopped zone, which holds no record to update ([`Zone::with_stopped`]). `config` refuses
    /// such an update first, so this is a guard. The answer is SERVFAIL, as the zone answers.
    #[error("the zone {apex} is stopped, and takes no update: {reason}")]
    Stopped { apex: Name<'static>, reason: String },
    /// A name of a prerequisite or a change outside the zone (RFC 2136 sections 3.2 and 3.4.1).
    #[error("{name} is outside the zone of the update")]
    NotZone { name: Name<'static> },
    /// A name that must be in use owns no record (section 3.2.1).
    #[error("{name} owns no record, and the update needs it in use")]
    NxDomain { name: Name<'static> },
    /// A name that must not be in use owns a record (section 3.2.2).
    #[error("{name} owns a record, and the update needs it not in use")]
    YxDomain { name: Name<'static> },
    /// A set that must exist, or must hold given records, does not (sections 3.2.1 and 3.2.3).
    #[error("the {rtype} set at {name} is not what the update needs")]
    NxRrset {
        name: Name<'static>,
        rtype: RecordType,
    },
    /// A set that must not exist does (section 3.2.2).
    #[error("{name} holds a {rtype} set, and the update needs none")]
    YxRrset {
        name: Name<'static>,
        rtype: RecordType,
    },
    /// More records than one update holds.
    #[error("the update holds {records} records, and an update holds {limit} at most")]
    TooManyRecords { records: usize, limit: usize },
    /// An add of a type that a signer makes, which a zone file never holds (ADR-066).
    #[error("{rtype} records come from signing a zone, and an update cannot add one at {name}")]
    SignedType {
        name: Name<'static>,
        rtype: RecordType,
    },
    /// The zone after the update breaks a rule of the zone, so the update is refused whole.
    #[error("the update leaves a zone that breaks a rule: {0}")]
    Broken(ZoneError),
    /// The [`Change`] of the update does not replay onto the zone before it, which is a defect of
    /// this build. The update fails with it and nothing is journaled, because the start could not
    /// replay the `Change`. It catches a `Change` that names a record the zone does not hold, or
    /// holds already and gives no time: an add of a record that the zone serves as written is a
    /// time change only with a time (A3N-002). A `Change` that misses an edit of an owner would
    /// still replay; the working
    /// sets of an update edit an owner only through `Working::owner_mut`, which keeps that from
    /// happening, and the tests and the fuzz target `zone_update` hold it.
    #[error(
        "the change of the update does not replay onto the zone at the {rtype} record of {name}, \
         which is a defect of this server"
    )]
    Unreplayable {
        name: Name<'static>,
        rtype: RecordType,
    },
    /// A change of the update section that RFC 2136 ignores, in strict mode
    /// ([`Zone::update_strict`]), which refuses the update rather than apply it without that change.
    #[error("the {rtype} change at {name} does nothing: {rule}")]
    Ignored {
        name: Name<'static>,
        rtype: RecordType,
        rule: Ignored,
    },
}

/// Why RFC 2136 ignores one change of the update section (section 3.4.2), or why the zone keeps
/// what it deletes. An update applies without such a change, and strict mode refuses it instead.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Ignored {
    /// A SOA added at another name than the apex, or with a serial that is not ahead of the SOA
    /// it replaces and of the one the update started from.
    #[error("a SOA replaces the SOA of the apex alone, with a serial ahead of it")]
    Soa,
    /// A CNAME added at a name that holds other data, an ANAME or a DNAME included.
    #[error("a CNAME and other data never share a name")]
    CnameBesideData,
    /// Data added at a name that holds a CNAME.
    #[error("a name that holds a CNAME holds no other data")]
    DataAtCname,
    /// A deletion of the SOA, or of the NS set or the whole name of the apex, which the zone keeps.
    #[error("the SOA and the NS set of the apex stay")]
    ApexKept,
    /// A deletion of the last NS record of the apex.
    #[error("the last NS record of the apex stays")]
    LastApexNs,
    /// A deletion of the last NS record of the apex with no expiry time, in a zone whose other NS
    /// records of the apex have one, so no sweep takes the last name server (ADR-334 point 5).
    /// RFC 2136 section 3.4.2.4 keeps the last NS record alone, so this is a rule of this server.
    #[error("the last NS record of the apex with no expiry time stays")]
    LastApexNsWithoutExpiry,
    /// An add of a record that the zone holds turned off, which only turning it on brings back.
    #[error("the zone holds the record turned off, and only turning it on brings it back")]
    TurnedOff,
    /// A change that changes nothing: an add of a record that its set holds with the same
    /// lifetime, or a deletion of a record, a set or a name that the zone does not hold, an
    /// earlier change of the same update included.
    #[error(
        "the change changes nothing, because the zone holds what it adds or lacks what it deletes"
    )]
    NoEffect,
}

impl UpdateError {
    /// The response code of the answer (RFC 2136 section 2.2). Another zone, a built-in zone, too
    /// many records, a type that a signer makes and a zone that breaks a rule are REFUSED, the code of
    /// this server's own rules. A change that does not replay, a defect of this build, is SERVFAIL.
    /// So is an update of a stopped zone, which answers SERVFAIL for every name in it.
    pub fn rcode(&self) -> Rcode {
        match self {
            Self::NotZone { .. } => Rcode::NOTZONE,
            Self::NxDomain { .. } => Rcode::NXDOMAIN,
            Self::YxDomain { .. } => Rcode::YXDOMAIN,
            Self::NxRrset { .. } => Rcode::NXRRSET,
            Self::YxRrset { .. } => Rcode::YXRRSET,
            Self::OtherZone { .. }
            | Self::BuiltIn { .. }
            | Self::TooManyRecords { .. }
            | Self::SignedType { .. }
            | Self::Broken(_)
            | Self::Ignored { .. } => Rcode::REFUSED,
            Self::Unreplayable { .. } | Self::Stopped { .. } => Rcode::SERVFAIL,
        }
    }
}

impl Zone {
    /// Check the prerequisites and apply the update records, all or nothing.
    ///
    /// The prerequisites read the records that the zone owns, never the answer of a lookup, and an
    /// ANAME counts as a record of its owner. The changes apply in order, with the rules of RFC
    /// 2136 section 3.4.2 and RFC 6672 section 5.2: an add of a record the zone holds gives its set
    /// the lifetime of the add and changes nothing else; a CNAME and other data never share a name,
    /// an ANAME counting as data; a DNAME replaces a DNAME; a SOA replaces the SOA only at the apex
    /// and with a serial ahead of the one it replaces and of the one the update started from, and a
    /// SOA added anywhere else is ignored; the SOA, the NS set of the apex and its last record are
    /// never deleted; and a deletion of every set at a name keeps its ANAME. An added record gives its
    /// whole set its lifetime, as RFC 2181 section 5.2 asks. The zone after the update compiles and
    /// its targets check, or the update is [`UpdateError::Broken`].
    ///
    /// An update that changes the zone and leaves its serial where it was moves the serial by
    /// `scheme` at `now` (RFC 2136 section 3.6), and the change carries the SOA before and after. An
    /// update that sets a serial of its own keeps it, and one that changes nothing keeps the serial.
    /// "Changes" reads [`Change`] rather than compares zones: a deletion of a set and its records
    /// added again in another order is no change. The zone after is the `Change` replayed onto the
    /// zone before, so an empty `Change` gives the zone before, order included.
    pub fn update(
        &self,
        update: &Update<'_>,
        scheme: SerialScheme,
        now: SystemTime,
    ) -> Result<Applied, UpdateError> {
        self.update_as(update, scheme, now, Mode::Rfc2136, None)
    }

    /// [`Zone::update`] of a client at `sender`, over UDP where `udp` says so, with `reading`, the
    /// clock of aging read once for this update (ADR-156 points 1, 7 and 9). In a zone whose policy
    /// has `[update.aging]`, each record that the update adds new, and that the zone before did not
    /// serve by its identity, takes the time of `reading`: the time of [`AgingNow::Running`] or
    /// [`AgingNow::Held`], and none for [`AgingNow::Unavailable`], where the record stays static
    /// and the update still applies (ADR-165).
    ///
    /// A refresh is the group of a record that the update adds and still serves after it, a repeat
    /// add, a delete and an add, or a new member: the A, AAAA, PTR and DHCID records of its name,
    /// or the record alone for another type. Where the reading runs, and the newest time of the
    /// timed members of the group, after the removals and before the adds, is out of the
    /// no-refresh interval, or the group has no timed member, each timed member of the group that a
    /// rule of the sender covers at that name, by its type, moves to the reading (ADR-167). Where
    /// it moves the time of a record that the change does not add, the record joins `added` as the
    /// zone serves it, a time change after the record adds, so an update that changes no record
    /// gives a change of times alone at the serial of the zone. An add that a rule ignores adds
    /// nothing and takes nothing. In a zone without aging it is [`Zone::update`]. ACME calls
    /// [`Zone::update`] and the API calls `Zone::edit`, and neither ages a record.
    pub fn update_aged(
        &self,
        update: &Update<'_>,
        scheme: SerialScheme,
        now: SystemTime,
        reading: AgingNow,
        sender: IpAddr,
        udp: bool,
    ) -> Result<Applied, UpdateError> {
        let client = Client {
            reading,
            sender,
            udp,
        };
        self.update_as(update, scheme, now, Mode::Rfc2136, Some(client))
    }

    /// [`Zone::update`] in strict mode: a change of the update section that RFC 2136 ignores, or a
    /// deletion of what the zone keeps, is [`UpdateError::Ignored`], and nothing applies. A change
    /// of records through the API takes this mode, because its caller expects each change it names
    /// to happen. Where no change is ignored, it gives what [`Zone::update`] gives.
    ///
    /// It judges each change in order, against the zone that the changes before it left. So a
    /// route must not map [`Ignored::NoEffect`] or [`Ignored::LastApexNs`] straight to a refusal.
    /// A request whose every change already holds answers that nothing changed, and a request
    /// that removes the last NS record of the apex and then adds another leaves an apex with NS
    /// records. The planner of a record change owns both rules, against the whole request and the
    /// zone it leaves: the request that changes nothing, and the NS set of the apex at the end.
    pub fn update_strict(
        &self,
        update: &Update<'_>,
        scheme: SerialScheme,
        now: SystemTime,
    ) -> Result<Applied, UpdateError> {
        self.update_as(update, scheme, now, Mode::Strict, None)
    }

    /// [`Zone::update`] in `mode`, with the clock of aging and the sender where `client` gives
    /// them.
    fn update_as(
        &self,
        update: &Update<'_>,
        scheme: SerialScheme,
        now: SystemTime,
        mode: Mode,
        client: Option<Client>,
    ) -> Result<Applied, UpdateError> {
        let working = self.worked(update, scheme, now, mode)?;
        let mut change = working.change();
        change.carry_times(self);
        let aging = self.policy.as_ref().and_then(UpdatePolicy::aging).copied();
        if let (Some(client), Some(aging)) = (client, aging) {
            self.age(&working, &mut change, client, &aging);
        }
        self.applied(working, change)
    }

    /// The keys of the adds of `update` that took effect, or that changed nothing because the zone
    /// held them already, as [`Zone::update`] reads them: the trace that aging reads.
    #[cfg(test)]
    pub(crate) fn trace_of(&self, update: &Update<'_>) -> HashSet<RecordKey> {
        self.worked(
            update,
            SerialScheme::Increment,
            SystemTime::UNIX_EPOCH,
            Mode::Rfc2136,
        )
        .map(|working| working.trace.into_keys().collect())
        .unwrap_or_default()
    }

    /// The times of aging of an update, on `change`, its change with the carried times (ADR-156
    /// points 1, 6 and 7): each record that it adds, that the update traced, and whose identity the
    /// zone before did not serve, takes the time of `reading`, where it gives one. The SOA never
    /// ages.
    ///
    /// A refresh is a record in the trace that the zone serves before and after the update, by its
    /// identity: a repeat add, a delete and an add, or an add at a new lifetime. A refresh, static
    /// or timed, and a new member trigger the group of the record (ADR-156 point 7): the A, AAAA,
    /// PTR and DHCID records of one name, or a record of another type alone. Where the clock runs
    /// and the newest time of the timed members of the group, after the removals and before the
    /// adds, is out of the no-refresh interval of `aging`, as seconds with checked arithmetic, or
    /// the group has no timed member, each timed member of the group that a rule of the sender
    /// covers at that name, by its type, over the transport of the update, moves to the reading,
    /// and no other (ADR-167). A time in the future and a time whose interval overflows keep the
    /// gate closed. A static record
    /// stays static. A held clock and a clock with no time move nothing. A record whose time moves
    /// and that the change does not add joins the change as the zone serves it, a time change, so
    /// an update that changes no record is a change of times alone at the serial of the zone
    /// (ADR-156 point 3).
    fn age(&self, working: &Working, change: &mut Change, client: Client, aging: &Aging) {
        let (stamp, running) = match client.reading {
            AgingNow::Running(time) => (time, true),
            AgingNow::Held(time) => (time, false),
            AgingNow::Unavailable => return,
        };
        let mut times: HashMap<RecordKey, (Record<'static>, Refreshed)> = change
            .times
            .iter()
            .map(|(record, time)| (record_key(record), (record.clone(), *time)))
            .collect();
        // A record that the change adds and whose identity the zone before served replaces it, so
        // its key is among the removals: one set of them, rather than a scan of its name for each
        // add. Review found that scan quadratic under the lock of the applier (A3N-001).
        let removed: HashSet<RecordKey> = change.removed.iter().map(record_key).collect();
        for record in &change.added {
            let key = record_key(record);
            // Every record that an update adds comes from an add past its rules, so the trace
            // holds it. The check of the trace is a guard.
            let new = record.record_type() != RecordType::SOA
                && working.trace.contains_key(&key)
                && !removed.contains(&key);
            if new {
                times.insert(key, (record.clone(), stamp));
            }
        }
        if running {
            let interval = aging.no_refresh_interval().as_secs();
            // The groups that the update triggers: each traced record that the sets still hold,
            // a refresh of a record that the zone served before, static or timed, or a new member.
            // A record that a later change of the update deleted triggers nothing. Review found a
            // static member that triggered no refresh of its group (A3P-001).
            let mut triggered: BTreeMap<GroupKey, &Record<'static>> = BTreeMap::new();
            for (key, traced) in &working.trace {
                if working.held(&traced.name, key.1, &key.2).is_some() {
                    triggered.entry(group_of(traced)).or_insert(traced);
                }
            }
            let mut moved: Vec<(RecordKey, Record<'static>)> = Vec::new();
            // The rules of the sender over its transport, once for the update, as `Zone::allows`
            // takes them, and the answer of each owner and type that a refresh asked.
            let rules = self.rules_of(client.sender, client.udp);
            let mut covers: HashMap<(Vec<u8>, RecordType), bool> = HashMap::new();
            for (group, traced) in triggered {
                // The snapshot of the group: its timed members in the zone before that the sets
                // still hold, each as the sets hold it after the changes. It is taken after the
                // removals and before the adds, so a record that the update removes and adds again
                // counts as kept with its time, and the order of the adds changes nothing. A group
                // of RFC 4703 reads its name once, and a record of another type is its own group.
                let members: Vec<(RecordKey, Refreshed)> = match &group {
                    GroupKey::Alone(key) => self
                        .times
                        .get(key)
                        .map(|time| (key.clone(), *time))
                        .into_iter()
                        .collect(),
                    GroupKey::Rfc4703(_) => self
                        .held_at(&traced.name)
                        .filter(|held| group_of(held) == group)
                        .filter_map(|held| {
                            let key = record_key(held);
                            let time = *self.times.get(&key)?;
                            Some((key, time))
                        })
                        .collect(),
                };
                let snapshot: Vec<(RecordKey, Refreshed, Record<'static>)> = members
                    .into_iter()
                    .filter_map(|(key, time)| {
                        let held = working.held(&traced.name, key.1, &key.2)?;
                        Some((key, time, held))
                    })
                    .collect();
                // Open where the snapshot holds no timed member, or where its newest time is out of
                // the no-refresh interval. A newest time in the future, or one whose interval
                // overflows, keeps the gate closed.
                let open = match snapshot.iter().map(|(_, time, _)| *time).max() {
                    None => true,
                    Some(newest) => newest
                        .get()
                        .checked_add(interval)
                        .is_some_and(|due| stamp.get() >= due),
                };
                // Each member that a rule of the sender covers at its name, by its type, and no
                // other: a refresh by one client moves no time of a set that it may not change
                // (ADR-167). Review found a refresh of the A that kept a DHCID of another policy
                // alive (A3R-001). The answer is kept by owner and type, so a group of RFC 4703
                // asks the rules four times at the most (A3F-001).
                if open {
                    for (key, _, held) in snapshot {
                        let covered = *covers
                            .entry((key.0.clone(), key.1))
                            .or_insert_with(|| self.rules_cover(&rules, &held.name, key.1));
                        if covered {
                            moved.push((key, held));
                        }
                    }
                }
            }
            moved.sort_by(|(_, one), (_, other)| crate::canonical_order(one, other));
            let places: HashMap<RecordKey, usize> = change
                .added
                .iter()
                .enumerate()
                .map(|(at, record)| (record_key(record), at))
                .collect();
            for (key, held) in moved {
                match places.get(&key) {
                    Some(at) => {
                        times.insert(key, (change.added[*at].clone(), stamp));
                    }
                    None => {
                        change.added.push(held.clone());
                        times.insert(key, (held, stamp));
                    }
                }
            }
        }
        // Each identity once, as the keys of the map, so `Times::new` takes the list.
        change.times = Times::new(times.into_values().collect()).unwrap_or_default();
    }

    /// The working sets after the changes of `update` in `mode`, with the serial moved: every
    /// check, every rule and the move of the serial of [`Zone::update`], before its change.
    fn worked(
        &self,
        update: &Update<'_>,
        scheme: SerialScheme,
        now: SystemTime,
        mode: Mode,
    ) -> Result<Working, UpdateError> {
        // The zone and its class (RFC 2136 section 3.1.1). Every zone of this server is of class IN,
        // so an update of another class names a zone it does not hold. Review found the class
        // unread.
        if update.zone().name != self.apex || update.zone().qclass != Class::IN {
            return Err(UpdateError::OtherZone {
                apex: self.apex.clone(),
                named: update.zone().name.clone().into_owned(),
                class: update.zone().qclass,
            });
        }
        // A zone that this build serves itself is no zone an update changes: it is rebuilt here as an
        // operator's zone, and it would lose the answers that make it what it is. Review found it.
        if self.origin != Origin::Operator {
            return Err(UpdateError::BuiltIn {
                apex: self.apex.clone(),
            });
        }
        if let Some(reason) = self.stopped() {
            return Err(UpdateError::Stopped {
                apex: self.apex.clone(),
                reason: reason.to_owned(),
            });
        }
        let records = update.prerequisites().len() + update.updates().len();
        if records > MAX_UPDATE_RECORDS {
            return Err(UpdateError::TooManyRecords {
                records,
                limit: MAX_UPDATE_RECORDS,
            });
        }

        let mut working = Working::of(
            self.holds(),
            self.anames.keys().cloned().collect(),
            self.soa().serial,
        )
        .with_timed_apex_ns(self.timed_apex_ns());
        self.check(update.prerequisites(), &working)?;

        // Every name and every add first, before any change (section 3.4.1).
        for change in update.updates() {
            let name = match change {
                UpdateRecord::Add(record) | UpdateRecord::DeleteRecord(record) => &record.name,
                UpdateRecord::DeleteName(name) | UpdateRecord::DeleteSet { name, .. } => name,
            };
            self.inside(name)?;
            if let UpdateRecord::Add(record) = change
                && crate::made_by_a_signer(record.record_type())
            {
                return Err(UpdateError::SignedType {
                    name: record.name.clone().into_owned(),
                    rtype: record.record_type(),
                });
            }
        }
        // An add of a record that the zone holds turned off changes nothing: the operator turned
        // it off, and only turning it on brings it back (`07-zone-types.md`, ADR-069).
        let off = self.turned_off_among(update.updates());
        for (at, change) in update.updates().iter().enumerate() {
            let ignored = match off.contains(&at) {
                true => Some(Ignored::TurnedOff),
                false => working.apply(change, &self.apex),
            };
            if let (Some(rule), Mode::Strict) = (ignored, mode) {
                let (name, rtype) = named_by(change);
                return Err(UpdateError::Ignored { name, rtype, rule });
            }
        }
        working.move_serial(&self.apex, scheme, now, false);
        Ok(working)
    }

    /// The zone of `working`, the sets after an update, with `change`, the change of that update,
    /// replayed onto this zone: the last step of [`Zone::update`].
    fn applied(&self, working: Working, change: Change) -> Result<Applied, UpdateError> {
        // The zone after is the zone before with the `Change` replayed, so a replay of the journal
        // gives the same zone, set by set in order. A record that the update deleted and added back
        // unchanged is in no `Change`, and it keeps its place, and an empty `Change` gives the zone
        // before, order included. Review found the replay of such a change giving another order.
        // Only the owners that a change of the update section reached are put back and replayed, so
        // a large zone is not copied twice. The `Change` is the difference of each of those owners
        // before and after, so it fits. Where it does not, the update fails with `Unreplayable` and
        // nothing is journaled, because the start could not replay it.
        let mut replaying = working.into_replaying().with_times(self.times.clone());
        for record in &change.removed {
            if !replaying.remove_as_written(record) {
                return Err(unreplayable(record));
            }
        }
        // An add of a record that the zone serves as written after the removals is a time change,
        // as the replay reads it, where the change gives it a time, which the loop below sets. No
        // writer of an update clears a time, so such an add without one is a defect. The SOA is
        // never one (ADR-156 point 2). Review found such an add read as a clear (A3N-002).
        let timed: HashSet<Identity> = change
            .times
            .iter()
            .map(|(record, _)| identity(record))
            .collect();
        for record in &change.added {
            if record.record_type() != RecordType::SOA && replaying.serves_as_written(record) {
                if !timed.contains(&identity(record)) {
                    return Err(unreplayable(record));
                }
                continue;
            }
            if !replaying.insert_new(record.clone()) {
                return Err(unreplayable(record));
            }
        }
        // Each time is a `Refreshed`, which holds the range of a mark, so the start replays it. A
        // time goes on a record only where the frame carries it: not on a turn on (B3C-003).
        let turned_on: HashSet<RecordKey> = change.off_removed.iter().map(record_key).collect();
        for (record, time) in &change.times {
            if !turned_on.contains(&record_key(record)) {
                replaying.set_time(record, Some(*time));
            }
        }
        let (records, times) = replaying.into_parts();
        let zone = self
            .with_records(records, times)
            .map_err(UpdateError::Broken)?;
        Ok(Applied { zone, change })
    }

    /// The places in `changes` of each add of a record that the zone holds turned off, by its
    /// [`crate::RecordKey`], as in the rule that a record is served or off, never both.
    fn turned_off_among(&self, changes: &[UpdateRecord<'_>]) -> HashSet<usize> {
        if self.off.is_empty() {
            return HashSet::new();
        }
        let types: HashSet<RecordType> = changes
            .iter()
            .filter_map(|change| match change {
                UpdateRecord::Add(record) => Some(record.record_type()),
                _ => None,
            })
            .collect();
        let off = self.turned_off_keys(&types);
        changes
            .iter()
            .enumerate()
            .filter_map(|(at, change)| match change {
                UpdateRecord::Add(record) if off.contains(&crate::record_key(record)) => Some(at),
                _ => None,
            })
            .collect()
    }

    /// This zone with `records` in place of its own: the same id, apex, ANAME sets, warnings about
    /// its files, policy and stop, and the checks of a zone. An update and a replay of the journal
    /// both change records and nothing else. A stopped zone never holds records again, so it stays
    /// as it is.
    ///
    /// `times` are the times of the records after the change, which [`Replaying`] kept: the times
    /// before, less the time of each record that the change removed or turned off (ADR-156).
    pub(crate) fn with_records(
        &self,
        records: Vec<Record<'static>>,
        times: HashMap<RecordKey, Refreshed>,
    ) -> Result<Zone, ZoneError> {
        self.with_records_and_off(records, self.off.clone(), times)
    }

    /// The change of times alone that gives each record of `entries` its time, or clears it for
    /// `None`, and the zone after it (ADR-156 points 2 and 3). The change adds each record whose
    /// time it changes, as the zone serves it, in canonical DNS order, with [`Change::times`] the
    /// times that it sets. Its frame is [`crate::journal::Transaction::change`] at the serial of
    /// the zone, which the zone keeps. The zone after is this zone with its times changed, and no
    /// record, set, name or compile of it touched: a change of times alone costs no replay of
    /// records (point 3). The replay of the frame gives the same records, times and serial. It
    /// compiles the zone again, so the case that a name keeps, where its records spell it in two
    /// cases, and the order of the glue of one owner can differ (B3N-004).
    ///
    /// A zone that this build serves itself is refused. Every entry is checked first, the whole
    /// list: refused where it is of another class than IN, where the zone does not serve the
    /// record as written, where it is the SOA, and where the list names a record twice by its
    /// identity. Only then does an entry that changes nothing go: the time that the record holds,
    /// or a clear of a static record. So a list that changes nothing gives the empty change, which
    /// writes no frame. Review found a duplicate that two no-ops could hide (A1BP-010).
    pub fn time_change(
        &self,
        entries: Vec<(Record<'static>, Option<Refreshed>)>,
    ) -> Result<(Change, Zone), TimeChangeError> {
        if self.origin != Origin::Operator {
            return Err(TimeChangeError::BuiltIn);
        }
        let mut seen: HashSet<RecordKey> = HashSet::with_capacity(entries.len());
        for (record, _) in &entries {
            let (name, rtype) = (record.name.clone(), record.record_type());
            if record.class != Class::IN {
                return Err(TimeChangeError::Class { name, rtype });
            }
            if rtype == RecordType::SOA {
                return Err(TimeChangeError::Soa);
            }
            if !self.serves_as_written(record) {
                return Err(TimeChangeError::NotServed { name, rtype });
            }
            if !seen.insert(record_key(record)) {
                return Err(TimeChangeError::Twice { name, rtype });
            }
        }
        let mut changed: Vec<(Record<'static>, Option<Refreshed>)> = entries
            .into_iter()
            .filter(|(record, time)| self.time_of(record) != *time)
            .collect();
        changed.sort_by(|(one, _), (other, _)| crate::canonical_order(one, other));
        let mut zone = self.clone();
        let mut times = std::mem::take(&mut zone.times);
        for (record, time) in &changed {
            match time {
                Some(time) => times.insert(record_key(record), *time),
                None => times.remove(&record_key(record)),
            };
        }
        zone.keep_times(times);
        // The entries are in canonical order with each identity once, and each one is added as
        // new, so the times hold the rules of `Times::new` and `Change::with_times` as built.
        let set = changed
            .iter()
            .filter_map(|(record, time)| Some((record.clone(), (*time)?)))
            .collect();
        let change = Change {
            added: changed.into_iter().map(|(record, _)| record).collect(),
            times: Times(set),
            ..Change::default()
        };
        Ok((change, zone))
    }

    /// The same, with `off` as its records turned off ([`Zone::with_off`]), for a replay that
    /// turns records off or on.
    pub(crate) fn with_records_and_off(
        &self,
        records: Vec<Record<'static>>,
        off: Vec<Record<'static>>,
        times: HashMap<RecordKey, Refreshed>,
    ) -> Result<Zone, ZoneError> {
        self.with_records_off_and_notes(records, off, times, NotesAfter::Carried)
    }

    /// The same, with `notes` as what the change states of the notes after those carried. Every
    /// rule of a zone runs on the zone after, and the rule of the NS of the apex with no expiry
    /// time runs on its notes as they end (ADR-334 point 5).
    pub(crate) fn with_records_off_and_notes(
        &self,
        records: Vec<Record<'static>>,
        off: Vec<Record<'static>>,
        times: HashMap<RecordKey, Refreshed>,
        notes: NotesAfter<'_>,
    ) -> Result<Zone, ZoneError> {
        if self.stopped.is_some() {
            return Ok(self.clone());
        }
        let anames: Vec<Aname> = self
            .anames
            .values()
            .flat_map(|owner| {
                owner.targets().iter().map(|target| Aname {
                    owner: owner.name().clone(),
                    ttl: owner.ttl(),
                    target: target.clone(),
                })
            })
            .collect();
        let mut zone =
            Self::compile(self.id.clone(), self.apex.clone(), records, anames)?.with_off(off)?;
        // A warning about the files of the zone stays: the change is of records, not files.
        // `compile` makes the warnings about records again. Review found the others dropped. A
        // backslash at the end of a file, or before a CRLF line end, is about the file too (ADR-173,
        // ADR-174).
        let about_files = self
            .warnings
            .iter()
            .filter(|warning| {
                matches!(
                    warning,
                    ZoneWarning::Unread { .. }
                        | ZoneWarning::DanglingEscape { .. }
                        | ZoneWarning::EscapedCrlf { .. }
                )
            })
            .cloned();
        zone.warnings.extend(about_files);
        zone.check_targets()?;
        // Only the times of records that the zone after serves, as a guard: a time of a record
        // that left the zone would otherwise come back with a record of its identity. Review found
        // no such guard (A1C-001).
        zone.keep_times(times);
        // The notes follow the identity of their record: a new lifetime, a turn off, a turn on,
        // and a removal and an add of one record in one change keep them, and a record that
        // leaves the zone loses them. The comment of the SOA follows the SOA to its new serial
        // (ADR-334 point 1).
        zone.keep_notes(self.notes.clone(), self.soa_comment.clone());
        match notes {
            NotesAfter::Carried => {}
            NotesAfter::Frame(noted) => zone.take_noted(noted),
            NotesAfter::Run(changed) => zone.take_changed_notes(changed),
        }
        zone.check_apex_ns_expiry()?;
        zone.policy = self.policy.clone();
        zone.stopped = self.stopped.clone();
        zone.frozen = self.frozen;
        zone.enabled = self.enabled;
        zone.overrides = self.overrides.clone();
        zone.split = self.split;
        zone.record_expiry = self.record_expiry;
        Ok(zone)
    }

    /// `name`, when it is at or below the apex, or NOTZONE.
    fn inside(&self, name: &Name<'_>) -> Result<(), UpdateError> {
        match name.is_subdomain_of(&self.apex) {
            true => Ok(()),
            false => Err(UpdateError::NotZone {
                name: name.clone().into_owned(),
            }),
        }
    }

    /// The prerequisites, in order, against the records of the zone (RFC 2136 section 3.2). The
    /// conditions that hold records are gathered by name and type and compared last, as whole sets
    /// with any lifetime and in any order (section 3.2.3).
    fn check(
        &self,
        prerequisites: &[Prerequisite<'_>],
        working: &Working,
    ) -> Result<(), UpdateError> {
        let owned = |name: &Name<'_>| name.clone().into_owned();
        let mut held: BTreeMap<(Vec<u8>, u16), Wanted<'_, '_>> = BTreeMap::new();
        for prerequisite in prerequisites {
            match prerequisite {
                Prerequisite::InUse(name) => {
                    self.inside(name)?;
                    if !self.in_use(name, working) {
                        return Err(UpdateError::NxDomain { name: owned(name) });
                    }
                }
                Prerequisite::NotInUse(name) => {
                    self.inside(name)?;
                    if self.in_use(name, working) {
                        return Err(UpdateError::YxDomain { name: owned(name) });
                    }
                }
                Prerequisite::Exists { name, rtype } => {
                    self.inside(name)?;
                    if !working.has(name, *rtype) {
                        return Err(UpdateError::NxRrset {
                            name: owned(name),
                            rtype: *rtype,
                        });
                    }
                }
                Prerequisite::Absent { name, rtype } => {
                    self.inside(name)?;
                    if working.has(name, *rtype) {
                        return Err(UpdateError::YxRrset {
                            name: owned(name),
                            rtype: *rtype,
                        });
                    }
                }
                Prerequisite::Holds(record) => {
                    self.inside(&record.name)?;
                    held.entry((key_of(&record.name), record.record_type().value()))
                        .or_insert_with(|| (owned(&record.name), Vec::new()))
                        .1
                        .push(record);
                }
            }
        }
        for ((_, rtype), (name, wanted)) in held {
            let rtype = RecordType::new(rtype);
            let mut have = working.data(&name, rtype);
            let mut want: Vec<Vec<u8>> = wanted.iter().map(|r| data_of(r)).collect();
            want.sort();
            want.dedup();
            have.sort();
            if have != want {
                return Err(UpdateError::NxRrset { name, rtype });
            }
        }
        Ok(())
    }

    /// Whether `name` owns a record: one of the zone's, or an ANAME (section 2.4.4). A name that
    /// exists because a name below it does owns none.
    fn in_use(&self, name: &Name<'_>, working: &Working) -> bool {
        working.owns(name) || self.aname(name).is_some()
    }
}

/// The records that the conditions of one name and type hold the set to, and the name.
type Wanted<'u, 'a> = (Name<'static>, Vec<&'u Record<'a>>);

/// The records of a zone while an update changes them: by the key of the owner, then by type.
pub(crate) struct Working {
    owners: BTreeMap<Vec<u8>, BTreeMap<u16, Set>>,
    /// The keys of the names that hold an ANAME, which an update cannot change. An ANAME is data
    /// of its owner, so a CNAME added there is a CNAME beside other data.
    anames: HashSet<Vec<u8>>,
    /// The serial of the zone before the update. A SOA add must be ahead of it as well as of the SOA
    /// it replaces, or two adds in one update carry the serial past half the space and behind where
    /// it started (RFC 1982 section 3.2). Review found it.
    serial: u32,
    /// The records of each owner that a change of the update section reached through
    /// [`Working::owner_mut`], as they were before the first change that reached it, in the order
    /// of the zone. An owner can be here and not change. The `Change` compares these owners alone,
    /// and the zone after the update is these owners with the `Change` replayed
    /// ([`Working::into_replaying`]). Every change of the update section that changes the records
    /// of an owner goes through `owner_mut`, which keeps them first, so none can miss it. Review
    /// found the whole zone written out four times for one add.
    before: BTreeMap<Vec<u8>, Vec<Record<'static>>>,
    /// The adds that took effect, or that changed nothing because the set held the record with
    /// the lifetime of the add, by their [`RecordKey`], each with the record of its first add: the
    /// trace that aging reads (ADR-156 point 7). A repeat add is a refresh. An add that a rule of
    /// [`Working::add`] ignores is not here, nor one that the update decides is held off before it
    /// reaches the add, nor a SOA, which never ages.
    trace: HashMap<RecordKey, Record<'static>>,
    /// The canonical data of each NS record of the apex that the zone before serves with an expiry
    /// time. The notes follow the identity of a record, so a delete and an add of one of them in
    /// an update keeps its time, and the set does not move while the update runs. Empty for the
    /// working sets of a record change, whose planner owns the rule (ADR-334 point 5).
    timed_apex_ns: HashSet<Vec<u8>>,
}

/// One set while an update changes it: its records in order, each found by its canonical data at
/// once, and the lifetime that an add gave the set. A removal leaves a gap rather than moving the
/// records after it, so a change costs one lookup, and an add of WKS the size of the group of its
/// address and protocol. Review found an add that scanned the whole set, which a set of 99,000
/// records and 1,000 adds made a hundred million steps.
#[derive(Default)]
struct Set {
    records: Vec<Option<Record<'static>>>,
    index: HashMap<Vec<u8>, usize>,
    /// The canonical data of each WKS record by its address and protocol, its first five octets,
    /// which an add of WKS replaces (RFC 2136 section 3.4.2.2). Empty in a set of any other type.
    /// Review found the add of WKS scanning its set.
    heads: HashMap<Vec<u8>, HashSet<Vec<u8>>>,
    /// The lifetime of the last add, which the whole set takes at the end (RFC 2181 section 5.2).
    ttl: Option<Ttl>,
}

impl Set {
    fn is_empty(&self) -> bool {
        self.index.is_empty()
    }

    fn records(&self) -> impl Iterator<Item = &Record<'static>> {
        self.records.iter().flatten()
    }

    /// The records as they stand, each with the lifetime of the last add where there was one.
    fn current(&self) -> impl Iterator<Item = Record<'static>> + '_ {
        self.records().cloned().map(|mut record| {
            if let Some(ttl) = self.ttl {
                record.ttl = ttl;
            }
            record
        })
    }

    /// Add `record`, where the set holds no record of the same data. Where it holds one, that
    /// record stays as the zone wrote it, so an add that differs in the case of a name alone is no
    /// change. Review found such an add replacing the record and reported as a change.
    fn insert(&mut self, record: Record<'static>) {
        let data = data_of(&record);
        if self.index.contains_key(&data) {
            return;
        }
        if let Some(head) = wks_head(&record) {
            self.heads.entry(head).or_default().insert(data.clone());
        }
        self.index.insert(data, self.records.len());
        self.records.push(Some(record));
    }

    /// Remove the record of this data, where the set holds one.
    fn remove(&mut self, data: &[u8]) {
        let Some(at) = self.index.remove(data) else {
            return;
        };
        if let Some(head) = self.records[at].as_ref().and_then(wks_head)
            && let Some(same) = self.heads.get_mut(&head)
        {
            same.remove(data);
        }
        self.records[at] = None;
    }

    /// Remove every WKS record of the address and protocol of `record`, but the one of its own
    /// data, which stays as the zone wrote it, and say whether one went. The group is taken once,
    /// so the work is the size of the group. Review found each removal scanning the group again,
    /// which 99,000 records of one address made billions of steps.
    fn remove_same_service(&mut self, record: &Record<'_>) -> bool {
        let Some(head) = wks_head(record) else {
            return false;
        };
        let Some(mut same) = self.heads.remove(&head) else {
            return false;
        };
        let own = data_of(record);
        let kept = same.take(&own);
        let removed = !same.is_empty();
        for data in same {
            if let Some(at) = self.index.remove(&data) {
                self.records[at] = None;
            }
        }
        if let Some(own) = kept {
            self.heads.insert(head, HashSet::from([own]));
        }
        removed
    }

    /// Drop the gaps of the removals where they outnumber the records, keeping the order of the
    /// records, and build the index of their places again. A replay calls it after each removal,
    /// so the work is paid for by the removals since the last time.
    fn compact(&mut self) {
        if self.records.len() <= 2 * self.index.len() + 8 {
            return;
        }
        self.records.retain(Option::is_some);
        self.index = self
            .records
            .iter()
            .enumerate()
            .filter_map(|(at, record)| record.as_ref().map(|record| (data_of(record), at)))
            .collect();
    }

    fn clear(&mut self) {
        self.records.clear();
        self.index.clear();
        self.heads.clear();
        self.ttl = None;
    }

    /// The records left, each with the lifetime of the last add where there was one.
    fn into_records(self) -> impl Iterator<Item = Record<'static>> {
        let ttl = self.ttl;
        self.records.into_iter().flatten().map(move |mut record| {
            if let Some(ttl) = ttl {
                record.ttl = ttl;
            }
            record
        })
    }
}

impl Working {
    /// The working sets of `records` ([`sets_of`]).
    pub(crate) fn of<'z>(
        records: impl Iterator<Item = &'z Record<'static>>,
        anames: HashSet<Vec<u8>>,
        serial: u32,
    ) -> Self {
        Self {
            owners: sets_of(records),
            anames,
            serial,
            before: BTreeMap::new(),
            trace: HashMap::new(),
            timed_apex_ns: HashSet::new(),
        }
    }

    /// These working sets, with `timed` as the canonical data of each NS record of the apex that
    /// has an expiry time, which a deletion of the last one without keeps (ADR-334 point 5).
    pub(crate) fn with_timed_apex_ns(mut self, timed: HashSet<Vec<u8>>) -> Self {
        self.timed_apex_ns = timed;
        self
    }

    /// Keep the records of the owner of `name` as they are, before the first change that reaches
    /// it.
    fn touch(&mut self, name: &Name<'_>) {
        let key = key_of(name);
        if self.before.contains_key(&key) {
            return;
        }
        let records = self
            .owners
            .get(&key)
            .map(|sets| sets.values().flat_map(Set::current).collect())
            .unwrap_or_default();
        self.before.insert(key, records);
    }

    /// Whether the changes changed a record, by the reading of [`Working::change`]. It stops at the
    /// first owner that differs, so the change is listed once, after the serial moves. Review found
    /// the whole change computed twice.
    fn changed(&self) -> bool {
        self.before.iter().any(|(key, before)| {
            let after: Vec<Record<'static>> = self
                .owners
                .get(key)
                .map(|sets| sets.values().flat_map(Set::current).collect())
                .unwrap_or_default();
            let (removed, added) = difference(before, &after);
            !removed.is_empty() || !added.is_empty()
        })
    }

    /// What the changes did, owner by owner: each record counted by its owner, type, data and
    /// lifetime, as written.
    pub(crate) fn change(&self) -> Change {
        let mut change = Change::default();
        for (key, before) in &self.before {
            let after: Vec<Record<'static>> = self
                .owners
                .get(key)
                .map(|sets| sets.values().flat_map(Set::current).collect())
                .unwrap_or_default();
            let (removed, added) = difference(before, &after);
            change.removed.extend(removed);
            change.added.extend(added);
        }
        change
    }

    fn owns(&self, name: &Name<'_>) -> bool {
        self.owners
            .get(&key_of(name))
            .is_some_and(|sets| sets.values().any(|set| !set.is_empty()))
    }

    /// The data of each record of a set, for a prerequisite that compares the whole set.
    fn data(&self, name: &Name<'_>, rtype: RecordType) -> Vec<Vec<u8>> {
        self.get(name, rtype)
            .map(|set| set.index.keys().cloned().collect())
            .unwrap_or_default()
    }

    fn get(&self, name: &Name<'_>, rtype: RecordType) -> Option<&Set> {
        self.owners
            .get(&key_of(name))
            .and_then(|sets| sets.get(&rtype.value()))
    }

    fn has(&self, name: &Name<'_>, rtype: RecordType) -> bool {
        self.get(name, rtype).is_some_and(|set| !set.is_empty())
    }

    /// Whether `name` holds a set of a type other than `rtype`.
    fn has_other_than(&self, name: &Name<'_>, rtype: RecordType) -> bool {
        self.owners.get(&key_of(name)).is_some_and(|sets| {
            sets.iter()
                .any(|(held, set)| *held != rtype.value() && !set.is_empty())
        })
    }

    /// The sets of the owner of `name`, for a change of the update section. It keeps the records of
    /// the owner before its first change ([`Working::touch`]), so the `Change` and the zone after
    /// both see every change. Every change of the update section that changes the records of an
    /// owner goes through here.
    fn owner_mut(&mut self, name: &Name<'_>) -> &mut BTreeMap<u16, Set> {
        self.touch(name);
        self.owners.entry(key_of(name)).or_default()
    }

    /// One set of the owner of `name`, for a change of the update section, through
    /// [`Working::owner_mut`].
    fn set_mut(&mut self, name: &Name<'_>, rtype: RecordType) -> &mut Set {
        self.owner_mut(name).entry(rtype.value()).or_default()
    }

    /// One change of the update section (RFC 2136 section 3.4.2), which can be one the RFC ignores,
    /// or a deletion of what the zone keeps. It says which rule ignored it, where one did, and the
    /// rest of the change applies as the RFC reads it.
    pub(crate) fn apply(
        &mut self,
        change: &UpdateRecord<'_>,
        apex: &Name<'static>,
    ) -> Option<Ignored> {
        match change {
            UpdateRecord::Add(record) => self.add(record.clone().into_owned(), apex),
            UpdateRecord::DeleteName(name) => {
                let at_apex = name == apex;
                let held = self.owns(name);
                // The apex keeps its SOA and its NS set (sections 3.4.2.3 and 3.4.2.4).
                self.owner_mut(name).retain(|rtype, _| {
                    at_apex
                        && (*rtype == RecordType::SOA.value() || *rtype == RecordType::NS.value())
                });
                match (at_apex, held) {
                    (true, _) => Some(Ignored::ApexKept),
                    (false, false) => Some(Ignored::NoEffect),
                    (false, true) => None,
                }
            }
            UpdateRecord::DeleteSet { name, rtype } => {
                let at_apex = name == apex;
                if at_apex && (*rtype == RecordType::SOA || *rtype == RecordType::NS) {
                    return Some(Ignored::ApexKept);
                }
                // A SOA stands at the apex alone, so below it there is none to delete.
                if *rtype == RecordType::SOA {
                    return Some(Ignored::NoEffect);
                }
                let held = self.has(name, *rtype);
                self.set_mut(name, *rtype).clear();
                (!held).then_some(Ignored::NoEffect)
            }
            UpdateRecord::DeleteRecord(record) => {
                let rtype = record.record_type();
                if rtype == RecordType::SOA {
                    return Some(match record.name == *apex {
                        true => Ignored::ApexKept,
                        false => Ignored::NoEffect,
                    });
                }
                let data = data_of(record);
                let set = self.set_mut(&record.name, rtype);
                if !set.index.contains_key(&data) {
                    return Some(Ignored::NoEffect);
                }
                if rtype == RecordType::NS && record.name == *apex && set.index.len() <= 1 {
                    return Some(Ignored::LastApexNs);
                }
                if rtype == RecordType::NS && record.name == *apex && self.last_untimed(apex, &data)
                {
                    return Some(Ignored::LastApexNsWithoutExpiry);
                }
                self.set_mut(&record.name, rtype).remove(&data);
                None
            }
        }
    }

    /// Whether `data` is the last NS record of the apex with no expiry time in the working sets,
    /// in a zone whose other NS records of the apex have one (ADR-334 point 5). A zone with no
    /// timed NS record of the apex has no such record, so the rule of RFC 2136 alone holds there.
    fn last_untimed(&self, apex: &Name<'_>, data: &[u8]) -> bool {
        let timed = &self.timed_apex_ns;
        if timed.is_empty() || timed.contains(data) {
            return false;
        }
        self.get(apex, RecordType::NS).is_some_and(|set| {
            set.index
                .keys()
                .all(|held| held.as_slice() == data || timed.contains(held))
        })
    }

    /// Move the serial of the SOA at `apex` by `scheme` at `now`, where the changes changed the zone,
    /// or `moved` says that something else did, and left the serial where it was (RFC 2136 section
    /// 3.6). A change that set a serial of its own keeps it. A record change moves the serial for a
    /// change of the records turned off alone, which the working sets do not hold (ADR-095
    /// Decision 3).
    pub(crate) fn move_serial(
        &mut self,
        apex: &Name<'static>,
        scheme: SerialScheme,
        now: SystemTime,
        moved: bool,
    ) {
        if !moved && !self.changed() {
            return;
        }
        let serial = self.serial;
        let Some(set) = self.owner_mut(apex).get_mut(&RecordType::SOA.value()) else {
            return;
        };
        let Some(mut soa) = set.current().next() else {
            return;
        };
        let RData::Soa(fields) = &mut soa.rdata else {
            return;
        };
        if fields.serial != serial {
            return;
        }
        fields.serial = scheme.next(serial, now);
        set.clear();
        set.insert(soa);
    }

    /// An add (section 3.4.2.2, and RFC 6672 section 5.2 for DNAME), and the rule that ignored it,
    /// where one did.
    fn add(&mut self, record: Record<'static>, apex: &Name<'static>) -> Option<Ignored> {
        let name = record.name.clone();
        let rtype = record.record_type();
        if rtype == RecordType::SOA {
            // At the apex, and only with a larger serial by the arithmetic of RFC 1982.
            let held = self
                .get(&name, RecordType::SOA)
                .and_then(|set| set.records().next());
            let larger = match (&record.rdata, held) {
                (
                    RData::Soa(new),
                    Some(Record {
                        rdata: RData::Soa(old),
                        ..
                    }),
                ) => is_ahead(new.serial, old.serial) && is_ahead(new.serial, self.serial),
                _ => false,
            };
            if name == *apex && larger {
                let set = self.set_mut(&name, RecordType::SOA);
                set.clear();
                set.insert(record);
                return None;
            }
            return Some(Ignored::Soa);
        }
        let cname = RecordType::CNAME;
        // A CNAME and other data never share a name. A DNAME owner holds other data, so a CNAME
        // there is ignored, and a DNAME at a CNAME owner is other data at a CNAME owner. An ANAME is
        // data of its owner too. Review found a CNAME there refused rather than ignored.
        let other = self.has_other_than(&name, cname) || self.anames.contains(&key_of(&name));
        if rtype == cname && other {
            return Some(Ignored::CnameBesideData);
        }
        if rtype != cname && self.has(&name, cname) {
            return Some(Ignored::DataAtCname);
        }
        // Every add past the rules takes effect or changes nothing, so it is in the trace.
        self.trace
            .entry(record_key(&record))
            .or_insert_with(|| record.clone());
        let set = self.set_mut(&name, rtype);
        // Whether the set holds the record already with the lifetime of the add. A set that no add
        // gave a lifetime yet is read record by record once, and then by its lifetime.
        let held = set.index.contains_key(&data_of(&record));
        let same_ttl = held
            && match set.ttl {
                Some(ttl) => ttl == record.ttl,
                None => set.records().all(|held| held.ttl == record.ttl),
            };
        // A name holds one alias and one DNAME, so a second one replaces the first. A WKS record
        // replaces the one of the same address and protocol, its first five octets (section
        // 3.4.2.2). Review found WKS appended. An add of data that the set holds keeps the zone's
        // record, so a CNAME or a DNAME added again clears nothing.
        let replaced = if rtype == cname || rtype == RecordType::DNAME {
            if !held {
                set.clear();
            }
            false
        } else {
            set.remove_same_service(&record)
        };
        // One lifetime per set (RFC 2181 section 5.2): the last add gives the set its own.
        set.ttl = Some(record.ttl);
        set.insert(record);
        (same_ttl && !replaced).then_some(Ignored::NoEffect)
    }

    /// The record of the set of `name` and `rtype` whose canonical data is `data`, as the set stores
    /// it: in the case and with the lifetime that the zone wrote, whatever lifetime an add gave
    /// the set since.
    pub(crate) fn held(
        &self,
        name: &Name<'_>,
        rtype: RecordType,
        data: &[u8],
    ) -> Option<Record<'static>> {
        let set = self.get(name, rtype)?;
        set.index.get(data).and_then(|at| set.records[*at].clone())
    }

    /// Whether an add of `record` would take a record of its set away: a CNAME or a DNAME of
    /// other data at its name, or a WKS record of its address and protocol and other data (RFC
    /// 2136 section 3.4.2.2). A record change never lets one go so (ADR-095 Decision 3).
    pub(crate) fn replaces(&self, record: &Record<'_>) -> bool {
        let rtype = record.record_type();
        let data = data_of(record);
        let Some(set) = self.get(&record.name, rtype) else {
            return false;
        };
        if rtype == RecordType::CNAME || rtype == RecordType::DNAME {
            return !set.is_empty() && !set.index.contains_key(&data);
        }
        wks_head(record)
            .and_then(|head| set.heads.get(&head))
            .is_some_and(|same| same.iter().any(|held| *held != data))
    }

    /// Give the set of `name` and `rtype` the lifetime `ttl`, as an add gives it its own.
    pub(crate) fn set_lifetime(&mut self, name: &Name<'_>, rtype: RecordType, ttl: Ttl) {
        self.set_mut(name, rtype).ttl = Some(ttl);
    }

    /// The records of each owner that a change of the update section reached, put back as they were
    /// before the update, as sets for a replay of the `Change`. Every change of the update section
    /// that changes the records of an owner goes through [`Working::owner_mut`], which keeps them
    /// before the first change, in the order of the zone, so an owner that is not put back is the
    /// same here as in the zone. Those records are the zone's own: a set takes a lifetime of its
    /// own only from an add, after its owner is kept. The `Working` is given up to make it.
    pub(crate) fn into_replaying(self) -> Replaying {
        let mut owners = self.owners;
        for (key, records) in self.before {
            let mut sets: BTreeMap<u16, Set> = BTreeMap::new();
            for record in records {
                sets.entry(record.record_type().value())
                    .or_default()
                    .insert(record);
            }
            owners.insert(key, sets);
        }
        Replaying {
            owners,
            times: HashMap::new(),
        }
    }
}

/// The sets of a zone while removed and added records are replayed onto them: a transaction of the
/// journal ([`Zone::replay`]), or the [`Change`] of an update that [`Zone::update`] builds the zone
/// after from. It changes an owner without keeping the owner first, so it is a type of its own, and
/// the changes of the update section cannot go through it: a `Working` that is still in use changes
/// its owners only through [`Working::owner_mut`].
pub(crate) struct Replaying {
    owners: BTreeMap<Vec<u8>, BTreeMap<u16, Set>>,
    /// The time of each record that has one, by its [`RecordKey`] (ADR-156). A removal drops the
    /// time of its record, and so does a turn off, which removes the record from its set.
    times: HashMap<RecordKey, Refreshed>,
}

impl Replaying {
    /// The sets of the records of `zone`, and their times, for a replay of its journal.
    pub(crate) fn of_zone(zone: &Zone) -> Self {
        Self {
            owners: sets_of(zone.holds()),
            times: zone.times.clone(),
        }
    }

    /// These sets with `times`, the times of the zone that they were taken from.
    pub(crate) fn with_times(self, times: HashMap<RecordKey, Refreshed>) -> Self {
        Self { times, ..self }
    }

    /// Remove `record` where the zone holds it as written: its owner in its case, its type, its
    /// data and its lifetime, as [`Change`] counts a record. Whether it was held.
    ///
    /// A set drops the gaps of its removals where they outnumber its records, and an owner with
    /// no record left goes. So a fold of a long journal holds the zone and not its history, and
    /// the SOA set that every transaction changes stays a few places long for
    /// [`Replaying::serial_at`]. Review found both growing with each transaction.
    pub(crate) fn remove_as_written(&mut self, record: &Record<'static>) -> bool {
        let data = data_of(record);
        let owner = key_of(&record.name);
        let rtype = record.record_type().value();
        let Some(sets) = self.owners.get_mut(&owner) else {
            return false;
        };
        let Some(set) = sets.get_mut(&rtype) else {
            return false;
        };
        let held = set
            .index
            .get(&data)
            .and_then(|at| set.records[*at].as_ref())
            .is_some_and(|held| identity(held) == identity(record));
        if !held {
            return false;
        }
        set.remove(&data);
        set.compact();
        if set.is_empty() {
            sets.remove(&rtype);
        }
        if sets.is_empty() {
            self.owners.remove(&owner);
        }
        // A record that leaves its set loses its time (ADR-156 point 1).
        self.times.remove(&record_key(record));
        true
    }

    /// Whether the sets hold a record of the identity `key`, whatever its lifetime and the case of
    /// its owner.
    pub(crate) fn holds_key(&self, key: &RecordKey) -> bool {
        let (owner, rtype, data) = key;
        self.owners
            .get(owner)
            .and_then(|sets| sets.get(&rtype.value()))
            .and_then(|set| set.index.get(data).map(|at| &set.records[*at]))
            .is_some_and(Option::is_some)
    }

    /// Whether the sets hold `record` as written: its owner in its case, its type, its data and its
    /// lifetime, as [`Replaying::remove_as_written`] reads it.
    pub(crate) fn serves_as_written(&self, record: &Record<'static>) -> bool {
        self.owners
            .get(&key_of(&record.name))
            .and_then(|sets| sets.get(&record.record_type().value()))
            .and_then(|set| set.index.get(&data_of(record)).map(|at| &set.records[*at]))
            .and_then(Option::as_ref)
            .is_some_and(|held| identity(held) == identity(record))
    }

    /// Give `record`, which the sets hold, the time `time`, or clear its time for `None`. A
    /// `Refreshed` is in the range of a mark, so no zone holds a time that its file and its export
    /// cannot write (ADR-156 point 5), and the setter cannot fail.
    pub(crate) fn set_time(&mut self, record: &Record<'static>, time: Option<Refreshed>) {
        let key = record_key(record);
        match time {
            Some(time) => self.times.insert(key, time),
            None => self.times.remove(&key),
        };
    }

    /// The places that the sets hold, records and gaps, for the test that bounds a long fold.
    #[cfg(test)]
    pub(crate) fn places(&self) -> usize {
        self.owners
            .values()
            .flat_map(BTreeMap::values)
            .map(|set| set.records.len())
            .sum()
    }

    /// Add `record` where the zone holds no record of its owner, type and data. Whether it was
    /// added.
    pub(crate) fn insert_new(&mut self, record: Record<'static>) -> bool {
        let set = self
            .owners
            .entry(key_of(&record.name))
            .or_default()
            .entry(record.record_type().value())
            .or_default();
        if set.index.contains_key(&data_of(&record)) {
            return false;
        }
        set.insert(record);
        true
    }

    /// The serial of the one SOA record at `apex`, or `None` where the apex holds none or more
    /// than one, which the rules of a zone refuse. A replay that folds a journal reads the serial
    /// of each transaction here, without building the zone.
    pub(crate) fn serial_at(&self, apex: &Name<'_>) -> Option<u32> {
        let set = self
            .owners
            .get(&key_of(apex))?
            .get(&RecordType::SOA.value())?;
        let mut soas = set.records().map(|record| &record.rdata);
        match (soas.next(), soas.next()) {
            (Some(RData::Soa(soa)), None) => Some(soa.serial),
            _ => None,
        }
    }

    /// The records after the replay, owner by owner, type by type, each set in its order, and
    /// their times.
    pub(crate) fn into_parts(self) -> (Vec<Record<'static>>, HashMap<RecordKey, Refreshed>) {
        let records = self
            .owners
            .into_values()
            .flat_map(BTreeMap::into_values)
            .flat_map(Set::into_records)
            .collect();
        (records, self.times)
    }
}

/// The client of an aged update: the reading of the clock of aging, and the sender and transport
/// whose rules a refresh of a group is held to (ADR-167).
#[derive(Debug, Clone, Copy)]
struct Client {
    reading: AgingNow,
    sender: IpAddr,
    udp: bool,
}

/// How an update reads the changes that RFC 2136 ignores.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Mode {
    /// As the RFC reads them: the update applies without them.
    Rfc2136,
    /// As a refusal of the whole update ([`UpdateError::Ignored`]).
    Strict,
}

/// The name and the type that one change of the update section names. A deletion of a whole name
/// names the type ANY.
fn named_by(change: &UpdateRecord<'_>) -> (Name<'static>, RecordType) {
    match change {
        UpdateRecord::Add(record) | UpdateRecord::DeleteRecord(record) => {
            (record.name.clone().into_owned(), record.record_type())
        }
        UpdateRecord::DeleteName(name) => (name.clone().into_owned(), RecordType::ANY),
        UpdateRecord::DeleteSet { name, rtype } => (name.clone().into_owned(), *rtype),
    }
}

/// The `Unreplayable` failure of an update whose `Change` does not replay at `record`.
fn unreplayable(record: &Record<'static>) -> UpdateError {
    UpdateError::Unreplayable {
        name: record.name.clone(),
        rtype: record.record_type(),
    }
}

/// The sets of `records`, owner by owner and type by type. The records of one owner and type keep
/// the order they come in, which is the order of the set in the zone: [`Zone::holds`] gives each
/// set from one list.
fn sets_of<'z>(
    records: impl Iterator<Item = &'z Record<'static>>,
) -> BTreeMap<Vec<u8>, BTreeMap<u16, Set>> {
    let mut owners: BTreeMap<Vec<u8>, BTreeMap<u16, Set>> = BTreeMap::new();
    for record in records {
        owners
            .entry(key_of(&record.name))
            .or_default()
            .entry(record.record_type().value())
            .or_default()
            .insert(record.clone());
    }
    owners
}

/// A record as [`Change`] counts it: its owner as written, its type, its data and its lifetime.
pub(crate) type Identity = (Vec<u8>, u16, Vec<u8>, u32);

/// The [`Identity`] of `record`.
pub(crate) fn identity(record: &Record<'_>) -> Identity {
    let mut data = Vec::new();
    record.rdata.write(&mut data);
    (
        record.name.wire().to_vec(),
        record.record_type().value(),
        data,
        record.ttl.seconds(),
    )
}

/// The address and protocol of a WKS record, the first five octets of its data, or `None` for a
/// record of another type or of data too short to hold them.
pub(crate) fn wks_head(record: &Record<'_>) -> Option<Vec<u8>> {
    if record.record_type() != WKS {
        return None;
    }
    let mut wire = Vec::new();
    record.rdata.write(&mut wire);
    wire.get(..5).map(<[u8]>::to_vec)
}

/// The data of a record in the canonical form of RFC 4034 section 6.2, which decides when two
/// records of a set are the same, as `Zone::read` decides it. A payload that does not read by its
/// layout compares by its bytes.
fn data_of(record: &Record<'_>) -> Vec<u8> {
    crate::canonical_data(&record.rdata)
}

/// The records of `before` that `after` lacks, in the order of `before`, and the records of `after`
/// that `before` lacks, in the order of `after`. Each is counted by its owner, type, data and
/// lifetime as written, and each identity is computed once. Review found the removed records read
/// out of a map, in another order on each run.
fn difference(
    before: &[Record<'static>],
    after: &[Record<'static>],
) -> (Vec<Record<'static>>, Vec<Record<'static>>) {
    let mut left: HashMap<_, Vec<usize>> = HashMap::new();
    for (at, record) in before.iter().enumerate() {
        left.entry(identity(record)).or_default().push(at);
    }
    let mut added = Vec::new();
    for record in after {
        if left.get_mut(&identity(record)).and_then(Vec::pop).is_none() {
            added.push(record.clone());
        }
    }
    let mut removed: Vec<usize> = left.into_values().flatten().collect();
    removed.sort_unstable();
    let removed = removed.into_iter().map(|at| before[at].clone()).collect();
    (removed, added)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use crate::{Files, Found, Served, ZoneId, Zones};
    use dns_proto::Soa;
    use std::net::Ipv4Addr;

    mod aging;
    mod apex_ns;
    mod times;

    const ZONE: &str = "$TTL 300
@        SOA   ns admin 1 3600 600 604800 300
@        NS    ns
@        NS    ns2
ns       A     192.0.2.1
ns2      A     192.0.2.2
nas      A     192.0.2.10
nas      TXT   \"storage\"
files    CNAME nas
www      ANAME nas
old      DNAME example.net.
lab      NS    ns.lab
ns.lab   A     192.0.2.53
a.b.deep A     192.0.2.60
";

    fn zone() -> Zone {
        Zone::read(ZoneId::new("home-arpa").unwrap(), name("home.arpa"), ZONE).unwrap()
    }

    fn name(text: &str) -> Name<'static> {
        Name::from_text(text).unwrap()
    }

    fn at(owner: &str) -> Name<'static> {
        match owner {
            "@" => name("home.arpa"),
            owner => name(&format!("{owner}.home.arpa")),
        }
    }

    fn a(last: u8) -> RData<'static> {
        RData::A(Ipv4Addr::new(192, 0, 2, last))
    }

    /// The SOA of the zone of these tests, with `serial`.
    fn soa_of(serial: u32) -> RData<'static> {
        RData::Soa(Soa {
            mname: at("ns"),
            rname: at("admin"),
            serial,
            refresh: 3600,
            retry: 600,
            expire: 604_800,
            minimum: 300,
        })
    }

    /// One record of a section with data, as the wire carries it.
    fn data(owner: &str, class: Class, ttl: u32, rdata: RData<'static>) -> Vec<u8> {
        let mut out = Vec::new();
        Record::new(at(owner), class, Ttl::new(ttl).unwrap(), rdata)
            .write(&mut out)
            .unwrap();
        out
    }

    /// One record of a section with no data.
    fn bare(owner: &str, rtype: RecordType, class: Class) -> Vec<u8> {
        let mut out = Vec::new();
        at(owner).write(&mut out);
        out.extend_from_slice(&rtype.value().to_be_bytes());
        out.extend_from_slice(&class.value().to_be_bytes());
        out.extend_from_slice(&[0, 0, 0, 0, 0, 0]);
        out
    }

    /// An UPDATE of `home.arpa` with these records in its two sections.
    fn message(prerequisites: &[Vec<u8>], updates: &[Vec<u8>]) -> Vec<u8> {
        let mut out = vec![0x12, 0x34, 0x28, 0x00, 0x00, 0x01];
        out.extend_from_slice(&u16::try_from(prerequisites.len()).unwrap().to_be_bytes());
        out.extend_from_slice(&u16::try_from(updates.len()).unwrap().to_be_bytes());
        out.extend_from_slice(&[0x00, 0x00]);
        name("home.arpa").write(&mut out);
        out.extend_from_slice(&[0x00, 0x06, 0x00, 0x01]);
        for record in prerequisites.iter().chain(updates) {
            out.extend_from_slice(record);
        }
        out
    }

    fn apply(prerequisites: &[Vec<u8>], updates: &[Vec<u8>]) -> Result<Applied, UpdateError> {
        let bytes = message(prerequisites, updates);
        let update = Update::parse(&bytes).expect("an update that reads");
        zone().update(&update, SerialScheme::Increment, now())
    }

    /// The records of one name and type after an update.
    fn set(zone: &Zone, owner: &str, rtype: RecordType) -> Vec<Record<'static>> {
        match zone.look_up(&at(owner), rtype) {
            Found::Data(records) => records.to_vec(),
            _ => Vec::new(),
        }
    }

    /// 2026-10-07 12:00:00 UTC, the time of every update of these tests.
    fn now() -> SystemTime {
        SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(1_791_374_400)
    }

    /// The transaction of the journal that holds `applied`, made from `before`.
    fn transaction_of(before: &Zone, applied: &Applied) -> crate::journal::Transaction {
        crate::journal::Transaction::change(
            1,
            (before.soa().serial, applied.zone.soa().serial),
            1,
            [0; 16],
            &applied.change,
        )
        .unwrap()
    }

    /// A record exactly as written: its owner in its case, its class, its type, its lifetime and
    /// its data, as bytes. `Record` compares names without case, so it cannot hold a replay to the
    /// case.
    type Exact = (Vec<u8>, u16, u16, u32, Vec<u8>);

    fn exact(record: &Record<'_>) -> Exact {
        let mut data = Vec::new();
        record.rdata.write(&mut data);
        (
            record.name.wire().to_vec(),
            record.class.value(),
            record.record_type().value(),
            record.ttl.seconds(),
            data,
        )
    }

    /// Each set of a zone in its order, each record exactly as written. `holds` gives the names in
    /// an order of its own.
    fn sets(zone: &Zone) -> BTreeMap<(Vec<u8>, u16), Vec<Exact>> {
        let mut sets: BTreeMap<_, Vec<_>> = BTreeMap::new();
        for record in zone.holds() {
            let key = (key_of(&record.name), record.record_type().value());
            sets.entry(key).or_default().push(exact(record));
        }
        sets
    }

    /// The change of an update, replayed onto the zone before it, gives the zone after it: each set
    /// with the same records, exactly as written, in the same order.
    #[test]
    fn a_replay_of_the_change_gives_the_zone_after() {
        let ns = |target: &str| RData::Ns(at(target));
        let cases: Vec<(&str, Vec<Vec<u8>>)> = vec![
            ("a new name", vec![data("printer", Class::IN, 300, a(40))]),
            (
                "a record added to a set",
                vec![data("nas", Class::IN, 300, a(11))],
            ),
            (
                "a set with a new lifetime",
                vec![data("nas", Class::IN, 600, a(12))],
            ),
            ("a record deleted", vec![data("ns2", Class::NONE, 0, a(2))]),
            (
                "a set deleted",
                vec![bare("nas", RecordType::TXT, Class::ANY)],
            ),
            (
                "a name deleted",
                vec![bare("a.b.deep", RecordType::ANY, Class::ANY)],
            ),
            (
                "a record in another case",
                vec![
                    data("nas", Class::NONE, 0, a(10)),
                    data("NAS", Class::IN, 300, a(10)),
                ],
            ),
            (
                "an alias replaced",
                vec![
                    bare("files", RecordType::CNAME, Class::ANY),
                    data("files", Class::IN, 300, RData::Cname(at("ns"))),
                ],
            ),
            (
                "a SOA of its own",
                vec![data("@", Class::IN, 300, soa_of(40))],
            ),
            (
                "two names",
                vec![
                    data("one", Class::IN, 300, a(41)),
                    data("two", Class::IN, 300, a(42)),
                ],
            ),
            // The record deleted and added back unchanged is in no change, and it keeps its place
            // in the zone after the update too. Review found it moved to the end of its set.
            (
                "a record deleted and added back",
                vec![
                    data("@", Class::NONE, 0, ns("ns")),
                    data("@", Class::IN, 300, ns("ns3")),
                    data("@", Class::IN, 300, ns("ns")),
                ],
            ),
        ];
        for (what, updates) in cases {
            let before = zone();
            let applied = apply(&[], &updates).unwrap();
            assert!(!applied.change.is_empty(), "{what}: a change");
            let replayed = before.replay(&transaction_of(&before, &applied)).unwrap();
            assert_eq!(sets(&replayed), sets(&applied.zone), "{what}");
            assert_eq!(
                exact(&replayed.negative_soa()),
                exact(&applied.zone.negative_soa()),
                "{what}"
            );
        }
        // The case of a name is kept: `NAS` after the update, and after the replay.
        let applied = apply(
            &[],
            &[
                data("nas", Class::NONE, 0, a(10)),
                data("NAS", Class::IN, 300, a(10)),
            ],
        )
        .unwrap();
        let owner = |zone: &Zone| {
            zone.holds()
                .find(|record| record.rdata == a(10))
                .map(|record| record.name.wire().to_vec())
        };
        let replayed = zone().replay(&transaction_of(&zone(), &applied)).unwrap();
        assert_eq!(owner(&replayed), Some(at("NAS").wire().to_vec()));
        // The apex NS set keeps `ns` before `ns2`, and adds `ns3` after them.
        let applied = apply(
            &[],
            &[
                data("@", Class::NONE, 0, ns("ns")),
                data("@", Class::IN, 300, ns("ns3")),
                data("@", Class::IN, 300, ns("ns")),
            ],
        )
        .unwrap();
        assert_eq!(
            set(&applied.zone, "@", RecordType::NS),
            vec![
                Record::new(at("@"), Class::IN, Ttl::new(300).unwrap(), ns("ns")),
                Record::new(at("@"), Class::IN, Ttl::new(300).unwrap(), ns("ns2")),
                Record::new(at("@"), Class::IN, Ttl::new(300).unwrap(), ns("ns3")),
            ]
        );
    }

    /// A change that does not replay is a defect of this build, answered SERVFAIL, apart from the
    /// refusals of this server's own rules.
    #[test]
    fn a_change_that_does_not_replay_is_servfail() {
        let unreplayable = UpdateError::Unreplayable {
            name: at("nas"),
            rtype: RecordType::A,
        };
        assert_eq!(unreplayable.rcode(), Rcode::SERVFAIL);
        assert_eq!(
            UpdateError::TooManyRecords {
                records: 1_001,
                limit: 1_000
            }
            .rcode(),
            Rcode::REFUSED
        );
    }

    /// An update whose change is empty gives the zone before, order included: a set deleted and
    /// added again in another order keeps its order and its serial.
    #[test]
    fn an_empty_change_keeps_the_order_of_the_zone() {
        let text = format!("{ZONE}multi A 192.0.2.20\nmulti A 192.0.2.21\n");
        let before =
            Zone::read(ZoneId::new("home-arpa").unwrap(), name("home.arpa"), &text).unwrap();
        let bytes = message(
            &[],
            &[
                bare("multi", RecordType::A, Class::ANY),
                data("multi", Class::IN, 300, a(21)),
                data("multi", Class::IN, 300, a(20)),
            ],
        );
        let update = Update::parse(&bytes).unwrap();
        let applied = before
            .update(&update, SerialScheme::Increment, now())
            .unwrap();
        assert!(applied.change.is_empty());
        assert_eq!(applied.zone.soa().serial, before.soa().serial);
        let multi = |last: u8| Record::new(at("multi"), Class::IN, Ttl::new(300).unwrap(), a(last));
        assert_eq!(
            set(&applied.zone, "multi", RecordType::A),
            vec![multi(20), multi(21)]
        );
    }

    /// A transaction that does not fit the zone gives no zone, with the reason.
    #[test]
    fn a_transaction_that_does_not_fit_is_refused() {
        use crate::ReplayError;
        use crate::journal::{Added, Addition, Kind, Removal, Removed, Transaction};
        use std::num::NonZeroU64;
        let before = zone();
        let applied = apply(&[], &[data("nas", Class::NONE, 0, a(10))]).unwrap();
        let good = transaction_of(&before, &applied);
        let refused = |change: &dyn Fn(&mut Transaction)| {
            let mut transaction = good.clone();
            change(&mut transaction);
            before.replay(&transaction).unwrap_err()
        };
        let nas_a = |t: &mut Transaction| -> usize {
            t.removed
                .iter()
                .position(|r| r.record.record_type() == RecordType::A)
                .unwrap()
        };
        let added = |record: Record<'static>| Added {
            record,
            refreshed: None,
            how: Addition::New,
        };
        assert_eq!(
            refused(&|t| {
                t.serial_before += 1;
                t.serial_after += 1;
            }),
            ReplayError::SerialBefore {
                sequence: 1,
                transaction: 2,
                zone: 1
            }
        );
        assert!(matches!(
            refused(&|t| t.serial_after += 1),
            ReplayError::SerialAfter { .. }
        ));
        // A change that leaves the serial where it was, or moves it back.
        assert!(matches!(
            refused(&|t| t.serial_after = t.serial_before),
            ReplayError::SerialNotAhead { .. }
        ));
        assert!(matches!(
            refused(&|t| t.serial_after = t.serial_before.wrapping_sub(1)),
            ReplayError::SerialNotAhead { .. }
        ));
        assert_eq!(
            refused(&|t| t.kind = Kind::Freeze),
            ReplayError::MarkHoldsRecords {
                sequence: 1,
                kind: Kind::Freeze
            }
        );
        assert!(
            refused(&|t| {
                t.kind = Kind::Thaw;
                (t.removed, t.added) = (Vec::new(), Vec::new());
            })
            .to_string()
            .contains("is a thaw, a base that no replay crosses")
        );
        // A freeze changes no record: the zone after it is the same zone, at the serial of the
        // zone and at no other.
        let serial = before.soa().serial;
        let freeze = Transaction::freeze(1, serial, 1, [1; 16]);
        assert_eq!(before.replay(&freeze).unwrap(), before);
        assert_eq!(
            before
                .replay(&Transaction::freeze(1, serial + 1, 1, [1; 16]))
                .unwrap_err(),
            ReplayError::FreezeSerial {
                sequence: 1,
                transaction: serial + 1,
                zone: serial
            }
        );
        // A freeze that moves the serial is refused first, whatever the zone is at.
        let mut moving = Transaction::freeze(1, serial + 1, 1, [1; 16]);
        moving.serial_after = serial;
        assert_eq!(
            before.replay(&moving).unwrap_err(),
            ReplayError::FreezeMovesSerial {
                sequence: 1,
                before: serial + 1,
                after: serial
            }
        );
        // A SOA is never turned off or added off.
        let soa = |records: &[Record<'static>]| {
            records
                .iter()
                .position(|record| record.record_type() == RecordType::SOA)
                .unwrap()
        };
        assert_eq!(
            refused(&|t| {
                let at = soa(&t
                    .removed
                    .iter()
                    .map(|r| r.record.clone())
                    .collect::<Vec<_>>());
                t.removed[at].how = Removal::TurnedOff;
            }),
            ReplayError::OffSoa { sequence: 1 }
        );
        assert_eq!(
            refused(&|t| {
                let at = soa(&t.added.iter().map(|a| a.record.clone()).collect::<Vec<_>>());
                t.added[at].how = Addition::AddedOff;
            }),
            ReplayError::OffSoa { sequence: 1 }
        );
        // A time on the SOA is refused, because the SOA never ages (ADR-156).
        assert_eq!(
            refused(&|t| {
                let at = soa(&t.added.iter().map(|a| a.record.clone()).collect::<Vec<_>>());
                t.added[at].refreshed = NonZeroU64::new(17);
            }),
            ReplayError::TimedSoa { sequence: 1 }
        );
        // A removed record of another lifetime, or in another case, is not the record the zone
        // holds as written. Each refusal names the record that failed.
        let not_held = ReplayError::NotHeld {
            sequence: 1,
            name: at("nas"),
            rtype: RecordType::A,
        };
        assert_eq!(
            refused(&|t| {
                let at_a = nas_a(t);
                t.removed[at_a].record.ttl = Ttl::new(301).unwrap();
            }),
            not_held
        );
        // `Name` compares without case, so the owner is checked as bytes.
        let ReplayError::NotHeld { name: named, .. } = refused(&|t| {
            let at_a = nas_a(t);
            t.removed[at_a].record.name = name("NAS.home.arpa");
        }) else {
            panic!("a record in another case is not held as written");
        };
        assert_eq!(named.wire(), name("NAS.home.arpa").wire());
        // Every record is of class IN.
        assert!(matches!(
            refused(&|t| {
                let at_a = nas_a(t);
                t.removed[at_a].record.class = Class::CH;
            }),
            ReplayError::Class {
                class: Class::CH,
                ..
            }
        ));
        assert!(matches!(
            refused(&|t| t.added.push(added(Record::new(
                at("chaos"),
                Class::CH,
                Ttl::new(300).unwrap(),
                a(9)
            )))),
            ReplayError::Class { .. }
        ));
        // A type that a zone does not hold: a meta type, and a type that a signer makes.
        let meta = RData::Unknown(
            dns_proto::UnknownRdata::new(RecordType::new(200), &[1, 0])
                .unwrap()
                .into_owned(),
        );
        let signed = RData::Nsec3Param(
            dns_proto::Nsec3Param::new(dns_proto::Nsec3Hash::SHA1, 0, 0, Vec::new()).unwrap(),
        );
        for rdata in [meta, signed] {
            let record = Record::new(at("x"), Class::IN, Ttl::new(300).unwrap(), rdata);
            assert_eq!(
                refused(&|t| t.added.push(added(record.clone()))),
                ReplayError::NotZoneData {
                    sequence: 1,
                    name: at("x"),
                    rtype: record.record_type(),
                },
            );
        }
        // An added record that the zone holds at another lifetime. One that it holds as written is
        // a change of its time (ADR-156 point 2), which `replay/tests/aging.rs` holds.
        assert_eq!(
            refused(&|t| t.added.push(added(Record::new(
                at("ns"),
                Class::IN,
                Ttl::new(600).unwrap(),
                a(1)
            )))),
            ReplayError::Held {
                sequence: 1,
                name: at("ns"),
                rtype: RecordType::A,
            }
        );
        // A change that leaves the zone without its SOA breaks a rule of a zone.
        let soa = before
            .holds()
            .find(|record| record.record_type() == RecordType::SOA)
            .unwrap()
            .clone();
        assert!(matches!(
            refused(&|t| {
                t.added
                    .retain(|a| a.record.record_type() != RecordType::SOA);
                t.removed
                    .retain(|r| r.record.record_type() != RecordType::SOA);
                t.removed.push(Removed {
                    record: soa.clone(),
                    how: Removal::Deleted,
                });
            }),
            ReplayError::Broken { .. }
        ));
        // A zone that this build serves itself takes no transaction.
        let mut built_in = zone();
        built_in.origin = Origin::BuiltIn;
        assert!(matches!(
            built_in.replay(&good),
            Err(ReplayError::BuiltIn { .. })
        ));
    }

    /// A stopped zone holds no record, so it takes no update and no transaction of its journal.
    /// `config` refuses an update of it first, and a replay starts from the files, so both are
    /// guards. An update of a stopped zone answers SERVFAIL, as the zone does.
    #[test]
    fn a_stopped_zone_takes_no_update_and_no_transaction() {
        let bytes = message(&[], &[data("x", Class::IN, 300, a(9))]);
        let update = Update::parse(&bytes).expect("an update that reads");
        let applied = zone().update(&update, SerialScheme::Increment, now());
        let transaction = transaction_of(&zone(), &applied.expect("the served zone takes it"));
        let stopped = zone().with_stopped(std::sync::Arc::from("damaged"));
        assert_eq!((stopped.records(), stopped.names()), (0, 0));
        assert_eq!(stopped.soa(), zone().soa());
        let refused = stopped
            .update(&update, SerialScheme::Increment, now())
            .expect_err("a stopped zone");
        assert!(matches!(refused, UpdateError::Stopped { .. }), "{refused}");
        assert_eq!(refused.rcode(), Rcode::SERVFAIL);
        let refused = stopped.replay(&transaction).expect_err("a stopped zone");
        assert!(
            matches!(refused, crate::ReplayError::Stopped { .. }),
            "{refused}"
        );
    }

    /// The records of a list of a change but the SOA, which every change that changes the zone
    /// moves by its serial.
    fn but_soa<'a>(records: &'a [Record<'static>]) -> Vec<&'a Record<'static>> {
        records
            .iter()
            .filter(|record| record.record_type() != RecordType::SOA)
            .collect()
    }

    const ANY: Class = Class::ANY;
    const NONE: Class = Class::NONE;
    const IN: Class = Class::IN;

    /// Each kind of condition holds where it should and fails with its own code where not, and a
    /// name in use is one that owns a record or an ANAME, never an empty non-terminal.
    #[test]
    fn every_condition_holds_or_fails_with_its_code() {
        let holds = |prerequisite: Vec<u8>| apply(&[prerequisite], &[]).map(|_| ());
        let code = |prerequisite: Vec<u8>| holds(prerequisite).unwrap_err().rcode();

        holds(bare("nas", RecordType::ANY, ANY)).unwrap();
        holds(bare("www", RecordType::ANY, ANY)).expect("an ANAME owner is in use");
        assert_eq!(code(bare("laptop", RecordType::ANY, ANY)), Rcode::NXDOMAIN);
        assert_eq!(code(bare("b.deep", RecordType::ANY, ANY)), Rcode::NXDOMAIN);

        holds(bare("laptop", RecordType::ANY, NONE)).unwrap();
        assert_eq!(code(bare("nas", RecordType::ANY, NONE)), Rcode::YXDOMAIN);

        holds(bare("nas", RecordType::A, ANY)).unwrap();
        assert_eq!(code(bare("nas", RecordType::AAAA, ANY)), Rcode::NXRRSET);
        holds(bare("nas", RecordType::AAAA, NONE)).unwrap();
        assert_eq!(code(bare("nas", RecordType::A, NONE)), Rcode::YXRRSET);

        holds(data("nas", IN, 0, a(10))).expect("the set is exactly this");
        // A condition on data that no zone holds, a CAA with a reserved flag, fails as any other.
        let caa = {
            let mut out = Vec::new();
            at("nas").write(&mut out);
            out.extend_from_slice(&[0x01, 0x01, 0x00, 0x01, 0, 0, 0, 0, 0x00, 0x09]);
            out.extend_from_slice(b"\x01\x05issueca");
            out
        };
        assert_eq!(code(caa), Rcode::NXRRSET);
        let more = apply(&[data("nas", IN, 0, a(10)), data("nas", IN, 0, a(11))], &[]);
        assert_eq!(more.unwrap_err().rcode(), Rcode::NXRRSET);
        assert_eq!(code(data("nas", IN, 0, a(99))), Rcode::NXRRSET);
    }

    /// A name outside the zone is NOTZONE, in a condition and in a change, and an update of another
    /// zone is refused before anything else.
    #[test]
    fn a_name_outside_the_zone_is_notzone() {
        let outside = |ttl: u32| {
            let mut out = Vec::new();
            Record::new(name("example.net"), IN, Ttl::new(ttl).unwrap(), a(1))
                .write(&mut out)
                .unwrap();
            out
        };
        assert_eq!(
            apply(&[outside(0)], &[]).unwrap_err().rcode(),
            Rcode::NOTZONE
        );
        assert_eq!(
            apply(&[], &[outside(60)]).unwrap_err().rcode(),
            Rcode::NOTZONE
        );

        let bytes = message(&[], &[]);
        let update = Update::parse(&bytes).unwrap();
        let other = Zone::read(
            ZoneId::new("lab").unwrap(),
            name("lab.example"),
            "$TTL 300\n@ SOA ns admin 1 3600 600 604800 300\n@ NS ns\nns A 192.0.2.1\n",
        )
        .unwrap();
        assert!(matches!(
            other.update(&update, SerialScheme::Increment, now()),
            Err(UpdateError::OtherZone { .. })
        ));
    }

    /// The update of `zone` with these records in its update section, in `mode`.
    fn apply_to(zone: &Zone, updates: &[Vec<u8>], mode: Mode) -> Result<Applied, UpdateError> {
        let bytes = message(&[], updates);
        let update = Update::parse(&bytes).expect("an update that reads");
        match mode {
            Mode::Rfc2136 => zone.update(&update, SerialScheme::Increment, now()),
            Mode::Strict => zone.update_strict(&update, SerialScheme::Increment, now()),
        }
    }

    /// The zone of these tests with a record turned off at `off`.
    fn zone_with_off() -> Zone {
        let text = format!("{ZONE};off off IN A 192.0.2.99\n");
        Zone::read(ZoneId::new("home-arpa").unwrap(), name("home.arpa"), &text).unwrap()
    }

    /// Strict mode names each change that RFC 2136 ignores, each deletion of what the zone keeps,
    /// and each change that changes nothing, with the name, the type and the rule of the first
    /// such change, as a REFUSED that writes nothing. The mode of the RFC applies the same update
    /// without that change.
    #[test]
    fn strict_mode_names_each_change_that_rfc_2136_ignores() {
        let cname = |target: &str| RData::Cname(at(target));
        let ns = |target: &str| RData::Ns(at(target));
        let (soa, any) = (RecordType::SOA, RecordType::ANY);
        type Case = (
            &'static str,
            Vec<Vec<u8>>,
            &'static str,
            RecordType,
            Ignored,
        );
        let cases: Vec<Case> = vec![
            (
                "cname beside data",
                vec![data("nas", IN, 300, cname("ns"))],
                "nas",
                RecordType::CNAME,
                Ignored::CnameBesideData,
            ),
            (
                "cname at an aname",
                vec![data("www", IN, 300, cname("ns"))],
                "www",
                RecordType::CNAME,
                Ignored::CnameBesideData,
            ),
            (
                "cname at a dname",
                vec![data("old", IN, 300, cname("ns"))],
                "old",
                RecordType::CNAME,
                Ignored::CnameBesideData,
            ),
            (
                "data at a cname",
                vec![data("files", IN, 300, a(7))],
                "files",
                RecordType::A,
                Ignored::DataAtCname,
            ),
            (
                "a smaller serial",
                vec![data("@", IN, 300, soa_of(0))],
                "@",
                soa,
                Ignored::Soa,
            ),
            (
                "a soa below the apex",
                vec![data("nas", IN, 300, soa_of(9))],
                "nas",
                soa,
                Ignored::Soa,
            ),
            (
                "the soa set",
                vec![bare("@", soa, ANY)],
                "@",
                soa,
                Ignored::ApexKept,
            ),
            (
                "the apex ns set",
                vec![bare("@", RecordType::NS, ANY)],
                "@",
                RecordType::NS,
                Ignored::ApexKept,
            ),
            (
                "the whole apex",
                vec![bare("@", any, ANY)],
                "@",
                any,
                Ignored::ApexKept,
            ),
            (
                "the soa record",
                vec![data("@", NONE, 0, soa_of(1))],
                "@",
                soa,
                Ignored::ApexKept,
            ),
            (
                "a soa record below the apex",
                vec![data("nas", NONE, 0, soa_of(1))],
                "nas",
                soa,
                Ignored::NoEffect,
            ),
            (
                "a soa set below the apex",
                vec![bare("nas", soa, ANY)],
                "nas",
                soa,
                Ignored::NoEffect,
            ),
            (
                "the last apex ns",
                vec![data("@", NONE, 0, ns("ns")), data("@", NONE, 0, ns("ns2"))],
                "@",
                RecordType::NS,
                Ignored::LastApexNs,
            ),
            (
                "a record turned off",
                vec![data("off", IN, 300, a(99))],
                "off",
                RecordType::A,
                Ignored::TurnedOff,
            ),
            (
                "an add that stands",
                vec![data("nas", IN, 300, a(10))],
                "nas",
                RecordType::A,
                Ignored::NoEffect,
            ),
            (
                "an absent record",
                vec![data("nas", NONE, 0, a(77))],
                "nas",
                RecordType::A,
                Ignored::NoEffect,
            ),
            (
                "an absent set",
                vec![bare("nas", RecordType::MX, ANY)],
                "nas",
                RecordType::MX,
                Ignored::NoEffect,
            ),
            (
                "an absent name",
                vec![bare("printer", any, ANY)],
                "printer",
                any,
                Ignored::NoEffect,
            ),
            (
                "a deletion twice",
                vec![data("nas", NONE, 0, a(10)), data("nas", NONE, 0, a(10))],
                "nas",
                RecordType::A,
                Ignored::NoEffect,
            ),
        ];
        for (case, updates, owner, rtype, rule) in cases {
            let zone = zone_with_off();
            let refused = apply_to(&zone, &updates, Mode::Strict).expect_err(case);
            assert_eq!(
                refused,
                UpdateError::Ignored {
                    name: at(owner),
                    rtype,
                    rule
                },
                "{case}"
            );
            assert_eq!(refused.rcode(), Rcode::REFUSED, "{case}");
            assert!(apply_to(&zone, &updates, Mode::Rfc2136).is_ok(), "{case}");
        }
        // An add that gives a held record another lifetime changes it, so it is no refusal.
        let zone = zone_with_off();
        assert!(apply_to(&zone, &[data("nas", IN, 60, a(10))], Mode::Strict).is_ok());
    }

    /// Strict mode agrees with the mode of RFC 2136 wherever it applies: the same zone after and
    /// the same change, or the same refusal. It refuses otherwise only with
    /// [`UpdateError::Ignored`], where the mode of the RFC applies the update or refuses the zone
    /// after the changes, never with a change that does not replay. A fixed stream of
    /// pseudo-random updates over a pool of changes, the ignored ones among them, holds it. The
    /// fuzz target `zone_update` holds strict mode to an ordered reading of its own.
    #[test]
    fn strict_mode_agrees_with_rfc_2136_where_nothing_is_ignored() {
        let cname = |target: &str| RData::Cname(at(target));
        let txt = |text: &str| {
            let mut bytes = vec![u8::try_from(text.len()).unwrap()];
            bytes.extend_from_slice(text.as_bytes());
            RData::Txt(dns_proto::TxtData::new(&bytes).unwrap().into_owned())
        };
        let pool: Vec<Vec<u8>> = vec![
            data("laptop", IN, 300, a(5)),
            data("laptop", IN, 60, a(6)),
            data("nas", IN, 300, a(10)),
            data("nas", IN, 120, a(11)),
            data("nas", IN, 300, txt("more")),
            data("nas", NONE, 0, a(10)),
            data("laptop", NONE, 0, a(5)),
            data("nas", IN, 300, cname("ns")),
            data("files", IN, 300, a(7)),
            data("files", IN, 300, cname("ns")),
            data("@", IN, 300, soa_of(0)),
            data("@", IN, 300, soa_of(7)),
            data("@", NONE, 0, RData::Ns(at("ns2"))),
            bare("nas", RecordType::TXT, ANY),
            bare("laptop", RecordType::ANY, ANY),
            bare("@", RecordType::NS, ANY),
            data("off", IN, 300, a(99)),
            data("printer", IN, 300, a(42)),
        ];
        let zone = zone_with_off();
        let mut state: u64 = 0x2545_f491_4f6c_dd1d;
        let mut next = || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        let mut refused = 0;
        for _ in 0..2_000 {
            let length = usize::try_from(next() % 5).unwrap() + 1;
            let updates: Vec<Vec<u8>> = (0..length)
                .map(|_| pool[usize::try_from(next()).unwrap() % pool.len()].clone())
                .collect();
            let rfc = apply_to(&zone, &updates, Mode::Rfc2136);
            match (apply_to(&zone, &updates, Mode::Strict), rfc) {
                (Ok(strict), Ok(rfc)) => {
                    assert_eq!(strict.change, rfc.change);
                    assert_eq!(strict.zone, rfc.zone);
                }
                (Err(UpdateError::Ignored { .. }), Ok(_) | Err(UpdateError::Broken(_))) => {
                    refused += 1;
                }
                (Err(strict), Err(rfc)) => assert_eq!(strict, rfc),
                (strict, rfc) => panic!("{updates:?}: strict {strict:?}, rfc {rfc:?}"),
            }
        }
        assert!(refused > 0 && refused < 2_000, "{refused} refused");
    }

    /// The bound of the text of a zone after an update is the bound before, carried by the change:
    /// an add, a new lifetime of a set, a deletion, a replacement of an alias, and an update that
    /// changes nothing, each with the move of the serial (ADR-094).
    #[test]
    fn the_change_carries_the_text_bound() {
        let before = zone().text_bound();
        let updates: [&[Vec<u8>]; 5] = [
            &[data("laptop", IN, 300, a(5))],
            &[data("nas", IN, 60, a(11))],
            &[
                data("nas", NONE, 0, a(10)),
                bare("a.b.deep", RecordType::A, ANY),
            ],
            &[data("files", IN, 300, RData::Cname(at("ns")))],
            &[data("nas", IN, 300, a(10))],
        ];
        for updates in updates {
            let applied = apply(&[], updates).unwrap();
            assert_eq!(
                applied.change.text_bound_after(&zone(), before),
                Some(applied.zone.text_bound()),
                "{:?}",
                applied.change
            );
            // A bound less than the records that the change removes drifted from the zone.
            if !applied.change.removed.is_empty() {
                assert_eq!(applied.change.text_bound_after(&zone(), 0), None);
            }
        }
    }

    /// An add puts the record in, a second add of it gives its new lifetime, and the set takes the
    /// lifetime of the record added last. The change lists what moved.
    #[test]
    fn an_add_lands_and_gives_its_set_one_lifetime() {
        let applied = apply(&[], &[data("laptop", IN, 300, a(5))]).unwrap();
        assert_eq!(set(&applied.zone, "laptop", RecordType::A).len(), 1);
        assert_eq!(but_soa(&applied.change.added).len(), 1);
        assert!(but_soa(&applied.change.removed).is_empty());

        let applied = apply(&[], &[data("nas", IN, 60, a(11))]).unwrap();
        let nas = set(&applied.zone, "nas", RecordType::A);
        assert_eq!(nas.len(), 2);
        assert!(nas.iter().all(|record| record.ttl == Ttl::new(60).unwrap()));
        assert_eq!(
            but_soa(&applied.change.removed).len(),
            1,
            "the old lifetime of 192.0.2.10"
        );
        assert_eq!(but_soa(&applied.change.added).len(), 2);

        let applied = apply(&[], &[data("nas", IN, 300, a(10))]).unwrap();
        assert!(applied.change.is_empty(), "the record is there as it was");
    }

    /// A CNAME and other data never share a name; a second alias or DNAME replaces the first, and
    /// a CNAME at a DNAME owner is ignored (RFC 2136 section 3.4.2.2, RFC 6672 section 5.2).
    #[test]
    fn the_rules_of_an_alias_hold() {
        let cname = |target: &str| RData::Cname(at(target));
        let ignored = |change: Vec<u8>| assert!(apply(&[], &[change]).unwrap().change.is_empty());
        ignored(data("nas", IN, 300, cname("ns")));
        ignored(data("files", IN, 300, a(7)));
        ignored(data("old", IN, 300, cname("ns")));

        let applied = apply(&[], &[data("files", IN, 300, cname("ns"))]).unwrap();
        let files = set(&applied.zone, "files", RecordType::CNAME);
        assert_eq!(files.len(), 1);
        assert_eq!(files[0].rdata, cname("ns"));

        let applied = apply(
            &[],
            &[data("old", IN, 300, RData::Dname(name("example.org")))],
        )
        .unwrap();
        let old = set(&applied.zone, "old", RecordType::DNAME);
        assert_eq!(old.len(), 1);
        assert_eq!(old[0].rdata, RData::Dname(name("example.org")));
    }

    /// The SOA moves only to a larger serial, and the SOA, the NS set of the apex and its last
    /// record are never deleted. A deletion of every set at the apex keeps both, and one at an
    /// ANAME owner keeps the ANAME.
    #[test]
    fn the_apex_keeps_what_it_needs() {
        let applied = apply(&[], &[data("@", IN, 300, soa_of(5))]).unwrap();
        assert_eq!(applied.zone.soa().serial, 5);
        let applied = apply(&[], &[data("@", IN, 300, soa_of(0))]).unwrap();
        assert_eq!(applied.zone.soa().serial, 1, "a smaller serial is ignored");
        // Each add is ahead of the SOA before it, and the second is behind the serial the update
        // started from, because the two steps add up to more than half the space.
        let applied = apply(
            &[],
            &[
                data("@", IN, 300, soa_of(1_073_741_825)),
                data("@", IN, 300, soa_of(2_147_483_650)),
            ],
        )
        .unwrap();
        assert_eq!(applied.zone.soa().serial, 1_073_741_825);

        let applied = apply(&[], &[bare("@", RecordType::ANY, ANY)]).unwrap();
        assert_eq!(set(&applied.zone, "@", RecordType::NS).len(), 2);
        assert_eq!(applied.zone.soa().serial, 1);
        let applied = apply(
            &[],
            &[
                bare("@", RecordType::NS, ANY),
                bare("@", RecordType::SOA, ANY),
            ],
        )
        .unwrap();
        assert!(applied.change.is_empty());

        let ns = |target: &str| RData::Ns(at(target));
        let applied = apply(
            &[],
            &[data("@", NONE, 0, ns("ns")), data("@", NONE, 0, ns("ns2"))],
        )
        .unwrap();
        let left = set(&applied.zone, "@", RecordType::NS);
        assert_eq!(left.len(), 1, "the last NS of the apex stays");

        let applied = apply(&[], &[bare("www", RecordType::ANY, ANY)]).unwrap();
        assert!(applied.zone.aname(&at("www")).is_some(), "the ANAME stays");
        let applied = apply(&[], &[bare("nas", RecordType::ANY, ANY)]).unwrap();
        assert!(set(&applied.zone, "nas", RecordType::A).is_empty());
        assert_eq!(but_soa(&applied.change.removed).len(), 2);
    }

    /// A deletion of a set and an add of a new address after it, as a DHCP server sends for a new
    /// lease of a known name, leaves the new address alone in the set. Review found no test of a
    /// deletion before an add of other data.
    #[test]
    fn a_deletion_then_an_add_leaves_the_add_alone() {
        let applied = apply(
            &[],
            &[bare("nas", RecordType::A, ANY), data("nas", IN, 300, a(12))],
        )
        .unwrap();
        let nas = set(&applied.zone, "nas", RecordType::A);
        assert_eq!(nas.len(), 1);
        assert_eq!(nas[0].rdata, a(12));
        assert_eq!(but_soa(&applied.change.removed).len(), 1);
        assert_eq!(but_soa(&applied.change.removed)[0].rdata, a(10));
        assert_eq!(but_soa(&applied.change.added).len(), 1);
    }

    /// A CNAME added and deleted again, by its set or by its record, leaves the owner free for an
    /// add of other data after it.
    #[test]
    fn a_cname_deleted_again_blocks_no_add() {
        let deletions = [
            bare("x", RecordType::CNAME, ANY),
            data("x", NONE, 0, RData::Cname(at("nas"))),
        ];
        for deletion in deletions {
            let applied = apply(
                &[],
                &[
                    data("x", IN, 300, RData::Cname(at("nas"))),
                    deletion,
                    data("x", IN, 300, a(12)),
                ],
            )
            .unwrap();
            assert!(set(&applied.zone, "x", RecordType::CNAME).is_empty());
            assert_eq!(set(&applied.zone, "x", RecordType::A).len(), 1);
        }
    }

    /// An add of a record the zone holds with another lifetime gives the set that lifetime, and the
    /// change says so: the record with the old lifetime out, with the new one in.
    #[test]
    fn an_add_of_a_held_record_moves_its_lifetime() {
        let applied = apply(&[], &[data("nas", IN, 60, a(10))]).unwrap();
        let nas = set(&applied.zone, "nas", RecordType::A);
        assert_eq!(nas.len(), 1);
        assert_eq!(nas[0].ttl, Ttl::new(60).unwrap());
        assert_eq!(but_soa(&applied.change.removed).len(), 1);
        assert_eq!(but_soa(&applied.change.added).len(), 1);
    }

    /// A record deleted and added again the same, as Kea renews a name, is no change.
    #[test]
    fn a_refresh_is_no_change() {
        let applied = apply(
            &[],
            &[bare("nas", RecordType::A, ANY), data("nas", IN, 300, a(10))],
        )
        .unwrap();
        assert!(applied.change.is_empty());
    }

    /// The zone after the update must hold the rules of a zone, or nothing changes: no A record
    /// beside an ANAME, no data below a DNAME, and no record that a signer makes.
    #[test]
    fn an_update_that_breaks_a_rule_is_refused_whole() {
        let broken = apply(
            &[],
            &[data("laptop", IN, 300, a(5)), data("www", IN, 300, a(6))],
        );
        assert!(matches!(broken, Err(UpdateError::Broken(_))));
        assert_eq!(broken.unwrap_err().rcode(), Rcode::REFUSED);
        let below = apply(&[], &[data("x.old", IN, 300, a(6))]);
        assert!(matches!(below, Err(UpdateError::Broken(_))));

        let mut key = vec![0x01, 0x00, 0x03, 0x0d];
        key.extend([7u8; 64]);
        let mut signed = Vec::new();
        at("@").write(&mut signed);
        signed.extend_from_slice(&[0x00, 0x30, 0x00, 0x01, 0, 0, 1, 44]);
        signed.extend_from_slice(&u16::try_from(key.len()).unwrap().to_be_bytes());
        signed.extend_from_slice(&key);
        assert!(matches!(
            apply(&[], &[signed]),
            Err(UpdateError::SignedType { .. })
        ));
    }

    /// An update of the zone's name in another class names a zone this server does not hold.
    #[test]
    fn an_update_of_another_class_is_refused() {
        let mut bytes = message(&[], &[]);
        let class = 12 + at("@").wire().len() + 3;
        bytes[class] = 0x03;
        let update = Update::parse(&bytes).unwrap();
        let refused = zone()
            .update(&update, SerialScheme::Increment, now())
            .unwrap_err();
        assert!(matches!(
            refused,
            UpdateError::OtherZone { class, .. } if class == Class::new(3)
        ));
        assert_eq!(refused.rcode(), Rcode::REFUSED);
    }

    /// A WKS record replaces the one of the same address and protocol, whatever its services
    /// (RFC 2136 section 3.4.2.2).
    #[test]
    fn a_wks_record_replaces_the_one_of_its_address_and_protocol() {
        let text = format!("{ZONE}svc TYPE11 \\# 6 C000020506 01\n");
        let held = Zone::read(ZoneId::new("home-arpa").unwrap(), name("home.arpa"), &text).unwrap();
        let wks = |services: u8| {
            let mut out = Vec::new();
            at("svc").write(&mut out);
            out.extend_from_slice(&[0x00, 0x0b, 0x00, 0x01, 0, 0, 1, 44, 0x00, 0x06]);
            out.extend_from_slice(&[0xc0, 0x00, 0x02, 0x05, 0x06, services]);
            out
        };
        let bytes = message(&[], &[wks(0x80)]);
        let update = Update::parse(&bytes).unwrap();
        let applied = held
            .update(&update, SerialScheme::Increment, now())
            .unwrap();
        let set = set(&applied.zone, "svc", WKS);
        assert_eq!(set.len(), 1, "one WKS for the address and protocol");
        assert_eq!(but_soa(&applied.change.removed).len(), 1);
        assert_eq!(but_soa(&applied.change.added).len(), 1);
    }

    /// A WKS add among many records of the same address and protocol leaves its own record alone,
    /// and a later add of another service of that address replaces it.
    #[test]
    fn a_wks_add_replaces_a_large_group() {
        let mut text = String::from(ZONE);
        for n in 0..5_000u32 {
            let tail = n.to_be_bytes();
            text.push_str(&format!(
                "svc TYPE11 \\# 8 C000020506{:02X}{:02X}{:02X}\n",
                tail[1], tail[2], tail[3]
            ));
        }
        let held = Zone::read(ZoneId::new("home-arpa").unwrap(), name("home.arpa"), &text).unwrap();
        let wks = |services: &[u8]| {
            let mut out = Vec::new();
            at("svc").write(&mut out);
            out.extend_from_slice(&[0x00, 0x0b, 0x00, 0x01, 0, 0, 1, 44]);
            out.extend_from_slice(&u16::try_from(5 + services.len()).unwrap().to_be_bytes());
            out.extend_from_slice(&[0xc0, 0x00, 0x02, 0x05, 0x06]);
            out.extend_from_slice(services);
            out
        };
        let bytes = message(&[], &[wks(&[0xff, 0xff, 0xff])]);
        let applied = held
            .update(
                &Update::parse(&bytes).unwrap(),
                SerialScheme::Increment,
                now(),
            )
            .unwrap();
        assert_eq!(set(&applied.zone, "svc", WKS).len(), 1);
        assert_eq!(but_soa(&applied.change.removed).len(), 5_000);
        let bytes = message(&[], &[wks(&[0x00, 0x00, 0x07]), wks(&[0x00, 0x00, 0x08])]);
        let applied = held
            .update(
                &Update::parse(&bytes).unwrap(),
                SerialScheme::Increment,
                now(),
            )
            .unwrap();
        let svc = set(&applied.zone, "svc", WKS);
        assert_eq!(svc.len(), 1, "the second add replaces the first");
        let mut last = Vec::new();
        svc[0].rdata.write(&mut last);
        assert_eq!(last, [0xc0, 0x00, 0x02, 0x05, 0x06, 0x00, 0x00, 0x08]);
    }

    /// A WKS add of another address or another protocol replaces nothing: both records stay.
    #[test]
    fn a_wks_add_of_another_address_or_protocol_keeps_the_held_one() {
        let text = format!("{ZONE}svc TYPE11 \\# 6 C00002050601\n");
        let held = Zone::read(ZoneId::new("home-arpa").unwrap(), name("home.arpa"), &text).unwrap();
        let mut add = Vec::new();
        at("svc").write(&mut add);
        add.extend_from_slice(&[0x00, 0x0b, 0x00, 0x01, 0, 0, 1, 44, 0x00, 0x06]);
        add.extend_from_slice(&[0xc0, 0x00, 0x02, 0x06, 0x06, 0x80]);
        let applied = held
            .update(
                &Update::parse(&message(&[], &[add])).unwrap(),
                SerialScheme::Increment,
                now(),
            )
            .unwrap();
        assert_eq!(set(&applied.zone, "svc", WKS).len(), 2);
        assert!(but_soa(&applied.change.removed).is_empty());

        // The same address and UDP, protocol 17, where the held record is TCP, protocol 6.
        let mut add = Vec::new();
        at("svc").write(&mut add);
        add.extend_from_slice(&[0x00, 0x0b, 0x00, 0x01, 0, 0, 1, 44, 0x00, 0x06]);
        add.extend_from_slice(&[0xc0, 0x00, 0x02, 0x05, 0x11, 0x80]);
        let applied = held
            .update(
                &Update::parse(&message(&[], &[add])).unwrap(),
                SerialScheme::Increment,
                now(),
            )
            .unwrap();
        assert_eq!(set(&applied.zone, "svc", WKS).len(), 2);
        assert!(but_soa(&applied.change.removed).is_empty());
    }

    /// A WKS add of data the zone holds, with the owner in another case, is no change: the record
    /// of the zone stays as written and in its place, beside the records of the other heads.
    #[test]
    fn a_wks_add_of_held_data_in_another_case_is_no_change() {
        let text = format!("{ZONE}svc TYPE11 \\# 6 C00002050601\nsvc TYPE11 \\# 6 C00002051101\n");
        let held = Zone::read(ZoneId::new("home-arpa").unwrap(), name("home.arpa"), &text).unwrap();
        let mut add = Vec::new();
        at("SVC").write(&mut add);
        add.extend_from_slice(&[0x00, 0x0b, 0x00, 0x01, 0, 0, 1, 44, 0x00, 0x06]);
        add.extend_from_slice(&[0xc0, 0x00, 0x02, 0x05, 0x06, 0x01]);
        let applied = held
            .update(
                &Update::parse(&message(&[], &[add])).unwrap(),
                SerialScheme::Increment,
                now(),
            )
            .unwrap();
        assert!(applied.change.is_empty(), "{:?}", applied.change);
        let svc = set(&applied.zone, "svc", WKS);
        assert_eq!(svc.len(), 2);
        assert_eq!(svc[0].name.wire(), at("svc").wire());
        let mut first = Vec::new();
        svc[0].rdata.write(&mut first);
        assert_eq!(
            first,
            [0xc0, 0x00, 0x02, 0x05, 0x06, 0x01],
            "the held record keeps its place"
        );
    }

    /// A zone that this build serves itself takes no update, even one that changes nothing.
    #[test]
    fn a_zone_this_build_serves_takes_no_update() {
        let zones = Zones::new(Vec::new(), Served::Upstream).unwrap();
        let held = zones
            .covering(&name("home.arpa"))
            .expect("the built-in home.arpa");
        let bytes = message(&[], &[]);
        let update = Update::parse(&bytes).unwrap();
        let refused = held
            .update(&update, SerialScheme::Increment, now())
            .unwrap_err();
        assert!(matches!(refused, UpdateError::BuiltIn { .. }));
        assert_eq!(refused.rcode(), Rcode::REFUSED);
    }

    /// A warning about a file that no include reads, one about a backslash at the end of a file
    /// (ADR-173), and one about a backslash before a CRLF line end (ADR-174) stay after an update,
    /// which changes records and not files.
    #[test]
    fn a_warning_about_the_files_outlives_an_update() {
        let ended = format!("{ZONE}crlf IN TXT b\\\r\nnote IN TXT a\\");
        let mut files = Files::one(&ended);
        files.insert("old.zone", "spare A 192.0.2.77\n");
        let held =
            Zone::read_files(ZoneId::new("home-arpa").unwrap(), name("home.arpa"), &files).unwrap();
        let bytes = message(&[], &[data("laptop", IN, 300, a(5))]);
        let applied = held
            .update(
                &Update::parse(&bytes).unwrap(),
                SerialScheme::Increment,
                now(),
            )
            .unwrap();
        assert!(
            applied
                .zone
                .warnings()
                .iter()
                .any(|warning| matches!(warning, ZoneWarning::Unread { .. }))
        );
        assert!(
            applied
                .zone
                .warnings()
                .iter()
                .any(|warning| matches!(warning, ZoneWarning::DanglingEscape { .. })),
            "{:?}",
            applied.zone.warnings()
        );
        assert!(
            applied
                .zone
                .warnings()
                .iter()
                .any(|warning| matches!(warning, ZoneWarning::EscapedCrlf { .. })),
            "{:?}",
            applied.zone.warnings()
        );
    }

    /// A CNAME added at the owner of an ANAME is a CNAME beside other data, so it is ignored.
    #[test]
    fn a_cname_at_an_aname_owner_is_ignored() {
        let applied = apply(&[], &[data("www", IN, 300, RData::Cname(at("nas")))]).unwrap();
        assert!(applied.change.is_empty());
        assert!(applied.zone.aname(&at("www")).is_some());
    }

    /// An update past the bound is refused before anything else.
    #[test]
    fn an_update_past_the_bound_is_refused() {
        let many: Vec<Vec<u8>> = (0..=MAX_UPDATE_RECORDS)
            .map(|_| bare("laptop", RecordType::ANY, NONE))
            .collect();
        let refused = apply(&many, &[]).unwrap_err();
        assert!(matches!(refused, UpdateError::TooManyRecords { .. }));
        assert_eq!(refused.rcode(), Rcode::REFUSED);
        apply(&many[1..], &[]).expect("an update at the bound applies");
    }

    /// The set takes the lifetime of the last add, from two adds of two lifetimes, and after a
    /// deletion that follows the add.
    #[test]
    fn the_last_add_gives_the_lifetime() {
        let ttl =
            |records: &[Record<'_>]| records.iter().map(|r| r.ttl.seconds()).collect::<Vec<_>>();
        let applied = apply(
            &[],
            &[data("laptop", IN, 300, a(5)), data("laptop", IN, 60, a(6))],
        )
        .unwrap();
        assert_eq!(ttl(&set(&applied.zone, "laptop", RecordType::A)), [60, 60]);

        let applied = apply(
            &[],
            &[data("nas", IN, 60, a(11)), data("nas", NONE, 0, a(11))],
        )
        .unwrap();
        assert_eq!(ttl(&set(&applied.zone, "nas", RecordType::A)), [60]);
        assert_eq!(but_soa(&applied.change.removed).len(), 1);
        assert_eq!(but_soa(&applied.change.added).len(), 1);
    }

    /// A condition reads the records at a zone cut and its glue, which the zone holds but does
    /// not answer with as its own.
    #[test]
    fn a_condition_reads_a_cut_and_its_glue() {
        apply(&[bare("lab", RecordType::NS, ANY)], &[]).expect("the NS set of the cut");
        apply(&[bare("ns.lab", RecordType::A, ANY)], &[]).expect("the glue of the cut");
        let absent = apply(&[bare("ns.lab", RecordType::A, NONE)], &[]).unwrap_err();
        assert_eq!(absent.rcode(), Rcode::YXRRSET);
    }

    /// An add that differs from a record of the zone in the case of a name alone is no change, and
    /// the zone keeps its record as written. That holds for the owner and for a name in the data.
    #[test]
    fn an_add_that_differs_in_case_alone_is_no_change() {
        let applied = apply(&[], &[data("NAS", IN, 300, a(10))]).unwrap();
        assert!(applied.change.is_empty());
        let nas = set(&applied.zone, "nas", RecordType::A);
        assert_eq!(nas[0].name.wire(), at("nas").wire());

        let applied = apply(&[], &[data("files", IN, 300, RData::Cname(at("NAS")))]).unwrap();
        assert!(applied.change.is_empty());
        let files = set(&applied.zone, "files", RecordType::CNAME);
        let RData::Cname(target) = &files[0].rdata else {
            panic!("a CNAME set holds CNAME data")
        };
        assert_eq!(target.wire(), at("nas").wire());
    }

    /// The change lists the records in a fixed order: the removed ones as the zone holds them, by
    /// owner, then type, then as written, and the same on every run.
    #[test]
    fn the_change_keeps_the_order_of_the_zone() {
        let applied = apply(&[], &[bare("nas", RecordType::ANY, ANY)]).unwrap();
        let removed: Vec<RecordType> = applied
            .change
            .removed
            .iter()
            .map(Record::record_type)
            .filter(|rtype| *rtype != RecordType::SOA)
            .collect();
        assert_eq!(removed, [RecordType::A, RecordType::TXT]);
        for _ in 0..16 {
            let again = apply(&[], &[bare("nas", RecordType::ANY, ANY)]).unwrap();
            assert_eq!(again.change, applied.change);
        }
    }

    /// An update that changes the zone moves the serial by the scheme, and the change carries the
    /// SOA it replaced. An update that changes nothing keeps the serial, and one that sets a serial
    /// of its own keeps that serial (RFC 2136 section 3.6).
    #[test]
    fn the_serial_moves_on_a_change_and_stays_on_none() {
        let applied = apply(&[], &[data("laptop", IN, 300, a(5))]).unwrap();
        assert_eq!(applied.zone.soa().serial, 2);
        let soa_record =
            |serial: u32| Record::new(at("@"), IN, Ttl::new(300).unwrap(), soa_of(serial));
        let records = |list: &[Record<'static>]| -> Vec<Record<'static>> {
            list.iter()
                .filter(|r| r.record_type() == RecordType::SOA)
                .cloned()
                .collect()
        };
        assert_eq!(records(&applied.change.removed), [soa_record(1)]);
        assert_eq!(records(&applied.change.added), [soa_record(2)]);

        let applied = apply(&[], &[data("nas", IN, 300, a(10))]).unwrap();
        assert!(applied.change.is_empty(), "no change, no new serial");
        assert_eq!(applied.zone.soa().serial, 1);

        // A new lifetime alone, and one record out and another in, keep the count of the owner.
        let applied = apply(&[], &[data("nas", IN, 60, a(10))]).unwrap();
        assert_eq!(applied.zone.soa().serial, 2, "a new lifetime is a change");
        let applied = apply(
            &[],
            &[bare("nas", RecordType::A, ANY), data("nas", IN, 300, a(12))],
        )
        .unwrap();
        assert_eq!(
            applied.zone.soa().serial,
            2,
            "one out and one in is a change"
        );

        let applied = apply(
            &[],
            &[data("laptop", IN, 300, a(5)), data("@", IN, 300, soa_of(9))],
        )
        .unwrap();
        assert_eq!(applied.zone.soa().serial, 9, "the serial the update set");
    }

    /// An update keeps the policy of the zone, which `config` set and an update cannot change.
    #[test]
    fn an_update_keeps_the_policy() {
        let rule = crate::UpdateRule::new(
            vec![dns_proto::IpNet::parse("192.168.1.2").unwrap()],
            vec![crate::NamePattern::parse("*.home.arpa").unwrap()],
            crate::UpdateTypes::Every,
            false,
        )
        .unwrap();
        let policy = crate::UpdatePolicy::new(vec![rule]).unwrap();
        let held = zone().with_policy(Some(policy.clone()));
        let bytes = message(&[], &[data("laptop", IN, 300, a(5))]);
        let update = Update::parse(&bytes).unwrap();
        let applied = held
            .update(&update, SerialScheme::Increment, now())
            .unwrap();
        assert_eq!(applied.zone.policy(), Some(&policy));
    }

    /// A zone is split where an `$INCLUDE` read another file, and not where a file of its directory
    /// is left unread. An update and a stop keep the mark, because neither changes a file.
    #[test]
    fn a_split_zone_stays_split() {
        assert!(!zone().split());
        let read = |start: &str| {
            let mut files = Files::one(start);
            files.insert("more.zone", "printer IN A 192.168.1.9\n");
            Zone::read_files(ZoneId::new("home-arpa").unwrap(), name("home.arpa"), &files).unwrap()
        };
        assert!(!read(ZONE).split(), "the other file is never read");
        let split = read(&format!("{ZONE}$INCLUDE more.zone\n"));
        assert!(split.split());
        let bytes = message(&[], &[data("laptop", IN, 300, a(5))]);
        let update = Update::parse(&bytes).unwrap();
        let applied = split
            .update(&update, SerialScheme::Increment, now())
            .unwrap();
        assert!(applied.zone.split(), "an update changes no file");
        assert!(
            split
                .with_stopped(std::sync::Arc::from("behind its journal"))
                .split()
        );
    }

    /// A serial that moves keeps every other field of the SOA and its lifetime.
    #[test]
    fn a_moved_serial_keeps_the_rest_of_the_soa() {
        let before = zone();
        let applied = apply(&[], &[data("laptop", IN, 300, a(5))]).unwrap();
        let (old, new) = (before.soa(), applied.zone.soa());
        assert_eq!(new.serial, old.serial + 1);
        assert_eq!(
            (
                &new.mname,
                &new.rname,
                new.refresh,
                new.retry,
                new.expire,
                new.minimum
            ),
            (
                &old.mname,
                &old.rname,
                old.refresh,
                old.retry,
                old.expire,
                old.minimum
            )
        );
        let lifetime = |zone: &Zone| {
            zone.holds()
                .find(|record| record.record_type() == RecordType::SOA)
                .map(|record| record.ttl)
        };
        assert_eq!(lifetime(&applied.zone), lifetime(&before));
    }

    /// The serial moves by the scheme it is given: `date` gives the day of the update.
    #[test]
    fn the_serial_moves_by_its_scheme() {
        let bytes = message(&[], &[data("laptop", IN, 300, a(5))]);
        let update = Update::parse(&bytes).unwrap();
        let applied = zone().update(&update, SerialScheme::Date, now()).unwrap();
        assert_eq!(applied.zone.soa().serial, 2_026_100_700);
    }

    /// An add of a record that the zone holds turned off changes nothing, whatever the case of its
    /// owner and its lifetime: only turning it on brings it back (`07-zone-types.md`). An add of
    /// other data at the owner, and the other adds of the update, apply.
    #[test]
    fn an_add_of_a_record_turned_off_changes_nothing() {
        let text = format!("{ZONE};off printer A 192.0.2.20\n;off nas A 192.0.2.11\n");
        let zone = Zone::read(ZoneId::new("home-arpa").unwrap(), name("home.arpa"), &text).unwrap();
        let update_of = |updates: &[Vec<u8>]| {
            let bytes = message(&[], updates);
            let update = Update::parse(&bytes).unwrap();
            zone.update(&update, SerialScheme::Increment, now())
                .unwrap()
        };

        let applied = update_of(&[data("PRINTER", IN, 60, a(20))]);
        assert!(applied.change.is_empty(), "{:?}", applied.change);
        assert_eq!(applied.zone, zone);
        assert!(set(&applied.zone, "printer", RecordType::A).is_empty());

        let applied = update_of(&[
            data("nas", IN, 60, a(11)),
            data("printer", IN, 300, a(21)),
            data("printer", IN, 300, a(20)),
        ]);
        let added: Vec<(Name<'static>, RData<'static>)> = applied
            .change
            .added
            .iter()
            .filter(|record| record.record_type() == RecordType::A)
            .map(|record| (record.name.clone(), record.rdata.clone()))
            .collect();
        assert_eq!(added, [(at("printer"), a(21))]);
        assert_eq!(
            set(&applied.zone, "nas", RecordType::A)[0].ttl.seconds(),
            300
        );
        assert_eq!(applied.zone.turned_off(), zone.turned_off());
    }

    /// An add is a record turned off by the identity of a set: a legacy TYPE18 whose name differs
    /// in case alone is the record turned off, and an HTTPS whose target differs in case alone is
    /// another record, which the add puts in. Review found the data compared as values.
    #[test]
    fn an_add_is_turned_off_by_the_identity_of_a_set() {
        let text = format!(
            "{ZONE};off host TYPE18 \\# 6 0001026E7300\n;off www2 HTTPS 1 svc.example.com.\n"
        );
        let zone = Zone::read(ZoneId::new("home-arpa").unwrap(), name("home.arpa"), &text).unwrap();
        let raw = |owner: &str, rtype: RecordType, rdata: &[u8]| {
            let mut out = Vec::new();
            at(owner).write(&mut out);
            out.extend_from_slice(&rtype.value().to_be_bytes());
            out.extend_from_slice(&IN.value().to_be_bytes());
            out.extend_from_slice(&300u32.to_be_bytes());
            out.extend_from_slice(&u16::try_from(rdata.len()).unwrap().to_be_bytes());
            out.extend_from_slice(rdata);
            out
        };
        let bytes = message(
            &[],
            &[raw("host", RecordType::new(18), b"\x00\x01\x02NS\x00")],
        );
        let update = Update::parse(&bytes).unwrap();
        let applied = zone
            .update(&update, SerialScheme::Increment, now())
            .unwrap();
        assert!(applied.change.is_empty(), "{:?}", applied.change);

        let mut https = vec![0, 1];
        name("Svc.example.com").write(&mut https);
        let bytes = message(&[], &[raw("www2", RecordType::HTTPS, &https)]);
        let update = Update::parse(&bytes).unwrap();
        let applied = zone
            .update(&update, SerialScheme::Increment, now())
            .unwrap();
        assert_eq!(set(&applied.zone, "www2", RecordType::HTTPS).len(), 1);
    }

    /// A start replays a journal that adds a record which the files now hold turned off: the add
    /// changes nothing, the record stays off, and the serial moves as the transaction says. Review
    /// found the zone stopped at the replay.
    #[test]
    fn a_restart_replays_an_add_of_a_record_turned_off_as_no_change() {
        let before = zone();
        let applied = apply(&[], &[data("printer", IN, 300, a(20))]).unwrap();
        let transaction = transaction_of(&before, &applied);
        let text = format!("{ZONE};off PRINTER 60 A 192.0.2.20\n");
        let files =
            Zone::read(ZoneId::new("home-arpa").unwrap(), name("home.arpa"), &text).unwrap();
        let replayed = files.replay(&transaction).expect("the transaction replays");
        assert!(set(&replayed, "printer", RecordType::A).is_empty());
        assert_eq!(replayed.turned_off(), files.turned_off());
        assert_eq!(replayed.soa().serial, transaction.serial_after);
    }

    /// The seeds of the fuzz target `zone_update`: the zone of these tests with two WKS records, then
    /// a NUL, the two counts, and the records of an update of each kind. The tests above hold what
    /// each kind does. Written by `TADORU_WRITE_FUZZ_SEEDS=1 cargo test -p zone seeds`.
    /// The working sets of `zone`, as an update makes them.
    fn working(zone: &Zone) -> Working {
        Working::of(
            zone.holds(),
            zone.anames.keys().cloned().collect(),
            zone.soa().serial,
        )
    }

    /// A set gives the record of a data as the zone wrote it, in its case and with its lifetime,
    /// also after an add gave the set another lifetime.
    #[test]
    fn a_set_gives_its_record_as_the_zone_wrote_it() {
        let zone = Zone::read(
            ZoneId::new("home-arpa").unwrap(),
            name("home.arpa"),
            &format!("{ZONE}NAS2 600 IN A 192.0.2.11\nnas2 600 IN A 192.0.2.12\n"),
        )
        .unwrap();
        let mut sets = working(&zone);
        let add = Record::new(at("nas2"), Class::IN, Ttl::new(60).unwrap(), a(13));
        sets.apply(&UpdateRecord::Add(add), &at("@"));
        let held = sets
            .held(&at("nas2"), RecordType::A, &crate::canonical_data(&a(11)))
            .unwrap();
        assert_eq!(held.name.wire(), b"\x04NAS2\x04home\x04arpa\x00");
        assert_eq!(held.ttl.seconds(), 600);
        assert!(
            sets.held(&at("nas2"), RecordType::A, &crate::canonical_data(&a(99)))
                .is_none()
        );
    }

    /// An add replaces a CNAME of other data and a WKS record of its address and protocol, and
    /// nothing else (RFC 2136 section 3.4.2.2).
    #[test]
    fn a_working_set_says_what_an_add_would_replace() {
        let wks = |owner: &str, protocol: u8, bitmap: u8| {
            let data = [192, 0, 2, 1, protocol, bitmap];
            let rdata = dns_proto::UnknownRdata::new(WKS, &data)
                .unwrap()
                .into_owned();
            Record::new(
                at(owner),
                Class::IN,
                Ttl::new(300).unwrap(),
                RData::Unknown(rdata),
            )
        };
        let zone = Zone::read(
            ZoneId::new("home-arpa").unwrap(),
            name("home.arpa"),
            &format!("{ZONE}svc IN TYPE11 \\# 6 C000020106 40\n"),
        )
        .unwrap();
        let sets = working(&zone);
        let cname = |target: &str| {
            Record::new(
                at("files"),
                Class::IN,
                Ttl::new(300).unwrap(),
                RData::Cname(at(target)),
            )
        };
        assert!(sets.replaces(&cname("ns")));
        assert!(!sets.replaces(&cname("nas")), "the same alias");
        assert!(sets.replaces(&wks("svc", 6, 0x80)));
        assert!(!sets.replaces(&wks("svc", 6, 0x40)), "the same record");
        assert!(!sets.replaces(&wks("svc", 17, 0x80)), "another protocol");
        let data = Record::new(at("nas"), Class::IN, Ttl::new(300).unwrap(), a(77));
        assert!(!sets.replaces(&data));
    }

    /// The lifetime of a set retimes each of its records in the change, and the serial moves for
    /// what the working sets do not hold where the caller says so.
    #[test]
    fn a_set_takes_a_lifetime_and_the_serial_moves_on_request() {
        let zone = zone();
        let mut sets = working(&zone);
        sets.set_lifetime(&at("nas"), RecordType::A, Ttl::new(60).unwrap());
        let change = sets.change();
        assert_eq!(
            change.removed,
            [Record::new(
                at("nas"),
                Class::IN,
                Ttl::new(300).unwrap(),
                a(10)
            )]
        );
        assert_eq!(
            change.added,
            [Record::new(
                at("nas"),
                Class::IN,
                Ttl::new(60).unwrap(),
                a(10)
            )]
        );
        let mut still = working(&zone);
        still.move_serial(&at("@"), SerialScheme::Increment, now(), false);
        assert!(still.change().is_empty(), "no change, no move");
        still.move_serial(&at("@"), SerialScheme::Increment, now(), true);
        let moved = still.change();
        assert_eq!(moved.removed[0].rdata, soa_of(1));
        assert_eq!(moved.added[0].rdata, soa_of(2));
    }

    #[test]
    fn seeds_for_the_zone_update_target() {
        // `old.dhcp` is a name of the DHCP server with an address and a DHCID, so a deletion of
        // it reads both types. Review found the release seed deleting a name that held nothing.
        let seed = |prerequisites: &[Vec<u8>], updates: &[Vec<u8>]| {
            let mut out = format!(
                "{ZONE}svc TYPE11 \\# 6 C000020506 01\nsvc TYPE11 \\# 6 C000020511 01\n\
                 old.dhcp A 192.0.2.9\nold.dhcp TYPE49 \\# 4 00020161\n"
            )
            .into_bytes();
            out.push(0);
            out.push(u8::try_from(prerequisites.len()).unwrap());
            out.push(u8::try_from(updates.len()).unwrap());
            for record in prerequisites.iter().chain(updates) {
                out.extend_from_slice(record);
            }
            out
        };
        let soa = soa_of(5);
        // A record of class IN and a lifetime of 300, with its data as bytes.
        let raw = |owner: &str, rtype: RecordType, rdata: &[u8]| {
            let mut out = Vec::new();
            at(owner).write(&mut out);
            out.extend_from_slice(&rtype.value().to_be_bytes());
            out.extend_from_slice(&IN.value().to_be_bytes());
            out.extend_from_slice(&300u32.to_be_bytes());
            out.extend_from_slice(&u16::try_from(rdata.len()).unwrap().to_be_bytes());
            out.extend_from_slice(rdata);
            out
        };
        let mut seeds = vec![
            (
                "dhcp-new-lease",
                seed(
                    &[bare("laptop.dhcp", RecordType::ANY, NONE)],
                    &[
                        data("laptop.dhcp", IN, 300, a(5)),
                        raw("laptop.dhcp", RecordType::DHCID, b"\x00\x02\x01abc"),
                    ],
                ),
            ),
            (
                "dhcp-release",
                seed(&[], &[bare("old.dhcp", RecordType::ANY, ANY)]),
            ),
            (
                "dhcp-renew",
                seed(
                    &[bare("nas", RecordType::A, ANY)],
                    &[bare("nas", RecordType::A, ANY), data("nas", IN, 300, a(10))],
                ),
            ),
            (
                "every-condition",
                seed(
                    &[
                        bare("nas", RecordType::ANY, ANY),
                        bare("nas", RecordType::A, ANY),
                        bare("laptop", RecordType::ANY, NONE),
                        bare("nas", RecordType::AAAA, NONE),
                        data("nas", IN, 0, a(10)),
                    ],
                    &[],
                ),
            ),
            (
                "every-change",
                seed(
                    &[],
                    &[
                        bare("nas", RecordType::ANY, ANY),
                        bare("ns2", RecordType::A, ANY),
                        data("ns", NONE, 0, a(1)),
                        data("laptop", IN, 60, a(6)),
                    ],
                ),
            ),
            (
                "alias-rules",
                seed(
                    &[],
                    &[
                        data("nas", IN, 300, RData::Cname(at("ns"))),
                        data("files", IN, 300, a(7)),
                        data("files", IN, 300, RData::Cname(at("ns2"))),
                        data("old", IN, 300, RData::Dname(name("example.org"))),
                    ],
                ),
            ),
            (
                "apex",
                seed(
                    &[],
                    &[
                        bare("@", RecordType::ANY, ANY),
                        data("@", IN, 300, soa),
                        data("@", NONE, 0, RData::Ns(at("ns"))),
                        data("@", NONE, 0, RData::Ns(at("ns2"))),
                    ],
                ),
            ),
            (
                "broken",
                seed(
                    &[],
                    &[data("www", IN, 300, a(6)), data("x.old", IN, 300, a(6))],
                ),
            ),
            (
                "wks",
                seed(&[], &[raw("svc", WKS, &[192, 0, 2, 5, 6, 0x80])]),
            ),
            ("case", seed(&[], &[data("NAS", IN, 300, a(10))])),
            (
                "cname-deleted-again",
                seed(
                    &[],
                    &[
                        data("x", IN, 300, RData::Cname(at("nas"))),
                        bare("x", RecordType::CNAME, ANY),
                        data("x", IN, 300, a(12)),
                    ],
                ),
            ),
            (
                "cname-deleted-by-record",
                seed(
                    &[],
                    &[
                        data("x", IN, 300, RData::Cname(at("nas"))),
                        data("x", NONE, 0, RData::Cname(at("nas"))),
                        data("x", IN, 300, a(12)),
                    ],
                ),
            ),
            ("new-lifetime", seed(&[], &[data("nas", IN, 60, a(10))])),
            (
                "dhcp-new-address",
                seed(
                    &[],
                    &[bare("nas", RecordType::A, ANY), data("nas", IN, 300, a(12))],
                ),
            ),
            (
                "two-soas",
                seed(
                    &[],
                    &[
                        data("@", IN, 300, soa_of(1_073_741_825)),
                        data("@", IN, 300, soa_of(2_147_483_650)),
                    ],
                ),
            ),
            (
                "cut-and-glue",
                seed(
                    &[
                        bare("lab", RecordType::NS, ANY),
                        bare("ns.lab", RecordType::A, ANY),
                    ],
                    &[
                        data("ns.lab", IN, 300, a(54)),
                        data("lab", IN, 300, RData::Ns(at("ns2.lab"))),
                    ],
                ),
            ),
            // Adds of records turned off, which change nothing, beside an add of other data.
            ("add-turned-off", {
                let mut bytes = seed(
                    &[],
                    &[
                        data("PRINTER", IN, 60, a(20)),
                        data("printer", IN, 300, a(21)),
                        data("nas", IN, 300, a(11)),
                    ],
                );
                let end = bytes.iter().position(|byte| *byte == 0).unwrap();
                let off = b";off printer A 192.0.2.20\n;off nas A 192.0.2.11\n";
                bytes.splice(end..end, off.iter().copied());
                bytes
            }),
        ];
        // The seeds of the aging branch (A3a4): timed records of a DHCP client and of TXT records,
        // and a line `;aging` with the reading, the hours of the no-refresh interval and the time.
        let aged = |reading: &str, prerequisites: &[Vec<u8>], updates: &[Vec<u8>]| {
            let mut bytes = seed(prerequisites, updates);
            let end = bytes.iter().position(|byte| *byte == 0).unwrap();
            let lines = format!(
                "h.dhcp A 192.0.2.30 ;refreshed=2026-10-01T00:00:00Z\n\
                 h.dhcp TYPE49 \\# 4 00020161 ;refreshed=2026-10-01T00:00:00Z\n\
                 f.dhcp A 192.0.2.31\n\
                 f.dhcp TYPE49 \\# 4 00020162 ;refreshed=2026-10-01T00:00:00Z\n\
                 t.dhcp TXT \"a\" ;refreshed=2026-10-01T00:00:00Z\n\
                 t.dhcp TXT \"b\" ;refreshed=2026-10-02T12:00:00Z\n\
                 g.dhcp A 192.0.2.32 ;refreshed=2026-10-01T00:00:00Z\n\
                 g.dhcp A 192.0.2.33 ;refreshed=2026-10-02T12:00:00Z\n\
                 g.dhcp TYPE49 \\# 4 00020163 ;refreshed=2026-10-01T00:00:00Z\n\
                 p.dhcp PTR pc ;refreshed=2026-10-01T00:00:00Z\n\
                 p.dhcp TYPE49 \\# 4 00020164 ;refreshed=2026-10-01T00:00:00Z\n\
                 ;aging {reading}\n"
            );
            bytes.splice(end..end, lines.bytes());
            bytes
        };
        let renew = (
            vec![bare("h.dhcp", RecordType::DHCID, ANY)],
            vec![
                bare("h.dhcp", RecordType::A, ANY),
                data("h.dhcp", IN, 300, a(30)),
            ],
        );
        let txt = |text: &'static [u8]| RData::Txt(dns_proto::TxtData::new(text).unwrap());
        let new_and_longer = vec![
            data("new.dhcp", IN, 300, a(40)),
            data("h.dhcp", IN, 600, a(30)),
        ];
        let aaaa = RData::Aaaa(std::net::Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 30));
        let past = "R 24 1790985600";
        seeds.extend([
            ("aged-renew", aged(past, &renew.0, &renew.1)),
            ("aged-inside", aged("R 24 1790830800", &renew.0, &renew.1)),
            ("aged-held", aged("H 24 1790985600", &[], &new_and_longer)),
            ("aged-unavailable", aged("U 24 0", &[], &new_and_longer)),
            (
                "aged-new-member",
                aged(past, &[], &[data("h.dhcp", IN, 300, aaaa)]),
            ),
            (
                "aged-static-trigger",
                aged(past, &[], &[data("f.dhcp", IN, 300, a(31))]),
            ),
            (
                "aged-txt",
                aged(
                    past,
                    &[],
                    &[
                        data("t.dhcp", IN, 300, txt(b"\x01a")),
                        data("t.dhcp", IN, 300, txt(b"\x01b")),
                    ],
                ),
            ),
            (
                "aged-delete-after",
                aged(
                    past,
                    &[],
                    &[
                        data("h.dhcp", IN, 300, a(30)),
                        data("h.dhcp", NONE, 0, a(30)),
                    ],
                ),
            ),
            (
                "aged-case",
                aged(past, &[], &[data("H.DHCP", IN, 300, a(30))]),
            ),
            (
                "aged-ptr",
                aged(past, &[], &[data("p.dhcp", IN, 300, RData::Ptr(at("pc")))]),
            ),
            (
                "aged-snapshot",
                aged(
                    past,
                    &[],
                    &[
                        bare("g.dhcp", RecordType::A, ANY),
                        data("g.dhcp", IN, 300, a(32)),
                    ],
                ),
            ),
        ]);
        // The zone with `record_expiry`, its NS `ns` with an expiry time, so the deletion of `ns2`
        // is the deletion of the last NS of the apex without one (ADR-334 point 5).
        let timed = |updates: &[Vec<u8>]| {
            let text = ZONE.replacen(
                "@        NS    ns\n",
                ";record_expiry\n@        NS    ns ;expires=2027-01-15T08:00:00Z\n",
                1,
            );
            let mut out = text.into_bytes();
            out.extend_from_slice(&[0, 0, u8::try_from(updates.len()).unwrap()]);
            for record in updates {
                out.extend_from_slice(record);
            }
            out
        };
        seeds.extend([
            (
                "expiry-last-untimed-ns",
                timed(&[data("@", NONE, 0, RData::Ns(at("ns2")))]),
            ),
            (
                "expiry-add-then-delete-ns",
                timed(&[
                    data("@", IN, 300, RData::Ns(at("ns3"))),
                    data("@", NONE, 0, RData::Ns(at("ns2"))),
                ]),
            ),
            (
                "expiry-delete-timed-ns",
                timed(&[data("@", NONE, 0, RData::Ns(at("ns")))]),
            ),
        ]);
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("fuzz/seeds/zone_update");
        for (label, bytes) in seeds {
            if std::env::var_os("TADORU_WRITE_FUZZ_SEEDS").is_some() {
                std::fs::create_dir_all(&dir).unwrap();
                std::fs::write(dir.join(label), &bytes).unwrap();
            }
            assert_eq!(
                std::fs::read(dir.join(label)).unwrap(),
                bytes,
                "{label} is stale: TADORU_WRITE_FUZZ_SEEDS=1 cargo test -p zone seeds"
            );
        }
    }

    /// The cover rules of a policy (`Zone::allows`), on the zone of these tests.
    mod cover {
        use super::*;
        use crate::{NamePattern, UpdatePolicy, UpdateRule, UpdateTypes};
        use dns_proto::{Dhcid, IpNet};

        fn rule(from: &str, names: &[&str], types: Option<&[RecordType]>, udp: bool) -> UpdateRule {
            let types = match types {
                None => UpdateTypes::Every,
                Some(types) => UpdateTypes::Only(types.to_vec()),
            };
            let names = names
                .iter()
                .map(|text| NamePattern::parse(text).unwrap())
                .collect();
            UpdateRule::new(vec![IpNet::parse(from).unwrap()], names, types, udp).unwrap()
        }

        /// The zone with the policy of the example in the design: the DHCP server at
        /// `192.168.1.2` over UDP, and the printer network for the A record of the printer.
        fn example() -> Zone {
            let dhcp = [
                RecordType::A,
                RecordType::AAAA,
                RecordType::TXT,
                RecordType::DHCID,
            ];
            zone().with_policy(UpdatePolicy::new(vec![
                rule("192.168.1.2", &["*.dhcp.home.arpa"], Some(&dhcp), true),
                rule(
                    "192.168.1.0/24",
                    &["printer.home.arpa"],
                    Some(&[RecordType::A]),
                    false,
                ),
            ]))
        }

        fn one(rules: Vec<UpdateRule>) -> Zone {
            zone().with_policy(UpdatePolicy::new(rules))
        }

        fn allows(
            zone: &Zone,
            prerequisites: &[Vec<u8>],
            updates: &[Vec<u8>],
            sender: &str,
            udp: bool,
        ) -> bool {
            let bytes = message(prerequisites, updates);
            let update = Update::parse(&bytes).unwrap();
            zone.allows(&update, sender.parse().unwrap(), udp)
        }

        fn dhcid() -> RData<'static> {
            RData::Dhcid(Dhcid::new(vec![0, 1, 1, 2, 3, 4]))
        }

        /// The standard add of a DHCP server (RFC 4703 section 5.3.1): "name not in use", then
        /// the address and the DHCID, over UDP, under the first rule of the example.
        #[test]
        fn the_dhcp_add_passes_the_example_over_udp() {
            let zone = example();
            let condition = [bare("laptop.dhcp", RecordType::ANY, NONE)];
            let adds = [
                data("laptop.dhcp", IN, 300, a(5)),
                data("laptop.dhcp", IN, 300, dhcid()),
            ];
            assert!(allows(&zone, &condition, &adds, "192.168.1.2", true));
            assert!(
                allows(&zone, &condition, &adds, "::ffff:192.168.1.2", true),
                "a mapped sender is its IPv4 address"
            );
            assert!(!allows(&zone, &condition, &adds, "192.168.1.3", true));
            let six = one(vec![rule(
                "2001:db8::/32",
                &["*.dhcp.home.arpa"],
                None,
                true,
            )]);
            assert!(allows(&six, &condition, &adds, "2001:db8::5", true));
            assert!(
                !allows(&six, &condition, &adds, "192.168.1.2", true),
                "the other family"
            );
            assert!(
                !allows(&zone, &condition, &adds, "192.168.1.3", false),
                "printer names only"
            );
        }

        /// A zone without a policy takes nothing, and a sender outside every rule nothing, an
        /// update of no record included.
        #[test]
        fn no_policy_and_no_rule_allow_nothing() {
            let add = [data("laptop.dhcp", IN, 300, a(5))];
            assert!(!allows(&zone(), &[], &add, "192.168.1.2", false));
            assert!(!allows(&zone(), &[], &[], "192.168.1.2", false));
            let zone = example();
            assert!(!allows(&zone, &[], &[], "10.0.0.1", false));
            assert!(allows(&zone, &[], &[], "192.168.1.2", false));
        }

        /// A rule without `udp` takes an update over TCP and not over UDP.
        #[test]
        fn udp_needs_a_rule_that_takes_it() {
            let zone = example();
            let add = [data("printer", IN, 300, a(7))];
            assert!(allows(&zone, &[], &add, "192.168.1.7", false));
            assert!(!allows(&zone, &[], &add, "192.168.1.7", true));
        }

        /// An update record is held to the names and the types of a rule, and a condition to
        /// the names alone.
        #[test]
        fn a_record_is_held_to_names_and_types_and_a_condition_to_names() {
            let zone = example();
            let sender = "192.168.1.7";
            assert!(!allows(
                &zone,
                &[],
                &[
                    data("printer", IN, 300, a(7)),
                    data("scanner", IN, 300, a(8))
                ],
                sender,
                false
            ));
            assert!(!allows(
                &zone,
                &[],
                &[data("printer", IN, 300, dhcid())],
                sender,
                false
            ));
            assert!(!allows(
                &zone,
                &[],
                &[bare("printer", RecordType::TXT, ANY)],
                sender,
                false
            ));
            assert!(allows(
                &zone,
                &[],
                &[bare("printer", RecordType::A, ANY)],
                sender,
                false
            ));
            assert!(allows(
                &zone,
                &[],
                &[data("printer", NONE, 0, a(7))],
                sender,
                false
            ));
            let add = [data("printer", IN, 300, a(7))];
            assert!(allows(
                &zone,
                &[bare("printer", RecordType::MX, ANY)],
                &add,
                sender,
                false
            ));
            assert!(!allows(
                &zone,
                &[bare("nas", RecordType::ANY, ANY)],
                &add,
                sender,
                false
            ));
        }

        /// Each record needs a rule of its own sender, and two rules can cover two records of one
        /// update. Over UDP the printer rule drops out, and its record with it.
        #[test]
        fn each_record_takes_any_rule_of_the_sender() {
            let zone = example();
            let both = [
                data("laptop.dhcp", IN, 300, a(5)),
                data("printer", IN, 300, a(7)),
            ];
            assert!(allows(&zone, &[], &both, "192.168.1.2", false));
            assert!(!allows(&zone, &[], &both, "192.168.1.2", true));
            assert!(!allows(&zone, &[], &both, "192.168.1.7", false));
        }

        /// A deletion of every set at a name needs a rule of that name, and a rule of that name
        /// must cover each type that the name holds: `nas` holds A and TXT, `lab` is a cut with
        /// its NS set, and `ns.lab` is glue.
        #[test]
        fn a_delete_of_a_name_needs_every_type_it_holds() {
            let sender = "192.168.1.2";
            let delete = |owner: &str| [bare(owner, RecordType::ANY, ANY)];
            let only = |types: &[RecordType]| {
                one(vec![rule(sender, &["*.home.arpa"], Some(types), false)])
            };
            assert!(!allows(
                &only(&[RecordType::A]),
                &[],
                &delete("nas"),
                sender,
                false
            ));
            assert!(allows(
                &only(&[RecordType::A, RecordType::TXT]),
                &[],
                &delete("nas"),
                sender,
                false
            ));
            assert!(!allows(
                &only(&[RecordType::A]),
                &[],
                &delete("lab"),
                sender,
                false
            ));
            assert!(allows(
                &only(&[RecordType::NS]),
                &[],
                &delete("lab"),
                sender,
                false
            ));
            assert!(
                allows(
                    &only(&[RecordType::A]),
                    &[],
                    &delete("laptop"),
                    sender,
                    false
                ),
                "a name with nothing"
            );
            let split = one(vec![
                rule(sender, &["nas.home.arpa"], Some(&[RecordType::A]), false),
                rule(sender, &["nas.home.arpa"], Some(&[RecordType::TXT]), false),
            ]);
            assert!(
                allows(&split, &[], &delete("nas"), sender, false),
                "two rules cover what two deletions of a set would"
            );
            let elsewhere = one(vec![rule(sender, &["nas.home.arpa"], None, false)]);
            assert!(
                !allows(&elsewhere, &[], &delete("laptop"), sender, false),
                "a name with nothing still needs a rule"
            );
            assert!(
                allows(
                    &only(&[RecordType::A]),
                    &[],
                    &delete("ns.lab"),
                    sender,
                    false
                ),
                "the glue at a name"
            );
            assert!(!allows(
                &only(&[RecordType::TXT]),
                &[],
                &delete("ns.lab"),
                sender,
                false
            ));
            let signed = Zone::read(
                ZoneId::new("home-arpa").unwrap(),
                name("home.arpa"),
                &format!("{ZONE}lab DS 12345 13 2 {}\n", "ab".repeat(32)),
            )
            .unwrap()
            .with_policy(UpdatePolicy::new(vec![rule(
                sender,
                &["*.home.arpa"],
                Some(&[RecordType::NS]),
                false,
            )]));
            assert!(
                !allows(&signed, &[], &delete("lab"), sender, false),
                "the DS set at a cut"
            );
        }

        /// A rule by address never covers the SOA or the NS set at the apex, even with every
        /// type. A deletion of every set at the apex keeps both, so it needs no rule for them.
        #[test]
        fn the_apex_soa_and_ns_are_never_covered() {
            let sender = "192.168.1.2";
            let every = one(vec![rule(
                sender,
                &["home.arpa", "*.home.arpa"],
                None,
                false,
            )]);
            let apex_ns = [data("@", IN, 300, RData::Ns(at("ns3")))];
            assert!(!allows(&every, &[], &apex_ns, sender, false));
            assert!(!allows(
                &every,
                &[],
                &[bare("@", RecordType::NS, ANY)],
                sender,
                false
            ));
            assert!(!allows(
                &every,
                &[],
                &[data("@", IN, 300, soa_of(9))],
                sender,
                false
            ));
            assert!(!allows(
                &every,
                &[],
                &[bare("@", RecordType::SOA, ANY)],
                sender,
                false
            ));
            assert!(allows(
                &every,
                &[],
                &[data("@", IN, 300, a(9))],
                sender,
                false
            ));
            assert!(
                allows(
                    &every,
                    &[],
                    &[data("lab", IN, 300, RData::Ns(at("ns3")))],
                    sender,
                    false
                ),
                "an NS set below the apex"
            );
            let apex_a = one(vec![rule(
                sender,
                &["home.arpa"],
                Some(&[RecordType::A]),
                false,
            )]);
            assert!(allows(
                &apex_a,
                &[],
                &[bare("@", RecordType::ANY, ANY)],
                sender,
                false
            ));
        }
    }
}
