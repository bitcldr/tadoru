//! A dynamic update applied to a zone: the prerequisites of RFC 2136 section 3.2, the changes of
//! section 3.4, and the rules of this server.
//!
//! Pure: [`Zone::update`] takes a zone and an update and gives the zone after it and the change for
//! the journal, or the reason it does not apply. Nothing here writes, waits or reads a policy. A
//! failed update gives no zone at all, so a caller cannot serve half of one.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::time::SystemTime;

use dns_proto::Serial;
use dns_proto::{
    Class, Name, Prerequisite, RData, Rcode, Record, RecordType, Ttl, Update, UpdateRecord,
};

use crate::expire::{GroupKey, group_of};
use crate::export::TIME_SLACK;
use crate::journal::Noted;
use crate::notes::NotesAfter;
use crate::{
    Aging, AgingNow, Aname, Found, Origin, RecordKey, Refreshed, Sender, SerialScheme,
    UpdatePolicy, Zone, ZoneError, ZoneWarning, key_of, record_key,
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
/// off, each an `;off` line, counted the same way. A record in
/// `removed` and in `off_added` is turned off, and one in `off_removed` and in `added` is turned
/// on. An update never turns a record off or on, so both lists of its change are empty.
///
/// [`Change::times`] holds the time of each added record that carries one, as the record is
/// written in `added`, one per record in canonical DNS order ([`Times`]). Outside this
/// crate [`Change::with_times`] is the one way to set them, and it refuses a time for a record that
/// the change does not add, and a time on the SOA. A record that the change removes and adds again
/// with the same identity, at a new lifetime or in another case of its owner or of a name in its
/// data, keeps the time it had ([`Change::carry_times`]). An update of a zone with aging through
/// [`Zone::update_aged`] gives each record that it adds new the time of the clock of aging.
/// `journal::Transaction::change` writes each time on its `Addition::New`, and refuses a time that
/// it would drop.
///
/// [`Change::notes`] holds the notes that the change gives records, each the whole notes of its
/// record after the change, or none for a clear, as a frame states them. A record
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
    /// found a writer outside the checks setting it.
    pub(crate) times: Times,
    /// Set through [`Change::with_notes`], as the times are.
    pub(crate) notes: Vec<Noted>,
}

/// The times that a change gives the records that it adds as new: one time per record, by its
/// [`RecordKey`], in canonical DNS order, the order of [`Zone::times`]. Built by [`Times::new`],
/// which refuses a record twice, so the order of a list never decides which time a frame writes.
/// Review found two entries of one record writing whichever came last.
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
    /// too). Review found its frame refused by the replay.
    #[error("a zone that this server makes itself takes no change of times")]
    BuiltIn,
    /// A record of another class than IN: every zone of this server is of class IN, and the replay
    /// refuses a frame with such a record. Review found it let through.
    #[error("{name} {rtype} is not of class IN, so its time does not change")]
    Class {
        name: Name<'static>,
        rtype: RecordType,
    },
    /// The zone does not serve the record as written: its owner in its case, its type, its data and
    /// its lifetime. A time change is an add of a record that the zone serves.
    #[error("the zone does not serve {name} {rtype} as written, so its time does not change")]
    NotServed {
        name: Name<'static>,
        rtype: RecordType,
    },
    /// The SOA never ages.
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
    /// The list gives a time to the SOA, which never ages. The replay refuses such a frame
    /// (`ReplayError::TimedSoa`). Review found it let through.
    #[error("the SOA never ages, so it takes no time")]
    Soa,
}

impl Change {
    /// This change with `times` as its times, each of a record that it adds as written in `added`,
    /// and none on the SOA. A time for a record that the change does not add would go unwritten.
    ///
    /// A time on a record that the change turns on is taken: the change of a checkpoint carries
    /// one, for rule 9 of the document. No frame carries it, because a turn on has no time, so
    /// `journal::Transaction::change` refuses such a change. This check does not see the records
    /// that a zone holds off, which the replay refuses a time on: a writer that builds a change
    /// against a zone checks that itself.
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
    /// by its identity, or none for a clear. Refused as the replay refuses them:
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
    /// in the data. A turn on gives no time, and neither does an add of a record that the change
    /// does not also remove. Review found a replacement that lost its time.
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

    /// Whether this change changes the times of records of `zone` and nothing else: it removes
    /// nothing, turns nothing off or on, and adds only records of class IN that the zone serves as
    /// written, none of them the SOA. Each add is then a set or a clear of a time. Review found
    /// another class read as one.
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
    /// `Zone::difference` with `Owners::Of` of these owners is exact for the change.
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
    /// bound is judged as the replay judges, the removals first:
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
    /// the zone after keeps where it holds the record. The comment of the SOA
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
        // Each record changes its time once in a change, as the replay holds.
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
        // joins counted. `None` where they pass the bound, as for a mark.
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
/// update breaks a rule. It carries what `ZoneError` does not: the response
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
    /// An add of a type that a signer makes, or a deletion of one in a signed zone.
    #[error(
        "{rtype} records come from signing a zone, and an update cannot add or delete one at {name}"
    )]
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
    /// time change only with a time. A `Change` that misses an edit of an owner would still replay;
    /// the working sets of an update edit an owner only through `Working::owner_mut`, which keeps
    /// that from happening, and the tests and the fuzz target `zone_update` hold it.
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
    /// records of the apex have one, so no sweep takes the last name server.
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
    /// ANAME counts as a record of its owner. In a signed zone they also read the served SOA and the
    /// records that the signer makes, and a deletion of such a record is refused.
    ///
    /// The changes apply in order, with the rules of RFC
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
    /// In a signed zone the clients know the served serial alone, so an SOA has to be ahead of that
    /// one. Its other fields go into the zone, whose serial moves by `scheme` as for each other
    /// change, and [`Zone::asked_serial`] gives the serial that it asks for.
    ///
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

    /// [`Zone::update`] of the client `sender`, with `reading`, the
    /// clock of aging read once for this update. In a zone whose policy has `[update.aging]`, each
    /// record that the update adds new, and that the zone before did not serve by its identity,
    /// takes the time of `reading`: the time of [`AgingNow::Running`] or [`AgingNow::Held`], and
    /// none for [`AgingNow::Unavailable`], where the record stays static and the update still
    /// applies.
    ///
    /// A refresh is the group of a record that the update adds and still serves after it, a repeat
    /// add, a delete and an add, or a new member: the A, AAAA, PTR and DHCID records of its name,
    /// or the record alone for another type. Where the reading runs, and the newest time of the
    /// timed members of the group, after the removals and before the adds, is out of the
    /// no-refresh interval, or the group has no timed member, each timed member of the group that a
    /// rule of the sender covers at that name, by its type, moves to the reading. Where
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
        sender: &Sender,
    ) -> Result<Applied, UpdateError> {
        let client = Client {
            reading,
            sender: sender.clone(),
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

    /// The serial that `update` asks a signed zone to serve next: that of its last SOA at the apex that
    /// [`Zone::update`] takes. The source moves by its own scheme, so the zone after the update does not
    /// say it. `None` where the update asks for none, or the zone is not signed.
    pub fn asked_serial(&self, update: &Update<'_>) -> Option<Serial> {
        self.signed()?;
        let served = self.served_soa().serial;
        update.updates().iter().fold(None, |asked, change| {
            let UpdateRecord::Add(record) = change else {
                return asked;
            };
            match &record.rdata {
                RData::Soa(soa)
                    if record.name == self.apex
                        && soa.serial.is_ahead_of(served)
                        && soa.serial.is_ahead_of(asked.unwrap_or(served)) =>
                {
                    Some(soa.serial)
                }
                _ => asked,
            }
        })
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

    /// The times of aging of an update, on `change`, its change with the carried times: each record
    /// that it adds, that the update traced, and whose identity the zone before did not serve,
    /// takes the time of `reading`, where it gives one. The SOA never ages.
    ///
    /// A refresh is a record in the trace that the zone serves before and after the update, by its
    /// identity: a repeat add, a delete and an add, or an add at a new lifetime. A refresh, static
    /// or timed, and a new member trigger the group of the record: the A, AAAA,
    /// PTR and DHCID records of one name, or a record of another type alone. Where the clock runs
    /// and the newest time of the timed members of the group, after the removals and before the
    /// adds, is out of the no-refresh interval of `aging`, as seconds with checked arithmetic, or
    /// the group has no timed member, each timed member of the group that a rule of the sender
    /// covers at that name, by its type, over the transport of the update, moves to the reading,
    /// and no other. A time in the future and a time whose interval overflows keep the
    /// gate closed. A static record
    /// stays static. A held clock and a clock with no time move nothing. A record whose time moves
    /// and that the change does not add joins the change as the zone serves it, a time change, so
    /// an update that changes no record is a change of times alone at the serial of the zone.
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
        // add. Review found that scan quadratic under the lock of the applier.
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
            // The groups that the update triggers: each traced record that the sets still hold, a
            // refresh of a record that the zone served before, static or timed, or a new member. A
            // record that a later change of the update deleted triggers nothing. Review found a
            // static member that triggered no refresh of its group.
            let mut triggered: BTreeMap<GroupKey, &Record<'static>> = BTreeMap::new();
            for (key, traced) in &working.trace {
                if working.held(&traced.name, key.1, &key.2).is_some() {
                    triggered.entry(group_of(traced)).or_insert(traced);
                }
            }
            let mut moved: Vec<(RecordKey, Record<'static>)> = Vec::new();
            // The rules of the sender, once for the update, as `Zone::allows` takes them, and the
            // answer of each owner and type that a refresh asked.
            let rules = self.rules_of(&client.sender);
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
                // other: a refresh by one client moves no time of a set that it may not change.
                // Review found a refresh of the A that kept a DHCID of another policy alive. The
                // answer is kept by owner and type, so a group of RFC 4703 asks the rules four
                // times at the most.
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
        .with_timed_apex_ns(self.timed_apex_ns())
        .with_served(self.signed().map(|_| self.served_soa().serial));
        self.check(update.prerequisites(), &working)?;

        // Every name and every add first, before any change (section 3.4.1).
        for change in update.updates() {
            let name = match change {
                UpdateRecord::Add(record) | UpdateRecord::DeleteRecord(record) => &record.name,
                UpdateRecord::DeleteName(name) | UpdateRecord::DeleteSet { name, .. } => name,
            };
            self.inside(name)?;
            // In a zone that is not signed, a deletion of such a set finds nothing and is ignored. A
            // deletion of a whole name names no type: it takes the records of the source.
            let rtype = match change {
                UpdateRecord::Add(record) => Some(record.record_type()),
                UpdateRecord::DeleteRecord(record) if self.signed().is_some() => {
                    Some(record.record_type())
                }
                UpdateRecord::DeleteSet { rtype, .. } if self.signed().is_some() => Some(*rtype),
                _ => None,
            };
            if let Some(rtype) = rtype.filter(|rtype| crate::made_by_a_signer(*rtype)) {
                return Err(UpdateError::SignedType {
                    name: name.clone().into_owned(),
                    rtype,
                });
            }
        }
        // An add of a record that the zone holds turned off changes nothing: the operator turned
        // it off, and only turning it on brings it back.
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
        debug_assert_eq!(working.asked, self.asked_serial(update));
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
        // never one. Review found such an add read as a clear.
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
        // time goes on a record only where the frame carries it: not on a turn on.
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
    /// before, less the time of each record that the change removed or turned off.
    pub(crate) fn with_records(
        &self,
        records: Vec<Record<'static>>,
        times: HashMap<RecordKey, Refreshed>,
    ) -> Result<Zone, ZoneError> {
        self.with_records_and_off(records, self.off.clone(), times)
    }

    /// The change of times alone that gives each record of `entries` its time, or clears it for
    /// `None`, and the zone after it. The change adds each record whose time it changes, as the
    /// zone serves it, in canonical DNS order, with [`Change::times`] the times that it sets. Its
    /// frame is [`crate::journal::Transaction::change`] at the serial of the zone, which the zone
    /// keeps. The zone after is this zone with its times changed, and no record, set, name or
    /// compile of it touched: a change of times alone costs no replay of records. The replay of the
    /// frame gives the same records, times and serial. It compiles the zone again, so the case that
    /// a name keeps, where its records spell it in two cases, and the order of the glue of one
    /// owner can differ.
    ///
    /// A zone that this build serves itself is refused. Every entry is checked first, the whole
    /// list: refused where it is of another class than IN, where the zone does not serve the record
    /// as written, where it is the SOA, and where the list names a record twice by its identity.
    /// Only then does an entry that changes nothing go: the time that the record holds, or a clear
    /// of a static record. So a list that changes nothing gives the empty change, which writes no
    /// frame. Review found a duplicate that two no-ops could hide.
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
    /// time runs on its notes as they end.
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
        // backslash at the end of a file, or before a CRLF line end, is about the file too.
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
        // Only the times of records that the zone after serves, as a guard: a time of a record that
        // left the zone would otherwise come back with a record of its identity. Review found no
        // such guard.
        zone.keep_times(times);
        // The notes follow the identity of their record: a new lifetime, a turn off, a turn on,
        // and a removal and an add of one record in one change keep them, and a record that
        // leaves the zone loses them. The comment of the SOA follows the SOA to its new serial.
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
        zone.carry_signed(self);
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
                    if !self.serves_set(name, *rtype, working) {
                        return Err(UpdateError::NxRrset {
                            name: owned(name),
                            rtype: *rtype,
                        });
                    }
                }
                Prerequisite::Absent { name, rtype } => {
                    self.inside(name)?;
                    if self.serves_set(name, *rtype, working) {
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
            let mut have = match self.generated(&name, rtype, working) {
                Some(records) => records.iter().map(data_of).collect(),
                None => working.data(&name, rtype),
            };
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

    /// Whether the zone, as it is served, holds a set of `rtype` at `name`.
    fn serves_set(&self, name: &Name<'_>, rtype: RecordType, working: &Working) -> bool {
        self.generated(name, rtype, working).is_some() || working.has(name, rtype)
    }

    /// The set of `rtype` at `name` that a signed zone holds in place of a set of its source: the SOA
    /// with the served serial, and the sets that the signer makes. A name that only an NSEC3 record
    /// owns has none (RFC 5155 section 7.2.8).
    ///
    /// A condition reads the zone and not the answer to a query (RFC 2136 section 3.2). So the owner of
    /// a zone cut shows its NSEC set and its signatures, which are records of this zone (RFC 4035
    /// section 2.3), as it shows its NS set. A query gets a referral there. ANY names no set, though a
    /// query for it has an answer.
    fn generated(
        &self,
        name: &Name<'_>,
        rtype: RecordType,
        working: &Working,
    ) -> Option<&[Record<'static>]> {
        let served = matches!(
            rtype,
            RecordType::SOA
                | RecordType::DNSKEY
                | RecordType::NSEC3PARAM
                | RecordType::NSEC
                | RecordType::RRSIG
        );
        if !served || !working.owns(name) {
            return None;
        }
        match self.served_generated(name, &key_of(name), rtype)? {
            Found::Data(records) => Some(records),
            _ => None,
        }
    }

    /// Whether `name` owns a record: one of the zone's, or an ANAME (section 2.4.4). A name that
    /// exists because a name below it does owns none, and one that only an NSEC3 record owns is not
    /// in use.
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
    serial: Serial,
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
    /// trace that aging reads. A repeat add is a refresh. An add that a rule of
    /// [`Working::add`] ignores is not here, nor one that the update decides is held off before it
    /// reaches the add, nor a SOA, which never ages.
    trace: HashMap<RecordKey, Record<'static>>,
    /// The canonical data of each NS record of the apex that the zone before serves with an expiry
    /// time. The notes follow the identity of a record, so a delete and an add of one of them in
    /// an update keeps its time, and the set does not move while the update runs. Empty for the
    /// working sets of a record change, whose planner owns the rule.
    timed_apex_ns: HashSet<Vec<u8>>,
    /// The serial that the clients of a signed zone get, which an SOA of theirs has to be ahead of.
    /// `None` in a zone that is not signed, whose clients get [`Self::serial`].
    served: Option<Serial>,
    /// The serial of the last SOA that was taken, in a signed zone. It asks for the serial of the next
    /// version alone: the source keeps its own count.
    asked: Option<Serial>,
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
        serial: Serial,
    ) -> Self {
        Self {
            owners: sets_of(records),
            anames,
            serial,
            before: BTreeMap::new(),
            trace: HashMap::new(),
            timed_apex_ns: HashSet::new(),
            served: None,
            asked: None,
        }
    }

    /// These working sets, with `served` as the serial that the clients of a signed zone get.
    fn with_served(mut self, served: Option<Serial>) -> Self {
        self.served = served;
        self
    }

    /// These working sets, with `timed` as the canonical data of each NS record of the apex that
    /// has an expiry time, which a deletion of the last one without keeps.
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
    /// in a zone whose other NS records of the apex have one. A zone with no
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

    /// Move the serial of the SOA at `apex` by `scheme` at `now`, where the changes changed the
    /// zone, or `moved` says that something else did, and left the serial where it was (RFC 2136
    /// section 3.6). A change that set a serial of its own keeps it. A record change moves the
    /// serial for a change of the records turned off alone, which the working sets do not hold.
    pub(crate) fn move_serial(
        &mut self,
        apex: &Name<'static>,
        scheme: SerialScheme,
        now: SystemTime,
        moved: bool,
    ) {
        // An SOA that asks for a serial and changes no other field is a change too.
        if !moved && self.asked.is_none() && !self.changed() {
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
    fn add(&mut self, mut record: Record<'static>, apex: &Name<'static>) -> Option<Ignored> {
        let name = record.name.clone();
        let rtype = record.record_type();
        if rtype == RecordType::SOA {
            // At the apex, and only with a larger serial by the arithmetic of RFC 1982.
            let held = self
                .get(&name, RecordType::SOA)
                .and_then(|set| set.records().next());
            let old = match held.map(|held| &held.rdata) {
                Some(RData::Soa(old)) if name == *apex => old.serial,
                _ => return Some(Ignored::Soa),
            };
            let RData::Soa(new) = &mut record.rdata else {
                return Some(Ignored::Soa);
            };
            let start = self.served.unwrap_or(self.serial);
            let last = match self.served {
                Some(served) => self.asked.unwrap_or(served),
                None => old,
            };
            if new.serial.is_ahead_of(last) && new.serial.is_ahead_of(start) {
                if self.served.is_some() {
                    self.asked = Some(new.serial);
                    new.serial = self.serial;
                }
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
    /// 2136 section 3.4.2.2). A record change never lets one go so.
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
    /// The time of each record that has one, by its [`RecordKey`]. A removal drops the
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
        // A record that leaves its set loses its time.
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
    /// cannot write, and the setter cannot fail.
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
    pub(crate) fn serial_at(&self, apex: &Name<'_>) -> Option<Serial> {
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

/// The client of an aged update: the reading of the clock of aging, and the sender whose rules a
/// refresh of a group is held to.
#[derive(Debug, Clone)]
struct Client {
    reading: AgingNow,
    sender: Sender,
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
mod tests;
