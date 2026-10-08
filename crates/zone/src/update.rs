//! A dynamic update applied to a zone: the prerequisites of RFC 2136 section 3.2, the changes of
//! section 3.4, and the rules of this server (`09-authoritative-zones/05-dynamic-updates.md`).
//!
//! Pure: [`Zone::update`] takes a zone and an update and gives the zone after it and the change for
//! the journal, or the reason it does not apply. Nothing here writes, waits or reads a policy. A
//! failed update gives no zone at all, so a caller cannot serve half of one.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::time::SystemTime;

use dns_proto::{
    Class, Name, Prerequisite, RData, Rcode, Record, RecordType, Ttl, Update, UpdateRecord,
};

use crate::serial::is_ahead;
use crate::{Aname, Origin, SerialScheme, Zone, ZoneError, ZoneWarning, key_of};

/// WKS, which `dns-proto` names by number alone. An add of it replaces the record of the same
/// address and protocol (RFC 2136 section 3.4.2.2).
const WKS: RecordType = RecordType::new(11);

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
/// that an update deletes and adds again the same is no change, and a new lifetime is a removal and
/// an add. An add of a record that the set still holds keeps the zone's record, so an add that
/// differs from it in the case of a name alone is no change. A deletion and an add in another case
/// is a change, and the zone takes the case of the add. A change that moves the serial carries the
/// SOA before in `removed` and the SOA after in `added`.
///
/// Both lists are in a fixed order: `removed` in the order of the zone, owner by owner, and `added`
/// in the order of the zone after the update.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Change {
    pub removed: Vec<Record<'static>>,
    pub added: Vec<Record<'static>>,
}

impl Change {
    /// Whether the update changed nothing.
    pub fn is_empty(&self) -> bool {
        self.removed.is_empty() && self.added.is_empty()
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
}

impl UpdateError {
    /// The response code of the answer (RFC 2136 section 2.2). Another zone, a built-in zone, too
    /// many records, a type that a signer makes and a zone that breaks a rule are REFUSED, the code of
    /// this server's own rules.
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
            | Self::Broken(_) => Rcode::REFUSED,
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
    /// added again in another order is no change, though the zone after holds the new order.
    pub fn update(
        &self,
        update: &Update<'_>,
        scheme: SerialScheme,
        now: SystemTime,
    ) -> Result<Applied, UpdateError> {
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
        );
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
        for change in update.updates() {
            working.apply(change, &self.apex);
        }
        working.move_serial(&self.apex, scheme, now);

        let change = working.change();
        let after = working.into_records();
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
        let mut zone = Self::compile(self.id.clone(), self.apex.clone(), after, anames)
            .map_err(UpdateError::Broken)?;
        // A warning about the files of the zone stays: the update changes records, not files.
        // `compile` makes the warnings about records again. Review found the others dropped.
        let about_files = self
            .warnings
            .iter()
            .filter(|warning| matches!(warning, ZoneWarning::Unread { .. }))
            .cloned();
        zone.warnings.extend(about_files);
        zone.check_targets().map_err(UpdateError::Broken)?;
        zone.policy = self.policy.clone();
        Ok(Applied { zone, change })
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
struct Working {
    owners: BTreeMap<Vec<u8>, BTreeMap<u16, Set>>,
    /// The keys of the names that hold an ANAME, which an update cannot change. An ANAME is data
    /// of its owner, so a CNAME added there is a CNAME beside other data.
    anames: HashSet<Vec<u8>>,
    /// The serial of the zone before the update. A SOA add must be ahead of it as well as of the SOA
    /// it replaces, or two adds in one update carry the serial past half the space and behind where
    /// it started (RFC 1982 section 3.2). Review found it.
    serial: u32,
    /// The records of each owner that a change named, as they were before its first change. The
    /// change for the journal compares these owners alone. Review found the whole zone written out
    /// four times for one add.
    before: BTreeMap<Vec<u8>, Vec<Record<'static>>>,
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
    /// data, which stays as the zone wrote it. The group is taken once, so the work is the size of
    /// the group. Review found each removal scanning the group again, which 99,000 records of one
    /// address made billions of steps.
    fn remove_same_service(&mut self, record: &Record<'_>) {
        let Some(head) = wks_head(record) else {
            return;
        };
        let Some(mut same) = self.heads.remove(&head) else {
            return;
        };
        let own = data_of(record);
        let kept = same.take(&own);
        for data in same {
            if let Some(at) = self.index.remove(&data) {
                self.records[at] = None;
            }
        }
        if let Some(own) = kept {
            self.heads.insert(head, HashSet::from([own]));
        }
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
    /// The working sets of `records`. The records of one owner and type keep the order they come in,
    /// which is the order of the set in the zone: [`Zone::holds`] gives each set from one list.
    fn of<'z>(
        records: impl Iterator<Item = &'z Record<'static>>,
        anames: HashSet<Vec<u8>>,
        serial: u32,
    ) -> Self {
        let mut owners: BTreeMap<Vec<u8>, BTreeMap<u16, Set>> = BTreeMap::new();
        for record in records {
            owners
                .entry(key_of(&record.name))
                .or_default()
                .entry(record.record_type().value())
                .or_default()
                .insert(record.clone());
        }
        Self {
            owners,
            anames,
            serial,
            before: BTreeMap::new(),
        }
    }

    /// Keep the records of the owner of `name` as they are, the first time a change names it.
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
    fn change(&self) -> Change {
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

    fn set_mut(&mut self, name: &Name<'_>, rtype: RecordType) -> &mut Set {
        self.owners
            .entry(key_of(name))
            .or_default()
            .entry(rtype.value())
            .or_default()
    }

    /// One change of the update section (RFC 2136 section 3.4.2), which can be one the RFC ignores.
    fn apply(&mut self, change: &UpdateRecord<'_>, apex: &Name<'static>) {
        let name = match change {
            UpdateRecord::Add(record) | UpdateRecord::DeleteRecord(record) => &record.name,
            UpdateRecord::DeleteName(name) | UpdateRecord::DeleteSet { name, .. } => name,
        };
        self.touch(name);
        match change {
            UpdateRecord::Add(record) => self.add(record.clone().into_owned(), apex),
            UpdateRecord::DeleteName(name) => {
                let at_apex = name == apex;
                if let Some(sets) = self.owners.get_mut(&key_of(name)) {
                    // The apex keeps its SOA and its NS set (sections 3.4.2.3 and 3.4.2.4).
                    sets.retain(|rtype, _| {
                        at_apex
                            && (*rtype == RecordType::SOA.value()
                                || *rtype == RecordType::NS.value())
                    });
                }
            }
            UpdateRecord::DeleteSet { name, rtype } => {
                let kept = *rtype == RecordType::SOA || (name == apex && *rtype == RecordType::NS);
                if !kept {
                    self.set_mut(name, *rtype).clear();
                }
            }
            UpdateRecord::DeleteRecord(record) => {
                let rtype = record.record_type();
                if rtype == RecordType::SOA {
                    return;
                }
                let data = data_of(record);
                let set = self.set_mut(&record.name, rtype);
                let last_apex_ns =
                    rtype == RecordType::NS && record.name == *apex && set.index.len() <= 1;
                if !last_apex_ns {
                    set.remove(&data);
                }
            }
        }
    }

    /// Move the serial of the SOA at `apex` by `scheme` at `now`, where the changes changed the zone
    /// and left the serial where it was (RFC 2136 section 3.6). A change that set a serial of its
    /// own keeps it.
    fn move_serial(&mut self, apex: &Name<'static>, scheme: SerialScheme, now: SystemTime) {
        if !self.changed() {
            return;
        }
        self.touch(apex);
        let Some(set) = self
            .owners
            .get_mut(&key_of(apex))
            .and_then(|sets| sets.get_mut(&RecordType::SOA.value()))
        else {
            return;
        };
        let Some(mut soa) = set.current().next() else {
            return;
        };
        let RData::Soa(fields) = &mut soa.rdata else {
            return;
        };
        if fields.serial != self.serial {
            return;
        }
        fields.serial = scheme.next(self.serial, now);
        set.clear();
        set.insert(soa);
    }

    /// An add (section 3.4.2.2, and RFC 6672 section 5.2 for DNAME).
    fn add(&mut self, record: Record<'static>, apex: &Name<'static>) {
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
            }
            return;
        }
        let cname = RecordType::CNAME;
        // A CNAME and other data never share a name. A DNAME owner holds other data, so a CNAME
        // there is ignored, and a DNAME at a CNAME owner is other data at a CNAME owner. An ANAME is
        // data of its owner too. Review found a CNAME there refused rather than ignored.
        let other = self.has_other_than(&name, cname) || self.anames.contains(&key_of(&name));
        if (rtype == cname && other) || (rtype != cname && self.has(&name, cname)) {
            return;
        }
        let set = self.set_mut(&name, rtype);
        // A name holds one alias and one DNAME, so a second one replaces the first. A WKS record
        // replaces the one of the same address and protocol, its first five octets (section
        // 3.4.2.2). Review found WKS appended. An add of data that the set holds keeps the zone's
        // record, so a CNAME or a DNAME added again clears nothing.
        if rtype == cname || rtype == RecordType::DNAME {
            if !set.index.contains_key(&data_of(&record)) {
                set.clear();
            }
        } else {
            set.remove_same_service(&record);
        }
        // One lifetime per set (RFC 2181 section 5.2): the last add gives the set its own.
        set.ttl = Some(record.ttl);
        set.insert(record);
    }

    fn into_records(self) -> Vec<Record<'static>> {
        self.owners
            .into_values()
            .flat_map(BTreeMap::into_values)
            .flat_map(Set::into_records)
            .collect()
    }
}

/// The address and protocol of a WKS record, the first five octets of its data, or `None` for a
/// record of another type or of data too short to hold them.
fn wks_head(record: &Record<'_>) -> Option<Vec<u8>> {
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
    let mut bytes = Vec::new();
    if record.rdata.write_canonical(&mut bytes).is_err() {
        bytes.clear();
        record.rdata.write(&mut bytes);
    }
    bytes
}

/// The records of `before` that `after` lacks, in the order of `before`, and the records of `after`
/// that `before` lacks, in the order of `after`. Each is counted by its owner, type, data and
/// lifetime as written, and each identity is computed once. Review found the removed records read
/// out of a map, in another order on each run.
fn difference(
    before: &[Record<'static>],
    after: &[Record<'static>],
) -> (Vec<Record<'static>>, Vec<Record<'static>>) {
    let identity = |record: &Record<'_>| {
        let mut data = Vec::new();
        record.rdata.write(&mut data);
        (
            record.name.wire().to_vec(),
            record.record_type().value(),
            data,
            record.ttl.seconds(),
        )
    };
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

    /// A warning about a file that no include reads stays after an update, which changes records
    /// and not files.
    #[test]
    fn a_warning_about_the_files_outlives_an_update() {
        let mut files = Files::one(ZONE);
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

    /// The seeds of the fuzz target `zone_update`: the zone of these tests with two WKS records, then
    /// a NUL, the two counts, and the records of an update of each kind. The tests above hold what
    /// each kind does. Written by `TADORU_WRITE_FUZZ_SEEDS=1 cargo test -p zone seeds`.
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
        let seeds = [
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
        ];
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
