//! A transaction of the journal replayed onto a zone
//! (`09-authoritative-zones/05-dynamic-updates.md`).
//!
//! Pure: [`Zone::replay`] takes a zone and one transaction and gives the zone after it, or the
//! reason the transaction does not fit the zone. The journal holds the change that
//! [`Zone::update`] made, and the update builds the zone after by replaying that change, so a
//! replay of the journal gives the zone that the update served. A transaction that does not fit
//! gives no zone at all, so a caller cannot serve half of one.
//!
//! [`Zone::replay_all`] replays a whole journal and builds the zone once, at the end. Each
//! transaction is checked against the sets as it comes, at the cost of its records, and the rules
//! of a zone run on the zone at the head alone. On any refusal it replays one by one, so every
//! error is the error of [`Zone::replay`] at the same transaction.

use std::collections::{HashMap, HashSet};

use dns_proto::{Class, Name, Record, RecordType};

use crate::journal::{Addition, Kind, Removal, Transaction};
use crate::master::not_record_data;
use crate::notes::NotesAfter;
use crate::serial::is_ahead;
use crate::update::Replaying;
use crate::{Notes, Origin, RecordKey, Refreshed, Zone, ZoneError, made_by_a_signer, record_key};

/// Why a transaction of the journal does not replay onto a zone.
///
/// A detail enum beside the crate error, [`ZoneError`], which it wraps where the zone after the
/// replay breaks a rule (`06-rust-style.md`).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ReplayError {
    /// A zone that this build serves itself, which no transaction changes.
    #[error("the zone {apex} is one this server serves itself, and it takes no transaction")]
    BuiltIn { apex: Name<'static> },
    /// A stopped zone, which holds no record to replay onto ([`Zone::with_stopped`]). A replay
    /// starts from the files of a zone, so this is a guard.
    #[error("the zone {apex} is stopped, and takes no transaction: {reason}")]
    Stopped { apex: Name<'static>, reason: String },
    /// A thaw or a base. The files of the generation hold the zone at its mark, so a replay starts
    /// after it and never crosses it (`06-freeze-thaw.md`).
    #[error("transaction {sequence} is a {kind}, a base that no replay crosses")]
    Kind { sequence: u64, kind: Kind },
    /// A freeze, a thaw or a base that holds a record or a note. The reader never gives one,
    /// because the writer refuses it.
    #[error("transaction {sequence} is a {kind}, which changes no record, and it holds one")]
    MarkHoldsRecords { sequence: u64, kind: Kind },
    /// A freeze whose serial before and after are not one. The reader never gives one, because the
    /// writer refuses it.
    #[error("transaction {sequence} is a freeze that moves the serial from {before} to {after}")]
    FreezeMovesSerial {
        sequence: u64,
        before: u32,
        after: u32,
    },
    /// A freeze whose serial is not the serial of the zone.
    #[error(
        "transaction {sequence} freezes the zone at serial {transaction}, and the zone is at {zone}"
    )]
    FreezeSerial {
        sequence: u64,
        transaction: u32,
        zone: u32,
    },
    /// A SOA turned off or added off. A zone holds one SOA, and the reader refuses an `;off` line
    /// that holds one (`07-zone-types.md`).
    #[error("transaction {sequence} turns off a SOA record, and a zone holds one SOA")]
    OffSoa { sequence: u64 },
    /// A time on a record turned on, added off, or added while the zone holds it off. A record
    /// turned off has no time, and a turn on gives none (ADR-156 points 1 and 2). No writer of
    /// this build writes one.
    #[error(
        "transaction {sequence} gives a refresh time to the {rtype} record at {name}, which is \
         turned on, turned off or added off, and such a record has no time"
    )]
    TimeNotNew {
        sequence: u64,
        name: Name<'static>,
        rtype: RecordType,
    },
    /// A time past the last moment that a `;refreshed=` mark can hold, 9999-12-31T23:59:59Z, so a
    /// zone never holds a time that its file cannot keep (ADR-156 point 5).
    #[error(
        "transaction {sequence} gives the {rtype} record at {name} the refresh time {time}, past \
         the last time that a mark can hold"
    )]
    TimeRange {
        sequence: u64,
        name: Name<'static>,
        rtype: RecordType,
        time: u64,
    },
    /// A time on the SOA record, which never ages (ADR-156 point 5).
    #[error("transaction {sequence} gives the SOA record a refresh time, and the SOA never ages")]
    TimedSoa { sequence: u64 },
    /// A record of a class other than IN, which no zone of this server holds.
    #[error(
        "transaction {sequence} holds a {rtype} record at {name} in class {class}, and a zone \
         holds class IN alone"
    )]
    Class {
        sequence: u64,
        name: Name<'static>,
        rtype: RecordType,
        class: Class,
    },
    /// An added record of a type that a zone file never holds: a type that a signer makes, OPT,
    /// or a meta or reserved type.
    #[error(
        "transaction {sequence} adds a {rtype} record at {name}, a type that a zone does not hold"
    )]
    NotZoneData {
        sequence: u64,
        name: Name<'static>,
        rtype: RecordType,
    },
    /// A change whose serial after is not ahead of its serial before by RFC 1982, and that changes
    /// records: at an equal serial, a frame that removes a record, turns one on, adds one off, adds
    /// a record that is new or held off, or holds neither an add nor a note. A frame of times
    /// alone, of notes alone or of both keeps its serial (ADR-156 point 3, ADR-334 point 4).
    #[error("transaction {sequence} moves the serial from {before} to {after}, which is not ahead")]
    SerialNotAhead {
        sequence: u64,
        before: u32,
        after: u32,
    },
    /// A second note of one record in a transaction: its owner in any case, its type and its
    /// canonical data. A note states the whole notes of its record, so two notes of one record say
    /// two things (ADR-334 point 4). No writer of this build writes one.
    #[error("transaction {sequence} notes the {rtype} record at {name} twice")]
    NotedTwice {
        sequence: u64,
        name: Name<'static>,
        rtype: RecordType,
    },
    /// A note of the SOA. The zone holds the comment of its SOA apart from the notes, and no
    /// writer notes the SOA, which has no expiry time (ADR-334 point 1).
    #[error("transaction {sequence} notes the SOA record, and the SOA takes no note")]
    NotedSoa { sequence: u64 },
    /// A note of a record that the zone does not hold after the removals and the adds of the
    /// transaction, served or turned off: no record of the zone has its owner in any case, its type
    /// and its canonical data (ADR-334 point 4). No writer of this build writes one.
    #[error(
        "transaction {sequence} notes a {rtype} record at {name} that the zone does not hold \
         after it"
    )]
    NotedNotHeld {
        sequence: u64,
        name: Name<'static>,
        rtype: RecordType,
    },
    /// The zone's serial is not the one the transaction starts from.
    #[error("transaction {sequence} starts from serial {transaction}, and the zone is at {zone}")]
    SerialBefore {
        sequence: u64,
        transaction: u32,
        zone: u32,
    },
    /// A record that the transaction removes, which the zone does not hold as written: in the case
    /// of its owner, with its data and its lifetime.
    #[error(
        "transaction {sequence} removes a {rtype} record at {name} that the zone does not hold \
         as written"
    )]
    NotHeld {
        sequence: u64,
        name: Name<'static>,
        rtype: RecordType,
    },
    /// A record that the transaction turns on or deletes while off, which the zone does not hold
    /// turned off: no record of the list has its owner in any case, its type and its canonical
    /// data.
    #[error(
        "transaction {sequence} turns on or deletes a {rtype} record at {name} that the zone does \
         not hold turned off"
    )]
    NotOff {
        sequence: u64,
        name: Name<'static>,
        rtype: RecordType,
    },
    /// A record that the transaction adds, where the zone holds its identity at another lifetime or
    /// in another case of its owner, or where the same frame added, turned on or changed the time
    /// of the record already.
    /// An add of a record that the zone serves as written is a change of its time, not this.
    #[error("transaction {sequence} adds a {rtype} record at {name} that the zone already holds")]
    Held {
        sequence: u64,
        name: Name<'static>,
        rtype: RecordType,
    },
    /// The zone after the transaction is not at the serial the transaction ends at.
    #[error(
        "transaction {sequence} ends at serial {transaction}, and the zone after it is at {zone}"
    )]
    SerialAfter {
        sequence: u64,
        transaction: u32,
        zone: u32,
    },
    /// The zone after the transaction breaks a rule of a zone.
    #[error("transaction {sequence} leaves a zone that breaks a rule: {error}")]
    Broken { sequence: u64, error: ZoneError },
}

impl ReplayError {
    /// The sequence of the transaction that does not replay, or `None` for a zone that takes no
    /// transaction at all.
    pub fn sequence(&self) -> Option<u64> {
        match self {
            Self::BuiltIn { .. } | Self::Stopped { .. } => None,
            Self::Kind { sequence, .. }
            | Self::MarkHoldsRecords { sequence, .. }
            | Self::FreezeMovesSerial { sequence, .. }
            | Self::FreezeSerial { sequence, .. }
            | Self::OffSoa { sequence }
            | Self::TimeNotNew { sequence, .. }
            | Self::TimeRange { sequence, .. }
            | Self::TimedSoa { sequence }
            | Self::Class { sequence, .. }
            | Self::NotZoneData { sequence, .. }
            | Self::NotedTwice { sequence, .. }
            | Self::NotedSoa { sequence }
            | Self::NotedNotHeld { sequence, .. }
            | Self::SerialNotAhead { sequence, .. }
            | Self::SerialBefore { sequence, .. }
            | Self::NotHeld { sequence, .. }
            | Self::NotOff { sequence, .. }
            | Self::Held { sequence, .. }
            | Self::SerialAfter { sequence, .. }
            | Self::Broken { sequence, .. } => Some(*sequence),
        }
    }
}

impl Zone {
    /// The zone after `transaction`, a change that the journal holds.
    ///
    /// Every record is of class IN, and an added record is of a type that a zone file holds. The
    /// serial moves ahead by RFC 1982, from the zone's serial to the serial after. Each removed
    /// record must be in the zone as written, as [`crate::Change`] counts a record: its owner in
    /// its case, its type, its data and its lifetime. The adds are judged after the removals. An
    /// `Addition::New` of a record that the zone then serves as written changes its time (ADR-156):
    /// a time sets it, none clears it. Any other added record must be new to its set, and takes the
    /// time it carries. A change keeps its serial only where it changes times alone. A record of a
    /// set keeps its place, and an added record goes after the others. [`Zone::update`]
    /// builds the zone after the same way from its change, so the replay of the change of an
    /// update, onto the zone before it, gives the zone after it, set by set in order.
    ///
    /// A record turned off leaves the served records as a removed record does, and joins the end of
    /// the records turned off. A record deleted while off leaves that list, and one turned on leaves
    /// it and joins its set as an added record does, as the transaction writes it. Each is taken
    /// from the list by its owner in any case, its type and its canonical data, whatever its
    /// lifetime. A record added off joins the
    /// list, and the zone refuses one that it serves or holds off already. No SOA is turned off.
    /// An add of a record that is off changes nothing.
    ///
    /// The notes of the transaction apply after its removals and its adds (ADR-334 point 4). Each
    /// names a record that the zone then holds, served or off, by its identity, and states the
    /// whole notes of that record: a note with neither a comment nor an expiry time clears them.
    /// A record that no note names keeps its notes where the zone after still holds its identity,
    /// and loses them where it does not. A change of notes alone, of times alone or of both keeps
    /// the serial.
    ///
    /// A freeze changes no record: the zone after it is the same zone, where the freeze holds no
    /// record and records the serial of the zone. A thaw and a base are refused, because no
    /// replay crosses a base.
    pub fn replay(&self, transaction: &Transaction) -> Result<Zone, ReplayError> {
        self.takes_transactions()?;
        if !Self::alone(transaction, self.soa().serial)? {
            return Ok(self.clone());
        }
        // The records removed, in order, then the records added. A record turned off leaves the
        // served set as written and joins the end of the list of records turned off, and a record
        // turned on goes the other way. A record of the list is taken by the identity of a record
        // of a set, as the reader holds the list (`07-zone-types.md`). Review found it taken as
        // written, so a record turned on with another lifetime stopped the zone.
        let mut replaying = Replaying::of_zone(self);
        let mut off = Off::of(self.turned_off());
        Self::onto(transaction, &mut replaying, &mut off)?;
        let sequence = transaction.sequence;
        let (records, times) = replaying.into_parts();
        // The notes of the frame apply before the rule of the NS of the apex with no expiry time,
        // which reads them (ADR-334 point 5).
        let zone = self
            .with_records_off_and_notes(
                records,
                off.into_records(),
                times,
                NotesAfter::Frame(&transaction.noted),
            )
            .map_err(|error| ReplayError::Broken { sequence, error })?;
        let after = zone.soa().serial;
        if after != transaction.serial_after {
            return Err(ReplayError::SerialAfter {
                sequence,
                transaction: transaction.serial_after,
                zone: after,
            });
        }
        Ok(zone)
    }

    /// The zone after `transactions`, a run of the journal in order, as [`Zone::replay`] of each
    /// in turn gives it, with the zone built once.
    ///
    /// Each transaction is checked as it comes against the sets, the records turned off and the
    /// serial that the transactions before it left: every check of [`Zone::replay`] but the rules
    /// of a zone, at the cost of its records. The serial is the one of the SOA record at the apex.
    /// After the last transaction, the zone is built once, and the rules of a zone run on it. Where
    /// any check refuses, where the apex holds no SOA or two, or where the zone at the end breaks
    /// a rule, the transactions are replayed one by one, so the error is the error of
    /// [`Zone::replay`] at the same transaction, and a fold that fails costs what the replay one by
    /// one costs.
    ///
    /// One difference stands. The rules of a zone run on the zone at the end, not on the zone after
    /// each transaction. So a journal where one transaction breaks a rule, and a later one mends
    /// it, replays here to the mended zone, where [`Zone::replay`] refuses the first. This build
    /// never writes such a journal: an update builds the zone after it with the rules. Such a
    /// journal comes from a build with looser rules, or from another writer. The mended zone comes
    /// only where the whole run folds. Any refusal judges the run one by one, which stops at the
    /// first break.
    pub fn replay_all<'t, I>(&self, transactions: I) -> Result<Zone, ReplayError>
    where
        I: IntoIterator<Item = &'t Transaction>,
        I::IntoIter: Clone,
    {
        let mut transactions = transactions.into_iter();
        match self.folded(transactions.clone()) {
            Some(zone) => Ok(zone),
            None => {
                transactions.try_fold(self.clone(), |zone, transaction| zone.replay(transaction))
            }
        }
    }

    /// The fold of [`Zone::replay_all`], or `None` where it gives way to the replay one by one.
    fn folded<'t>(&self, transactions: impl Iterator<Item = &'t Transaction>) -> Option<Zone> {
        let mut transactions = transactions.peekable();
        transactions.peek()?;
        self.takes_transactions().ok()?;
        let mut serial = self.soa().serial;
        let mut sets: Option<(Replaying, Off)> = None;
        // What the transactions so far did to the notes of this zone, by identity: the notes that
        // a record took, or `None` where it lost its own. A record with notes that a transaction
        // deleted, and that the zone after it holds neither served nor off, loses them there, in
        // the replay one by one, though a later transaction adds it again (ADR-334 point 1). Then
        // the notes of the transaction apply. The map holds an identity only where it differs
        // from this zone, so it never holds more than the notes of this zone and those that the
        // run gave, however long the run (review CR-003). It applies to the zone built at the end,
        // which carries the notes of this zone, so a fold copies the notes once (review NR-A-001).
        let mut changed: HashMap<RecordKey, Option<Notes>> = HashMap::new();
        for transaction in transactions {
            if !Self::alone(transaction, serial).ok()? {
                continue;
            }
            let (replaying, off) =
                sets.get_or_insert_with(|| (Replaying::of_zone(self), Off::of(self.turned_off())));
            Self::onto(transaction, replaying, off).ok()?;
            serial = replaying
                .serial_at(&self.apex)
                .filter(|after| *after == transaction.serial_after)?;
            if !(self.notes.is_empty() && changed.is_empty()) {
                let noted = |key: &RecordKey| match changed.get(key) {
                    Some(notes) => notes.is_some(),
                    None => self.notes.contains_key(key),
                };
                for key in Self::left_by(noted, transaction, replaying, off) {
                    self.change_note(&mut changed, key, None);
                }
            }
            for noted in &transaction.noted {
                self.change_note(&mut changed, record_key(&noted.record), noted.notes.clone());
            }
        }
        let Some((replaying, off)) = sets else {
            return Some(self.clone());
        };
        let (records, times) = replaying.into_parts();
        // The rule of the NS of the apex with no expiry time reads the notes at the end of the run,
        // as every rule of a zone runs on the zone at the end (ADR-334 point 5).
        self.with_records_off_and_notes(
            records,
            off.into_records(),
            times,
            NotesAfter::Run(changed),
        )
        .ok()
        .filter(|zone| zone.soa().serial == serial)
    }

    /// Put `notes` as the notes of `key` in `changed`, the notes that a fold changed in this zone,
    /// or take the entry away where it says what this zone says: no notes of an identity that has
    /// none here.
    fn change_note(
        &self,
        changed: &mut HashMap<RecordKey, Option<Notes>>,
        key: RecordKey,
        notes: Option<Notes>,
    ) {
        match notes.is_none() && !self.notes.contains_key(&key) {
            true => changed.remove(&key),
            false => changed.insert(key, notes),
        };
    }

    /// The identities that `transaction` deleted, served or off, that have notes by `noted`, and
    /// that `replaying` and `off`, the sets after it, hold neither served nor off.
    pub(crate) fn left_by(
        noted: impl Fn(&RecordKey) -> bool,
        transaction: &Transaction,
        replaying: &Replaying,
        off: &mut Off,
    ) -> Vec<RecordKey> {
        transaction
            .removed
            .iter()
            .filter(|removed| removed.how != Removal::TurnedOff)
            .map(|removed| record_key(&removed.record))
            .filter(|key| noted(key))
            .filter(|key| !replaying.holds_key(key) && !off.holds(key))
            .collect()
    }

    /// Refuse a zone that takes no transaction: one this build serves itself, and a stopped zone.
    fn takes_transactions(&self) -> Result<(), ReplayError> {
        if self.origin != Origin::Operator {
            return Err(ReplayError::BuiltIn {
                apex: self.apex.clone(),
            });
        }
        if let Some(reason) = self.stopped() {
            return Err(ReplayError::Stopped {
                apex: self.apex.clone(),
                reason: reason.to_owned(),
            });
        }
        Ok(())
    }

    /// The checks of `transaction` that read it alone and `serial`, the serial of the zone before
    /// it, in the order of [`Zone::replay`]. Whether it changes records: a freeze that fits
    /// changes none.
    pub(crate) fn alone(transaction: &Transaction, serial: u32) -> Result<bool, ReplayError> {
        let sequence = transaction.sequence;
        let holds = !(transaction.removed.is_empty()
            && transaction.added.is_empty()
            && transaction.noted.is_empty());
        if transaction.kind.is_mark() && holds {
            return Err(ReplayError::MarkHoldsRecords {
                sequence,
                kind: transaction.kind,
            });
        }
        match transaction.kind {
            Kind::Change => {}
            Kind::Freeze => {
                if transaction.serial_before != transaction.serial_after {
                    return Err(ReplayError::FreezeMovesSerial {
                        sequence,
                        before: transaction.serial_before,
                        after: transaction.serial_after,
                    });
                }
                return if transaction.serial_before == serial {
                    Ok(false)
                } else {
                    Err(ReplayError::FreezeSerial {
                        sequence,
                        transaction: transaction.serial_before,
                        zone: serial,
                    })
                };
            }
            Kind::Thaw | Kind::Base => {
                return Err(ReplayError::Kind {
                    sequence,
                    kind: transaction.kind,
                });
            }
        }
        // A frame notes each record once, by its owner in any case, its type and its canonical
        // data (ADR-334 point 4). The reader leaves this to the replay, which holds the records of
        // the frame, so the reader of frames holds one record at a time (ADR-171 point 4).
        let mut keys = HashSet::new();
        if let Some(twice) = transaction
            .noted
            .iter()
            .find(|noted| !keys.insert(record_key(&noted.record)))
        {
            return Err(ReplayError::NotedTwice {
                sequence,
                name: twice.record.name.clone(),
                rtype: twice.record.record_type(),
            });
        }
        if transaction
            .noted
            .iter()
            .any(|noted| noted.record.record_type() == RecordType::SOA)
        {
            return Err(ReplayError::NotedSoa { sequence });
        }
        // A time goes on a record that a change adds as new and nowhere else, and only within the
        // range of a mark (ADR-156 points 2 and 5).
        for added in &transaction.added {
            let Some(time) = added.refreshed else {
                continue;
            };
            let (name, rtype) = (added.record.name.clone(), added.record.record_type());
            if added.how != Addition::New {
                return Err(ReplayError::TimeNotNew {
                    sequence,
                    name,
                    rtype,
                });
            }
            if Refreshed::new(time.get()).is_none() {
                return Err(ReplayError::TimeRange {
                    sequence,
                    name,
                    rtype,
                    time: time.get(),
                });
            }
        }
        let records = transaction
            .removed
            .iter()
            .map(|removed| &removed.record)
            .chain(transaction.added.iter().map(|added| &added.record))
            .chain(transaction.noted.iter().map(|noted| &noted.record));
        for record in records {
            if record.class != Class::IN {
                return Err(ReplayError::Class {
                    sequence,
                    name: record.name.clone(),
                    rtype: record.record_type(),
                    class: record.class,
                });
            }
        }
        if let Some(added) = transaction
            .added
            .iter()
            .find(|added| !zone_data(added.record.record_type()))
        {
            return Err(ReplayError::NotZoneData {
                sequence,
                name: added.record.name.clone(),
                rtype: added.record.record_type(),
            });
        }
        let turned_off = transaction
            .removed
            .iter()
            .filter(|removed| removed.how == Removal::TurnedOff)
            .map(|removed| &removed.record);
        let added_off = transaction
            .added
            .iter()
            .filter(|added| added.how == Addition::AddedOff)
            .map(|added| &added.record);
        if turned_off
            .chain(added_off)
            .any(|record| record.record_type() == RecordType::SOA)
        {
            return Err(ReplayError::OffSoa { sequence });
        }
        // A change keeps its serial only where it changes no record: it removes nothing, adds each
        // record as new, and holds an add or a note. `Zone::onto` holds each add to a time change
        // (ADR-156 point 3), and the notes can be any (ADR-334 point 4). Any other change moves the
        // serial ahead.
        let times_alone = transaction.serial_after == transaction.serial_before
            && transaction.removed.is_empty()
            && !(transaction.added.is_empty() && transaction.noted.is_empty())
            && transaction
                .added
                .iter()
                .all(|added| added.how == Addition::New);
        if !times_alone && !is_ahead(transaction.serial_after, transaction.serial_before) {
            return Err(ReplayError::SerialNotAhead {
                sequence,
                before: transaction.serial_before,
                after: transaction.serial_after,
            });
        }
        if transaction.serial_before != serial {
            return Err(ReplayError::SerialBefore {
                sequence,
                transaction: transaction.serial_before,
                zone: serial,
            });
        }
        Ok(true)
    }

    /// The removals of `transaction`, in order, then its adds, onto the sets of `replaying` and
    /// the records turned off of `off`, as [`Zone::replay`] makes them.
    pub(crate) fn onto(
        transaction: &Transaction,
        replaying: &mut Replaying,
        off: &mut Off,
    ) -> Result<(), ReplayError> {
        let sequence = transaction.sequence;
        for removed in &transaction.removed {
            let record = &removed.record;
            match removed.how {
                Removal::Deleted | Removal::TurnedOff => {
                    if !replaying.remove_as_written(record) {
                        return Err(not_held(sequence, record));
                    }
                    if removed.how == Removal::TurnedOff {
                        off.push(record.clone());
                    }
                }
                Removal::DeletedWhileOff => {
                    if !off.take(record) {
                        return Err(not_off(sequence, record));
                    }
                }
            }
        }
        // An add of a record that is turned off changes nothing, as in an update
        // (`07-zone-types.md`, ADR-069): the record stays off, and only turning it on brings it
        // back. The list is read as the removals left it, through its index, and a turn-on or an
        // add off of this transaction decides its key from then on. So the check costs the records
        // of the transaction, and a fold of a journal builds the index once. Review found the
        // list read again for each transaction.
        let mut decided: HashMap<RecordKey, bool> = HashMap::new();
        // A frame at an equal serial changes times alone: each of its adds sets or clears the time
        // of a record that the zone serves as written, and nothing else (ADR-156 point 3).
        let times_alone = transaction.serial_after == transaction.serial_before;
        let not_ahead = || ReplayError::SerialNotAhead {
            sequence,
            before: transaction.serial_before,
            after: transaction.serial_after,
        };
        // The keys that this frame adds or turns on. A set or a clear reads the sets as the
        // removals left them, so a later add of such a key is no time change: it is a second add
        // of one record, or a time on a record that the frame turned on. Review found both read as
        // time changes (A1N-001).
        let mut brought: HashSet<RecordKey> = HashSet::new();
        // The keys whose time this frame changed. A second time change of one record in a frame
        // is refused, as a second add of one record is: no writer writes one, and the bound of the
        // text counts each time change once. Review found two sets of one record replayed last
        // wins (B1C-003).
        let mut retimed: HashSet<RecordKey> = HashSet::new();
        for added in &transaction.added {
            let record = &added.record;
            let key = record_key(record);
            match added.how {
                Addition::New => {
                    // The time of the add as a `Refreshed`. `alone` refused a time out of range
                    // already, and this refuses it again where a caller skips `alone`, rather than
                    // read it as a clear (review B1N-005, B2N-008).
                    let time = match added.refreshed {
                        None => None,
                        Some(raw) => Some(
                            Refreshed::new(raw.get())
                                .ok_or_else(|| time_range(sequence, record, added.refreshed))?,
                        ),
                    };
                    // The SOA never ages, so an add of it is never a time change. The check comes
                    // before the set or the clear, so a frame at an equal serial cannot clear
                    // the time of the SOA. Review found it read as one (A1P-006).
                    let soa = record.record_type() == RecordType::SOA;
                    if soa && added.refreshed.is_some() {
                        return Err(ReplayError::TimedSoa { sequence });
                    }
                    if brought.contains(&key) {
                        return Err(match added.refreshed {
                            Some(_) => ReplayError::TimeNotNew {
                                sequence,
                                name: record.name.clone(),
                                rtype: record.record_type(),
                            },
                            None => held(sequence, record),
                        });
                    }
                    let held_off = match decided.get(&key) {
                        Some(off) => *off,
                        None => off.holds(&key),
                    };
                    if held_off {
                        // An add of a record that is off changes nothing, and gives it no time.
                        if added.refreshed.is_some() {
                            return Err(ReplayError::TimeNotNew {
                                sequence,
                                name: record.name.clone(),
                                rtype: record.record_type(),
                            });
                        }
                        if times_alone {
                            return Err(not_ahead());
                        }
                        continue;
                    }
                    // An add of a record that the zone serves, the same as written with its
                    // lifetime, is a time change: a time sets it, none clears it. The removals of
                    // the frame came first, so a record that it removes and adds again is new.
                    if !soa && replaying.serves_as_written(record) {
                        if !retimed.insert(key) {
                            return Err(held(sequence, record));
                        }
                        replaying.set_time(record, time);
                        continue;
                    }
                    if times_alone {
                        return Err(not_ahead());
                    }
                    if !replaying.insert_new(record.clone()) {
                        return Err(held(sequence, record));
                    }
                    replaying.set_time(record, time);
                    brought.insert(key);
                    continue;
                }
                // A change of times alone turns nothing on and adds nothing off. `Zone::alone`
                // refuses both already, and this holds the replay to it on its own (A1N-004).
                Addition::TurnedOn | Addition::AddedOff if times_alone => {
                    return Err(not_ahead());
                }
                Addition::TurnedOn => {
                    if !off.take(record) {
                        return Err(not_off(sequence, record));
                    }
                    decided.insert(key.clone(), false);
                    brought.insert(key);
                }
                Addition::AddedOff => {
                    decided.insert(key, true);
                    off.push(record.clone());
                    continue;
                }
            }
            if !replaying.insert_new(record.clone()) {
                return Err(held(sequence, record));
            }
        }
        // The notes come after the removals and the adds, so each names a record that the frame
        // leaves in the zone, served or off (ADR-334 point 4).
        if let Some(noted) = transaction.noted.iter().find(|noted| {
            let key = record_key(&noted.record);
            !replaying.holds_key(&key) && !off.holds(&key)
        }) {
            return Err(ReplayError::NotedNotHeld {
                sequence,
                name: noted.record.name.clone(),
                rtype: noted.record.record_type(),
            });
        }
        Ok(())
    }
}

/// The records turned off while a replay changes them, each taken by its [`record_key`], the
/// identity of a record of the list: its owner in any case, its type and its canonical data, and
/// not its lifetime (`07-zone-types.md`). Through an index, so a transaction costs its records and
/// not their pairs with the list. A fold keeps one list, and its index, for a whole journal.
pub(crate) struct Off {
    records: Vec<Option<Record<'static>>>,
    /// The places of each key, lowest last, built at the first look, as most transactions take
    /// none.
    index: Option<HashMap<RecordKey, Vec<usize>>>,
    /// The records of the list that are not taken.
    live: usize,
}

impl Off {
    pub(crate) fn of(records: &[Record<'static>]) -> Self {
        Self {
            records: records.iter().cloned().map(Some).collect(),
            index: None,
            live: records.len(),
        }
    }

    fn index(&mut self) -> &mut HashMap<RecordKey, Vec<usize>> {
        let records = &self.records;
        self.index.get_or_insert_with(|| {
            let mut index: HashMap<RecordKey, Vec<usize>> = HashMap::new();
            for (at, held) in records.iter().enumerate().rev() {
                if let Some(held) = held {
                    index.entry(record_key(held)).or_default().push(at);
                }
            }
            index
        })
    }

    /// Whether the list holds a record of `key`.
    fn holds(&mut self, key: &RecordKey) -> bool {
        self.index()
            .get(key)
            .is_some_and(|places| !places.is_empty())
    }

    /// Whether the list held a record of the key of `record`, which it no longer does.
    fn take(&mut self, record: &Record<'static>) -> bool {
        self.take_held(&record_key(record)).is_some()
    }

    /// The record of the list of `key`, as the list held it, which it no longer holds.
    pub(crate) fn take_held(&mut self, key: &RecordKey) -> Option<Record<'static>> {
        let at = self.index().get_mut(key).and_then(Vec::pop)?;
        let taken = self.records.get_mut(at).and_then(Option::take);
        if taken.is_some() {
            self.live -= 1;
            self.compact();
        }
        taken
    }

    fn push(&mut self, record: Record<'static>) {
        let at = self.records.len();
        if let Some(index) = &mut self.index {
            index.entry(record_key(&record)).or_default().insert(0, at);
        }
        self.records.push(Some(record));
        self.live += 1;
    }

    /// Drop the gaps that takes left, where they outnumber the records, so a long fold holds the
    /// list and not its history. Each record keeps its place in the order, and the index is built
    /// again at the next look, which the takes since the last compaction pay for.
    fn compact(&mut self) {
        if self.records.len() > 2 * self.live + 16 {
            self.records.retain(Option::is_some);
            self.index = None;
        }
    }

    pub(crate) fn into_records(self) -> Vec<Record<'static>> {
        self.records.into_iter().flatten().collect()
    }
}

fn not_held(sequence: u64, record: &Record<'static>) -> ReplayError {
    ReplayError::NotHeld {
        sequence,
        name: record.name.clone(),
        rtype: record.record_type(),
    }
}

fn not_off(sequence: u64, record: &Record<'static>) -> ReplayError {
    ReplayError::NotOff {
        sequence,
        name: record.name.clone(),
        rtype: record.record_type(),
    }
}

/// The refusal of `time`, a time past the last moment of a mark, on `record`.
fn time_range(
    sequence: u64,
    record: &Record<'static>,
    time: Option<std::num::NonZeroU64>,
) -> ReplayError {
    ReplayError::TimeRange {
        sequence,
        name: record.name.clone(),
        rtype: record.record_type(),
        time: time.map_or(0, std::num::NonZeroU64::get),
    }
}

fn held(sequence: u64, record: &Record<'static>) -> ReplayError {
    ReplayError::Held {
        sequence,
        name: record.name.clone(),
        rtype: record.record_type(),
    }
}

/// Whether a zone file holds records of `rtype`, by the rules of the reader of a zone file: not
/// OPT, a meta or reserved type, or a type that a signer makes.
fn zone_data(rtype: RecordType) -> bool {
    !(not_record_data(rtype) || made_by_a_signer(rtype))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use crate::journal::{Added, Removed};
    use crate::testing::{Draw, drawn_zone};
    use crate::update::identity;
    use crate::{Change, ZoneId};

    mod aging;
    mod notes;

    const TEXT: &str = "$TTL 300\n@ IN SOA ns admin 1 3600 600 604800 300\n@ IN NS ns\n\
                        ns IN A 192.0.2.1\nwww 60 IN A 192.0.2.80\n;off old 60 IN A 192.0.2.9\n\
                        mail IN A 192.0.2.25\n";

    fn zone() -> Zone {
        Zone::read(
            ZoneId::new("home-arpa").unwrap(),
            Name::from_text("home.arpa").unwrap(),
            TEXT,
        )
        .unwrap()
    }

    /// The one record of `line`, read in a zone at home.arpa with `$TTL 300`.
    fn record(line: &str) -> Record<'static> {
        let text =
            format!("$TTL 300\n@ IN SOA ns admin 1 3600 600 604800 300\n@ IN NS ns\n{line}\n");
        let zone = Zone::read(
            ZoneId::new("home-arpa").unwrap(),
            Name::from_text("home.arpa").unwrap(),
            &text,
        )
        .unwrap();
        let mut records: Vec<Record<'static>> = zone
            .holds()
            .filter(|record| !matches!(record.record_type(), RecordType::SOA | RecordType::NS))
            .cloned()
            .collect();
        assert_eq!(records.len(), 1, "{line}");
        records.remove(0)
    }

    /// The transaction of `change` on `zone`, which moves the serial on by one.
    fn moving(zone: &Zone, mut change: Change) -> Transaction {
        let before = zone
            .holds()
            .find(|r| r.record_type() == RecordType::SOA)
            .unwrap()
            .clone();
        let mut after = before.clone();
        if let dns_proto::RData::Soa(soa) = &mut after.rdata {
            soa.serial += 1;
        }
        let serial = zone.soa().serial;
        change.removed.insert(0, before);
        change.added.insert(0, after);
        Transaction::change(1, (serial, serial + 1), 1, [0; 16], &change).unwrap()
    }

    fn served(zone: &Zone, line: &str) -> bool {
        let record = record(line);
        zone.holds().any(|held| identity(held) == identity(&record))
    }

    fn off(zone: &Zone, line: &str) -> bool {
        let record = record(line);
        zone.turned_off()
            .iter()
            .any(|held| identity(held) == identity(&record))
    }

    /// A record turned off leaves the served records and joins the list, and one turned on goes
    /// the other way. A record deleted while off leaves the list, and one added off joins it. An
    /// add of a record that is off changes nothing. Each flag goes into the transaction as the
    /// change says (`07-zone-types.md`).
    #[test]
    fn a_replay_turns_records_off_and_on() {
        let www = record("www 60 IN A 192.0.2.80");
        let old = record("old 60 IN A 192.0.2.9");
        let zone = zone();

        let turned_off = moving(
            &zone,
            Change {
                removed: vec![www.clone()],
                off_added: vec![www.clone()],
                ..Change::default()
            },
        );
        assert_eq!(turned_off.removed[1].how, Removal::TurnedOff);
        assert_eq!(turned_off.added.len(), 1, "no record added off");
        let after = zone.replay(&turned_off).unwrap();
        assert!(!served(&after, "www 60 IN A 192.0.2.80"));
        assert!(off(&after, "www 60 IN A 192.0.2.80"));
        assert!(matches!(
            after.look_up(&www.name, RecordType::A),
            crate::Found::Missing
        ));

        let turned_on = moving(
            &after,
            Change {
                added: vec![old.clone()],
                off_removed: vec![old.clone()],
                ..Change::default()
            },
        );
        assert_eq!(turned_on.added[1].how, Addition::TurnedOn);
        assert_eq!(turned_on.removed.len(), 1, "no record deleted off");
        let after = after.replay(&turned_on).unwrap();
        assert!(served(&after, "old 60 IN A 192.0.2.9"));
        assert!(!off(&after, "old 60 IN A 192.0.2.9"));

        let deleted = moving(
            &after,
            Change {
                off_removed: vec![www.clone()],
                ..Change::default()
            },
        );
        assert_eq!(deleted.removed[1].how, Removal::DeletedWhileOff);
        let after = after.replay(&deleted).unwrap();
        assert!(after.turned_off().is_empty());

        let new = record("new IN A 192.0.2.30");
        let added_off = moving(
            &after,
            Change {
                off_added: vec![new.clone()],
                ..Change::default()
            },
        );
        assert_eq!(added_off.added[1].how, Addition::AddedOff);
        let after = after.replay(&added_off).unwrap();
        assert!(off(&after, "new IN A 192.0.2.30"));
        assert!(!served(&after, "new IN A 192.0.2.30"));

        // An add of a record that is off changes nothing: only turning it on brings it back.
        let again = moving(
            &after,
            Change {
                added: vec![new.clone()],
                ..Change::default()
            },
        );
        let same = after.replay(&again).unwrap();
        assert!(off(&same, "new IN A 192.0.2.30"));
        assert!(!served(&same, "new IN A 192.0.2.30"));
    }

    /// A record of the list is found by the identity of a record of a set: its owner in any case,
    /// its type and its canonical data, and not its lifetime. A record turned on in another case
    /// and with another lifetime is served as the transaction writes it, and one deleted while
    /// off with a name of its data in another case leaves the list. `Transaction::change` reads
    /// the pair as turned on, and a record removed and added off with another lifetime as a
    /// deletion and an add off, because the replay moves the record removed as it is. Review found
    /// the list taken as written, so such a record turned on stopped the zone (OF1-001).
    #[test]
    fn a_record_of_the_list_is_found_by_its_identity() {
        let zone = Zone::read(
            ZoneId::new("home-arpa").unwrap(),
            Name::from_text("home.arpa").unwrap(),
            "$TTL 300\n@ IN SOA ns admin 1 3600 600 604800 300\n@ IN NS ns\nns IN A 192.0.2.1\n\
             www 60 IN A 192.0.2.80\n;off old 60 IN A 192.0.2.9\n;off mx IN MX 10 Mail.home.arpa.\n",
        )
        .unwrap();
        let old = record("old 60 IN A 192.0.2.9");
        let again = record("OLD 61 IN A 192.0.2.9");
        let turned_on = moving(
            &zone,
            Change {
                added: vec![again.clone()],
                off_removed: vec![old],
                ..Change::default()
            },
        );
        assert_eq!(turned_on.added[1].how, Addition::TurnedOn);
        assert_eq!(turned_on.removed.len(), 1, "no record deleted while off");
        let after = zone.replay(&turned_on).unwrap();
        assert!(served(&after, "OLD 61 IN A 192.0.2.9"));
        assert!(!off(&after, "old 60 IN A 192.0.2.9"));

        let mx = record("mx 300 IN MX 10 mail.home.arpa.");
        let deleted = moving(
            &after,
            Change {
                off_removed: vec![mx],
                ..Change::default()
            },
        );
        assert_eq!(deleted.removed[1].how, Removal::DeletedWhileOff);
        let after = after.replay(&deleted).unwrap();
        assert!(after.turned_off().is_empty());

        let www = record("www 60 IN A 192.0.2.80");
        let longer = record("www 61 IN A 192.0.2.80");
        let off_longer = moving(
            &after,
            Change {
                removed: vec![www],
                off_added: vec![longer],
                ..Change::default()
            },
        );
        let hows: Vec<Removal> = off_longer.removed.iter().map(|r| r.how).collect();
        assert_eq!(hows, [Removal::Deleted, Removal::Deleted]);
        assert_eq!(off_longer.added[1].how, Addition::AddedOff);
        let after = after.replay(&off_longer).unwrap();
        assert!(off(&after, "www 61 IN A 192.0.2.80"));
        assert!(!served(&after, "www 60 IN A 192.0.2.80"));
    }

    /// A flag that does not fit the zone is refused, and names the record: a record turned on or
    /// deleted while off that the list does not hold, a record turned off that the zone does not
    /// serve, and a record added off that the zone serves.
    #[test]
    fn a_flag_that_does_not_fit_the_zone_is_refused() {
        let zone = zone();
        let refused = |transaction: Transaction| zone.replay(&transaction).unwrap_err();
        let www = record("www 60 IN A 192.0.2.80");
        let other_ttl = record("old 60 IN A 192.0.2.10");
        let name = |record: &Record<'static>| record.name.clone();
        assert_eq!(
            refused(moving(
                &zone,
                Change {
                    added: vec![other_ttl.clone()],
                    off_removed: vec![other_ttl.clone()],
                    ..Change::default()
                }
            )),
            ReplayError::NotOff {
                sequence: 1,
                name: name(&other_ttl),
                rtype: RecordType::A
            }
        );
        assert_eq!(
            refused(moving(
                &zone,
                Change {
                    off_removed: vec![www.clone()],
                    ..Change::default()
                }
            )),
            ReplayError::NotOff {
                sequence: 1,
                name: name(&www),
                rtype: RecordType::A
            }
        );
        let gone = record("gone IN A 192.0.2.99");
        assert_eq!(
            refused(moving(
                &zone,
                Change {
                    removed: vec![gone.clone()],
                    off_added: vec![gone.clone()],
                    ..Change::default()
                }
            )),
            ReplayError::NotHeld {
                sequence: 1,
                name: name(&gone),
                rtype: RecordType::A
            }
        );
        assert!(matches!(
            refused(moving(
                &zone,
                Change {
                    off_added: vec![www.clone()],
                    ..Change::default()
                }
            )),
            ReplayError::Broken {
                error: ZoneError::OffAndServed { .. },
                ..
            }
        ));
        // A transaction holds what the flags say, so one written by another writer with both
        // a removal and an add of one record read as turning it off and on fits too.
        let mut both = moving(&zone, Change::default());
        both.removed.push(Removed {
            record: www.clone(),
            how: Removal::TurnedOff,
        });
        both.added.push(Added {
            record: www.clone(),
            refreshed: None,
            how: Addition::TurnedOn,
        });
        let after = zone.replay(&both).unwrap();
        assert!(served(&after, "www 60 IN A 192.0.2.80"));
        assert!(!off(&after, "www 60 IN A 192.0.2.80"));
    }

    /// A take gives the record of the list as its `;off` line wrote it, found by the identity of
    /// a set, and the list no longer holds it.
    #[test]
    fn a_take_gives_the_record_as_the_list_holds_it() {
        let text = "$TTL 300\n@ IN SOA ns admin 1 3600 600 604800 300\n@ IN NS ns\n\
                    ;off NAS 900 IN A 192.0.2.5\n;off gone IN A 192.0.2.9\n";
        let zone = Zone::read(
            ZoneId::new("home-arpa").unwrap(),
            Name::from_text("home.arpa").unwrap(),
            text,
        )
        .unwrap();
        let listed = zone.turned_off().to_vec();
        let mut off = Off::of(&listed);
        let key = record_key(&record("nas IN A 192.0.2.5"));
        let taken = off.take_held(&key).unwrap();
        assert_eq!(identity(&taken), identity(&listed[0]));
        assert!(off.take_held(&key).is_none(), "taken twice");
        assert_eq!(off.into_records(), [listed[1].clone()]);
    }

    /// A drawn change of `zone`: removals, adds, records turned off and on, deletions while off
    /// and adds off, with the serial moved on by one. It can break a rule, which the caller sees.
    fn drawn_change(draw: &mut Draw, zone: &Zone, sequence: u64) -> Transaction {
        // In the order of their identity, because a zone gives its owners in no fixed order, and a
        // seed of the fuzz target is a drawn journal that must come out the same on each run.
        let mut served: Vec<Record<'static>> = zone
            .holds()
            .filter(|record| {
                !matches!(record.record_type(), RecordType::SOA | RecordType::NS)
                    && record.name != Name::from_text("ns.home.arpa").unwrap()
            })
            .cloned()
            .collect();
        served.sort_by_cached_key(identity);
        let pick = |draw: &mut Draw, records: &[Record<'static>]| {
            (!records.is_empty()).then(|| records[draw.below(records.len())].clone())
        };
        let new = |draw: &mut Draw| record(draw.line().trim_start_matches(";off "));
        let mut change = Change::default();
        for _ in 0..=draw.below(3) {
            match draw.below(6) {
                0 => change.removed.extend(pick(draw, &served)),
                1 => change.added.push(new(draw)),
                2 => {
                    if let Some(record) = pick(draw, &served) {
                        change.removed.push(record.clone());
                        change.off_added.push(record);
                    }
                }
                3 => {
                    if let Some(record) = pick(draw, zone.turned_off()) {
                        change.off_removed.push(record.clone());
                        change.added.push(record);
                    }
                }
                4 => change.off_removed.extend(pick(draw, zone.turned_off())),
                _ => change.off_added.push(new(draw)),
            }
        }
        let mut transaction = moving(zone, change);
        transaction.sequence = sequence;
        transaction
    }

    /// A journal of up to 40 drawn transactions onto `zone`, each of which replays onto the zone
    /// before it, as a journal of this server does, with a freeze now and then. Gives the
    /// journal and the zone at its head.
    fn drawn_journal(draw: &mut Draw, start: &Zone) -> (Vec<Transaction>, Zone) {
        let mut zone = start.clone();
        let mut journal = Vec::new();
        for sequence in 1..=u64::try_from(draw.below(41)).unwrap() {
            if draw.below(8) == 0 {
                let freeze = Transaction::freeze(sequence, zone.soa().serial, 1, [1; 16]);
                journal.push(freeze);
                continue;
            }
            for _ in 0..8 {
                let transaction = drawn_change(draw, &zone, sequence);
                if let Ok(after) = zone.replay(&transaction) {
                    journal.push(transaction);
                    zone = after;
                    break;
                }
            }
        }
        (journal, zone)
    }

    /// The replay one by one of `journal` onto `zone`.
    fn one_by_one(zone: &Zone, journal: &[Transaction]) -> Result<Zone, ReplayError> {
        journal
            .iter()
            .try_fold(zone.clone(), |zone, transaction| zone.replay(transaction))
    }

    /// The fold of a journal gives what the replay one by one gives. On journals of drawn zones
    /// whose every state keeps the rules, as this server writes them, it is the same zone: the
    /// same sets in their order, the same records turned off and the same SOA. With one
    /// transaction made wrong, it is the same error at the same transaction: a removal that the
    /// zone does not hold, a serial before or after off by one, a thaw, a record of another class,
    /// a SOA turned off, and a freeze at another serial.
    #[test]
    fn a_fold_gives_what_the_replay_one_by_one_gives() {
        let mut draw = Draw(0x5eed_f01d_0bad_cafe);
        let mut changes = 0;
        for round in 0..300 {
            let (start, _) = drawn_zone(&mut draw);
            let (journal, head) = drawn_journal(&mut draw, &start);
            changes += journal.iter().filter(|t| t.kind == Kind::Change).count();
            assert_eq!(start.replay_all(&journal), Ok(head), "round {round}");
            if journal.is_empty() {
                continue;
            }
            let at = draw.below(journal.len());
            let mut wrong = journal.clone();
            let transaction = &mut wrong[at];
            match draw.below(7) {
                0 => transaction.removed.push(Removed {
                    record: record("nowhere IN A 203.0.113.1"),
                    how: Removal::Deleted,
                }),
                1 => transaction.serial_before = transaction.serial_before.wrapping_add(1),
                2 => transaction.serial_after = transaction.serial_after.wrapping_add(1),
                3 => transaction.kind = Kind::Thaw,
                4 => transaction.added.push(Added {
                    record: Record {
                        class: Class::CH,
                        ..record("chaos IN A 203.0.113.2")
                    },
                    refreshed: None,
                    how: Addition::New,
                }),
                5 => {
                    if let Some(soa) = transaction
                        .removed
                        .iter_mut()
                        .find(|removed| removed.record.record_type() == RecordType::SOA)
                    {
                        soa.how = Removal::TurnedOff;
                    }
                }
                _ => {
                    let serial = transaction.serial_before.wrapping_add(5);
                    *transaction = Transaction::freeze(transaction.sequence, serial, 1, [1; 16]);
                }
            }
            assert_eq!(
                start.replay_all(&wrong),
                one_by_one(&start, &wrong),
                "round {round}"
            );
        }
        // The generator makes long journals, not empty ones: about 4,900 changes on this seed.
        assert!(changes > 3_000, "{changes} changes");
    }

    /// The input of the fuzz target `replay_fold` for `text` and `journal`: the text, a NUL, and
    /// the fields of each frame of the journal after two octets of their length.
    fn fold_input(text: &str, journal: &[Transaction]) -> Vec<u8> {
        let mut out = text.as_bytes().to_vec();
        out.push(0);
        for transaction in journal {
            let mut frame = Vec::new();
            transaction.write(&mut frame).unwrap();
            let fields = &frame[8..frame.len() - 32];
            out.extend_from_slice(&u16::try_from(fields.len()).unwrap().to_be_bytes());
            out.extend_from_slice(fields);
        }
        out
    }

    /// The journal of `changes` onto `zone`, each one transaction that moves the serial on by one.
    fn chained(zone: &Zone, changes: Vec<Change>) -> Vec<Transaction> {
        let mut zone = zone.clone();
        let mut journal = Vec::new();
        for change in changes {
            let transaction = moving(&zone, change);
            zone = zone.replay(&transaction).unwrap();
            journal.push(transaction);
        }
        journal
    }

    /// The seeds of the fuzz target `replay_fold`: records turned off and on, a freeze and a change
    /// after it, a journal that breaks a rule and mends it, the same journal ending at its break, a
    /// removal that the zone does not hold, and a drawn journal of the property test. The tests above hold what each does. Written by
    /// `TADORU_WRITE_FUZZ_SEEDS=1 cargo test -p zone seeds`, and held to that writer here.
    #[test]
    fn seeds_for_the_replay_fold_target() {
        let start = zone();
        let (www, old) = (
            record("www 60 IN A 192.0.2.80"),
            record("old 60 IN A 192.0.2.9"),
        );
        let off_and_on = chained(
            &start,
            vec![
                Change {
                    removed: vec![www.clone()],
                    off_added: vec![www.clone()],
                    ..Change::default()
                },
                Change {
                    added: vec![old.clone()],
                    off_removed: vec![old.clone()],
                    ..Change::default()
                },
                Change {
                    off_removed: vec![www],
                    ..Change::default()
                },
                Change {
                    off_added: vec![record("new IN A 192.0.2.30")],
                    ..Change::default()
                },
            ],
        );
        let mut frozen = vec![Transaction::freeze(1, 1, 1, [1; 16])];
        frozen.extend(chained(
            &start,
            vec![Change {
                added: vec![record("new IN A 192.0.2.30")],
                ..Change::default()
            }],
        ));
        let mut not_held = chained(&start, vec![Change::default()]);
        not_held[0].removed.push(Removed {
            record: record("nowhere IN A 203.0.113.1"),
            how: Removal::Deleted,
        });
        let mut draw = Draw(0x5eed_f01d_0bad_cafe);
        let (drawn, text) = drawn_zone(&mut draw);
        let (journal, _) = drawn_journal(&mut draw, &drawn);
        let seeds = [
            ("off-and-on", fold_input(TEXT, &off_and_on)),
            ("freeze-then-change", fold_input(TEXT, &frozen)),
            ("mended", fold_input(TEXT, &mended())),
            ("broken-last", fold_input(TEXT, &mended()[..1])),
            ("not-held", fold_input(TEXT, &not_held)),
            ("drawn", fold_input(&text, &journal)),
        ];
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("fuzz/seeds/replay_fold");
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

    /// A journal of two transactions onto [`zone`]: the first adds an alias at `www`, which holds
    /// an address, so the zone after it breaks a rule, and the second removes the address.
    fn mended() -> [Transaction; 2] {
        let start = zone();
        let mut broken = moving(
            &start,
            Change {
                added: vec![record("www 60 IN CNAME mail")],
                ..Change::default()
            },
        );
        broken.sequence = 1;
        let soa = |serial: u32| {
            let mut soa = start
                .holds()
                .find(|record| record.record_type() == RecordType::SOA)
                .unwrap()
                .clone();
            if let dns_proto::RData::Soa(fields) = &mut soa.rdata {
                fields.serial = serial;
            }
            soa
        };
        let mended = Change {
            removed: vec![soa(2), record("www 60 IN A 192.0.2.80")],
            added: vec![soa(3)],
            ..Change::default()
        };
        [
            broken,
            Transaction::change(2, (2, 3), 1, [0; 16], &mended).unwrap(),
        ]
    }

    /// A journal whose zone breaks a rule after one transaction, and a later one mends, replays
    /// with the fold to the mended zone, where the replay one by one refuses the first. This is the
    /// one difference of the fold, which `05-dynamic-updates.md` names. A zone at its head that
    /// breaks a rule is refused as the replay one by one refuses it.
    #[test]
    fn a_fold_checks_the_rules_of_a_zone_at_the_head() {
        let start = zone();
        let journal = mended();
        let broken = journal[0].clone();
        let refused = start.replay(&broken).unwrap_err();
        assert!(
            matches!(refused, ReplayError::Broken { sequence: 1, .. }),
            "{refused}"
        );
        assert_eq!(one_by_one(&start, &journal), Err(refused.clone()));
        let head = start.replay_all(&journal).unwrap();
        assert_eq!(head.soa().serial, 3);
        assert!(served(&head, "www 60 IN CNAME mail"));
        assert!(!served(&head, "www 60 IN A 192.0.2.80"));
        assert_eq!(start.replay_all([&broken]), Err(refused));
        assert_eq!(start.replay_all(&[] as &[Transaction]), Ok(start.clone()));
    }

    /// The SOA of [`zone`] at `serial`.
    fn soa_at(serial: u32) -> Record<'static> {
        let mut soa = zone()
            .holds()
            .find(|record| record.record_type() == RecordType::SOA)
            .unwrap()
            .clone();
        if let dns_proto::RData::Soa(fields) = &mut soa.rdata {
            fields.serial = serial;
        }
        soa
    }

    /// A long fold holds the zone and not its history: 4,000 transactions that each move the
    /// serial and give `www` another address leave the sets a few places long, and the list of
    /// records turned off as long as it is. Review found the gaps of each removal kept, so the
    /// SOA set that every transaction changes grew with the journal, and the read of the serial
    /// with it.
    #[test]
    fn a_long_fold_holds_the_zone_and_not_its_history() {
        // A second address at `www` that stays, so its set is never empty and keeps its gaps.
        let start = Zone::read(
            ZoneId::new("home-arpa").unwrap(),
            Name::from_text("home.arpa").unwrap(),
            &format!("{TEXT}www 60 IN A 192.0.2.81\n"),
        )
        .unwrap();
        let www = |last: u32| record(&format!("www 60 IN A 192.0.2.{}", 100 + last % 2));
        let mut journal = Vec::new();
        let (mut sets, mut off) = (Replaying::of_zone(&start), Off::of(start.turned_off()));
        let places = sets.places();
        for at in 0..4_000u32 {
            let old = if at == 0 {
                record("www 60 IN A 192.0.2.80")
            } else {
                www(at - 1)
            };
            let change = Change {
                removed: vec![soa_at(at + 1), old],
                added: vec![soa_at(at + 2), www(at)],
                ..Change::default()
            };
            let transaction =
                Transaction::change(u64::from(at) + 1, (at + 1, at + 2), 1, [0; 16], &change)
                    .unwrap();
            Zone::onto(&transaction, &mut sets, &mut off).unwrap();
            assert_eq!(sets.serial_at(&start.apex), Some(at + 2));
            assert!(
                sets.places() <= places + 2 * 9,
                "{} places at {at}",
                sets.places()
            );
            journal.push(transaction);
        }
        // A record turned off and on again, 2,000 times, leaves no history in the list either.
        let (mut sets, mut off) = (Replaying::of_zone(&start), Off::of(start.turned_off()));
        let stays = record("www 60 IN A 192.0.2.81");
        for at in 0..2_000u32 {
            let mut change = Change {
                removed: vec![soa_at(at + 1)],
                added: vec![soa_at(at + 2)],
                ..Change::default()
            };
            if at % 2 == 0 {
                change.removed.push(stays.clone());
                change.off_added.push(stays.clone());
            } else {
                change.added.push(stays.clone());
                change.off_removed.push(stays.clone());
            }
            let transaction =
                Transaction::change(u64::from(at) + 1, (at + 1, at + 2), 1, [0; 16], &change)
                    .unwrap();
            Zone::onto(&transaction, &mut sets, &mut off).unwrap();
        }
        assert!(
            off.records.len() <= 2 * off.live + 16,
            "{}",
            off.records.len()
        );
        let head = start.replay_all(&journal).unwrap();
        assert_eq!(head.soa().serial, 4_001);
        assert!(served(&head, "www 60 IN A 192.0.2.101"));
    }

    /// The records turned off are read once for a fold, through the index of the list, and not
    /// once for each transaction: a fold of 20 adds onto a zone of 200 records turned off computes
    /// a few hundred keys, and not 20 times 200. Review found the list read again for each
    /// transaction.
    #[test]
    fn a_fold_reads_the_records_turned_off_once() {
        let off: String = (0..200)
            .map(|at| format!(";off off{at} IN A 198.51.100.{}\n", at % 250))
            .collect();
        let start = Zone::read(
            ZoneId::new("home-arpa").unwrap(),
            Name::from_text("home.arpa").unwrap(),
            &format!("{TEXT}{off}"),
        )
        .unwrap();
        let mut zone = start.clone();
        let mut journal = Vec::new();
        for at in 0..20 {
            let mut transaction = moving(
                &zone,
                Change {
                    added: vec![record(&format!("new{at} IN A 192.0.2.{at}"))],
                    ..Change::default()
                },
            );
            transaction.sequence = at + 1;
            zone = zone.replay(&transaction).unwrap();
            journal.push(transaction);
        }
        crate::RECORD_KEYS.with(|count| count.set(0));
        let folded = start.replay_all(&journal).unwrap();
        let keys = crate::RECORD_KEYS.with(core::cell::Cell::get);
        assert_eq!(folded, zone);
        // The index of the list, and the build of the zone at the head, which reads the list again.
        assert!(keys < 3 * 200 + 20 * 10, "{keys} keys");
    }

    /// Each check that the fold shares with the replay one by one gives its own error, with its
    /// fields, from both: a removal not held, a serial before that is not the serial of the zone
    /// while the serial after is ahead of it, a SOA turned off, a record of class CH, a meta type, which
    /// a zone does not hold, an add with a refresh time, a serial that does not move ahead, a thaw, a
    /// freeze with a record, a freeze at another serial, and a serial after that the SOA does not
    /// hold. Review found the serial before never reached, because the case moved the serial
    /// before onto the serial after.
    #[test]
    fn each_check_of_a_fold_gives_its_own_error() {
        let start = zone();
        let name = |text: &str| Name::from_text(text).unwrap();
        let plain = || moving(&start, Change::default());
        let mut cases: Vec<(Transaction, ReplayError)> = Vec::new();
        let mut not_held = plain();
        not_held.removed.push(Removed {
            record: record("nowhere IN A 203.0.113.1"),
            how: Removal::Deleted,
        });
        cases.push((
            not_held,
            ReplayError::NotHeld {
                sequence: 1,
                name: name("nowhere.home.arpa"),
                rtype: RecordType::A,
            },
        ));
        let mut before = plain();
        (before.serial_before, before.serial_after) = (2, 3);
        cases.push((
            before,
            ReplayError::SerialBefore {
                sequence: 1,
                transaction: 2,
                zone: 1,
            },
        ));
        let mut off_soa = plain();
        off_soa.removed[0].how = Removal::TurnedOff;
        cases.push((off_soa, ReplayError::OffSoa { sequence: 1 }));
        let mut chaos = plain();
        chaos.added.push(Added {
            record: Record {
                class: Class::CH,
                ..record("chaos IN A 203.0.113.2")
            },
            refreshed: None,
            how: Addition::New,
        });
        cases.push((
            chaos,
            ReplayError::Class {
                sequence: 1,
                name: name("chaos.home.arpa"),
                rtype: RecordType::A,
                class: Class::CH,
            },
        ));
        let mut signed = plain();
        signed.added.push(Added {
            record: Record {
                rdata: dns_proto::RData::Unknown(
                    dns_proto::UnknownRdata::new(RecordType::new(200), &[0; 4]).unwrap(),
                ),
                ..record("sig IN A 203.0.113.3")
            },
            refreshed: None,
            how: Addition::New,
        });
        cases.push((
            signed,
            ReplayError::NotZoneData {
                sequence: 1,
                name: name("sig.home.arpa"),
                rtype: RecordType::new(200),
            },
        ));
        let mut refreshed = plain();
        refreshed.added[0].refreshed = std::num::NonZeroU64::new(1);
        cases.push((refreshed, ReplayError::TimedSoa { sequence: 1 }));
        let mut back = plain();
        back.serial_after = 1;
        cases.push((
            back,
            ReplayError::SerialNotAhead {
                sequence: 1,
                before: 1,
                after: 1,
            },
        ));
        let mut thaw = Transaction::thaw(1, 1, 2, 1, [1; 16]);
        cases.push((
            thaw.clone(),
            ReplayError::Kind {
                sequence: 1,
                kind: Kind::Thaw,
            },
        ));
        thaw = Transaction::freeze(1, 1, 1, [1; 16]);
        thaw.removed.push(Removed {
            record: record("www 60 IN A 192.0.2.80"),
            how: Removal::Deleted,
        });
        cases.push((
            thaw,
            ReplayError::MarkHoldsRecords {
                sequence: 1,
                kind: Kind::Freeze,
            },
        ));
        cases.push((
            Transaction::freeze(1, 9, 1, [1; 16]),
            ReplayError::FreezeSerial {
                sequence: 1,
                transaction: 9,
                zone: 1,
            },
        ));
        let mut after = plain();
        after.serial_after = 5;
        cases.push((
            after,
            ReplayError::SerialAfter {
                sequence: 1,
                transaction: 5,
                zone: 2,
            },
        ));
        for (transaction, error) in cases {
            assert_eq!(start.replay(&transaction), Err(error.clone()), "{error}");
            assert_eq!(
                start.replay_all([&transaction]),
                Err(error.clone()),
                "{error}"
            );
            let journal = [moving(&start, Change::default()), transaction];
            let first = start.replay(&journal[0]).unwrap();
            let mut second = journal[1].clone();
            second.sequence = 2;
            let each = first.replay(&second);
            assert!(each.is_err(), "{error}: the second transaction replays");
            assert_eq!(start.replay_all([&journal[0], &second]), each, "{error}");
        }
    }
}
