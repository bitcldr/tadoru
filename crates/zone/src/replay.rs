//! A transaction of the journal replayed onto a zone
//! (`09-authoritative-zones/05-dynamic-updates.md`).
//!
//! Pure: [`Zone::replay`] takes a zone and one transaction and gives the zone after it, or the
//! reason the transaction does not fit the zone. The journal holds the change that
//! [`Zone::update`] made, and the update builds the zone after by replaying that change, so a
//! replay of the journal gives the zone that the update served. A transaction that does not fit
//! gives no zone at all, so a caller cannot serve half of one.

use std::collections::HashSet;

use dns_proto::{Class, Name, Record, RecordType};

use crate::journal::{Addition, Kind, Removal, Transaction};
use crate::master::not_record_data;
use crate::serial::is_ahead;
use crate::update::Replaying;
use crate::{Origin, Zone, ZoneError, made_by_a_signer, record_key};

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
    /// A freeze, a thaw or a base that holds a record. The reader never gives one, because the
    /// writer refuses it.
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
    /// A record turned off or on, which a later task replays (`07-zone-types.md`).
    #[error(
        "transaction {sequence} turns a record off or on, which this build does not replay yet"
    )]
    TurnedOffOrOn { sequence: u64 },
    /// An added record with a refresh time, which the task of aging replays.
    #[error(
        "transaction {sequence} adds a record with a refresh time, which this build does not \
         replay yet"
    )]
    Refreshed { sequence: u64 },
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
    /// A change whose serial after is not ahead of its serial before by RFC 1982, which no update
    /// writes.
    #[error("transaction {sequence} moves the serial from {before} to {after}, which is not ahead")]
    SerialNotAhead {
        sequence: u64,
        before: u32,
        after: u32,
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
    /// A record that the transaction adds, which the zone already holds.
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

impl Zone {
    /// The zone after `transaction`, a change that the journal holds.
    ///
    /// Every record is of class IN, and an added record is of a type that a zone file holds. The
    /// serial moves ahead by RFC 1982, from the zone's serial to the serial after. Each removed
    /// record must be in the zone as written, as [`crate::Change`] counts a record: its owner in
    /// its case, its type, its data and its lifetime. Each added record must be new to its set. A
    /// record of a set keeps its place, and an added record goes after the others. [`Zone::update`]
    /// builds the zone after the same way from its change, so the replay of the change of an
    /// update, onto the zone before it, gives the zone after it, set by set in order.
    ///
    /// A freeze changes no record: the zone after it is the same zone, where the freeze holds no
    /// record and records the serial of the zone. A thaw and a base are refused, because no
    /// replay crosses a base.
    pub fn replay(&self, transaction: &Transaction) -> Result<Zone, ReplayError> {
        let sequence = transaction.sequence;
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
        if transaction.kind.is_mark()
            && !(transaction.removed.is_empty() && transaction.added.is_empty())
        {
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
                let serial = self.soa().serial;
                return if transaction.serial_before == serial {
                    Ok(self.clone())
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
        let turned = transaction
            .removed
            .iter()
            .any(|removed| removed.how != Removal::Deleted)
            || transaction
                .added
                .iter()
                .any(|added| added.how != Addition::New);
        if turned {
            return Err(ReplayError::TurnedOffOrOn { sequence });
        }
        if transaction
            .added
            .iter()
            .any(|added| added.refreshed.is_some())
        {
            return Err(ReplayError::Refreshed { sequence });
        }
        let records = transaction
            .removed
            .iter()
            .map(|removed| &removed.record)
            .chain(transaction.added.iter().map(|added| &added.record));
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
        if !is_ahead(transaction.serial_after, transaction.serial_before) {
            return Err(ReplayError::SerialNotAhead {
                sequence,
                before: transaction.serial_before,
                after: transaction.serial_after,
            });
        }
        let serial = self.soa().serial;
        if transaction.serial_before != serial {
            return Err(ReplayError::SerialBefore {
                sequence,
                transaction: transaction.serial_before,
                zone: serial,
            });
        }
        let mut replaying = Replaying::of_zone(self);
        for removed in &transaction.removed {
            if !replaying.remove_as_written(&removed.record) {
                return Err(not_held(sequence, &removed.record));
            }
        }
        // An add of a record that the files hold turned off changes nothing, as in an update
        // (`07-zone-types.md`, ADR-069): the record stays off. A SOA is never turned off, so the
        // serial still moves.
        let types: HashSet<RecordType> = transaction
            .added
            .iter()
            .map(|added| added.record.record_type())
            .collect();
        let off = self.turned_off_keys(&types);
        for added in &transaction.added {
            if off.contains(&record_key(&added.record)) {
                continue;
            }
            if !replaying.insert_new(added.record.clone()) {
                return Err(held(sequence, &added.record));
            }
        }
        let zone = self
            .with_records(replaying.into_records())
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
}

fn not_held(sequence: u64, record: &Record<'static>) -> ReplayError {
    ReplayError::NotHeld {
        sequence,
        name: record.name.clone(),
        rtype: record.record_type(),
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
