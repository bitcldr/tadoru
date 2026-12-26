//! The record of an ACME DNS-01 challenge: a command of its own kind, and no update of RFC 2136.
//!
//! The record is one TXT record at the owner of a challenge, which the server writes for itself.
//! No update policy reads it. Its type limits what it changes: the payload is opaque, only this
//! module makes one, and the applier builds the record from it under its lock, at the apex of the
//! zone it serves then. An add proves its owner by the placement of a name of `acme_names`, and a
//! removal proves itself by the entry of its add in the ledger.

use dns_proto::{Class, Name, RData, Record, Ttl, Update, UpdateRecord};
use sha2::Digest;
use state::{AcmeAction, AcmeEntry, ControlStore, StoreError};
use tadoru_core::acme::{AcmeOutcome, is_acme_id};
use tadoru_core::{ChangeOrigin, CommandId, CommandState, UnixSeconds};

use super::updates::{UpdateDone, UpdateFailed};
use crate::command::ZonesHandle;
use crate::command::applying::Purpose;
use crate::command::signing::write::Client;
use crate::command::{Command, Payload};
use settings::cross_file::DNS01_LIFETIME;
use settings::live::Snapshot;

/// The record of one DNS-01 challenge to add or to remove. The fields are private, and
/// [`AcmeRecord::add`] and [`AcmeRecord::remove`] are the only ways to make one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AcmeRecord {
    zone: zone::ZoneId,
    owner: Name<'static>,
    value: String,
    change: AcmeChange,
}

/// Why the record of a DNS-01 challenge is not made. `Display` gives the words of the refusal.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum AcmeRecordError {
    /// `node.toml` orders no certificate with the challenge dns-01.
    #[error("node.toml does not order a certificate with dns-01")]
    NotOrdered,
    /// The name is not one of `acme_names`.
    #[error("{name:?} is not a name of acme_names")]
    NotAName { name: String },
    /// The value is not the 43 base64url characters of a SHA-256 digest.
    #[error("{value:?} is not the value of a challenge, 43 base64url characters")]
    Value { value: String },
    /// The record of the name has no place, for this cause.
    #[error("{name:?} {cause}")]
    Unplaced {
        name: String,
        cause: settings::cross_file::Dns01Unplaced,
    },
}

/// What the command does with the record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AcmeChange {
    /// Add it, for this name of `acme_names`.
    Add { name: String },
    /// Remove the record that the add of this command put there.
    Remove { add: CommandId },
}

impl AcmeRecord {
    /// The add of the record of `name`, a name of `acme_names` in the snapshot, with `value`, the
    /// base64url of the digest of its key authorization. The zone and the owner come from the
    /// placement of the name, as the preflight reads it.
    pub fn add(snapshot: &Snapshot, name: &str, value: &str) -> Result<Self, AcmeRecordError> {
        dns01_name(snapshot, name)?;
        checked_value(value)?;
        let (zone, owner) = placed(snapshot, name).map_err(|cause| AcmeRecordError::Unplaced {
            name: name.to_owned(),
            cause,
        })?;
        Ok(Self {
            zone: zone.id().clone(),
            owner,
            value: value.to_owned(),
            change: AcmeChange::Add {
                name: name.to_owned(),
            },
        })
    }

    /// The removal of the record at `owner` with `value` in `zone`, that the add of `add` put
    /// there, from the line of the challenge. It needs no zone served: a zone that is gone refuses
    /// the removal under the lock, and the add then lets its record go.
    pub fn remove(
        zone: zone::ZoneId,
        owner: Name<'static>,
        value: &str,
        add: CommandId,
    ) -> Result<Self, AcmeRecordError> {
        checked_value(value)?;
        Ok(Self {
            zone,
            owner,
            value: value.to_owned(),
            change: AcmeChange::Remove { add },
        })
    }

    /// The zone that takes the record.
    pub fn zone(&self) -> &zone::ZoneId {
        &self.zone
    }

    /// The owner of the record, after the alias where there is one.
    pub fn owner(&self) -> &Name<'static> {
        &self.owner
    }

    /// The value of the record.
    pub fn value(&self) -> &str {
        &self.value
    }

    /// Whether the command adds or removes, and why.
    pub fn change(&self) -> &AcmeChange {
        &self.change
    }

    /// The record itself: one TXT record of class IN with the value as its one string.
    fn record(&self) -> Result<Record<'static>, String> {
        let mut data = vec![u8::try_from(self.value.len()).map_err(|_| "a value too long")?];
        data.extend_from_slice(self.value.as_bytes());
        let text = dns_proto::TxtData::new(&data)
            .ok_or("a value that is no TXT string")?
            .into_owned();
        let ttl = Ttl::new(DNS01_LIFETIME).ok_or("a lifetime out of range")?;
        Ok(Record::new(
            self.owner.clone(),
            Class::IN,
            ttl,
            RData::Txt(text),
        ))
    }

    /// The change as an update of the zone at `apex`, the apex that the zone has under the lock,
    /// which the journal of the zone takes as it takes an update. An add adds the record, and a
    /// removal deletes that one record, whatever the lifetime of the set.
    pub(in crate::command) fn update(&self, apex: &Name<'_>) -> Result<Update<'static>, String> {
        let record = self.record()?;
        let change = match self.change {
            AcmeChange::Add { .. } => UpdateRecord::Add(record),
            AcmeChange::Remove { .. } => UpdateRecord::DeleteRecord(record),
        };
        Update::build(0, apex, &[change]).map_err(|error| error.to_string())
    }

    /// The SHA-256 of the zone, the owner in lowercase and the value, which an add and each
    /// removal of it share.
    fn digest(&self) -> [u8; 32] {
        digest_of(self.zone.as_str(), &self.owner, &self.value)
    }

    /// The entry that the ledger keeps with the row of the command.
    pub(in crate::command) fn entry(&self) -> AcmeEntry {
        AcmeEntry {
            action: match &self.change {
                AcmeChange::Add { .. } => AcmeAction::Add,
                AcmeChange::Remove { add } => AcmeAction::Remove { add: add.clone() },
            },
            digest: self.digest(),
        }
    }

    /// The record in words, which the ledger keeps beside the entry.
    pub(in crate::command) fn txt(&self) -> state::AcmeTxt {
        state::AcmeTxt {
            zone: self.zone.as_str().to_owned(),
            owner: self.owner.to_string(),
            value: self.value.clone(),
        }
    }

    /// The summary of the row of the command, with the first octets of the digest.
    pub(in crate::command) fn summary(&self) -> String {
        let short: String = self.digest()[..8]
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        match &self.change {
            AcmeChange::Add { .. } => format!(
                "acme add TXT at {} in zone {} ({short})",
                self.owner, self.zone
            ),
            AcmeChange::Remove { add } => format!(
                "acme remove TXT at {} in zone {} ({short}), added by {add}",
                self.owner, self.zone
            ),
        }
    }

    /// Every part of the command, into the hash of its identity.
    pub(in crate::command) fn hash(&self, hasher: &mut sha2::Sha256) {
        hasher.update(b"acme-record");
        hasher.update(self.digest());
        match &self.change {
            AcmeChange::Add { name } => {
                hasher.update(b"add");
                hasher.update(name.as_bytes());
            }
            AcmeChange::Remove { add } => {
                hasher.update(b"remove");
                hasher.update(add.as_str().as_bytes());
            }
        }
    }
}

/// The SHA-256 of the id of a zone, an owner in lowercase and a value, each with its length first.
fn digest_of(zone: &str, owner: &Name<'_>, value: &str) -> [u8; 32] {
    let mut hasher = sha2::Sha256::new();
    for part in [
        zone.as_bytes(),
        &owner.wire().to_ascii_lowercase(),
        value.as_bytes(),
    ] {
        hasher.update((part.len() as u64).to_le_bytes());
        hasher.update(part);
    }
    hasher.finalize().into()
}

/// The digest that the transaction of the command `id` with `entry` carries, which the recovery
/// of a start finds it by. It binds the id to what the command changes, so an id used again for
/// another record does not find the transaction of the first.
pub(in crate::command) fn journal_digest(id: &CommandId, entry: &AcmeEntry) -> [u8; 16] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"acme-record");
    let removes = match &entry.action {
        AcmeAction::Add => "",
        AcmeAction::Remove { add } => add.as_str(),
    };
    for part in [id.as_str().as_bytes(), removes.as_bytes(), &entry.digest] {
        hasher.update(&(part.len() as u64).to_le_bytes());
        hasher.update(part);
    }
    let mut first = [0; 16];
    first.copy_from_slice(&hasher.finalize().as_bytes()[..16]);
    first
}

/// `name`, where it is a name of `acme_names` of the snapshot with the challenge dns-01.
fn dns01_name(snapshot: &Snapshot, name: &str) -> Result<(), AcmeRecordError> {
    let acme = snapshot
        .node
        .acme()
        .filter(|acme| matches!(acme.challenge(), settings::AcmeChallenge::Dns01 { .. }));
    match acme {
        Some(acme) if acme.names().iter().any(|named| named == name) => Ok(()),
        Some(_) => Err(AcmeRecordError::NotAName {
            name: name.to_owned(),
        }),
        None => Err(AcmeRecordError::NotOrdered),
    }
}

/// `value`, where it is the 43 base64url characters of a SHA-256 digest (RFC 8555 section 8.4).
fn checked_value(value: &str) -> Result<(), AcmeRecordError> {
    let base64url = value
        .bytes()
        .all(|octet| octet.is_ascii_alphanumeric() || octet == b'-' || octet == b'_');
    match value.len() == 43 && base64url {
        true => Ok(()),
        false => Err(AcmeRecordError::Value {
            value: value.to_owned(),
        }),
    }
}

/// The place of the record of `name` in `snapshot`, as [`settings::cross_file::dns01_place`] gives
/// it for the add of the applier, where the zone of that place keeps a journal. A secondary and a
/// catalog zone keep none, so neither takes a record of a challenge.
fn placed<'s>(
    snapshot: &'s Snapshot,
    name: &str,
) -> Result<(&'s zone::Zone, Name<'static>), settings::cross_file::Dns01Unplaced> {
    let (zone, owner) = settings::cross_file::dns01_place(
        &snapshot.server,
        &snapshot.zones,
        name,
        settings::cross_file::Routes::NotAsked,
    )?;
    settings::cross_file::NoJournal::of(snapshot).takes(zone, owner)
}

/// Why the applier refuses `record` for good against the zone served, `before`, under its lock, or
/// `None`. An add proves its owner by the placement of its name, which holds the TXT set to its
/// lifetime, and refuses a value that stands. A removal proves itself by the entry of its add.
pub(in crate::command) fn refusal(
    record: &AcmeRecord,
    before: &zone::Zone,
    published: &Snapshot,
    control: &ControlStore,
) -> Result<Option<String>, StoreError> {
    let AcmeChange::Add { name } = &record.change else {
        return Ok((!proves(record, control)?).then(|| {
            String::from("the ledger holds no applied add of this record, which proves the removal")
        }));
    };
    if let Err(why) = dns01_name(published, name) {
        return Ok(Some(why.to_string()));
    }
    match placed(published, name) {
        Ok((zone, owner)) if zone.id() == &record.zone && owner == record.owner => {}
        Ok((zone, owner)) => {
            return Ok(Some(format!(
                "{name:?} now places its record at {owner} in zone {}",
                zone.id()
            )));
        }
        Err(why) => return Ok(Some(format!("{name:?} {why}"))),
    }
    let ours = match record.record() {
        Ok(ours) => ours,
        Err(why) => return Ok(Some(why)),
    };
    if let zone::Found::Data(set) = before.look_up(&record.owner, dns_proto::RecordType::TXT)
        && set.iter().any(|held| held.rdata == ours.rdata)
    {
        return Ok(Some(format!(
            "the value stands at {} already, from another command",
            record.owner
        )));
    }
    Ok(None)
}

/// Why the id `id` cannot take `record`, or `None`: the ledger holds a row of it with another
/// entry, or with none. The applier asks under its lock, in one read of the ledger.
pub(in crate::command) fn taken(
    record: &AcmeRecord,
    id: &CommandId,
    control: &ControlStore,
) -> Result<Option<String>, StoreError> {
    Ok(match control.acme_row(id)? {
        Some((_, Some(entry))) if entry == record.entry() => None,
        Some(_) => Some(format!("command {id} was another command")),
        None => None,
    })
}

/// Why the removal `record` waits for its add, or `None`: the ledger holds that add, of the same
/// record, at `received`, so it may have applied and its outcome is not known yet. Such a removal
/// is unsettled rather than refused, and keeps its line.
pub(in crate::command) fn unsettled_add(
    record: &AcmeRecord,
    control: &ControlStore,
) -> Result<Option<String>, StoreError> {
    let AcmeChange::Remove { add } = &record.change else {
        return Ok(None);
    };
    let added = AcmeEntry {
        action: AcmeAction::Add,
        digest: record.digest(),
    };
    Ok(match control.acme_row(add)? {
        Some((row, Some(entry))) if entry == added && row.state == CommandState::Received => {
            Some(format!(
                "the add {add} of this record has no outcome yet, and the next start settles it"
            ))
        }
        _ => None,
    })
}

/// Whether `record` is a removal that the ledger proves: the add it names is applied, of the same
/// zone, and its entry has the digest of the record.
pub(in crate::command) fn proves(
    record: &AcmeRecord,
    control: &ControlStore,
) -> Result<bool, StoreError> {
    let AcmeChange::Remove { add } = &record.change else {
        return Ok(false);
    };
    let (Some(row), Some((entry, _))) = (control.get(add)?, control.acme_entry(add)?) else {
        return Ok(false);
    };
    let origin = ChangeOrigin::Acme {
        zone: record.zone.as_str().to_owned(),
    };
    let added = AcmeEntry {
        action: AcmeAction::Add,
        digest: record.digest(),
    };
    Ok(row.state == CommandState::Activated && row.origin == origin && entry == added)
}

impl ZonesHandle<'_> {
    /// The one entry point of [`Payload::AcmeRecord`]. It makes the whole command of
    /// `record` with `id`, an id of [`tadoru_core::acme::acme_id`] that the task wrote into its
    /// line first, and takes the journal change of an update, with the placement of the record or
    /// the proof of its removal in place of the update policy. An id of another form is refused
    /// before anything is read, and an id that the ledger holds for another record or another
    /// command is refused under the lock, before anything is written.
    ///
    /// The row stays at least 7 days after it finishes, and an add stays while it is held. Then
    /// the prune of the ledger can delete it, so the same id is a new command after that.
    /// [`tadoru_core::acme::acme_id`] draws 128 random bits for each new record, so no other
    /// command takes its id. The task retries an add with the same id (`DNS01_TRIES` of the `acme`
    /// crate), and the 7 days cover those repeats. A caller that passes an id of its own is outside
    /// that guarantee.
    pub fn submit_acme_record(
        self,
        record: AcmeRecord,
        id: CommandId,
        now: UnixSeconds,
    ) -> AcmeOutcome {
        if !is_acme_id(&id) {
            return AcmeOutcome::RefusedFinal(format!(
                "{id} is not the id of an ACME record, acme: and 32 hex digits"
            ));
        }
        let removal = matches!(record.change, AcmeChange::Remove { .. });
        let command = Command {
            id,
            origin: ChangeOrigin::Acme {
                zone: record.zone.as_str().to_owned(),
            },
            authority: tadoru_core::rights::Authority::Server,
            acting: tadoru_core::Acting::server(),
            revision: None,
            payload: Payload::AcmeRecord(record),
        };
        outcome_of(
            self.manager
                .submit_change(command, now.value(), Client::OF_THE_SERVER, &|| now.value()),
            removal,
        )
    }

    /// The answer to a try of the add `id` that the ledger holds already, from its row, under the
    /// lock of the applier, or `None` where the ledger holds no row of `id`. A retry of an add whose
    /// outcome was lost gets its outcome here before anything places its name again, so a name
    /// that moved since cannot refuse an add that may have applied. The row must be the
    /// add of the record at `owner` with `value` in the zone of id `zone`, as its line says. A row
    /// of another command, or of another record, is refused for good, as the applier refuses it. A
    /// failed row whose reason does not read is unsettled, as the applier answers it.
    pub fn answer_acme_repeat(
        self,
        id: &CommandId,
        zone: &str,
        owner: &str,
        value: &str,
    ) -> Option<AcmeOutcome> {
        let Some(owner) = Name::from_text(owner) else {
            return Some(AcmeOutcome::RefusedFinal(format!(
                "{owner:?} is not a name"
            )));
        };
        let added = AcmeEntry {
            action: AcmeAction::Add,
            digest: digest_of(zone, &owner, value),
        };
        let _applying = match self.manager.hold_for(Purpose::Read) {
            Ok(applying) => applying,
            Err(closed) => {
                let error = crate::command::CommandError::from(closed);
                return Some(AcmeOutcome::Unsettled(error.to_string()));
            }
        };
        let (row, entry) = match self.manager.control.acme_row(id) {
            Ok(Some(found)) => found,
            Ok(None) => return None,
            Err(error) => return Some(AcmeOutcome::Unsettled(error.to_string())),
        };
        if entry != Some(added) {
            return Some(AcmeOutcome::RefusedFinal(format!(
                "command {id} was another command"
            )));
        }
        Some(match row.state {
            CommandState::Activated => AcmeOutcome::Applied,
            CommandState::Failed => {
                match row.problem.as_deref().and_then(UpdateFailed::from_problem) {
                    Some(failed) => outcome_of(Err(failed), false),
                    None => AcmeOutcome::Unsettled(format!(
                        "the add {id} failed, and its reason does not read: {:?}",
                        row.problem
                    )),
                }
            }
            state => AcmeOutcome::Unsettled(format!(
                "the add {id} is {}, and the next start settles it",
                state.label()
            )),
        })
    }
}

/// The outcome of a command of a record, from the answer of the applier. `removal` tells a removal
/// that found nothing from an add.
fn outcome_of(result: Result<UpdateDone, UpdateFailed>, removal: bool) -> AcmeOutcome {
    match result {
        // A repeat is the change that went in before under this id. An add that changed nothing
        // found its value standing, which its check refuses first.
        Ok(UpdateDone::Applied | UpdateDone::Repeated) => AcmeOutcome::Applied,
        Ok(UpdateDone::Unchanged) if removal => AcmeOutcome::Gone,
        Ok(UpdateDone::Unchanged) => AcmeOutcome::Applied,
        Err(UpdateFailed::Refused { reason, .. }) => AcmeOutcome::RefusedFinal(reason),
        // A record of a challenge meets a frozen zone as `Waits`. A frozen zone thaws, so a retry
        // can apply, as for `Waits`.
        Err(
            UpdateFailed::Waits { reason }
            | UpdateFailed::Frozen { reason }
            | UpdateFailed::Failed { reason },
        ) => AcmeOutcome::RefusedRetry(reason),
        Err(
            unsettled @ (UpdateFailed::Unsettled { .. }
            | UpdateFailed::NotKnown { .. }
            | UpdateFailed::Command(_)
            | UpdateFailed::Abandoned),
        ) => AcmeOutcome::Unsettled(unsettled.to_string()),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod book_tests;
#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests;
