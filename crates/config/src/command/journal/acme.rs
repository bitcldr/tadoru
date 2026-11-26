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
use tadoru_core::{ChangeOrigin, CommandId, CommandState};

use super::updates::{UpdateDone, UpdateFailed};
use crate::command::{Command, ConfigManager, Payload};
use crate::cross_file::DNS01_LIFETIME;
use crate::live::Snapshot;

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
        cause: crate::cross_file::Dns01Unplaced,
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
        let (zone, owner) = crate::cross_file::dns01_place(
            &snapshot.server,
            &snapshot.zones,
            name,
            crate::cross_file::Routes::NotAsked,
        )
        .map_err(|cause| AcmeRecordError::Unplaced {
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
        .filter(|acme| matches!(acme.challenge(), crate::AcmeChallenge::Dns01 { .. }));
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
    let placed = crate::cross_file::dns01_place(
        &published.server,
        &published.zones,
        name,
        crate::cross_file::Routes::NotAsked,
    );
    match placed {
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

impl ConfigManager {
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
    pub fn submit_acme_record(&self, record: AcmeRecord, id: CommandId, now: i64) -> AcmeOutcome {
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
            revision: None,
            payload: Payload::AcmeRecord(record),
        };
        outcome_of(self.submit_change(command, now, &|| true, &|| now), removal)
    }

    /// The answer to a try of the add `id` that the ledger holds already, from its row, under the
    /// lock of the applier, or `None` where the ledger holds no row of `id`. A retry of an add whose
    /// outcome was lost gets its outcome here before anything places its name again, so a name
    /// that moved since cannot refuse an add that may have applied. The row must be the
    /// add of the record at `owner` with `value` in the zone of id `zone`, as its line says. A row
    /// of another command, or of another record, is refused for good, as the applier refuses it. A
    /// failed row whose reason does not read is unsettled, as the applier answers it.
    pub fn answer_acme_repeat(
        &self,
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
        let _applying = match self.hold_applying() {
            Ok(applying) => applying,
            Err(closed) => {
                let error = crate::command::CommandError::from(closed);
                return Some(AcmeOutcome::Unsettled(error.to_string()));
            }
        };
        let (row, entry) = match self.control.acme_row(id) {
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
            | UpdateFailed::Command(_)
            | UpdateFailed::Abandoned),
        ) => AcmeOutcome::Unsettled(unsettled.to_string()),
    }
}

#[cfg_attr(not(debug_assertions), allow(dead_code, unused_imports))]
#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use crate::command::tests::{ZONE_RECORDS, id, manager};
    use std::sync::Arc;
    use tadoru_core::acme::acme_id;

    /// A value of a challenge.
    const VALUE: &str = "JeUeUdF39EZk2D5NExf0aKLwhnjoNk6Pl4QuOeofDQk";
    /// Another value of a challenge.
    const OTHER: &str = "AeUeUdF39EZk2D5NExf0aKLwhnjoNk6Pl4QuOeofDQk";

    /// A manager that serves `example.test` with no update policy, and orders a certificate of
    /// `example.test` with dns-01.
    fn serving() -> (tempfile::TempDir, ConfigManager, Arc<crate::live::Live>) {
        serving_with(ZONE_RECORDS)
    }

    /// The same, with `records` as the records of the zone.
    fn serving_with(records: &str) -> (tempfile::TempDir, ConfigManager, Arc<crate::live::Live>) {
        let (dir, manager) = manager();
        let live = Arc::new(crate::live::Live::starting());
        let manager = manager.with_live(Arc::clone(&live));
        change(
            &manager,
            "add-zone",
            Payload::Batch(vec![
                file(
                    "zones/example-test/zone.toml",
                    "name = \"example.test\"\nkind = \"primary\"\nquery_from = [\"0.0.0.0/0\", \"::/0\"]\n",
                ),
                file("zones/example-test/records.zone", records),
            ]),
        );
        change(
            &manager,
            "acme-node",
            Payload::ReplaceFile {
                path: std::path::PathBuf::from(crate::node::FILE),
                content: "tls_listen = [\"127.0.0.1:8853\"]\nacme_terms_agreed = true\n\
                          acme_challenge = \"dns-01\"\nacme_names = [\"example.test\"]\n"
                    .into(),
            },
        );
        (dir, manager, live)
    }

    /// A file of a batch.
    fn file(path: &str, content: &str) -> Payload {
        Payload::CreateFile {
            path: std::path::PathBuf::from(path),
            content: content.into(),
        }
    }

    /// Submit `payload` from the files, as a revision.
    fn change(manager: &ConfigManager, name: &str, payload: Payload) {
        manager
            .submit(
                Command {
                    id: id(name),
                    origin: ChangeOrigin::Filesystem,
                    revision: None,
                    payload,
                },
                150,
            )
            .unwrap();
    }

    /// The TXT set at the owner of the challenge in the zone served.
    fn txt(live: &crate::live::Live) -> Vec<Record<'static>> {
        let snapshot = live.load();
        let zone = snapshot
            .zones
            .iter()
            .find(|zone| zone.id().as_str() == "example-test")
            .unwrap();
        match zone.look_up(&owner(), dns_proto::RecordType::TXT) {
            zone::Found::Data(set) => set.to_vec(),
            _ => Vec::new(),
        }
    }

    fn owner() -> Name<'static> {
        Name::from_text("_acme-challenge.example.test").unwrap()
    }

    fn example_test() -> zone::ZoneId {
        zone::ZoneId::new("example-test").unwrap()
    }

    /// The removal of `value` that the add of `add` put at the owner of `example.test`.
    fn removal(value: &str, add: &CommandId) -> AcmeRecord {
        AcmeRecord::remove(example_test(), owner(), value, add.clone()).unwrap()
    }

    /// Add the record of `example.test` with `value`, and give the id of the add.
    fn added(manager: &ConfigManager, live: &crate::live::Live, value: &str) -> CommandId {
        added_at(manager, live, value, 200)
    }

    /// [`added`] at the time `now`.
    fn added_at(
        manager: &ConfigManager,
        live: &crate::live::Live,
        value: &str,
        now: i64,
    ) -> CommandId {
        let record = AcmeRecord::add(&live.load(), "example.test", value).unwrap();
        let add = acme_id();
        assert_eq!(
            manager.submit_acme_record(record, add.clone(), now),
            AcmeOutcome::Applied
        );
        add
    }

    /// Whether the ledger holds the add `add` for its record.
    fn held(manager: &ConfigManager, add: &CommandId) -> bool {
        manager.control.acme_entry(add).unwrap().unwrap().1
    }

    /// A request to add is made from a name of `acme_names` with dns-01, placed as the preflight
    /// places it, with a value of 43 base64url characters. A removal is made from the data of its
    /// line alone. The update takes the apex it is given. A revision refuses the payload.
    #[test]
    fn a_request_comes_from_a_name_of_acme_names_or_from_its_line() {
        let (_dir, manager, live) = serving();
        let record = AcmeRecord::add(&live.load(), "example.test", VALUE).unwrap();
        assert_eq!(record.zone().as_str(), "example-test");
        assert_eq!(record.owner(), &owner());
        assert_eq!(record.value(), VALUE);
        let name = "example.test".to_owned();
        assert_eq!(record.change(), &AcmeChange::Add { name });
        let other = AcmeRecord::add(&live.load(), "other.example.test", VALUE).unwrap_err();
        assert_eq!(
            other,
            AcmeRecordError::NotAName {
                name: "other.example.test".into()
            }
        );
        let short = AcmeRecordError::Value {
            value: "short".into(),
        };
        assert_eq!(
            AcmeRecord::add(&live.load(), "example.test", "short"),
            Err(short.clone())
        );
        let gone = zone::ZoneId::new("gone-zone").unwrap();
        assert!(AcmeRecord::remove(gone, owner(), VALUE, acme_id()).is_ok());
        assert_eq!(
            AcmeRecord::remove(example_test(), owner(), "short", acme_id()),
            Err(short)
        );
        let apex = Name::from_text("test").unwrap();
        assert_eq!(record.update(&apex).unwrap().zone().name, apex);
        assert!(is_acme_id(&acme_id()));
        let command = Command {
            id: id("as-revision"),
            origin: ChangeOrigin::Filesystem,
            revision: None,
            payload: Payload::AcmeRecord(record),
        };
        assert!(manager.submit_update(command.clone(), 200).is_err());
        assert!(manager.submit(command, 200).is_err());
        assert!(txt(&live).is_empty(), "nothing went in");
    }

    /// Each cause of a record that is not made reads as the words of its refusal. A name with no
    /// place keeps the cause of the placement, behind the quoted name. Breaks: swap two arms of
    /// the checks, or take the quoted name out of the words of a placement.
    #[test]
    fn a_record_that_is_not_made_names_its_cause_in_words() {
        let (_dir, manager, live) = serving();
        let not_a_name = AcmeRecord::add(&live.load(), "other.example.test", VALUE).unwrap_err();
        assert_eq!(
            not_a_name.to_string(),
            "\"other.example.test\" is not a name of acme_names"
        );
        let short = AcmeRecord::add(&live.load(), "example.test", "short").unwrap_err();
        assert_eq!(
            short.to_string(),
            "\"short\" is not the value of a challenge, 43 base64url characters"
        );
        change(
            &manager,
            "two-names",
            Payload::ReplaceFile {
                path: std::path::PathBuf::from(crate::node::FILE),
                content: "tls_listen = [\"127.0.0.1:8853\"]\nacme_terms_agreed = true\n\
                          acme_challenge = \"dns-01\"\n\
                          acme_names = [\"example.test\", \"nowhere.invalid\"]\n"
                    .into(),
            },
        );
        let unplaced = AcmeRecord::add(&live.load(), "nowhere.invalid", VALUE).unwrap_err();
        assert!(
            matches!(
                &unplaced,
                AcmeRecordError::Unplaced {
                    name,
                    cause: crate::cross_file::Dns01Unplaced::OwnerUnanswered { .. },
                } if name == "nowhere.invalid"
            ),
            "{unplaced:?}"
        );
        assert_eq!(
            unplaced.to_string(),
            "\"nowhere.invalid\" has its record at _acme-challenge.nowhere.invalid., which is in \
             no zone of this server. Add a zone that holds it, or set another acme_challenge"
        );
        change(
            &manager,
            "no-acme",
            Payload::ReplaceFile {
                path: std::path::PathBuf::from(crate::node::FILE),
                content: String::new(),
            },
        );
        let not_ordered = AcmeRecord::add(&live.load(), "example.test", VALUE).unwrap_err();
        assert_eq!(not_ordered, AcmeRecordError::NotOrdered);
        assert_eq!(
            not_ordered.to_string(),
            "node.toml does not order a certificate with dns-01"
        );
    }

    /// The record of a challenge goes into a zone that names no update policy, as one transaction
    /// of its journal, with a lifetime of 60 seconds and the origin `acme`, and its add is held. A
    /// retry with the same id is a repeat. The removal that its add proves takes it out and lets
    /// the add go. A second removal finds it gone, with no transaction and the serial where it was.
    #[test]
    fn a_challenge_record_comes_and_goes_without_an_update_policy() {
        let (_dir, manager, live) = serving();
        let record = AcmeRecord::add(&live.load(), "example.test", VALUE).unwrap();
        let add = acme_id();
        let outcome = manager.submit_acme_record(record.clone(), add.clone(), 200);
        assert_eq!(outcome, AcmeOutcome::Applied);
        let set = txt(&live);
        assert_eq!((set.len(), set[0].ttl.seconds()), (1, DNS01_LIFETIME));
        let row = manager.control.get(&add).unwrap().unwrap();
        let origin = ChangeOrigin::Acme {
            zone: "example-test".into(),
        };
        assert_eq!(row.origin, origin);
        assert_eq!((row.revision, row.state), (None, CommandState::Activated));
        assert!(held(&manager, &add));
        let words = state::AcmeTxt {
            zone: "example-test".into(),
            owner: "_acme-challenge.example.test.".into(),
            value: VALUE.into(),
        };
        let holding = state::HeldAdd {
            id: add.clone(),
            state: CommandState::Activated,
            record: Some(words),
        };
        assert_eq!(manager.control.held_adds().unwrap(), [holding]);
        let again = manager.submit_acme_record(record, add.clone(), 210);
        assert_eq!(again, AcmeOutcome::Applied, "a repeat");

        let removing = acme_id();
        let outcome = manager.submit_acme_record(removal(VALUE, &add), removing.clone(), 220);
        assert_eq!(outcome, AcmeOutcome::Applied);
        assert!(txt(&live).is_empty());
        assert!(!held(&manager, &add));
        assert!(manager.control.held_adds().unwrap().is_empty());
        let places = |id: &CommandId| manager.control.places_of(id).unwrap().len();
        assert_eq!((places(&add), places(&removing)), (1, 1));
        let serial = |live: &crate::live::Live| {
            let snapshot = live.load();
            let zone = snapshot
                .zones
                .iter()
                .find(|zone| zone.id() == &example_test());
            zone.unwrap().soa().serial
        };
        let before = serial(&live);
        let second = acme_id();
        let outcome = manager.submit_acme_record(removal(VALUE, &add), second.clone(), 230);
        assert_eq!(outcome, AcmeOutcome::Gone);
        assert_eq!((places(&second), serial(&live)), (0, before));
    }

    /// The record of a challenge takes a row at the time of its add, and its removal deletes the
    /// row. Break: skip the writer of an ACME record.
    #[test]
    fn a_challenge_record_takes_a_row_and_its_removal_deletes_it() {
        let (_dir, manager, live) = serving();
        manager.start_record_times();
        let record = AcmeRecord::add(&live.load(), "example.test", VALUE).unwrap();
        let add = acme_id();
        assert_eq!(
            manager.submit_acme_record(record, add.clone(), 200),
            AcmeOutcome::Applied
        );
        let set = txt(&live);
        let digest = zone::RecordIdentity::of(&set[0]).octets();
        let row = |manager: &ConfigManager| {
            manager
                .times_known(&example_test())
                .flatten()
                .expect("the zone is known")
                .rows
                .get(&digest)
                .map(|timed| timed.at())
        };
        assert_eq!(row(&manager), Some(200));
        let removing = acme_id();
        assert_eq!(
            manager.submit_acme_record(removal(VALUE, &add), removing, 220),
            AcmeOutcome::Applied
        );
        assert_eq!(row(&manager), None);
    }

    /// An add past the room of its zone is refused for good, and holds nothing.
    #[test]
    fn an_add_past_the_room_of_its_zone_is_refused_for_good() {
        let (_dir, manager, live) = serving();
        let bound = live
            .load()
            .zones
            .iter()
            .find(|zone| zone.id() == &example_test())
            .unwrap()
            .text_bound();
        manager.set_room_for_tests(bound, u64::MAX);
        let record = AcmeRecord::add(&live.load(), "example.test", VALUE).unwrap();
        let refused = acme_id();
        let outcome = manager.submit_acme_record(record, refused.clone(), 200);
        let AcmeOutcome::RefusedFinal(reason) = outcome else {
            panic!("an add past the room is refused for good: {outcome:?}");
        };
        assert!(reason.contains("one zone file holds"), "{reason}");
        assert!(!held(&manager, &refused), "a refused add wrote nothing");
        assert!(txt(&live).is_empty());
    }

    /// An add whose own zone fills the set, with no other zone past its base, promises no
    /// checkpoint: nothing is due, and the reason says to make room. Review found the checkpoints
    /// promised where none came.
    #[test]
    fn an_add_that_fills_the_set_alone_promises_no_checkpoint() {
        let (_dir, manager, live) = serving();
        manager.set_room_for_tests(u64::MAX, 1);
        let record = AcmeRecord::add(&live.load(), "example.test", VALUE).unwrap();
        let outcome = manager.submit_acme_record(record, acme_id(), 200);
        let AcmeOutcome::RefusedRetry(reason) = outcome else {
            panic!("an add past the room of the set waits: {outcome:?}");
        };
        assert!(reason.contains("Remove records"), "{reason}");
        assert!(!reason.contains("noted due"), "{reason}");
        assert!(!reason.contains("checkpoint gives back"), "{reason}");
        assert!(manager.checkpoints.lock().unwrap().due.is_empty());
    }

    /// A zone held stopped counts one whole master file, and no checkpoint comes for it: the
    /// refusal names it, with its way out, and promises it no checkpoint.
    #[test]
    fn an_add_past_a_held_zone_names_it_and_its_way_out() {
        use super::super::updates::tests::add_room_zone;
        let (_dir, manager, live) = serving();
        add_room_zone(&manager);
        let other = zone::ZoneId::new("other-test").unwrap();
        manager
            .stopped
            .lock()
            .unwrap()
            .insert(other.clone(), std::sync::Arc::from("held for the test"));
        let record = manager
            .recorded_generation(live.load().revision)
            .unwrap()
            .unwrap();
        let total: u64 = record.manifest.iter().map(|entry| entry.bytes).sum();
        manager.set_room_for_tests(1 << 20, total + (1 << 19));
        let add = AcmeRecord::add(&live.load(), "example.test", VALUE).unwrap();
        let outcome = manager.submit_acme_record(add, acme_id(), 200);
        let AcmeOutcome::RefusedRetry(reason) = outcome else {
            panic!("an add past a held zone waits: {outcome:?}");
        };
        for words in [
            "These zones count one whole master file, and no checkpoint comes for them on its own: \
             other-test",
            "`tadoru zone journal remake <zone-id>` binds a zone",
        ] {
            assert!(reason.contains(words), "{words}: {reason}");
        }
        assert!(!reason.contains("noted due"), "{reason}");
    }

    /// An add past the room of the set waits, the zones with updates are noted due, and once a
    /// checkpoint of one frees its room, the add applies.
    #[test]
    fn an_add_past_the_room_of_the_set_waits_for_a_checkpoint() {
        use super::super::updates::tests::{add_room_zone, other_command};
        let (_dir, manager, live) = serving();
        add_room_zone(&manager);
        manager.submit_update(other_command("o1", 7), 150).unwrap();
        let other = zone::ZoneId::new("other-test").unwrap();
        let snapshot = live.load();
        let record = manager
            .recorded_generation(snapshot.revision)
            .unwrap()
            .unwrap();
        let total: u64 = record.manifest.iter().map(|entry| entry.bytes).sum();
        let served = |id: &zone::ZoneId| {
            snapshot
                .zones
                .iter()
                .find(|zone| zone.id() == id)
                .unwrap()
                .text_bound()
        };
        let size = |zone: &str| {
            let path = std::path::PathBuf::from(format!("zones/{zone}/records.zone"));
            record
                .manifest
                .iter()
                .find(|entry| entry.path == path)
                .unwrap()
                .bytes
        };
        // Room for the add with the other zone checkpointed, and none while it waits.
        let set = total - size("example-test") + served(&example_test()) + 200;
        assert!(served(&other) - size("other-test") > 400);
        manager.set_room_for_tests(u64::MAX, set);
        let record_of = || AcmeRecord::add(&live.load(), "example.test", VALUE).unwrap();
        let waiting = acme_id();
        let outcome = manager.submit_acme_record(record_of(), waiting.clone(), 200);
        let AcmeOutcome::RefusedRetry(reason) = outcome else {
            panic!("an add past the room of the set waits: {outcome:?}");
        };
        // The zone, the reason and the way out.
        for words in [
            "This change of zone example-test needs that room",
            "a whole configuration holds",
            "Remove records, or make the configuration smaller",
            "These zones are noted due, and each checkpoint gives back the room past its file: \
             other-test",
            "Once there is room, the next order puts the record in",
        ] {
            assert!(reason.contains(words), "{words}: {reason}");
        }
        assert!(!held(&manager, &waiting));
        assert!(
            manager.checkpoints.lock().unwrap().due.contains_key(&other),
            "the other zone is due"
        );
        manager
            .checkpoint(&other, crate::command::tests::by_hand(), 210)
            .unwrap();
        let outcome = manager.submit_acme_record(record_of(), acme_id(), 220);
        assert_eq!(outcome, AcmeOutcome::Applied);
    }

    /// The add checks again under the lock: a name gone from `acme_names` since the request was
    /// made is refused for good.
    #[test]
    fn an_add_is_held_to_its_name() {
        let (_dir, manager, live) = serving();
        let record = AcmeRecord::add(&live.load(), "example.test", VALUE).unwrap();
        change(
            &manager,
            "other-names",
            Payload::ReplaceFile {
                path: std::path::PathBuf::from(crate::node::FILE),
                content: "tls_listen = [\"127.0.0.1:8853\"]\nacme_terms_agreed = true\n\
                          acme_challenge = \"dns-01\"\nacme_names = [\"ns.example.test\"]\n"
                    .into(),
            },
        );
        let refused = acme_id();
        let outcome = manager.submit_acme_record(record, refused.clone(), 200);
        let AcmeOutcome::RefusedFinal(reason) = outcome else {
            panic!("a name gone from acme_names is refused for good");
        };
        assert!(reason.contains("is not a name of acme_names"), "{reason}");
        assert!(!held(&manager, &refused), "a refused add wrote nothing");
    }

    /// The add refuses for good an owner whose TXT set has another lifetime than 60 seconds, and a
    /// value that stands there already. A set of 60 seconds takes the record beside its own values.
    #[test]
    fn an_add_is_held_to_the_lifetime_and_the_values_that_stand() {
        let (_dir, manager, live) = serving();
        let record = AcmeRecord::add(&live.load(), "example.test", VALUE).unwrap();
        let records = format!("{ZONE_RECORDS}_acme-challenge 300 IN TXT \"old\"\n");
        let zone_file = "zones/example-test/records.zone";
        let replace = Payload::ReplaceFile {
            path: std::path::PathBuf::from(zone_file),
            content: records,
        };
        change(&manager, "longer-set", replace);
        let AcmeOutcome::RefusedFinal(reason) = manager.submit_acme_record(record, acme_id(), 200)
        else {
            panic!("a set of 300 seconds is refused for good");
        };
        assert!(reason.contains("a lifetime of 300 seconds"), "{reason}");

        let standing = format!("{ZONE_RECORDS}_acme-challenge 60 IN TXT \"{VALUE}\"\n");
        let (_dir, manager, live) = serving_with(&standing);
        let record = AcmeRecord::add(&live.load(), "example.test", VALUE).unwrap();
        let AcmeOutcome::RefusedFinal(reason) = manager.submit_acme_record(record, acme_id(), 200)
        else {
            panic!("a value that stands is refused for good");
        };
        assert!(reason.contains("stands at _acme-challenge.example.test. already"));

        let beside = format!("{ZONE_RECORDS}_acme-challenge 60 IN TXT \"old\"\n");
        let (_dir, manager, live) = serving_with(&beside);
        added(&manager, &live, VALUE);
        assert_eq!(txt(&live).len(), 2);
    }

    /// The entry point makes the whole command, with an id of `acme:` and 128 bits in hex: an id of
    /// another form is refused before its row, and so is an id that the ledger holds for another
    /// record or another command, before its row and where the row comes first. A removal that no
    /// applied add of the same record proves is refused for good, and lets nothing go.
    #[test]
    fn a_challenge_record_takes_its_own_entry_point_and_proves_itself() {
        let (_dir, manager, live) = serving();
        let record = AcmeRecord::add(&live.load(), "example.test", VALUE).unwrap();
        for forged in [
            "update:0123",
            "acme:0123",
            "acme:0123456789ABCDEF0123456789ABCDEF",
        ] {
            let outcome = manager.submit_acme_record(record.clone(), id(forged), 200);
            assert!(matches!(outcome, AcmeOutcome::RefusedFinal(_)), "{forged}");
            assert_eq!(manager.control.get(&id(forged)).unwrap(), None, "{forged}");
        }
        let add = added(&manager, &live, VALUE);
        let again = AcmeRecord::add(&live.load(), "example.test", OTHER).unwrap();
        let outcome = manager.submit_acme_record(again.clone(), add.clone(), 210);
        assert!(
            matches!(outcome, AcmeOutcome::RefusedFinal(_)),
            "an id used again"
        );
        assert_eq!(txt(&live).len(), 1);
        for (value, claimed) in [(OTHER, add.clone()), (VALUE, acme_id())] {
            let refused = manager.submit_acme_record(removal(value, &claimed), acme_id(), 220);
            let AcmeOutcome::RefusedFinal(reason) = refused else {
                panic!("{value}: an unproved removal is refused for good: {refused:?}");
            };
            assert!(reason.contains("proves the removal"), "{reason}");
        }
        assert_eq!(txt(&live).len(), 1);
        assert!(held(&manager, &add));

        // An id of the form of a challenge that a change of the files holds is another command, at
        // the entry point and where the row comes first.
        let taken = acme_id();
        change(&manager, taken.as_str(), Payload::Adopt);
        let outcome = manager.submit_acme_record(again.clone(), taken.clone(), 215);
        assert!(
            matches!(outcome, AcmeOutcome::RefusedFinal(_)),
            "{outcome:?}"
        );
        let command = Command {
            id: taken,
            origin: ChangeOrigin::Acme {
                zone: "example-test".into(),
            },
            revision: None,
            payload: Payload::AcmeRecord(again),
        };
        let raced = manager.submit_change(command, 215, &|| true, &|| 215);
        assert!(
            matches!(raced, Err(UpdateFailed::Refused { .. })),
            "{raced:?}"
        );
    }

    /// A zone that is frozen or turned off refuses a change for now, and a removal keeps its add
    /// held until the thaw lets it in. A zone that is gone refuses a removal for good, and its add goes with it.
    #[test]
    fn a_change_is_refused_for_now_or_for_good() {
        let (_dir, manager, live) = serving();
        let add = added(&manager, &live, VALUE);
        let origin = ChangeOrigin::Filesystem;
        manager
            .freeze(&example_test(), id("freeze"), origin, 300)
            .unwrap();
        let record = AcmeRecord::add(&live.load(), "example.test", OTHER).unwrap();
        for record in [record, removal(VALUE, &add)] {
            let tried = acme_id();
            for at in [310, 320] {
                let outcome = manager.submit_acme_record(record.clone(), tried.clone(), at);
                let AcmeOutcome::RefusedRetry(reason) = outcome else {
                    panic!("{at}: a frozen zone refuses for now: {outcome:?}");
                };
                // The zone, the reason and the way out.
                for words in [
                    "zone example-test is frozen",
                    "Thaw it with tadoru zone thaw example-test, and the next order puts the \
                     record in",
                ] {
                    assert!(reason.contains(words), "{words}: {reason}");
                }
            }
        }
        assert!(held(&manager, &add));
        // The thaw lets the removal in.
        let origin = ChangeOrigin::Filesystem;
        manager
            .thaw(
                &example_test(),
                id("thaw"),
                origin,
                330,
                crate::ThawSerial::AsWritten,
            )
            .unwrap();
        let outcome = manager.submit_acme_record(removal(VALUE, &add), acme_id(), 340);
        assert_eq!(outcome, AcmeOutcome::Applied);
        assert!(!held(&manager, &add));

        let (_dir, manager, live) = serving();
        let add = added(&manager, &live, VALUE);
        let off = "name = \"example.test\"\nkind = \"primary\"\nquery_from = [\"0.0.0.0/0\", \"::/0\"]\nenabled = false\n";
        let zone_toml = "zones/example-test/zone.toml";
        let replace = Payload::ReplaceFile {
            path: std::path::PathBuf::from(zone_toml),
            content: off.into(),
        };
        change(&manager, "turn-off", replace);
        let outcome = manager.submit_acme_record(removal(VALUE, &add), acme_id(), 310);
        let AcmeOutcome::RefusedRetry(reason) = outcome else {
            panic!("a zone turned off refuses for now: {outcome:?}");
        };
        assert!(reason.contains("turned off"), "{reason}");
        assert!(held(&manager, &add));

        let delete = |path: &str| Payload::DeleteFile {
            path: std::path::PathBuf::from(path),
        };
        let gone = Payload::Batch(vec![
            delete(zone_toml),
            delete("zones/example-test/records.zone"),
        ]);
        change(&manager, "delete-zone", gone);
        let outcome = manager.submit_acme_record(removal(VALUE, &add), acme_id(), 320);
        let AcmeOutcome::RefusedFinal(reason) = outcome else {
            panic!("a zone that is gone refuses for good: {outcome:?}");
        };
        assert!(reason.contains("not one this server holds"), "{reason}");
        assert!(!held(&manager, &add));
    }

    /// An add whose outcome the ledger does not take is served, and the ledger takes its place
    /// alone. Its row waits for the recovery, so it is unsettled rather than applied, and a retry of
    /// its id is unsettled too.
    #[cfg(debug_assertions)]
    #[test]
    fn an_add_that_the_ledger_did_not_finish_is_unsettled() {
        let (_dir, manager, live) = serving();
        manager
            .control
            .lock_for_tests()
            .execute_batch(
                "CREATE TRIGGER no_journal_places BEFORE INSERT ON journal_places \
                 BEGIN SELECT RAISE(ABORT, 'no journal_places'); END;",
            )
            .unwrap();
        let record = AcmeRecord::add(&live.load(), "example.test", VALUE).unwrap();
        let add = acme_id();
        for at in [200, 210] {
            let outcome = manager.submit_acme_record(record.clone(), add.clone(), at);
            assert!(
                matches!(outcome, AcmeOutcome::Unsettled(_)),
                "{at}: {outcome:?}"
            );
        }
        assert_eq!(txt(&live).len(), 1);
        let row = manager.control.get(&add).unwrap().unwrap();
        assert_eq!(row.state, CommandState::Received);
    }

    /// The removal of an add that applied while the ledger took its place alone waits: the add is at
    /// `received`, so the removal is unsettled, writes no row, and the record and its hold stay.
    /// A repeat of the add answers from its row, whatever its name places now: unsettled while it
    /// waits, and refused for good for an id of another command.
    #[cfg(debug_assertions)]
    #[test]
    fn a_removal_waits_for_an_add_that_has_no_outcome_yet() {
        let (_dir, manager, live) = serving();
        manager
            .control
            .lock_for_tests()
            .execute_batch(
                "CREATE TRIGGER no_journal_places BEFORE INSERT ON journal_places \
                 BEGIN SELECT RAISE(ABORT, 'no journal_places'); END;",
            )
            .unwrap();
        let record = AcmeRecord::add(&live.load(), "example.test", VALUE).unwrap();
        let add = acme_id();
        let outcome = manager.submit_acme_record(record, add.clone(), 200);
        assert!(matches!(outcome, AcmeOutcome::Unsettled(_)), "{outcome:?}");
        manager
            .control
            .lock_for_tests()
            .execute_batch("DROP TRIGGER no_journal_places")
            .unwrap();
        let removing = acme_id();
        let outcome = manager.submit_acme_record(removal(VALUE, &add), removing.clone(), 210);
        let AcmeOutcome::Unsettled(reason) = outcome else {
            panic!("a removal of an add with no outcome waits: {outcome:?}");
        };
        assert!(reason.contains("has no outcome yet"), "{reason}");
        assert_eq!(manager.control.get(&removing).unwrap(), None, "no row");
        assert_eq!(txt(&live).len(), 1);
        assert!(held(&manager, &add));
        let applied = added(&manager, &live, OTHER);

        change(
            &manager,
            "other-names",
            Payload::ReplaceFile {
                path: std::path::PathBuf::from(crate::node::FILE),
                content: "tls_listen = [\"127.0.0.1:8853\"]\nacme_terms_agreed = true\n\
                          acme_challenge = \"dns-01\"\nacme_names = [\"ns.example.test\"]\n"
                    .into(),
            },
        );
        let owner_text = "_acme-challenge.example.test.";
        let repeat = manager.answer_acme_repeat(&add, "example-test", owner_text, VALUE);
        assert!(
            matches!(repeat, Some(AcmeOutcome::Unsettled(_))),
            "{repeat:?}"
        );
        assert_eq!(
            manager.answer_acme_repeat(&acme_id(), "example-test", owner_text, VALUE),
            None
        );
        assert_eq!(
            manager.answer_acme_repeat(&applied, "example-test", owner_text, OTHER),
            Some(AcmeOutcome::Applied)
        );
        let outcome = manager.answer_acme_repeat(&removing, "example-test", owner_text, VALUE);
        assert_eq!(outcome, None, "the waiting removal wrote no row");
        let taken = acme_id();
        change(&manager, taken.as_str(), Payload::Adopt);
        let outcome = manager.answer_acme_repeat(&taken, "example-test", owner_text, VALUE);
        assert!(
            matches!(outcome, Some(AcmeOutcome::RefusedFinal(_))),
            "{outcome:?}"
        );
    }

    /// A repeat of an add answers from its row only for the same record: an id of an applied add
    /// asked for another value is refused for good. A failed row whose reason is missing, or does
    /// not read, is unsettled.
    #[cfg(debug_assertions)]
    #[test]
    fn a_repeat_answers_for_its_own_record_alone() {
        let (_dir, manager, live) = serving();
        let add = added(&manager, &live, VALUE);
        let owner = "_acme-challenge.example.test.";
        let outcome = manager.answer_acme_repeat(&add, "example-test", owner, OTHER);
        assert!(
            matches!(outcome, Some(AcmeOutcome::RefusedFinal(_))),
            "{outcome:?}"
        );
        let outcome = manager.answer_acme_repeat(&add, "other-zone", owner, VALUE);
        assert!(
            matches!(outcome, Some(AcmeOutcome::RefusedFinal(_))),
            "{outcome:?}"
        );
        assert_eq!(
            manager.answer_acme_repeat(&add, "example-test", owner, VALUE),
            Some(AcmeOutcome::Applied)
        );
        for problem in ["NULL", "'no code at all'"] {
            manager
                .control
                .lock_for_tests()
                .execute_batch(&format!(
                    "UPDATE commands SET state = 'failed', problem = {problem} WHERE id = '{add}'"
                ))
                .unwrap();
            let outcome = manager.answer_acme_repeat(&add, "example-test", owner, VALUE);
            assert!(
                matches!(outcome, Some(AcmeOutcome::Unsettled(_))),
                "{problem}: {outcome:?}"
            );
        }
    }

    /// The add stays proved past a checkpoint, which takes its transaction into the files, and its
    /// removal then applies.
    #[test]
    fn a_removal_is_proved_past_a_checkpoint() {
        let (_dir, manager, live) = serving();
        let add = added(&manager, &live, VALUE);
        manager
            .checkpoint(&example_test(), crate::command::tests::by_hand(), 300)
            .unwrap();
        assert!(held(&manager, &add));
        let outcome = manager.submit_acme_record(removal(VALUE, &add), acme_id(), 310);
        assert_eq!(outcome, AcmeOutcome::Applied);
        assert!(txt(&live).is_empty());
        assert!(!held(&manager, &add));
    }

    /// The recovery of a start finds a transaction by the id and the record together. A row whose
    /// entry names another record does not take the transaction of its id, and is discarded.
    #[cfg(debug_assertions)]
    #[test]
    fn the_recovery_finds_a_record_by_its_id_and_its_content() {
        for tampered in [false, true] {
            let (dir, manager, live) = serving();
            let add = added(&manager, &live, VALUE);
            let ledger = manager.control.lock_for_tests();
            ledger
                .execute(
                    "UPDATE commands SET state = 'received', finished_at = NULL WHERE id = ?1",
                    [add.as_str()],
                )
                .unwrap();
            ledger
                .execute(
                    "DELETE FROM journal_places WHERE command = ?1",
                    [add.as_str()],
                )
                .unwrap();
            if tampered {
                ledger
                    .execute(
                        "UPDATE acme_records SET digest = zeroblob(32) WHERE command = ?1",
                        [add.as_str()],
                    )
                    .unwrap();
            }
            drop(ledger);
            drop(manager);
            let manager = ConfigManager::open(&crate::command::tests::roots_of(&dir)).unwrap();
            manager.recover(400).unwrap();
            let state = manager.control.get(&add).unwrap().unwrap().state;
            let expected = match tampered {
                true => CommandState::Failed,
                false => CommandState::Activated,
            };
            assert_eq!(state, expected, "tampered: {tampered}");
            assert_eq!(
                held(&manager, &add),
                !tampered,
                "a discarded add wrote nothing"
            );
        }
    }

    /// A transaction that the recovery finds at the place of another command is not finished, and
    /// the add stays held, because its record can stand in the journal.
    #[cfg(debug_assertions)]
    #[test]
    fn an_add_whose_place_another_command_holds_stays_held() {
        let (dir, manager, live) = serving();
        let add = added(&manager, &live, VALUE);
        let ledger = manager.control.lock_for_tests();
        ledger
            .execute(
                "UPDATE commands SET state = 'received', finished_at = NULL WHERE id = ?1",
                [add.as_str()],
            )
            .unwrap();
        ledger
            .execute(
                "UPDATE journal_places SET command = 'acme-node' WHERE command = ?1",
                [add.as_str()],
            )
            .unwrap();
        drop(ledger);
        drop(manager);
        let manager = ConfigManager::open(&crate::command::tests::roots_of(&dir)).unwrap();
        let recovered = manager.recover(400).unwrap();
        assert_eq!(recovered.unfinishable.len(), 1, "{recovered:?}");
        let state = manager.control.get(&add).unwrap().unwrap().state;
        assert_eq!(state, CommandState::Failed);
        assert!(held(&manager, &add), "its record can stand");
    }

    /// A row of origin `acme` without its entry is a ledger that cannot be read: the start refuses
    /// rather than look for its transaction by its id alone.
    #[cfg(debug_assertions)]
    #[test]
    fn a_challenge_record_without_its_entry_refuses_the_start() {
        let (dir, manager, live) = serving();
        let add = added(&manager, &live, VALUE);
        let ledger = manager.control.lock_for_tests();
        ledger
            .execute(
                "UPDATE commands SET state = 'received', finished_at = NULL WHERE id = ?1",
                [add.as_str()],
            )
            .unwrap();
        ledger
            .execute(
                "DELETE FROM acme_records WHERE command = ?1",
                [add.as_str()],
            )
            .unwrap();
        drop(ledger);
        drop(manager);
        let manager = ConfigManager::open(&crate::command::tests::roots_of(&dir)).unwrap();
        let refused = manager.recover(400).unwrap_err();
        let said = refused.to_string();
        assert!(said.contains("no entry in acme_records"), "{said}");
        assert!(
            said.contains("Restore control.sqlite from a backup"),
            "{said}"
        );
    }

    /// A removal matches the record by its data, so it takes it out after the set took another
    /// lifetime. It is built at the apex that the zone has when it applies, so it takes the record
    /// out after the apex of the zone moved. A checkpoint binds the files to the journal each time.
    #[test]
    fn a_removal_follows_the_lifetime_and_the_apex_of_the_zone() {
        // The marks of the journal across a hand edit of a dynamic zone.
        crate::command::hand_edit::uncheck_hand_edits();
        let records = format!("{ZONE_RECORDS}_acme-challenge 300 IN TXT \"{VALUE}\"\n");
        let apex = "$TTL 300\n@ IN SOA ns admin ( 1 3600 600 604800 300 )\n@ IN NS ns\n\
                    ns IN A 192.0.2.1\n";
        let moved = Payload::Batch(vec![
            Payload::ReplaceFile {
                path: std::path::PathBuf::from("zones/example-test/zone.toml"),
                content:
                    "name = \"test\"\nkind = \"primary\"\nquery_from = [\"0.0.0.0/0\", \"::/0\"]\n"
                        .into(),
            },
            Payload::ReplaceFile {
                path: std::path::PathBuf::from("zones/example-test/records.zone"),
                content: format!("{apex}_acme-challenge.example 60 IN TXT \"{VALUE}\"\n"),
            },
        ]);
        let longer = Payload::ReplaceFile {
            path: std::path::PathBuf::from("zones/example-test/records.zone"),
            content: records,
        };
        for (name, payload, ttl) in [("longer", longer, 300), ("moved", moved, 60)] {
            let (_dir, manager, live) = serving();
            let add = added(&manager, &live, VALUE);
            change(&manager, name, payload);
            manager
                .checkpoint(&example_test(), crate::command::tests::by_hand(), 300)
                .unwrap();
            let snapshot = live.load();
            let zone = snapshot
                .zones
                .iter()
                .find(|zone| zone.id() == &example_test());
            let set = match zone.unwrap().look_up(&owner(), dns_proto::RecordType::TXT) {
                zone::Found::Data(set) => set.to_vec(),
                _ => Vec::new(),
            };
            assert_eq!(
                set.iter()
                    .map(|held| held.ttl.seconds())
                    .collect::<Vec<_>>(),
                [ttl]
            );
            drop(snapshot);
            let outcome = manager.submit_acme_record(removal(VALUE, &add), acme_id(), 310);
            assert_eq!(outcome, AcmeOutcome::Applied, "{name}");
            let snapshot = live.load();
            let zone = snapshot
                .zones
                .iter()
                .find(|zone| zone.id() == &example_test());
            let found = zone.unwrap().look_up(&owner(), dns_proto::RecordType::TXT);
            assert!(!matches!(found, zone::Found::Data(_)), "{name}");
        }
    }

    /// A CNAME at `_acme-challenge` in the zone of the name sends the record to its target in
    /// another zone of this server, because the authority follows the alias. The zone of the alias
    /// keeps its alias alone. Its removal goes to where the add put it, after the alias moved. A
    /// zone of the alias that is turned off places nothing, and the add is refused for good.
    #[test]
    fn a_cname_of_the_challenge_sends_the_record_to_its_target() {
        let alias = "_acme-challenge 300 IN CNAME _acme-challenge.challenges.example.org.\n";
        let (_dir, manager, live) = serving_with(&format!("{ZONE_RECORDS}{alias}"));
        let target_zone = "$TTL 300\n@ IN SOA ns admin ( 1 3600 600 604800 300 )\n@ IN NS ns\n\
                           ns IN A 192.0.2.2\n";
        let zone_toml = "name = \"challenges.example.org\"\nkind = \"primary\"\nquery_from = [\"0.0.0.0/0\", \"::/0\"]\n";
        let target_files = Payload::Batch(vec![
            file("zones/challenges-example-org/zone.toml", zone_toml),
            file("zones/challenges-example-org/records.zone", target_zone),
        ]);
        change(&manager, "challenges-zone", target_files);
        let target = Name::from_text("_acme-challenge.challenges.example.org").unwrap();
        let challenges = zone::ZoneId::new("challenges-example-org").unwrap();
        let record = AcmeRecord::add(&live.load(), "example.test", VALUE).unwrap();
        assert_eq!((record.zone(), record.owner()), (&challenges, &target));
        let add = acme_id();
        let outcome = manager.submit_acme_record(record, add.clone(), 200);
        assert_eq!(outcome, AcmeOutcome::Applied);
        let found = |id: &zone::ZoneId, owner: &Name<'_>| {
            let snapshot = live.load();
            let zone = snapshot.zones.iter().find(|zone| zone.id() == id).unwrap();
            match zone.look_up(owner, dns_proto::RecordType::TXT) {
                zone::Found::Data(set) => Some(set.len()),
                zone::Found::Alias(_) => None,
                _ => Some(0),
            }
        };
        assert_eq!(found(&challenges, &target), Some(1));
        assert_eq!(
            found(&example_test(), &owner()),
            None,
            "the alias stays alone"
        );
        let zones = manager.control.zones_of(&add).unwrap();
        assert_eq!(zones, ["challenges-example-org"]);

        let moved = "_acme-challenge 300 IN CNAME other.challenges.example.org.\n";
        let replace = Payload::ReplaceFile {
            path: std::path::PathBuf::from("zones/example-test/records.zone"),
            content: format!("{ZONE_RECORDS}{moved}"),
        };
        change(&manager, "moved-alias", replace);
        let removal = AcmeRecord::remove(challenges.clone(), target.clone(), VALUE, add).unwrap();
        let outcome = manager.submit_acme_record(removal, acme_id(), 210);
        assert_eq!(outcome, AcmeOutcome::Applied);
        assert_eq!(found(&challenges, &target), Some(0));

        let back = Payload::ReplaceFile {
            path: std::path::PathBuf::from("zones/example-test/records.zone"),
            content: format!("{ZONE_RECORDS}{alias}"),
        };
        change(&manager, "alias-back", back);
        let record = AcmeRecord::add(&live.load(), "example.test", OTHER).unwrap();
        let off = "name = \"example.test\"\nkind = \"primary\"\nquery_from = [\"0.0.0.0/0\", \"::/0\"]\nenabled = false\n";
        let turn_off = Payload::ReplaceFile {
            path: std::path::PathBuf::from("zones/example-test/zone.toml"),
            content: off.into(),
        };
        change(&manager, "alias-off", turn_off);
        let outcome = manager.submit_acme_record(record, acme_id(), 220);
        let AcmeOutcome::RefusedFinal(reason) = outcome else {
            panic!("a zone of the alias turned off places nothing: {outcome:?}");
        };
        assert!(reason.contains("turned off"), "{reason}");
        assert_eq!(found(&challenges, &target), Some(0));
    }

    /// The add and the removal of the record each move the serial of the zone by its scheme,
    /// read under the lock with the time of the command.
    #[test]
    fn the_add_and_the_removal_move_the_serial_by_the_scheme() {
        for (scheme, added, removed) in [
            ("increment", 2, 3),
            ("unixtime", 200, 210),
            ("date", 1_970_010_100, 1_970_010_101),
        ] {
            let (_dir, manager, live) = serving();
            let zone_toml = format!(
                "name = \"example.test\"\nkind = \"primary\"\nquery_from = [\"0.0.0.0/0\", \"::/0\"]\nserial = \"{scheme}\"\n"
            );
            let replace = Payload::ReplaceFile {
                path: std::path::PathBuf::from("zones/example-test/zone.toml"),
                content: zone_toml,
            };
            change(&manager, "scheme", replace);
            let serial = || {
                let snapshot = live.load();
                let zone = snapshot
                    .zones
                    .iter()
                    .find(|zone| zone.id() == &example_test());
                zone.unwrap().soa().serial
            };
            assert_eq!(serial(), 1, "{scheme}");
            let add = added_at(&manager, &live, VALUE, 200);
            assert_eq!(serial(), added, "{scheme}: the add");
            let outcome = manager.submit_acme_record(removal(VALUE, &add), acme_id(), 210);
            assert_eq!(outcome, AcmeOutcome::Applied);
            assert_eq!(serial(), removed, "{scheme}: the removal");
        }
    }

    /// A zone that owes the result of a change of records takes no record of a challenge: the
    /// order is tried again, and nothing is written.
    #[cfg(debug_assertions)]
    #[test]
    fn a_zone_that_owes_a_result_takes_no_challenge() {
        let (_dir, manager, live) = serving();
        let owed =
            CommandId::new(format!("records:{}:{}", "ab".repeat(16), "cd".repeat(16))).unwrap();
        manager.owed.lock().unwrap().insert(
            Some(example_test()),
            crate::command::Owed::started(owed, crate::command::Until::LaterBuild),
        );
        let waiting = acme_id();
        let record = AcmeRecord::add(&live.load(), "example.test", VALUE).unwrap();
        let outcome = manager.submit_acme_record(record, waiting.clone(), 200);
        let AcmeOutcome::RefusedRetry(reason) = outcome else {
            panic!("a zone that owes a result: {outcome:?}");
        };
        assert!(reason.contains("owes the result"), "{reason}");
        assert!(manager.control.get(&waiting).unwrap().is_none(), "no row");
        // The barrier comes before the lookups of the rows: an id that the ledger holds for
        // another command, which a lookup refuses for good, meets the barrier first.
        manager
            .control
            .lock_for_tests()
            .execute(
                "INSERT INTO commands (id, revision, origin, actor, summary, state, problem, \
                 generation, received_at, finished_at) \
                 VALUES (?1, NULL, 'api', 'op', 'other', 'activated', NULL, NULL, 50, 50)",
                [waiting.as_str()],
            )
            .unwrap();
        let record = AcmeRecord::add(&live.load(), "example.test", VALUE).unwrap();
        let outcome = manager.submit_acme_record(record, waiting.clone(), 210);
        assert!(
            matches!(&outcome, AcmeOutcome::RefusedRetry(reason) if reason.contains("owes the result")),
            "{outcome:?}"
        );
        manager.owed.lock().unwrap().clear();
        let record = AcmeRecord::add(&live.load(), "example.test", VALUE).unwrap();
        let outcome = manager.submit_acme_record(record, waiting, 220);
        assert!(
            matches!(&outcome, AcmeOutcome::RefusedFinal(reason) if reason.contains("another command")),
            "{outcome:?}"
        );
    }
}
