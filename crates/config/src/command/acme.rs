//! The record of an ACME DNS-01 challenge: a command of its own kind, and no update of RFC 2136
//! (ADR-082).
//!
//! The record is one TXT record at the owner of a challenge, which the server writes for itself.
//! No update policy reads it. Its type limits what it changes: the payload is opaque, only this
//! module makes one, and the applier builds the record from it under its lock, at the apex of the
//! zone it serves then. An add proves its owner by the placement of a name of `acme_names`, and a
//! removal proves itself by the entry of its add in the ledger
//! (`09-authoritative-zones/09-acme-dns01.md`).

use dns_proto::{Class, Name, RData, Record, Ttl, Update, UpdateRecord};
use sha2::Digest;
use state::{AcmeAction, AcmeEntry, ControlStore, StoreError};
use tadoru_core::{ChangeOrigin, CommandId, CommandState};

use super::updates::{UpdateDone, UpdateFailed};
use super::{Command, ConfigManager, Payload};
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

/// What the command does with the record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AcmeChange {
    /// Add it, for this name of `acme_names`.
    Add { name: String },
    /// Remove the record that the add of this command put there.
    Remove { add: CommandId },
}

/// How a command of the record of a challenge ended (ADR-082). No DNS response code stands for
/// one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AcmeOutcome {
    /// The change is one transaction of the journal of the zone, or was before with this id.
    Applied,
    /// A removal found no such record, and wrote nothing.
    Gone,
    /// No answer settled the change, or the ledger could not be read. An add can come again with
    /// the same id, and a removal with a new one.
    Unsettled(String),
    /// The server cannot apply the change now. It wrote nothing, and a removal can come again
    /// later.
    RefusedRetry(String),
    /// The change can never apply: the zone is not held, the owner is not placed there, the add
    /// does not prove the removal, or the TXT set refuses the record. It wrote nothing.
    RefusedFinal(String),
}

impl AcmeRecord {
    /// The add of the record of `name`, a name of `acme_names` in the snapshot, with `value`, the
    /// base64url of the digest of its key authorization. The zone and the owner come from the
    /// placement of the name, as the preflight reads it.
    pub fn add(snapshot: &Snapshot, name: &str, value: &str) -> Result<Self, String> {
        dns01_name(snapshot, name)?;
        checked_value(value)?;
        let (zone, owner) = crate::cross_file::dns01_place(
            &snapshot.server,
            &snapshot.zones,
            name,
            crate::cross_file::Routes::NotAsked,
        )
        .map_err(|why| format!("{name:?} {why}"))?;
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
    ) -> Result<Self, String> {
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
    pub(super) fn update(&self, apex: &Name<'_>) -> Result<Update<'static>, String> {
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
        let mut hasher = sha2::Sha256::new();
        for part in [
            self.zone.as_str().as_bytes(),
            &self.owner.wire().to_ascii_lowercase(),
            self.value.as_bytes(),
        ] {
            hasher.update((part.len() as u64).to_le_bytes());
            hasher.update(part);
        }
        hasher.finalize().into()
    }

    /// The entry that the ledger keeps with the row of the command.
    pub(super) fn entry(&self) -> AcmeEntry {
        AcmeEntry {
            action: match &self.change {
                AcmeChange::Add { .. } => AcmeAction::Add,
                AcmeChange::Remove { add } => AcmeAction::Remove { add: add.clone() },
            },
            digest: self.digest(),
        }
    }

    /// The summary of the row of the command, with the first octets of the digest.
    pub(super) fn summary(&self) -> String {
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
    pub(super) fn hash(&self, hasher: &mut sha2::Sha256) {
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

/// `name`, where it is a name of `acme_names` of the snapshot with the challenge dns-01.
fn dns01_name(snapshot: &Snapshot, name: &str) -> Result<(), String> {
    let acme = snapshot
        .node
        .acme()
        .filter(|acme| matches!(acme.challenge(), crate::AcmeChallenge::Dns01 { .. }));
    match acme {
        Some(acme) if acme.names().iter().any(|named| named == name) => Ok(()),
        Some(_) => Err(format!("{name:?} is not a name of acme_names")),
        None => Err(String::from(
            "node.toml does not order a certificate with dns-01",
        )),
    }
}

/// `value`, where it is the 43 base64url characters of a SHA-256 digest (RFC 8555 section 8.4).
fn checked_value(value: &str) -> Result<(), String> {
    let base64url = value
        .bytes()
        .all(|octet| octet.is_ascii_alphanumeric() || octet == b'-' || octet == b'_');
    match value.len() == 43 && base64url {
        true => Ok(()),
        false => Err(format!(
            "{value:?} is not the value of a challenge, 43 base64url characters"
        )),
    }
}

/// A new id of a command of a challenge record: `acme:` and 128 random bits in hex.
pub fn acme_id() -> CommandId {
    let random: [u8; 16] = rand::random();
    let hex: String = random.iter().map(|byte| format!("{byte:02x}")).collect();
    CommandId::new(format!("acme:{hex}")).unwrap_or_else(|| {
        // Thirty-seven characters, never empty and under the limit, so this cannot run. It is here
        // because the workspace lints deny `expect` outside tests.
        unreachable!("the id of an ACME record is 37 characters")
    })
}

/// Whether `id` is one that [`acme_id`] makes.
fn is_acme_id(id: &CommandId) -> bool {
    id.as_str().strip_prefix("acme:").is_some_and(|hex| {
        hex.len() == 32
            && hex
                .bytes()
                .all(|octet| octet.is_ascii_digit() || (b'a'..=b'f').contains(&octet))
    })
}

/// Why the applier refuses `record` for good against the snapshot served, under its lock, or
/// `None`. An add proves its owner by the placement of its name, which holds the TXT set to its
/// lifetime. A removal proves itself by the entry of its add.
pub(super) fn refusal(
    record: &AcmeRecord,
    published: &Snapshot,
    control: &ControlStore,
) -> Result<Option<String>, StoreError> {
    let AcmeChange::Add { name } = &record.change else {
        return Ok((!proves(record, control)?).then(|| {
            String::from("the ledger holds no applied add of this record, which proves the removal")
        }));
    };
    if let Err(why) = dns01_name(published, name) {
        return Ok(Some(why));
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
    Ok(None)
}

/// Why the id `id` cannot take `record`, or `None`: the ledger holds a row of it with another
/// entry, or with none. The applier asks under its lock, in one read of the ledger.
pub(super) fn taken(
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

/// Whether `record` is a removal that the ledger proves: the add it names is applied, of the same
/// zone, and its entry has the digest of the record.
pub(super) fn proves(record: &AcmeRecord, control: &ControlStore) -> Result<bool, StoreError> {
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
    /// The one entry point of [`Payload::AcmeRecord`] (ADR-082). It makes the whole command of
    /// `record` with `id`, an id of [`acme_id`] that the task wrote into its line first, and
    /// takes the journal change of an update, with the placement of the record or the proof of
    /// its removal in place of the update policy. An id of another form is refused before anything
    /// is read, and an id that the ledger holds for another record or another command is refused
    /// under the lock, before anything is written.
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
        match self.submit_change(command, now, &|| true, &|| now) {
            // A repeat is the change that went in before under this id. An add that changed
            // nothing found its value standing, which its check refuses first.
            Ok(UpdateDone::Applied | UpdateDone::Repeated) => AcmeOutcome::Applied,
            Ok(UpdateDone::Unchanged) if removal => AcmeOutcome::Gone,
            Ok(UpdateDone::Unchanged) => AcmeOutcome::Applied,
            Err(UpdateFailed::Refused { reason, .. }) => AcmeOutcome::RefusedFinal(reason),
            Err(UpdateFailed::Failed { reason }) => AcmeOutcome::RefusedRetry(reason),
            Err(
                unsettled @ (UpdateFailed::Unsettled { .. }
                | UpdateFailed::Command(_)
                | UpdateFailed::Abandoned),
            ) => AcmeOutcome::Unsettled(unsettled.to_string()),
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use crate::command::tests::{ZONE_RECORDS, id, manager};
    use std::sync::Arc;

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
                    "name = \"example.test\"\nkind = \"primary\"\n",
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
        let record = AcmeRecord::add(&live.load(), "example.test", value).unwrap();
        let add = acme_id();
        assert_eq!(
            manager.submit_acme_record(record, add.clone(), 200),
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
        assert!(other.contains("is not a name of acme_names"), "{other}");
        assert!(AcmeRecord::add(&live.load(), "example.test", "short").is_err());
        let gone = zone::ZoneId::new("gone-zone").unwrap();
        assert!(AcmeRecord::remove(gone, owner(), VALUE, acme_id()).is_ok());
        assert!(AcmeRecord::remove(example_test(), owner(), "short", acme_id()).is_err());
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
        let again = manager.submit_acme_record(record, add.clone(), 210);
        assert_eq!(again, AcmeOutcome::Applied, "a repeat");

        let removing = acme_id();
        let outcome = manager.submit_acme_record(removal(VALUE, &add), removing.clone(), 220);
        assert_eq!(outcome, AcmeOutcome::Applied);
        assert!(txt(&live).is_empty());
        assert!(!held(&manager, &add));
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
}
