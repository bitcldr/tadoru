//! The record of an ACME DNS-01 challenge: a command of its own kind, and no update of RFC 2136
//! (ADR-082).
//!
//! The record is one TXT record at the owner of a challenge, which the server writes for itself.
//! No update policy reads it. Its type limits what it changes: the payload is opaque, and only this
//! module makes one (`09-authoritative-zones/09-acme-dns01.md`).

use dns_proto::Name;
use sha2::Digest;
use tadoru_core::CommandId;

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
    /// there, from the line of the challenge. It needs no zone served.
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

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use crate::command::tests::{ZONE_RECORDS, id, manager};
    use crate::command::{Command, ConfigManager, Payload};
    use dns_proto::Record;
    use std::sync::Arc;
    use tadoru_core::ChangeOrigin;

    /// A value of a challenge.
    const VALUE: &str = "JeUeUdF39EZk2D5NExf0aKLwhnjoNk6Pl4QuOeofDQk";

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

    /// A request to add is made from a name of `acme_names` with dns-01, placed as the preflight
    /// places it, with a value of 43 base64url characters. A removal is made from the data of its
    /// line alone. A revision and an update refuse the payload.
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
}
