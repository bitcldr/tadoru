//! What the record of a generation keeps of the secondary catalog zones of its set: for each, the
//! digest of the members that its last sync wrote, and the sync that made the revision.
//!
//! The judgment of each command computes it and stages it with the marks, so the bound of the
//! record counts it. Each revision carries the entries of the revision in force for the secondary
//! catalog zones that its set still holds, so the record in force names the last sync of each.

use dns_proto::Serial;
use serde::{Deserialize, Serialize};
use zone_store::journal::exactly;

/// The secondary catalog zones of a set, with what the last sync of each wrote.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Catalogs {
    /// For each secondary catalog zone of the set that a sync wrote, the digest of the members
    /// that its last sync wrote, as of this revision, in the order of the ids.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub members: Vec<CatalogMembers>,
    /// The sync that made this revision, and `None` for every other revision. It is never carried.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sync: Option<SyncRecord>,
}

/// The digest of the members that the last sync of one secondary catalog zone wrote.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CatalogMembers {
    /// The id of the catalog zone, as its directory is named.
    pub zone: String,
    /// The digest of its members, read at its length ([`exactly`]).
    #[serde(deserialize_with = "exactly")]
    pub digest: [u8; 32],
}

/// The sync of a secondary catalog zone that made a revision.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncRecord {
    /// The id of the catalog zone, as its directory is named.
    pub zone: String,
    /// The serial of the copy of the catalog that the sync read.
    #[serde(with = "settings::serial_number")]
    pub serial: Serial,
    /// The count of the names that the sync added and that had no row of the witness.
    pub new_names: u32,
}

impl Catalogs {
    /// Whether the record holds nothing of a catalog zone, so the record writes no field.
    pub fn is_empty(&self) -> bool {
        self.members.is_empty() && self.sync.is_none()
    }

    /// The digest of the members that the last sync of catalog zone `zone` wrote, or `None` where
    /// the record holds no entry for it.
    pub fn last_sync(&self, zone: &str) -> Option<[u8; 32]> {
        self.members
            .iter()
            .find(|entry| entry.zone == zone)
            .map(|entry| entry.digest)
    }
}
