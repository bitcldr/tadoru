//! The catalog record of a generation: for each secondary catalog zone of its set, the digest of
//! the members that its last sync wrote, and the sync that made the revision.
//!
//! The judgment computes it from the record in force and stages it with the marks, so a dry run
//! counts it in the bound of the record as the save does. The plan of a catalog reads it from the
//! record in force: the members that the last sync wrote, which the plan compares with the members
//! in force (`changed-elsewhere`).

use dns_proto::Serial;
use tadoru_core::ChangeOrigin;
use zone::ZoneId;
use zone::catalog::{Label, MembersDigest, Planned};

use super::super::{Command, CommandError, ConfigManager, Payload};
use crate::generation::{CatalogMembers, Catalogs, ConfigGeneration, FileSet, SyncRecord};

/// What the revision of a sync records of it, taken from its plan under the lock.
#[derive(Debug, Clone)]
pub(in crate::command) struct SyncFacts {
    /// The digest of the members after the plan, for its catalog and for each other catalog that
    /// a `coo` takes a member from.
    after: Vec<(ZoneId, MembersDigest)>,
    /// The serial of the copy of the catalog that the plan read.
    serial: Serial,
    /// The names that the plan adds and that have no row of the witness.
    new_names: u32,
}

impl SyncFacts {
    /// The facts of `planned`, a plan against the copy at `serial`.
    pub(in crate::command) fn of(planned: &Planned, serial: Serial) -> Self {
        Self {
            after: planned.after().to_vec(),
            serial,
            // A plan adds at most `NEW_APEXES` such names, far below the bound of `u32`.
            new_names: u32::try_from(planned.new_names()).unwrap_or(u32::MAX),
        }
    }
}

/// The digest of the members that the last sync of catalog `id` wrote, as `catalogs` records it.
/// A catalog with no entry counts as one whose last sync wrote no members. So the first sync of a
/// new catalog passes, and a catalog with members and no entry, such as one that a restore put
/// back, waits for a release.
pub(in crate::command) fn last_sync(catalogs: &Catalogs, id: &ZoneId) -> MembersDigest {
    catalogs
        .last_sync(id.as_str())
        .map_or_else(no_members, MembersDigest::from_bytes)
}

/// The digest of no members.
fn no_members() -> MembersDigest {
    MembersDigest::of(std::iter::empty::<(&ZoneId, &dns_proto::Name<'_>, &Label)>())
}

impl ConfigManager {
    /// The catalog record of the generation that `command` makes over the revision `current`,
    /// whose record is `parent`, with the files `files`.
    ///
    /// An adoption over a running generation is a restore, whose members no sync of this ledger
    /// wrote, so it records no entry, and each of its catalogs with members waits. Every other
    /// command carries the entries of `parent` for the secondary catalog zones that `files` holds,
    /// by the kind of each. So a catalog that a revision deletes, or turns into another kind, loses
    /// its entry. A rollback carries the entries of the revision in force, not those of its target,
    /// so its next plan sees the members that it put back. A sync then writes the `after` of its
    /// plan, and the record names the sync.
    ///
    /// # Errors
    ///
    /// A `zone.toml` of `files` that does not read.
    pub(in crate::command) fn catalogs_for(
        &self,
        command: &Command,
        current: Option<u64>,
        parent: Option<&ConfigGeneration>,
        files: &FileSet,
    ) -> Result<Catalogs, CommandError> {
        if let (Payload::Adopt, Some(_)) = (&command.payload, current) {
            return Ok(Catalogs::default());
        }
        let catalogs = settings::zones::secondary_catalogs_in_set(&self.roots.config.path, files)
            .map_err(CommandError::Invalid)?;
        let mut members: Vec<CatalogMembers> = parent
            .map(|parent| parent.catalogs.members.clone())
            .unwrap_or_default();
        members.retain(|entry| catalogs.iter().any(|id| id.as_str() == entry.zone));
        let mut sync = None;
        if let Some((catalog, facts)) = self.facts_of_sync(&command.origin) {
            for (id, digest) in &facts.after {
                if !catalogs.contains(id) {
                    continue;
                }
                members.retain(|entry| entry.zone != id.as_str());
                members.push(CatalogMembers {
                    zone: id.as_str().to_string(),
                    digest: *digest.as_bytes(),
                });
            }
            sync = Some(SyncRecord {
                zone: catalog.as_str().to_string(),
                serial: facts.serial,
                new_names: facts.new_names,
            });
        }
        members.sort_by(|left, right| left.zone.cmp(&right.zone));
        Ok(Catalogs { members, sync })
    }

    /// The catalog and the facts of the sync that runs, where `origin` is that sync.
    fn facts_of_sync(&self, origin: &ChangeOrigin) -> Option<(ZoneId, SyncFacts)> {
        let ChangeOrigin::Catalog { zone } = origin else {
            return None;
        };
        self.prepared_sync()
            .as_ref()
            .filter(|prepared| prepared.catalog.as_str() == zone)
            .map(|prepared| (prepared.catalog.clone(), prepared.facts.clone()))
    }
}
