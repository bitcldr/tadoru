//! The refusal of a hand edit that a zone cannot take (`09-authoritative-zones/06-freeze-thaw.md`).
//!
//! A dynamic zone lives in its files and in the transactions of its journal after the base. An edit
//! of its records by hand starts from a file that can lack those transactions, and the replay of
//! the journal onto the edited file can apply an update twice or bring back a record that the edit
//! removed. So the command applier refuses such an edit, and names the freeze, which writes the
//! journal into the file first.

use std::path::Path;

use super::{CommandError, ConfigManager, Payload};
use crate::error::ConfigError;
use crate::generation::{ConfigGeneration, FileSet};

#[cfg(test)]
thread_local! {
    /// Whether this thread skips the check ([`uncheck_hand_edits`]).
    static HAND_EDITS_UNCHECKED: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Skip the check for the rest of this test. A test of the marks of a journal across a hand edit
/// of a dynamic zone, or of a generation that changes a frozen zone, reaches those paths through
/// a command that the check refuses in production. A rollback, a restore and a static zone still
/// reach them, so the tests stay, with this call.
#[cfg(test)]
pub(crate) fn uncheck_hand_edits() {
    HAND_EDITS_UNCHECKED.with(|unchecked| unchecked.set(true));
}

impl ConfigManager {
    /// Refuse `payload` where it edits by hand a zone that cannot take the edit, against the
    /// running generation `parent` and the file set `files` that the command makes.
    ///
    /// A zone that the parent does not hold is created, and passes. A zone that the parent holds
    /// and `files` does not is deleted whole, and passes. Any other zone with a file in the payload
    /// stays. An edit of its records, a `ReplaceFile`, `CreateFile` or `DeleteFile` of a `*.zone`
    /// file or a new apex in `zone.toml`, is refused where the zone takes updates. With no parent,
    /// nothing runs, and nothing is refused.
    pub(super) fn check_hand_edit(
        &self,
        payload: &Payload,
        parent: Option<&ConfigGeneration>,
        files: &FileSet,
    ) -> Result<(), CommandError> {
        #[cfg(test)]
        if HAND_EDITS_UNCHECKED.with(std::cell::Cell::get) {
            return Ok(());
        }
        let Some(parent) = parent else {
            return Ok(());
        };
        let mut edited = Vec::new();
        edited_paths(payload, &mut edited);
        // Each zone with a file in the payload, and whether one of its `*.zone` files is there.
        let mut zones: std::collections::BTreeMap<zone::ZoneId, bool> = Default::default();
        for path in &edited {
            if let Some(id) = zone_of(path) {
                let records = path
                    .extension()
                    .is_some_and(|extension| extension == "zone");
                *zones.entry(id).or_default() |= records;
            }
        }
        for (id, records) in zones {
            self.check_zone_edit(&id, records, parent, files)?;
        }
        Ok(())
    }

    /// [`ConfigManager::check_hand_edit`] of zone `id`, where `records` says whether the payload
    /// holds a `*.zone` file of it.
    fn check_zone_edit(
        &self,
        id: &zone::ZoneId,
        records: bool,
        parent: &ConfigGeneration,
        files: &FileSet,
    ) -> Result<(), CommandError> {
        let meta = Path::new(crate::zones::DIR)
            .join(id.as_str())
            .join(crate::zones::META);
        if !parent.manifest.iter().any(|entry| entry.path == meta) {
            return Ok(());
        }
        let stays = files.contains_key(&meta);
        if !stays {
            return Ok(());
        }
        let root = &self.roots.config.path;
        let read = |set: &FileSet| {
            crate::zones::parts_in_set(root, set, id)
                .and_then(|parts| crate::zones::one(root, id, &parts))
                .map_err(|error| error.to_string())
        };
        // A zone of the running generation that does not read says nothing of what the edit
        // changes, so the edit is refused with the reason.
        let before = self
            .zone_files_in(parent, id)
            .map_err(|error| error.to_string())
            .and_then(|held| read(&held))
            .map_err(|error| {
                refusal(
                    self,
                    id,
                    &format!(
                        "zone {id} of the running revision does not read ({error}), so nothing \
                         says what this edit changes. Roll back to a revision that verifies, or \
                         restore from a backup"
                    ),
                )
            })?;
        let apex_moved = read(files).is_ok_and(|after| after.apex() != before.apex());
        if !records && !apex_moved {
            return Ok(());
        }
        if before.policy().is_some() {
            return Err(refusal(
                self,
                id,
                &format!(
                    "zone {id} takes dynamic updates, and an edit of its records by hand could \
                     repeat or undo them, so freeze the zone first: tadoru zone freeze {id}. Then \
                     edit its files, and run tadoru zone thaw {id}"
                ),
            ));
        }
        Ok(())
    }
}

/// Every path that `payload` edits as a person does: writes, deletes or sets, the members of a
/// batch included. A thaw, a checkpoint and a rollback are no edit of this kind: the thaw and the
/// checkpoint carry the files that the server made for the zone, and a rollback puts back the
/// files of a revision that ran.
fn edited_paths<'a>(payload: &'a Payload, out: &mut Vec<&'a Path>) {
    match payload {
        Payload::ReplaceFile { path, .. }
        | Payload::CreateFile { path, .. }
        | Payload::DeleteFile { path }
        | Payload::Set { path, .. } => out.push(path),
        Payload::Batch(members) => {
            for member in members {
                edited_paths(member, out);
            }
        }
        _ => {}
    }
}

/// The zone whose directory holds `path`, `zones/<id>/<file>`, or `None` for any other path.
fn zone_of(path: &Path) -> Option<zone::ZoneId> {
    let mut parts = path.components();
    let first = parts.next()?;
    let id = parts.next()?;
    let _file = parts.next()?;
    if parts.next().is_some() || first.as_os_str() != crate::zones::DIR {
        return None;
    }
    zone::ZoneId::new(id.as_os_str().to_str()?).ok()
}

/// The refusal of a hand edit of zone `id`, naming its directory in the configuration root.
fn refusal(manager: &ConfigManager, id: &zone::ZoneId, problem: &str) -> CommandError {
    CommandError::Invalid(ConfigError::invalid(
        &manager
            .roots
            .config
            .path
            .join(crate::zones::DIR)
            .join(id.as_str()),
        "zones",
        problem.to_string(),
    ))
}
