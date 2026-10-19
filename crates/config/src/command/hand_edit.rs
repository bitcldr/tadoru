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
    /// file or a new apex in `zone.toml`, is refused where the zone takes updates, or where its
    /// journal holds changes past the base of the parent, or does not read. A zone that the parent
    /// lists in `unmarked` serves its files with no replay, so it takes the edit. With no parent,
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
        let listed = parent.unmarked.iter().any(|listed| listed == id.as_str());
        let journal = self.journal_changes(id, parent, listed)?;
        if let Changes::Unbound = journal {
            return Ok(());
        }
        // A zone that this process stops, or whose journal does not read, takes no freeze, so the
        // refusal names the way back to a journal rather than the freeze.
        if let Some(reason) = self
            .stopped
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(id)
        {
            // A journal that ends in a freeze takes no cut and no remake either, and a stopped zone
            // takes no thaw, so nothing on this server brings it back yet (review HE2-003).
            let problem = if self.journal_ends_in_freeze(id) {
                format!(
                    "zone {id} is stopped ({reason}) and its journal ends in a freeze, so it takes \
                     no hand edit. The thaw, the freeze and the journal commands all refuse such a \
                     zone: this is a known dead end, and restoring from a backup is the way out \
                     today"
                )
            } else {
                format!(
                    "zone {id} is stopped ({reason}), so it takes no hand edit. Bring its journal \
                     back first, for example with tadoru zone journal cut or tadoru zone journal \
                     remake"
                )
            };
            return Err(refusal(self, id, &problem));
        }
        if let Changes::Unread(why) = &journal {
            return Err(refusal(
                self,
                id,
                &format!(
                    "zone {id} takes no hand edit: its journal does not read ({why}), so nothing \
                     says whether it holds changes that its files lack. Bring its journal back \
                     first, for example with tadoru zone journal cut or tadoru zone journal remake"
                ),
            ));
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
        match journal {
            Changes::None | Changes::Unbound | Changes::Unread(_) => Ok(()),
            Changes::Past => Err(refusal(
                self,
                id,
                &format!(
                    "zone {id} holds changes from the API or ACME that are not in its files yet. \
                     They reach records.zone five minutes after the last change, so edit it \
                     then, or freeze the zone first: tadoru zone freeze {id}"
                ),
            )),
        }
    }

    /// Whether the last whole transaction of the journal of zone `id` is a freeze, read as far as
    /// it reads, a damaged tail after it included.
    fn journal_ends_in_freeze(&self, id: &zone::ZoneId) -> bool {
        std::fs::read(self.journal_path(id))
            .ok()
            .and_then(|bytes| zone::journal::read(&bytes).ok())
            .and_then(|reading| reading.transactions.last().map(|(last, _)| last.kind))
            == Some(zone::journal::Kind::Freeze)
    }

    /// Whether the journal of zone `id` holds a change transaction past the point that its files
    /// hold under the running generation `parent` ([`ConfigManager::changes_in`]). A missing
    /// journal holds none. A zone that `listed` says the parent lists in `unmarked` is
    /// [`Changes::Unbound`] where the ledger gives it no anchor (ADR-079), and is read as any
    /// other zone where a remake or a cut anchored it.
    fn journal_changes(
        &self,
        id: &zone::ZoneId,
        parent: &ConfigGeneration,
        listed: bool,
    ) -> Result<Changes, CommandError> {
        let path = self.journal_path(id);
        let reading = if std::fs::symlink_metadata(&path)
            .is_err_and(|error| error.kind() == std::io::ErrorKind::NotFound)
        {
            None
        } else {
            match std::fs::read(&path)
                .map_err(|error| error.to_string())
                .and_then(|bytes| zone::journal::read(&bytes).map_err(|error| error.to_string()))
            {
                Ok(reading)
                    if reading.header.zone == *id && reading.end == zone::journal::End::Whole =>
                {
                    Some(Ok(reading))
                }
                Ok(_) => Some(Err(
                    "it belongs to another zone or does not end whole".to_string()
                )),
                Err(why) => Some(Err(why)),
            }
        };
        if listed {
            let marks = parent
                .journals
                .iter()
                .find(|marks| marks.zone == id.as_str());
            let header = match &reading {
                Some(Ok(reading)) => Some(&reading.header),
                _ => None,
            };
            let anchored = self
                .chain_of_zone(id, parent.revision, marks, true, header)
                .map_err(CommandError::from)?;
            if anchored.is_none() {
                return Ok(Changes::Unbound);
            }
        }
        let reading = match reading {
            None => return Ok(Changes::None),
            Some(Err(why)) => return Ok(Changes::Unread(why)),
            Some(Ok(reading)) => reading,
        };
        Ok(match self.changes_in(id, parent, &reading)? {
            true => Changes::Past,
            false => Changes::None,
        })
    }
}

/// What the journal of a zone holds past the point that its files hold.
enum Changes {
    /// No change transaction, or no journal.
    None,
    /// At least one change transaction.
    Past,
    /// The journal does not read, for this reason, so nothing says.
    Unread(String),
    /// The zone is listed in `unmarked` with no anchor, so no replay crosses its files.
    Unbound,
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
