//! The values before and after a change that the row of its command keeps, from the set that is about
//! to be staged.
//!
//! A record for a reader: a failure here is logged and stops no change of the DNS, and the row then
//! has no values. A refused change never comes here, and neither does a change whose request names a
//! setting of transfers over TLS.

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

use settings::kept::{KeptChanges, NotKept, kept_lines, kept_values};
use tadoru_core::{CommandId, Revision};

use super::row_changes::rewritten_paths;
use super::{Command, CommandError, ConfigManager, withheld};
use crate::generation::{FileEntry, FileSet, digest_of};

// The tests read the table through a hook that a release build does not have.
#[cfg(all(test, debug_assertions))]
mod tests;

/// The most bytes whose lines are counted for one change, on both sides of all its files, because the
/// count runs under the lock of the applier.
const MAX_COUNTED_BYTES: u64 = 8 * 1024 * 1024;

impl ConfigManager {
    /// Write the values that `files`, made from revision `current`, changes into the row of
    /// `command`. `moved` names each file that the serve gate rewrote beside the payload.
    pub(super) fn store_values(
        &self,
        command: &Command,
        current: Option<Revision>,
        files: &FileSet,
        moved: Vec<PathBuf>,
    ) {
        if withheld::held() {
            return;
        }
        if let Err(error) = self.values_stored(&command.id, || {
            let mut rewritten = rewritten_paths(&command.payload);
            if let Some(rewritten) = rewritten.as_mut() {
                rewritten.extend(moved);
            }
            self.kept_changes(current, files, rewritten.as_ref())
        }) {
            tracing::warn!(
                command = command.id.as_str(),
                error = %error.logged(),
                "the values that this change changes could not be written down, so its row in the \
                 history has the names alone"
            );
        }
    }

    fn values_stored(
        &self,
        id: &CommandId,
        kept: impl FnOnce() -> KeptChanges,
    ) -> Result<(), CommandError> {
        let text = kept().into_text(state::MAX_VALUES_BYTES);
        self.control.set_values(id, &text)?;
        Ok(())
    }

    /// What `files` changes from revision `current`. A side that does not read is said to be so, and
    /// never read as absent. `rewritten` is as in [`ConfigManager::changes_for`].
    fn kept_changes(
        &self,
        current: Option<Revision>,
        files: &FileSet,
        rewritten: Option<&BTreeSet<PathBuf>>,
    ) -> KeptChanges {
        let mut kept = KeptChanges::default();
        let recorded = match current {
            None => None,
            Some(revision) => match self.recorded_generation(revision) {
                Ok(Some(generation)) => Some((self.generations.directory(revision), generation)),
                // The names of the row say in the log why the record does not read.
                Ok(None) | Err(_) => return KeptChanges::unread(),
            },
        };
        // Keyed by the path as the set spells it.
        let entries: BTreeMap<PathBuf, &FileEntry> = recorded
            .iter()
            .flat_map(|(_, generation)| &generation.manifest)
            .map(|entry| (entry.path.components().collect(), entry))
            .collect();
        let paths: BTreeSet<&PathBuf> = entries.keys().chain(files.keys()).collect();
        let mut room = KeptChanges::ROOM;
        let mut countable = MAX_COUNTED_BYTES;
        for path in paths {
            let after = files.get(path).map(|(bytes, _)| bytes.as_slice());
            let entry = entries.get(path);
            if let (Some(entry), Some(after)) = (entry, after)
                && (rewritten.is_some_and(|rewritten| !rewritten.contains(path))
                    || digest_of(after) == entry.digest)
            {
                continue;
            }
            let is_settings = settings::changes::reads_settings(path);
            if !is_settings {
                let bytes = entry.map_or(0, |entry| entry.bytes)
                    + after.map_or(0, |after| after.len() as u64);
                let Some(left) = countable.checked_sub(bytes) else {
                    kept.push(path, Err(NotKept::TooLarge), &mut room);
                    continue;
                };
                countable = left;
            }
            let before = match (entry, &recorded) {
                (Some(entry), Some((source, _))) => match recorded_side(source, entry) {
                    Some(bytes) => Some(bytes),
                    None => {
                        kept.push(path, Err(NotKept::Unread), &mut room);
                        continue;
                    }
                },
                _ => None,
            };
            let before = before.as_deref();
            let change = match is_settings {
                true => {
                    // The values leave the room that the file itself takes, so a file that is charged
                    // is kept, and one that does not fit gives its room back to the next one.
                    let itself = KeptChanges::takes(path).min(room);
                    let mut left = room - itself;
                    let values = kept_values(path, before, after, &mut left);
                    if values.is_ok() {
                        room = left + itself;
                    }
                    values
                }
                false => Ok(kept_lines(before, after)),
            };
            kept.push(path, change, &mut room);
        }
        kept
    }
}

/// The file that `entry` records, read to its recorded size and no further, because a file that is
/// longer is not the one of the record.
fn recorded_side(source: &std::path::Path, entry: &FileEntry) -> Option<Vec<u8>> {
    let bytes = crate::walk::read_below(source, &entry.path, entry.bytes).ok()?;
    (digest_of(&bytes) == entry.digest).then_some(bytes)
}
