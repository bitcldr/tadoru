//! The side of the command path of `pending-lists.toml`, the lists of bytes that a pass of the
//! watcher owes. The watcher writes
//! the record before the first command of a pass ([`crate::watcher`]), and here:
//!
//! - the record is read against the history of the ledger: a record of a revision past the one
//!   that runs, or of another command at its revision, is no record of this history, and a change
//!   that is no part of a pass of the watcher, activated after the revision of the record, spends
//!   it, because its projection wrote the generation over the root. That holds where recovery
//!   finished the change, and where a stop came between its activation and its projection;
//! - each list leaves the record once its command has an outcome;
//! - a record that readers see and that no flush has confirmed holds the next command until a
//!   flush succeeds.

use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use tadoru_core::Revision;

use tadoru_core::{ChangeOrigin, CommandState};

use crate::command::{CommandError, ConfigManager, Payload};
use crate::generation::digest_of;
use crate::watcher::pending::{self, Pending, Record, Unpublished, Written};

/// Each list of bytes of `payload`, a batch read through, with the digest of its bytes.
pub(crate) fn lists_of(payload: &Payload, lists: &mut Vec<(PathBuf, [u8; 32])>) {
    match payload {
        Payload::ReplaceBytes { path, content } | Payload::CreateBytes { path, content } => {
            lists.push((path.clone(), digest_of(content)));
        }
        Payload::Batch(members) => {
            for member in members {
                lists_of(member, lists);
            }
        }
        _ => {}
    }
}

/// The record of the lists that a pass owes, read against the history of the ledger.
#[derive(Debug)]
pub(crate) enum OwedLists {
    Absent,
    /// The record: the lists on disk, and the lists that it still owes, none where a change that
    /// is no part of a pass ran after it.
    Kept {
        on_disk: Pending,
        live: Pending,
    },
    /// A record that is no record of this history, or no record at all.
    Unusable(String),
    /// A read that failed now.
    Unreadable(String),
}

/// Whether `row` is a command of a pass of the watcher, which made it with the prefix `fs`.
fn of_a_pass(id: &str, origin: &ChangeOrigin) -> bool {
    matches!(origin, ChangeOrigin::Filesystem) && id.starts_with("fs:")
}

impl ConfigManager {
    /// Where a record written now, against the running revision `revision`, stands in the
    /// history: that revision, and the id of its command where the ledger holds its row.
    pub(crate) fn written_at(&self, revision: u64) -> Result<Written, CommandError> {
        let command = self
            .control
            .revisions(Some(Revision::new(revision.saturating_add(1))), 1)?
            .into_iter()
            .find(|row| row.revision == Some(Revision::new(revision)))
            .map(|row| row.id.as_str().to_string());
        Ok(Written { revision, command })
    }

    /// The record of the lists that a pass owes, read against the history of the ledger, with the
    /// running revision `running`.
    pub(crate) fn owed_lists(&self, running: u64) -> Result<OwedLists, CommandError> {
        let (written, on_disk) = match Record::read(&self.roots.state.path) {
            Record::Absent => return Ok(OwedLists::Absent),
            Record::Unusable(why) => return Ok(OwedLists::Unusable(why)),
            Record::Unreadable(why) => return Ok(OwedLists::Unreadable(why)),
            Record::Kept(written, on_disk) => (written, on_disk),
        };
        if written.revision > running {
            return Ok(OwedLists::Unusable(format!(
                "it was written at revision {}, past revision {running} that runs, so it is of \
                 another history",
                written.revision
            )));
        }
        let at = self.written_at(written.revision)?;
        if at.command != written.command {
            return Ok(OwedLists::Unusable(format!(
                "the ledger holds another command at revision {}, so it is of another history",
                written.revision
            )));
        }
        // Newest first, down to the revision of the record.
        let mut spent = false;
        let mut before = None;
        'pages: loop {
            let rows = self
                .control
                .revisions(before, state::control::MAX_AUDIT_ROWS)?;
            let Some(last) = rows.last().and_then(|row| row.revision) else {
                break;
            };
            for row in &rows {
                let Some(revision) = row.revision else {
                    continue;
                };
                if revision <= Revision::new(written.revision) {
                    break 'pages;
                }
                if row.state == CommandState::Activated && !of_a_pass(row.id.as_str(), &row.origin)
                {
                    spent = true;
                    break 'pages;
                }
            }
            before = Some(last);
        }
        let live = match spent {
            true => Pending::default(),
            false => on_disk.clone(),
        };
        Ok(OwedLists::Kept { on_disk, live })
    }

    /// Make the record say `owes`, written at `written`, before the first command of a pass, and
    /// make sure that a flush confirmed what readers see. `on_disk` is what readers see now. A
    /// failed flush leaves the record unconfirmed, and the next pass flushes before its commands.
    pub(crate) fn publish_owed(
        &self,
        written: &Written,
        on_disk: Option<&Pending>,
        owes: &Pending,
    ) -> Result<(), CommandError> {
        let state = &self.roots.state.path;
        let unconfirmed = &self.owed_unconfirmed;
        let differs = match on_disk {
            Some(on_disk) => on_disk != owes,
            None => !owes.is_empty(),
        };
        if differs {
            return match pending::publish(state, written, owes) {
                Ok(()) => {
                    unconfirmed.store(false, Ordering::SeqCst);
                    Ok(())
                }
                Err(Unpublished::Unconfirmed(error)) => {
                    unconfirmed.store(true, Ordering::SeqCst);
                    Err(CommandError::Invalid(error))
                }
                Err(Unpublished::NotWritten(error)) => Err(CommandError::Invalid(error)),
            };
        }
        if unconfirmed.load(Ordering::SeqCst) {
            pending::confirm(state).map_err(CommandError::Invalid)?;
            unconfirmed.store(false, Ordering::SeqCst);
        }
        Ok(())
    }

    /// The record of the lists that a pass owes, where a command at a place of `commands` carries
    /// one of them and the record reads. Read once before the first command of a pass.
    pub(in crate::command) fn owed_lists_of(
        &self,
        commands: &[crate::command::Command],
    ) -> Option<(Written, Pending)> {
        let mut lists = Vec::new();
        for command in commands {
            lists_of(&command.payload, &mut lists);
        }
        if lists.is_empty() {
            return None;
        }
        match Record::read(&self.roots.state.path) {
            Record::Kept(written, owed)
                if lists.iter().any(|(path, digest)| owed.owes(path, digest)) =>
            {
                Some((written, owed))
            }
            _ => None,
        }
    }

    /// Take `lists`, the lists of a command, out of `owed` once the command has an outcome, and
    /// write the record again. Where the write fails, this process takes them as spent, so no walk
    /// takes them as owed again, and the next pass writes the record without them before any
    /// command. Where its flush fails, the next pass flushes first.
    pub(in crate::command) fn settle_owed_lists(
        &self,
        (written, owed): &mut (Written, Pending),
        lists: Vec<(PathBuf, [u8; 32])>,
    ) {
        let judged: Vec<_> = lists
            .into_iter()
            .filter(|(path, digest)| owed.owes(path, digest))
            .collect();
        if judged.is_empty() {
            return;
        }
        owed.retain(|path, digest| {
            !judged
                .iter()
                .any(|(judged, its)| judged == path && its == digest)
        });
        let error = match pending::publish(&self.roots.state.path, written, owed) {
            Ok(()) => return,
            Err(Unpublished::Unconfirmed(error)) => {
                self.owed_unconfirmed.store(true, Ordering::SeqCst);
                error
            }
            Err(Unpublished::NotWritten(error)) => error,
        };
        tracing::warn!(
            error = %error.logged(),
            files = judged.len(),
            "could not take a list whose change has an outcome out of the record of the lists a \
             pass owes, so this process takes it as spent and the next pass writes the record \
             again"
        );
        self.spent_lists
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .extend(judged);
    }

    /// Whether the record of the lists that a pass owes is there and cannot be used, or cannot be
    /// read now, with the running revision `running`, so a projection of a command that is no part
    /// of a pass leaves each file that can be a list it owes.
    pub(in crate::command) fn owed_lists_held(&self, running: Revision) -> bool {
        !matches!(
            self.owed_lists(running.value()),
            Ok(OwedLists::Absent | OwedLists::Kept { .. })
        )
    }

    /// Whether this process judged the list at `path` with digest `digest`, and the record still
    /// names it because its write failed.
    pub(crate) fn list_spent(&self, path: &Path, digest: &[u8; 32]) -> bool {
        self.spent_lists
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .contains(&(path.to_path_buf(), *digest))
    }

    /// Forget the spent lists, once the record is written without them.
    pub(crate) fn forget_spent_lists(&self) {
        self.spent_lists
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clear();
    }
}
