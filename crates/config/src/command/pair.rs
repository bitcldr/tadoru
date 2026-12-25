//! The settle of a transaction of a secret that is staged with one command, under the lock of the
//! applier: a PKCS #12 file and its password, which change in one revision.
//!
//! The secret task of the binary writes the staged value beside the secret in place, submits the
//! command that names the file, and ends the transaction here. The end reads what decides it, with
//! the lock held, so no revision lands between the read and the act: the pointer, verified against
//! its record and flushed, the PKCS #12 file of that generation, the row of the exact command, and
//! the revision that a server serves. Then the caller acts on those facts, still under the lock.
//!
//! The caller acts under the lock of the applier, so it must not wait for anything that waits for
//! that lock. No hook of the applier waits for the secret task, which is what makes the order
//! `prune.lock`, then the lock of the applier, then the gate of the listeners and the book of the
//! secrets safe.
//!
//! A handle of its own, [`Transactions`], rather than a method of [`ConfigManager`], so the count
//! of the public methods of the manager does not move.

use std::path::{Path, PathBuf};

use tadoru_core::{CommandId, CommandState, Revision};

use crate::command::applying::Purpose;
use crate::command::{Against, CommandError, ConfigManager};

/// The settle of a transaction of a secret, on one manager.
#[derive(Clone, Copy)]
pub struct Transactions<'a> {
    manager: &'a ConfigManager,
}

/// The pointer, as the settle read it under the lock.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Pointer {
    /// No revision was ever activated.
    None,
    /// The pointer names this revision, its generation verifies against its record, and the
    /// directory of the pointer is flushed, so no power cut brings back the one before.
    Synced(Revision),
    /// The pointer names this revision and its generation verifies, and the flush of the directory
    /// failed, so a power cut can still bring back the pointer of before.
    Unsynced { revision: Revision, problem: String },
    /// The pointer, its record, its generation or its `node.toml` does not read or verify.
    Unread(String),
}

impl Pointer {
    /// The revision that the pointer names, synced or not, where it read.
    pub fn revision(&self) -> Option<Revision> {
        match self {
            Self::Synced(revision) | Self::Unsynced { revision, .. } => Some(*revision),
            Self::None | Self::Unread(_) => None,
        }
    }
}

/// The row of the exact command of the transaction in the ledger. A newer attempt of the same
/// name, `<id>#<revision>`, is another row and never answers for it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Row {
    /// The settle was asked about no command.
    NotAsked,
    /// The ledger holds no row of the command.
    None,
    /// Recorded, and nothing staged. A start writes it off.
    Received,
    /// Its generation is staged, and the pointer may or may not name it yet.
    Staged,
    /// Refused, discarded, unservable or superseded.
    Failed,
    /// Activated, as the revision given.
    Activated(Revision),
    /// The ledger did not read, or the row does not make sense.
    Unread(String),
}

/// What the settle read under the lock, for the caller to act on.
#[derive(Debug)]
pub struct Facts {
    pub pointer: Pointer,
    /// `tls_pkcs12_file` of the generation that the pointer names, read from its verified
    /// `node.toml`. `None` where it names none, or the pointer did not read.
    pub pkcs12_file: Option<PathBuf>,
    pub row: Row,
    /// The revision that a running server serves, where it serves one and that is not the one the
    /// pointer names. `None` with no server, before the first publish of a start, and where the two
    /// agree.
    pub serving_other: Option<Revision>,
    /// The full check of the entity tag that the caller gave, against the revision of the pointer:
    /// `Ok(None)` where it holds, `Ok(Some(refusal))` where it is stale. `None` where no tag was
    /// given.
    pub stale: Option<Result<Option<CommandError>, CommandError>>,
}

impl<'a> Transactions<'a> {
    /// The settle of the transactions of `manager`.
    pub fn of(manager: &'a ConfigManager) -> Self {
        Self { manager }
    }

    /// Take the lock of the applier, read the [`Facts`] of `command` and of the tag `against`, and
    /// run `act` on them with the lock still held. `act` can take what it keeps, such as the
    /// refusal of a stale tag. Then, where the caller holds `prune.lock`
    /// exclusive (`held`), and the pointer read and synced, delete the old generations of that
    /// pointer, as a save does after its projection: the save of the caller found that lock busy,
    /// because the caller held it, and skipped its own delete.
    ///
    /// # Errors
    ///
    /// Before any read and with no call of `act`: [`CommandError::Stopping`] where the applier is
    /// closed, and [`CommandError::NotSettled`] while a change of signed zones bars every other
    /// writer.
    pub fn settle<T>(
        &self,
        command: Option<&CommandId>,
        against: Option<&Against>,
        held: Option<&state::prune_lock::PruneLock>,
        act: impl FnOnce(&mut Facts) -> T,
    ) -> Result<T, CommandError> {
        let applying = self.manager.hold_for(Purpose::Write)?;
        let mut facts = facts_of(self.manager, command, against);
        let pointer = facts.pointer.clone();
        let done = act(&mut facts);
        if held.is_some()
            && let Pointer::Synced(revision) = pointer
        {
            applying.locked().prune_chain(revision);
        }
        Ok(done)
    }

    /// Run `write`, the write of a stage of a secret, under the lock of the applier, so no change
    /// of signed zones can start between the gate and the write. The lock covers the syncs of
    /// `write`, as it covers those of the save that follows and of each DNS UPDATE, so a slow disk
    /// holds the other writers here no longer than there. The wait for the lock has no bound, so
    /// `write` looks at the deadline of its caller itself. A closed applier runs `write` with no
    /// lock where no change is open: a stage that a stop leaves is settled by the next start.
    ///
    /// # Errors
    ///
    /// [`CommandError::NotSettled`] while a change of signed zones bars every other writer, with no
    /// call of `write`, also where the applier is closed.
    pub fn stage<T>(&self, write: impl FnOnce() -> T) -> Result<T, CommandError> {
        let _applying = self.manager.hold_for_stage()?;
        Ok(write())
    }
}

/// The facts of `command` and `against`, under the lock that the caller holds.
fn facts_of(
    manager: &ConfigManager,
    command: Option<&CommandId>,
    against: Option<&Against>,
) -> Facts {
    let (pointer, pkcs12_file) = pointer_of(manager);
    let row = match command {
        Some(id) => row_of(manager, id),
        None => Row::NotAsked,
    };
    let serving_other = manager
        .live
        .as_ref()
        .map(|live| live.revision())
        .filter(|&serving| {
            serving != settings::live::Live::NOTHING_PUBLISHED
                && Some(serving) != pointer.revision()
        });
    let stale = against.map(|against| manager.stale_against(against, pointer.revision()));
    Facts {
        pointer,
        pkcs12_file,
        row,
        serving_other,
        stale,
    }
}

/// The pointer, verified and flushed, and the PKCS #12 file of its generation.
fn pointer_of(manager: &ConfigManager) -> (Pointer, Option<PathBuf>) {
    let revision = match manager.verified_current() {
        Ok(None) => return (Pointer::None, None),
        Ok(Some(revision)) => revision,
        Err(error) => return (Pointer::Unread(error.to_string()), None),
    };
    let node = manager
        .generations
        .directory(revision)
        .join(settings::node::FILE);
    let file = match settings::Node::read_regular(&node) {
        Ok(node) => node.tls_pkcs12_file().map(Path::to_path_buf),
        Err(error) => return (Pointer::Unread(error.to_string()), None),
    };
    let pointer = match manager.generations.sync_pointer() {
        Ok(()) => Pointer::Synced(revision),
        Err(error) => Pointer::Unsynced {
            revision,
            problem: error.to_string(),
        },
    };
    (pointer, file)
}

/// The row of exactly `id`.
fn row_of(manager: &ConfigManager, id: &CommandId) -> Row {
    let recorded = match manager.control.get(id) {
        Ok(Some(recorded)) => recorded,
        Ok(None) => return Row::None,
        Err(error) => return Row::Unread(error.to_string()),
    };
    match (recorded.state, recorded.revision) {
        (CommandState::Received, _) => Row::Received,
        (CommandState::Staged, _) => Row::Staged,
        (CommandState::Failed, _) => Row::Failed,
        (CommandState::Activated, Some(revision)) => Row::Activated(revision),
        (CommandState::Activated, None) => Row::Unread(String::from(
            "the row of the command says activated and names no revision",
        )),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests;
