//! The commands of `tadoru zone witness` with the server stopped: `list`, `accept`, `raise` and
//! `reset` (ADR-194 Decision 12, ADR-312, `docs/12-zone-replication/01-serial-witness.md`, task 13).
//!
//! The command line holds the lock of the state root, so no server runs. `list` reads the store
//! and writes nothing ([`witness_list`]). `accept`, `raise` and `reset` need the mark
//! `witness_since`, and open the store as a start does ([`ConfigManager::open_for_command`]): a
//! lost store is made again with the mark of a lost history, and the audit rows that the last run
//! left at `received` settle first. Each of them then writes its rows through the three steps of
//! the audit. This process never holds the witness of a start, so every other command of the
//! command line stays judged by the next start alone (ADR-312 Decision 1).

use state::{
    ControlStore, SerialWitness, SettledCommand, WitnessFile, WitnessFound, WitnessLook,
    WitnessRows,
};

use super::super::ConfigManager;
use super::WitnessStartError;

/// What `list` finds, beside the mark `witness_since` (W13P-006).
#[derive(Debug)]
pub enum WitnessListing {
    /// No start of this build made the witness: no mark, and no store.
    NotMade,
    /// The first start of the witness did not finish: no mark, and a store. The next start ends
    /// it, and keeps each row.
    FirstStartUnfinished,
    /// A store of an older build, which the next start or command brings to this build.
    Older { version: u32 },
    /// A log with frames beside the file, which the next start or command folds in. `list` changes
    /// nothing, so it does not read the rows until then (R-W13-001).
    Pending,
    /// The witness is lost: the mark, and no store, a file that does not read, or the log of a
    /// store with no file. The next start, or `accept`, `raise` or `reset`, makes it again with the
    /// mark of a lost history.
    Lost { cause: String },
    /// The store, with its store row and every row.
    Read {
        file: WitnessFile,
        rows: WitnessRows,
    },
    /// No mark, and a file that does not read or the log of a store with no file. A store existed,
    /// and its mark is gone too. The commands refuse it, so that none of them gives up a history
    /// whose mark alone was lost: start the server first, which reads it as a loss (R-W13B-001).
    UnmarkedLoss { cause: String },
}

/// Why a command of the witness refused or failed, with its way out.
#[derive(Debug, thiserror::Error)]
pub enum WitnessCommandError {
    /// No start of this build made the witness, so it holds no row.
    #[error(
        "the serial witness does not exist yet: no start of the server made it, so there is no \
         row to {0}"
    )]
    NotMade(&'static str),
    /// No mark, and a store that does not read: the mark and the store are both gone or damaged.
    /// A command does not make a new history then (R-W13B-001).
    #[error(
        "the mark that the serial witness exists is gone, and serials.sqlite does not read, so \
         nothing says whether a history stands. Start the server first, which reads it as a lost \
         witness and makes it again, then stop it and run this again"
    )]
    Unmarked,
    /// A server holds the state root, and `list` reads the store with the server stopped, so
    /// that nothing changes the file while it reads (R-W13-001).
    #[error(
        "{0}\nthis needs the state root to itself. Stop the server, run this again, and start it \
         afterwards"
    )]
    Held(state::StoreError),
    /// The state root has no lock file, so `list` cannot hold it: no server ran on it yet, or one
    /// is starting now (R-W13-001).
    #[error(
        "the state root has no lock file, so no server ran on it yet, or one is starting now. \
         Start the server once, then stop it and run this again"
    )]
    NoLock,
    /// The first start of the witness did not finish, so its rows are not all written.
    #[error(
        "the first start of the serial witness did not finish, so not every row is written. Start \
         the server, which finishes it, then stop it and run this again"
    )]
    FirstStartUnfinished,
    /// The open of the witness, its remake after a loss, the settle or the prune failed.
    #[error(transparent)]
    Open(#[from] WitnessStartError),
    /// The ledger or the store could not be read.
    #[error("{0}")]
    Store(#[from] state::StoreError),
    /// The command refused before its audit row, and wrote nothing of its own.
    #[error("{0}")]
    Refused(String),
}

/// `list`: what the store of `roots` holds, read with nothing written. The caller holds the lock of
/// the state root.
///
/// # Errors
///
/// A ledger that cannot be read, and a store that cannot be read for a cause that is no damage,
/// such as its permissions or a schema of a newer build.
pub fn witness_list(roots: &crate::Roots) -> Result<WitnessListing, WitnessCommandError> {
    let state_root = &roots.state.path;
    // The lock of the state root, as the commands that need the server stopped take it, and
    // with no file made: an immutable read is only sound where nothing writes the file.
    let _lock = match state::Owner::take_existing(state_root) {
        Ok(lock) => Some(lock),
        Err(error @ state::StoreError::Owned { .. }) => {
            return Err(WitnessCommandError::Held(error));
        }
        // No lock file: no server ran on this state root yet, or one is starting now, or its file
        // was unlinked under a server that runs. None of them is safe to read (R-W13-001).
        Err(_) if !state_root.join(state::owner::FILE).exists() => {
            return Err(WitnessCommandError::NoLock);
        }
        Err(error) => return Err(error.into()),
    };
    let marked = match ControlStore::open_read_only(state_root) {
        Ok(control) => control.witness_since()?.is_some(),
        // No ledger, or one with a log that its owner folds in at its next open: nothing says
        // that the witness exists, and the next start decides it.
        Err(_) if !state_root.join(state::control::FILE).exists() => false,
        Err(error) => return Err(error.into()),
    };
    let look = SerialWitness::look(state_root)?;
    let path = state_root.join(state::witness::FILE);
    Ok(match (marked, look) {
        (false, WitnessLook::Absent | WitnessLook::NoSchema) => WitnessListing::NotMade,
        (false, WitnessLook::Store { .. } | WitnessLook::Older { .. }) => {
            WitnessListing::FirstStartUnfinished
        }
        (_, WitnessLook::Pending) => WitnessListing::Pending,
        (false, WitnessLook::Orphans) => WitnessListing::UnmarkedLoss {
            cause: format!(
                "{} is gone, and its log stands beside its name",
                path.display()
            ),
        },
        (false, WitnessLook::Damaged { problem }) => WitnessListing::UnmarkedLoss {
            cause: format!("{} does not read: {problem}", path.display()),
        },
        (true, WitnessLook::Orphans) => WitnessListing::Lost {
            cause: format!(
                "{} is gone, and its log stands beside its name",
                path.display()
            ),
        },
        (true, WitnessLook::Absent | WitnessLook::NoSchema) => WitnessListing::Lost {
            cause: format!("{} is gone", path.display()),
        },
        (true, WitnessLook::Damaged { problem }) => WitnessListing::Lost {
            cause: format!("{} does not read: {problem}", path.display()),
        },
        (true, WitnessLook::Older { version }) => WitnessListing::Older { version },
        (true, WitnessLook::Store { file, rows }) => WitnessListing::Read { file, rows },
    })
}

/// The witness that a command opened, with what the open did.
#[derive(Debug)]
pub struct OpenedWitness {
    pub store: SerialWitness,
    /// What the open found: `Marked`, or `Lost` or `Damaged` where it made the store again.
    pub found: WitnessFound,
    /// Each audit row that the last run left, settled before the command.
    pub settled: Vec<SettledCommand>,
}

impl ConfigManager {
    /// Open the witness for the command `word` at `now`, as a start opens it: the mark must stand,
    /// a lost store is made again with the mark of a lost history, each audit row left at
    /// `received` settles, and the prune of `applied` and of the quarantine runs. The caller holds
    /// the lock of the state root, and this process holds no witness of a start.
    ///
    /// # Errors
    ///
    /// [`WitnessCommandError::NotMade`], [`WitnessCommandError::FirstStartUnfinished`] and
    /// [`WitnessCommandError::Unmarked`] where no mark stands: the next start decides those, and
    /// the command changes no file. A store that does not read with no mark beside it can hold a
    /// whole history whose mark alone was lost, so no command makes a new one (R-W13B-001).
    /// [`WitnessCommandError::Open`] by the stage of the open that failed.
    pub fn open_for_command(
        &self,
        word: &'static str,
        now: i64,
    ) -> Result<OpenedWitness, WitnessCommandError> {
        let state_root = &self.roots.state.path;
        if self.control.witness_since()?.is_none() {
            match SerialWitness::look(state_root)? {
                WitnessLook::Absent | WitnessLook::NoSchema => {
                    return Err(WitnessCommandError::NotMade(word));
                }
                WitnessLook::Store { .. } | WitnessLook::Older { .. } | WitnessLook::Pending => {
                    return Err(WitnessCommandError::FirstStartUnfinished);
                }
                WitnessLook::Orphans | WitnessLook::Damaged { .. } => {
                    return Err(WitnessCommandError::Unmarked);
                }
            }
        }
        let path = state_root.join(state::witness::FILE);
        let start =
            SerialWitness::open_at_start(state_root, &self.control, now).map_err(|error| {
                match error {
                    state::StoreError::WitnessRemake { .. } => WitnessStartError::Remake(error),
                    error => WitnessStartError::Open {
                        path: path.clone(),
                        error,
                    },
                }
            })?;
        let mut settled = Vec::new();
        state::settle_witness_commands_into(&self.control, &start.store, now, &mut settled)
            .map_err(|error| WitnessStartError::Settle {
                settled: settled.clone(),
                error,
            })?;
        start
            .store
            .prune_applied(now)
            .map_err(WitnessStartError::Prune)?;
        start
            .store
            .prune_quarantine(now)
            .map_err(WitnessStartError::Prune)?;
        Ok(OpenedWitness {
            store: start.store,
            found: start.found,
            settled,
        })
    }
}
